//! Allocations and bytes per read: `cargo run --release --features server --example allocbench`.
//!
//! A counting global allocator counts what the measuring thread allocates
//! (background threads are left out). Every case runs on that thread: the
//! store's reads, a put fanned out to 64 watchers (the writer is the caller),
//! a range at an older revision, and a gRPC range through the KV service
//! (request decode, handler, response encode into a reused buffer).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use prost::bytes::{Bytes, BytesMut};
use prost::Message;
use tunnr_etcd::server::pb::etcdserverpb as rpc;
use tunnr_etcd::server::pb::etcdserverpb::kv_server::Kv as _;
use tunnr_etcd::server::{EtcdService, ServeOptions};
use tunnr_etcd::{KeySpan, Options, Store};

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
}

fn note(size: usize) {
    if ON.with(Cell::get) {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(size as u64, Ordering::Relaxed);
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        note(n);
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Run `f` `n` times with counting on; returns (allocs/op, bytes/op, ns/op).
fn measure(n: usize, mut f: impl FnMut()) -> (f64, f64, f64) {
    f(); // warm up
    ALLOCS.store(0, Ordering::Relaxed);
    BYTES.store(0, Ordering::Relaxed);
    ON.with(|c| c.set(true));
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    let ns = t.elapsed().as_nanos() as f64 / n as f64;
    ON.with(|c| c.set(false));
    let a = ALLOCS.load(Ordering::Relaxed) as f64 / n as f64;
    let b = BYTES.load(Ordering::Relaxed) as f64 / n as f64;
    (a, b, ns)
}

fn row(label: &str, (a, b, ns): (f64, f64, f64)) {
    println!("{label:<44} {a:>9.1} allocs {b:>11.0} B {ns:>11.0} ns");
}

fn path(n: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("te-alloc-{}-{n}.redb", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn key(i: usize) -> String {
    format!("/registry/pods/ns{}/pod-{}", i % 20, i % 2000)
}

fn main() {
    let mut opts = Options::main();
    opts.fsync = false; // allocations, not the disk
    let db = path("main");
    let s = Store::open(&db, opts).unwrap();
    let value = vec![b'v'; 1024];
    for i in 0..100_000 {
        s.put(key(i), &value).unwrap();
    }
    // Reads are measured with the WAL checkpointed into redb, not while the
    // background checkpoint writes those 100,000 puts beside them.
    s.checkpoint().unwrap();
    s.rebuild_history_now();
    let cur = s.revision();
    println!("store: 2,000 objects of 1 KiB in 20 namespaces, {cur} revisions\n");
    println!(
        "{:<44} {:>16} {:>13} {:>14}",
        "case (per op)", "", "bytes", "time"
    );

    let k = key(7);
    let get = measure(100_000, || {
        std::hint::black_box(s.get(&k));
    });
    row("get one key", get);
    let ns = KeySpan::prefix("/registry/pods/ns7/");
    let range = measure(10_000, || {
        std::hint::black_box(s.range(&ns, 0, 0).unwrap());
    });
    row("range one namespace (100 objects)", range);
    // The guard: a get allocates nothing, a range only its result vector.
    assert_eq!(get.0, 0.0, "a get allocates");
    assert!(range.0 <= 1.0, "a range allocates more than its result");
    row(
        "range one namespace at rev-10,000",
        measure(1_000, || {
            std::hint::black_box(s.range(&ns, cur - 10_000, 0).unwrap());
        }),
    );

    // A put alone, then the same put with 64 watchers on its prefix: the
    // difference is the fan-out.
    let mut i = 0;
    let put = measure(5_000, || {
        i += 1;
        s.put(key(i), &value).unwrap();
    });
    row("put (fsync off), no watchers", put);
    let mut ws: Vec<_> = (0..64)
        .map(|_| s.watch("/registry/pods/", 0).unwrap())
        .collect();
    let mut j = 0;
    let fan = measure(5_000, || {
        j += 1;
        s.put(key(j), &value).unwrap();
        for w in &mut ws {
            std::hint::black_box(w.try_recv());
        }
    });
    row("put fanned out to 64 watchers", fan);
    row(
        "  fan-out per event per watcher",
        (
            (fan.0 - put.0) / 64.0,
            (fan.1 - put.1) / 64.0,
            (fan.2 - put.2) / 64.0,
        ),
    );
    drop(ws);

    // gRPC range: decode the request, run the handler, encode the answer
    // into a reused buffer, all on this thread.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let svc = EtcdService::new(s.clone(), ServeOptions::default());
    let req = rpc::RangeRequest {
        key: b"/registry/pods/ns7/".to_vec().into(),
        range_end: b"/registry/pods/ns70".to_vec().into(),
        ..Default::default()
    };
    let wire = Bytes::from(req.encode_to_vec());
    let mut out = BytesMut::with_capacity(1 << 20);
    rt.block_on(async {
        row(
            "gRPC range one namespace (decode+serve+encode)",
            measure_async(2_000, async || {
                let r = rpc::RangeRequest::decode(wire.clone()).unwrap();
                let resp = svc.range(tonic::Request::new(r)).await.unwrap();
                out.clear();
                resp.get_ref().encode(&mut out).unwrap();
                std::hint::black_box(out.len());
            })
            .await,
        );
    });
    drop((svc, s));
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_dir_all(db.with_extension("redb.wal"));
}

async fn measure_async(n: usize, mut f: impl AsyncFnMut()) -> (f64, f64, f64) {
    f().await;
    ALLOCS.store(0, Ordering::Relaxed);
    BYTES.store(0, Ordering::Relaxed);
    ON.with(|c| c.set(true));
    let t = Instant::now();
    for _ in 0..n {
        f().await;
    }
    let ns = t.elapsed().as_nanos() as f64 / n as f64;
    ON.with(|c| c.set(false));
    let a = ALLOCS.load(Ordering::Relaxed) as f64 / n as f64;
    let b = BYTES.load(Ordering::Relaxed) as f64 / n as f64;
    (a, b, ns)
}
