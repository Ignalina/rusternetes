//! Rough numbers, not a benchmark suite: `cargo run --release --example quickbench`.
//! Writes are measured with fsync on (the default), alone and with a local twin.

use std::net::TcpListener;
use std::time::Instant;

use tunnr_etcd::{serve_twin, KeySpan, Options, Store};

fn path(n: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("te-bench-{}-{n}.redb", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn per_op(label: &str, n: usize, t: Instant) {
    let us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
    println!("{label:<34} {us:>9.2} µs/op  ({:>9.0} op/s)", 1e6 / us);
}

/// Reads at older revisions and watch replays over a long history: 2,000
/// objects in 20 namespaces, updated until the log holds `n` revisions.
fn history(n: usize) {
    let mut opts = Options::main();
    opts.fsync = false; // only the reads are measured
    let s = Store::open(path("hist"), opts).unwrap();
    let value = vec![b'y'; 512];
    let t = Instant::now();
    for i in 0..n {
        s.put(
            format!("/registry/pods/ns{}/pod-{}", i % 20, i % 2000),
            &value,
        )
        .unwrap();
    }
    let load = t.elapsed();
    s.rebuild_history_now(); // NEW-API (the index; removed for the run without it)
    println!("history: {n} revisions in {:.1} s", load.as_secs_f64());
    let cur = s.revision();
    let ns = KeySpan::prefix("/registry/pods/ns7/");
    let one = KeySpan::key("/registry/pods/ns7/pod-7");
    for back in [1_000, 10_000, 90_000] {
        let at = cur - back;
        let reps = 50;
        let t = Instant::now();
        let mut got = 0;
        for _ in 0..reps {
            got = s.range(&ns, at, 0).unwrap().kvs.len();
        }
        per_op(&format!("range ns ({got} objs) at rev-{back}"), reps, t);
        let t = Instant::now();
        for _ in 0..reps {
            std::hint::black_box(s.range(&one, at, 0).unwrap());
        }
        per_op(&format!("range one key at rev-{back}"), reps, t);
        let t = Instant::now();
        let mut evs = 0;
        for _ in 0..reps {
            let mut w = s.watch("/registry/pods/ns7/", at).unwrap();
            evs = std::iter::from_fn(|| w.try_recv()).count();
        }
        per_op(
            &format!("watch replay ns ({evs} evs) from rev-{back}"),
            reps,
            t,
        );
    }
}

fn main() {
    if std::env::args().any(|a| a == "--history") {
        return history(100_000);
    }
    let value = vec![b'x'; 2048]; // a typical pod object is a few KB of JSON
    let n = 2000;

    let s = Store::open(path("solo"), Options::main()).unwrap();
    let t = Instant::now();
    for i in 0..n {
        s.put(format!("/registry/pods/ns{}/pod-{i}", i % 20), &value)
            .unwrap();
    }
    per_op("put, fsync, no twin", n, t);

    let t = Instant::now();
    let reads = 200_000;
    for i in 0..reads {
        std::hint::black_box(s.get(format!("/registry/pods/ns{}/pod-{}", i % 20, i % n)));
    }
    per_op("get (RAM)", reads, t);

    let t = Instant::now();
    let lists = 2000;
    let mut total = 0;
    for i in 0..lists {
        total += s.list(format!("/registry/pods/ns{}/", i % 20)).len();
    }
    per_op(
        &format!("list one namespace (~{} objs)", total / lists),
        lists,
        t,
    );

    let twin = Store::open(path("twin"), Options::twin()).unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let tw = twin.clone();
    std::thread::spawn(move || serve_twin(tw, l));
    let m = Store::open(path("main"), Options::main()).unwrap();
    m.attach_twin(addr).unwrap();
    let t = Instant::now();
    for i in 0..n {
        m.put(format!("/registry/pods/ns{}/pod-{i}", i % 20), &value)
            .unwrap();
    }
    per_op("put, fsync, twin acked (local)", n, t);
    assert_eq!(twin.revision(), n as i64);
}
