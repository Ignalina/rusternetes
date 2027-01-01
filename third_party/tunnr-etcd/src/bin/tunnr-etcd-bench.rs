//! `tunnr-etcd-bench`: a load generator for any etcd v3 endpoint (tunnr-etcd
//! or etcd itself), with the verbs and flags of etcd's own `benchmark` tool.
//!
//! ```text
//! tunnr-etcd-bench --endpoints http://127.0.0.1:2379 --conns 10 --clients 100 \
//!     put --total 20000 --key-size 8 --val-size 256 --sequential-keys
//! tunnr-etcd-bench --clients 100 range foo --total 20000
//! tunnr-etcd-bench --clients 100 txn-put --total 20000 --txn-ops 1
//! tunnr-etcd-bench watch-latency --put-total 1000 --streams 10 --watchers-per-stream 10 --put-rate 100
//! ```
//!
//! Prints the run, ops/s and latency percentiles, then one `RESULT` line for
//! scripts.

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::transport::Channel;

use tunnr_etcd::server::pb::etcdserverpb as rpc;
use tunnr_etcd::server::pb::etcdserverpb::kv_client::KvClient;
use tunnr_etcd::server::pb::etcdserverpb::watch_client::WatchClient;

const USAGE: &str = "\
tunnr-etcd-bench [global flags] <put|range|txn-put|watch-latency> [flags]

global:  --endpoints URL[,URL]  (default http://127.0.0.1:2379)
         --conns N (1)  --clients N (1)
         --duration SECS   stop after SECS instead of after --total (not in etcd's tool)
put:     --total N (10000) --key-size B (8) --val-size B (8)
         --key-space-size N (1) --sequential-keys
range:   KEY [END] --total N (10000) [--consistency l|s, accepted and ignored]
txn-put: --total N (10000) --key-size B (8) --val-size B (8) --txn-ops N (1)
         --key-space-size N (1)
watch-latency: --put-total N (1000) --streams N (10)
         --watchers-per-stream N (10) --put-rate N (100/s) --val-size B (32)
";

#[derive(Clone)]
struct Args {
    cmd: String,
    positional: Vec<String>,
    endpoints: Vec<String>,
    conns: usize,
    clients: usize,
    total: u64,
    key_size: usize,
    val_size: usize,
    key_space: u64,
    sequential: bool,
    txn_ops: usize,
    put_total: u64,
    streams: usize,
    watchers_per_stream: usize,
    put_rate: u64,
    duration: Option<Duration>,
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        cmd: String::new(),
        positional: Vec::new(),
        endpoints: vec!["http://127.0.0.1:2379".into()],
        conns: 1,
        clients: 1,
        total: 10_000,
        key_size: 8,
        val_size: 0,
        key_space: 1,
        sequential: false,
        txn_ops: 1,
        put_total: 1000,
        streams: 10,
        watchers_per_stream: 10,
        put_rate: 100,
        duration: None,
    };
    let mut val_size = None;
    let mut it = std::env::args().skip(1).peekable();
    while let Some(arg) = it.next() {
        // Accept both `--flag value` and `--flag=value`, as etcd's tool does.
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| it.next())
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        let num = |v: String| -> Result<u64, String> {
            v.parse().map_err(|e| format!("{flag} {v}: {e}"))
        };
        match flag.as_str() {
            "--endpoints" => {
                a.endpoints = value()?
                    .split(',')
                    .map(|e| {
                        if e.contains("://") {
                            e.to_string()
                        } else {
                            format!("http://{e}")
                        }
                    })
                    .collect()
            }
            "--conns" => a.conns = num(value()?)?.max(1) as usize,
            "--clients" => a.clients = num(value()?)?.max(1) as usize,
            "--total" => a.total = num(value()?)?,
            "--key-size" => a.key_size = num(value()?)? as usize,
            "--val-size" => val_size = Some(num(value()?)? as usize),
            "--key-space-size" => a.key_space = num(value()?)?.max(1),
            "--sequential-keys" => a.sequential = true,
            "--txn-ops" => a.txn_ops = num(value()?)?.max(1) as usize,
            "--put-total" => a.put_total = num(value()?)?,
            "--streams" => a.streams = num(value()?)?.max(1) as usize,
            "--watchers-per-stream" => a.watchers_per_stream = num(value()?)?.max(1) as usize,
            "--put-rate" => a.put_rate = num(value()?)?.max(1),
            "--duration" => a.duration = Some(Duration::from_secs(num(value()?)?.max(1))),
            "--consistency" => {
                value()?;
            }
            "-h" | "--help" => return Err(String::new()),
            f if f.starts_with("--") => return Err(format!("unknown flag {f}")),
            _ if a.cmd.is_empty() => a.cmd = arg,
            _ => a.positional.push(arg),
        }
    }
    a.val_size = val_size.unwrap_or(if a.cmd == "watch-latency" { 32 } else { 8 });
    match a.cmd.as_str() {
        "put" | "txn-put" | "watch-latency" => Ok(a),
        "range" if !a.positional.is_empty() => Ok(a),
        "range" => Err("range needs a KEY".into()),
        "" => Err("no command".into()),
        c => Err(format!("unknown command {c}")),
    }
}

/// Latencies of one run, in microseconds.
struct Stats {
    label: String,
    lat_us: Vec<u64>,
    wall: Duration,
    errors: u64,
}

impl Stats {
    fn print(&mut self) {
        self.lat_us.sort_unstable();
        let n = self.lat_us.len();
        let pct = |p: f64| -> f64 {
            if n == 0 {
                return 0.0;
            }
            let i = ((p / 100.0) * n as f64).ceil() as usize;
            self.lat_us[i.clamp(1, n) - 1] as f64 / 1000.0
        };
        let ops = n as f64 / self.wall.as_secs_f64();
        let avg = if n == 0 {
            0.0
        } else {
            self.lat_us.iter().sum::<u64>() as f64 / n as f64 / 1000.0
        };
        println!("{}", self.label);
        println!(
            "  requests {n}  errors {}  total {:.3} s  ops/s {ops:.0}",
            self.errors,
            self.wall.as_secs_f64()
        );
        println!(
            "  latency ms: avg {avg:.3}  p50 {:.3}  p90 {:.3}  p99 {:.3}  p99.9 {:.3}  max {:.3}",
            pct(50.0),
            pct(90.0),
            pct(99.0),
            pct(99.9),
            pct(100.0)
        );
        let tag = self.label.split_whitespace().next().unwrap_or("run");
        println!(
            "RESULT cmd={tag} n={n} errors={} ops_per_s={ops:.0} p50_ms={:.3} p99_ms={:.3}",
            self.errors,
            pct(50.0),
            pct(99.0)
        );
    }
}

/// etcd's benchmark keys: `key-size` bytes, sequential or random within the
/// key space.
struct Keys {
    size: usize,
    space: u64,
    sequential: bool,
    state: u64,
}

impl Keys {
    fn new(a: &Args, seed: u64) -> Self {
        Keys {
            size: a.key_size.max(1),
            space: a.key_space,
            sequential: a.sequential,
            state: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
        }
    }
    fn key(&mut self, i: u64) -> Vec<u8> {
        let n = if self.sequential {
            i % self.space
        } else {
            // xorshift64*: cheap, and good enough to spread keys.
            self.state ^= self.state >> 12;
            self.state ^= self.state << 25;
            self.state ^= self.state >> 27;
            self.state.wrapping_mul(0x2545_F491_4F6C_DD1D) % self.space
        };
        let s = format!("{n:0width$}", width = self.size);
        s.as_bytes()[s.len() - self.size..].to_vec()
    }
}

fn value(size: usize) -> Vec<u8> {
    (0..size).map(|i| b'a' + (i % 26) as u8).collect()
}

async fn connect(a: &Args) -> Result<Vec<Channel>, String> {
    let mut out = Vec::new();
    for i in 0..a.conns {
        let url = &a.endpoints[i % a.endpoints.len()];
        let ch = Channel::from_shared(url.clone())
            .map_err(|e| format!("{url}: {e}"))?
            .connect()
            .await
            .map_err(|e| format!("{url}: {e}"))?;
        out.push(ch);
    }
    Ok(out)
}

/// Run `total` requests over `clients` workers; `req(kv, i)` makes one.
async fn closed_loop<F, Fut>(a: &Args, label: String, req: F) -> Result<Stats, String>
where
    F: Fn(KvClient<Channel>, u64) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(), tonic::Status>> + Send,
{
    let chans = connect(a).await?;
    let next = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let req = Arc::new(req);
    let total = if a.duration.is_some() {
        u64::MAX
    } else {
        a.total
    };
    let start = Instant::now();
    let deadline = a.duration.map(|d| start + d);
    let mut workers = Vec::new();
    for c in 0..a.clients {
        let kv = KvClient::new(chans[c % chans.len()].clone());
        let (next, errors, req) = (next.clone(), errors.clone(), req.clone());
        workers.push(tokio::spawn(async move {
            let mut lat = Vec::new();
            loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= total || deadline.is_some_and(|d| Instant::now() >= d) {
                    return lat;
                }
                let t = Instant::now();
                match req(kv.clone(), i).await {
                    Ok(()) => lat.push(t.elapsed().as_micros() as u64),
                    Err(_) => {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    let mut lat_us = Vec::with_capacity(total.min(1 << 20) as usize);
    for w in workers {
        lat_us.extend(w.await.map_err(|e| e.to_string())?);
    }
    Ok(Stats {
        label,
        lat_us,
        wall: start.elapsed(),
        errors: errors.load(Ordering::Relaxed),
    })
}

fn run_label(a: &Args, what: &str) -> String {
    format!(
        "{} {what}  ({} conns, {} clients, endpoints {})",
        a.cmd,
        a.conns,
        a.clients,
        a.endpoints.join(",")
    )
}

async fn put(a: Args) -> Result<Vec<Stats>, String> {
    let label = run_label(
        &a,
        &format!(
            "total {} key {}B val {}B keyspace {}{}",
            a.total,
            a.key_size,
            a.val_size,
            a.key_space,
            if a.sequential { " sequential" } else { "" }
        ),
    );
    let (val, keys) = (
        Arc::new(value(a.val_size)),
        Arc::new(Mutex::new(Keys::new(&a, 1))),
    );
    let s = closed_loop(&a, label, move |mut kv, i| {
        let key = keys.lock().unwrap().key(i);
        let val = val.clone();
        async move {
            kv.put(rpc::PutRequest {
                key: key.into(),
                value: val.to_vec().into(),
                ..Default::default()
            })
            .await
            .map(|_| ())
        }
    })
    .await?;
    Ok(vec![s])
}

async fn range(a: Args) -> Result<Vec<Stats>, String> {
    let key = a.positional[0].clone().into_bytes();
    let end = a
        .positional
        .get(1)
        .map(|e| e.clone().into_bytes())
        .unwrap_or_default();
    let label = run_label(
        &a,
        &format!("total {} key {}", a.total, a.positional.join(" ")),
    );
    let s = closed_loop(&a, label, move |mut kv, _| {
        let (key, range_end) = (key.clone(), end.clone());
        async move {
            kv.range(rpc::RangeRequest {
                key: key.into(),
                range_end: range_end.into(),
                ..Default::default()
            })
            .await
            .map(|_| ())
        }
    })
    .await?;
    Ok(vec![s])
}

async fn txn_put(a: Args) -> Result<Vec<Stats>, String> {
    use rpc::request_op::Request as Op;
    let label = run_label(
        &a,
        &format!(
            "total {} ops/txn {} key {}B val {}B keyspace {}",
            a.total, a.txn_ops, a.key_size, a.val_size, a.key_space
        ),
    );
    let ops = a.txn_ops;
    let (val, keys) = (
        Arc::new(value(a.val_size)),
        Arc::new(Mutex::new(Keys::new(&a, 2))),
    );
    let s = closed_loop(&a, label, move |mut kv, i| {
        let success = {
            let mut k = keys.lock().unwrap();
            (0..ops as u64)
                .map(|j| rpc::RequestOp {
                    request: Some(Op::RequestPut(rpc::PutRequest {
                        key: k.key(i * ops as u64 + j).into(),
                        value: val.to_vec().into(),
                        ..Default::default()
                    })),
                })
                .collect()
        };
        async move {
            kv.txn(rpc::TxnRequest {
                compare: Vec::new(),
                success,
                failure: Vec::new(),
            })
            .await
            .map(|_| ())
        }
    })
    .await?;
    Ok(vec![s])
}

/// Puts at `put-rate` to one key, watched by `streams x watchers-per-stream`
/// watchers. Latency = from issuing the put to a watcher getting its event.
async fn watch_latency(a: Args) -> Result<Vec<Stats>, String> {
    use rpc::watch_request::RequestUnion;
    let chans = connect(&a).await?;
    let key = b"tunnr-etcd-bench/watch".to_vec();
    let watchers = a.streams * a.watchers_per_stream;
    let sent: Arc<Mutex<HashMap<u64, Instant>>> = Arc::default();
    let (lat_tx, mut lat_rx) = mpsc::unbounded_channel::<u64>();
    let (ready_tx, mut ready_rx) = mpsc::unbounded_channel::<()>();

    for s in 0..a.streams {
        let (tx, rx) = mpsc::unbounded_channel();
        for _ in 0..a.watchers_per_stream {
            tx.send(rpc::WatchRequest {
                request_union: Some(RequestUnion::CreateRequest(rpc::WatchCreateRequest {
                    key: key.clone().into(),
                    ..Default::default()
                })),
            })
            .map_err(|e| e.to_string())?;
        }
        let mut stream = WatchClient::new(chans[s % chans.len()].clone())
            .watch(UnboundedReceiverStream::new(rx))
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        let (sent, lat_tx, ready_tx) = (sent.clone(), lat_tx.clone(), ready_tx.clone());
        tokio::spawn(async move {
            let _keep = tx;
            while let Ok(Some(resp)) = stream.message().await {
                if resp.created {
                    let _ = ready_tx.send(());
                }
                for ev in resp.events {
                    let now = Instant::now();
                    let i = ev
                        .kv
                        .as_ref()
                        .and_then(|kv| std::str::from_utf8(&kv.value).ok())
                        .and_then(|v| v.split(':').next())
                        .and_then(|v| v.parse::<u64>().ok());
                    if let Some(t) = i.and_then(|i| sent.lock().unwrap().get(&i).copied()) {
                        let _ = lat_tx.send(now.duration_since(t).as_micros() as u64);
                    }
                }
            }
        });
    }
    drop(lat_tx);
    for _ in 0..watchers {
        ready_rx.recv().await.ok_or("a watch stream closed early")?;
    }

    let mut kv = KvClient::new(chans[0].clone());
    let pad = value(a.val_size);
    let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / a.put_rate as f64));
    let mut put_lat = Vec::new();
    let mut errors = 0;
    let start = Instant::now();
    for i in 0..a.put_total {
        tick.tick().await;
        let mut v = format!("{i}:").into_bytes();
        v.extend_from_slice(&pad);
        let t = Instant::now();
        sent.lock().unwrap().insert(i, t);
        match kv
            .put(rpc::PutRequest {
                key: key.clone().into(),
                value: v.into(),
                ..Default::default()
            })
            .await
        {
            Ok(_) => put_lat.push(t.elapsed().as_micros() as u64),
            Err(_) => errors += 1,
        }
    }
    let put_wall = start.elapsed();
    let want = (a.put_total - errors) as usize * watchers;
    let mut watch_lat = Vec::with_capacity(want);
    let deadline = tokio::time::sleep(Duration::from_secs(10));
    tokio::pin!(deadline);
    while watch_lat.len() < want {
        tokio::select! {
            l = lat_rx.recv() => match l {
                Some(l) => watch_lat.push(l),
                None => break,
            },
            _ = &mut deadline => break,
        }
    }
    let missing = (want - watch_lat.len()) as u64;
    let label = format!(
        "{} puts {} at {}/s, {} streams x {} watchers",
        a.cmd, a.put_total, a.put_rate, a.streams, a.watchers_per_stream
    );
    Ok(vec![
        Stats {
            label: format!("watch-put {label}"),
            lat_us: put_lat,
            wall: put_wall,
            errors,
        },
        Stats {
            label: format!("watch-latency {label} (events)"),
            lat_us: watch_lat,
            wall: start.elapsed(),
            errors: missing,
        },
    ])
}

fn main() -> ExitCode {
    let a = match parse() {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("tunnr-etcd-bench: {e}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tunnr-etcd-bench: {e}");
            return ExitCode::FAILURE;
        }
    };
    let r = rt.block_on(async move {
        match a.cmd.as_str() {
            "put" => put(a).await,
            "range" => range(a).await,
            "txn-put" => txn_put(a).await,
            _ => watch_latency(a).await,
        }
    });
    match r {
        Ok(stats) => {
            for mut s in stats {
                s.print();
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("tunnr-etcd-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
