//! `tunnr-etcd`: the store on its own host, speaking the etcd v3 gRPC API.
//!
//! ```text
//! tunnr-etcd --data-dir /var/lib/tunnr-etcd --listen 0.0.0.0:2379
//! tunnr-etcd --role twin --data-dir /var/lib/tunnr-etcd --listen 0.0.0.0:2379 --twin-listen 10.9.0.2:2380
//! tunnr-etcd --data-dir /var/lib/tunnr-etcd --listen 0.0.0.0:2379 --twin-addr 10.9.0.2:2380
//! ```
//!
//! A twin is never promoted by itself. To promote it, send it `SIGUSR1`
//! (`kill -USR1 <pid>`), or restart it with `--role main`. A twin started
//! with `--twin-addr` starts replicating to that address once it is
//! promoted.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use tunnr_etcd::server::{serve, ServeOptions};
use tunnr_etcd::{serve_twin, spawn_twin_link, Options, Role, Store, TwinPolicy};

#[cfg(feature = "pid1")]
#[path = "tunnr-etcd/pid1.rs"]
mod pid1;

/// What ended the serve, said once it has stopped.
static STOPPED: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

const USAGE: &str = "\
tunnr-etcd: an etcd v3 API on a redb store, with an optional twin

  --data-dir DIR              where the store lives (DIR/tunnr-etcd.redb); default .
  --listen ADDR               etcd client address; default 127.0.0.1:2379
  --advertise-url URL         client URL reported by MemberList; default http://<listen>
  --role main|twin            default main; a twin takes replicated writes only
  --twin-listen ADDR          (twin) where the main connects to replicate
  --twin-addr ADDR            the twin to replicate every write to (alias --twin);
                              on a twin, used once it is promoted
  --twin-required             (main) refuse writes while no twin is attached
  --auto-compact-minutes N    compact every N minutes, keeping N minutes of history
  --no-fsync                  do not fsync each commit (tests only)
  --wal-no-prealloc           grow WAL segments instead of preallocating them
                              (only to measure what preallocation buys)
  --pipeline                  sync the next batch while the last one lands
                              (only to measure; off by default)
  --nvme PCI                  (feature nvme) keep the store on namespace 1 of the
                              NVMe controller at PCI (e.g. 0000:00:04.0), driven
                              from this process through VFIO; no --data-dir
  --nvme-format               start that namespace over (destroys the store on it)

Promotion is manual: SIGUSR1 turns a running twin into a main.
";

struct Args {
    data_dir: PathBuf,
    listen: SocketAddr,
    advertise: Option<String>,
    role: Role,
    twin_listen: Option<SocketAddr>,
    twin_addr: Option<SocketAddr>,
    twin_required: bool,
    auto_compact: Option<Duration>,
    fsync: bool,
    wal_prealloc: bool,
    pipeline: bool,
    nvme: Option<String>,
    nvme_format: bool,
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        data_dir: PathBuf::from("."),
        listen: "127.0.0.1:2379".parse().expect("default address"),
        advertise: None,
        role: Role::Main,
        twin_listen: None,
        twin_addr: None,
        twin_required: false,
        auto_compact: None,
        fsync: true,
        wal_prealloc: true,
        pipeline: false,
        nvme: None,
        nvme_format: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{flag} needs a value"));
        let addr = |v: String| {
            v.parse::<SocketAddr>()
                .map_err(|e| format!("{flag} {v}: {e}"))
        };
        match flag.as_str() {
            "--data-dir" => a.data_dir = value()?.into(),
            "--listen" => a.listen = addr(value()?)?,
            "--advertise-url" => a.advertise = Some(value()?),
            "--role" => {
                a.role = match value()?.as_str() {
                    "main" => Role::Main,
                    "twin" => Role::Twin,
                    r => return Err(format!("--role {r}: main or twin")),
                }
            }
            "--twin-listen" => a.twin_listen = Some(addr(value()?)?),
            "--twin-addr" | "--twin" => a.twin_addr = Some(addr(value()?)?),
            "--twin-required" => a.twin_required = true,
            "--auto-compact-minutes" => {
                let v = value()?;
                let m: u64 = v
                    .parse()
                    .map_err(|e| format!("--auto-compact-minutes {v}: {e}"))?;
                a.auto_compact = (m > 0).then(|| Duration::from_secs(m * 60));
            }
            "--no-fsync" => a.fsync = false,
            "--wal-no-prealloc" => a.wal_prealloc = false,
            "--pipeline" => a.pipeline = true,
            "--nvme" if cfg!(feature = "nvme") => a.nvme = Some(value()?),
            "--nvme-format" if cfg!(feature = "nvme") => a.nvme_format = true,
            "-h" | "--help" => return Err(String::new()),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    match a.role {
        Role::Main if a.twin_listen.is_some() => Err("--twin-listen is for a twin".into()),
        Role::Twin if a.twin_required => Err("--twin-required is for a main".into()),
        _ => Ok(a),
    }
}

fn main() -> ExitCode {
    let a = match parse() {
        Ok(a) => a,
        Err(e) => {
            #[cfg(feature = "pid1")]
            if pid1::active() {
                pid1::fatal(&format!("arguments: {e}"));
            }
            if !e.is_empty() {
                eprintln!("tunnr-etcd: {e}\n");
            }
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    // As PID 1, main never returns: a clean stop powers off, a fault is
    // recorded and powers off (or restarts a box that had been serving).
    #[cfg(feature = "pid1")]
    if pid1::active() {
        if let Err(e) = pid1::bring_up() {
            pid1::fatal(&e);
        }
        match run(a) {
            Ok(()) => pid1::clean_stop(STOPPED.get().copied().unwrap_or("the serve ended")),
            Err(e) => pid1::fatal(&e.to_string()),
        }
    }
    match run(a) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tunnr-etcd: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "nvme")]
fn open_nvme(pci: &str, format: bool, opts: Options) -> Result<Store, Box<dyn std::error::Error>> {
    tunnr_nvme::bind_vfio_pci(pci)?;
    let nvme = tunnr_nvme::Nvme::open(pci)?;
    let ns = nvme.namespace(1)?;
    if format {
        tunnr_etcd::nvme::Disk::wipe(&ns)?;
    }
    eprintln!(
        "tunnr-etcd: store on NVMe {pci} ({}, namespace 1: {} MiB, {}-byte blocks, volatile cache {})",
        nvme.model(),
        ns.size() >> 20,
        ns.block_size(),
        nvme.volatile_write_cache()
    );
    Ok(Store::open_nvme(ns, opts)?)
}

#[cfg(not(feature = "nvme"))]
fn open_nvme(_: &str, _: bool, _: Options) -> Result<Store, Box<dyn std::error::Error>> {
    Err("this build has no NVMe support (feature nvme)".into())
}

fn run(a: Args) -> Result<(), Box<dyn std::error::Error>> {
    let db_path = a.data_dir.join("tunnr-etcd.redb");
    if a.nvme.is_none() {
        std::fs::create_dir_all(&a.data_dir)?;
    }
    let opts = Options {
        role: a.role,
        policy: if a.twin_required {
            TwinPolicy::Required
        } else {
            TwinPolicy::AckWhenAttached
        },
        fsync: a.fsync,
        wal_prealloc: a.wal_prealloc,
        pipeline: a.pipeline,
        ..Options::main()
    };
    let store = match &a.nvme {
        Some(pci) => open_nvme(pci, a.nvme_format, opts)?,
        None => Store::open(&db_path, opts)?,
    };

    if let Some(addr) = a.twin_listen {
        let l = TcpListener::bind(addr)?;
        let s = store.clone();
        std::thread::spawn(move || serve_twin(s, l));
        eprintln!("tunnr-etcd: twin, taking replication on {addr}");
    }
    let _link = a.twin_addr.map(|addr| {
        if a.role == Role::Main {
            eprintln!("tunnr-etcd: main, replicating to the twin at {addr}");
        } else {
            eprintln!("tunnr-etcd: once promoted, replicating to the twin at {addr}");
        }
        spawn_twin_link(store.clone(), addr, Duration::from_secs(1))
    });

    let serve_opts = ServeOptions {
        member_id: if a.role == Role::Main { 1 } else { 2 },
        client_url: a
            .advertise
            .unwrap_or_else(|| format!("http://{}", a.listen)),
        db_path: a.nvme.is_none().then_some(db_path),
        auto_compact: a.auto_compact,
        ..ServeOptions::default()
    };
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        let l = tokio::net::TcpListener::bind(a.listen).await?;
        eprintln!(
            "tunnr-etcd: serving etcd v3 on {} at revision {}",
            a.listen,
            store.revision()
        );
        #[cfg(unix)]
        if a.role == Role::Twin {
            use tokio::signal::unix::{signal, SignalKind};
            let mut usr1 = signal(SignalKind::user_defined1())?;
            let s = store.clone();
            tokio::spawn(async move {
                while usr1.recv().await.is_some() {
                    if s.role() == Role::Twin {
                        let s2 = s.clone();
                        let _ = tokio::task::spawn_blocking(move || s2.promote_to_main()).await;
                        eprintln!(
                            "tunnr-etcd: promoted to main at revision {} (operator signal)",
                            s.revision()
                        );
                    }
                }
            });
        }
        #[cfg(feature = "pid1")]
        if pid1::active() {
            pid1::spawn_reaper();
            appliance_pid1::fault::serving_now();
        }
        let shutdown = async {
            #[cfg(feature = "pid1")]
            if pid1::active() {
                let _ = STOPPED.set(pid1::stop_request().await);
                return;
            }
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                match signal(SignalKind::terminate()) {
                    Ok(mut term) => {
                        tokio::select! {
                            _ = tokio::signal::ctrl_c() => { let _ = STOPPED.set("SIGINT"); }
                            _ = term.recv() => { let _ = STOPPED.set("SIGTERM"); }
                        }
                    }
                    Err(_) => {
                        let _ = tokio::signal::ctrl_c().await;
                    }
                }
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
        };
        serve(store, l, serve_opts, shutdown)
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e })?;
        Ok(())
    })
}
