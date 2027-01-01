//! `tunnr-etcd` as PID 1 on a korp appliance (feature `pid1`).
//!
//! korp-start has already mounted `/proc`, `/sys`, `/dev`, the ESP at `/boot`
//! and the data partition at `/data`, verified the payload, and `fexecve`d
//! this binary. What is left for us is what every OS-less PID 1 owes the
//! kernel, from `appliance-pid1`:
//!
//! * bring up loopback and the address in `TUNNR_ETCD_NET`
//!   (`korp.env.TUNNR_ETCD_NET=eth0:10.77.0.1/24[:gateway]`; static only);
//! * reap orphans;
//! * stop on SIGTERM, SIGINT, SIGQUIT or the ACPI power button, then leave
//!   `/data` clean (sync, read-only remount) and power off;
//! * never return from `main`: a fault is recorded on `/data/crash/fault.txt`
//!   and the box powers off (or restarts, if it had been serving).

use std::path::Path;

use appliance_pid1::fault::{self, Fault};
use appliance_pid1::net::{self, Bringup, NetConfig};

/// The environment variable that carries the network spec.
pub const NET_ENV: &str = "TUNNR_ETCD_NET";
/// Where korp-start mounts the data partition.
pub const DATA: &str = "/data";

/// Running as the appliance's PID 1 (pid 1, booted by korp-start)?
pub fn active() -> bool {
    appliance_pid1::stop::on_appliance()
}

/// One line on the console, the way the rest of the binary narrates.
pub fn say(line: &str) {
    eprintln!("tunnr-etcd: {line}");
}

/// Loopback and the declared address, before anything binds.
pub fn bring_up() -> Result<(), String> {
    fault::reached("network");
    net::bring_up_loopback().map_err(|e| format!("loopback: {e:#}"))?;
    let plans = NetConfig::from_env(NET_ENV).map_err(|e| format!("{NET_ENV}: {e:#}"))?;
    if plans.is_empty() {
        say(&format!("no {NET_ENV}: serving on loopback only"));
    }
    net::bring_up_network(
        plans,
        &Bringup {
            hostname_prefix: "tunnr-etcd",
            resolver_probe: None,
            narrate: &say,
        },
    )
    .map_err(|e| format!("network: {e:#}"))?;
    Ok(())
}

/// The first request to stop, by name.
pub async fn stop_request() -> &'static str {
    appliance_pid1::runtime::stop_request().await
}

/// Reap orphans for the life of the box.
pub fn spawn_reaper() {
    tokio::spawn(appliance_pid1::runtime::reaper());
}

/// The serve stopped cleanly: leave `/data` clean and power off.
pub fn clean_stop(said: &str) -> ! {
    say(&format!(
        "stopping ({said}): /data quiesced, then power off"
    ));
    appliance_pid1::power::power_off_cleanly("tunnr-etcd", Path::new(DATA), said, &say)
}

/// A fault: the crash record, the lines, then power off or restart.
pub fn fatal(reason: &str) -> ! {
    let (stage, serving) = fault::progress();
    let data = Path::new(DATA);
    fault::end(
        &Fault {
            code: "TE-01",
            meaning: Some("tunnr-etcd could not start or stopped serving"),
            stage,
            serving,
            reason,
            data: data.is_dir().then_some(data),
            narration: &[],
        },
        &say,
        None,
    )
}
