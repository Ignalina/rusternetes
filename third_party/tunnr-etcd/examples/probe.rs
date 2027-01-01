//! A small etcd v3 client for checking a running tunnr-etcd (or etcd) by hand,
//! through the same `etcd-client` crate the tests use.
//!
//! ```text
//! probe <endpoint> put <key> <value>
//! probe <endpoint> get <key>                  value, mod_revision, version (or "absent")
//! probe <endpoint> fill <prefix> <n>          put <prefix>0..<prefix>n-1
//! probe <endpoint> count <prefix>             keys under prefix, and the revision
//! probe <endpoint> watch <prefix> <n> <secs>  wait for n events under prefix
//! probe <endpoint> rev                        the store's revision
//! ```

use std::time::Duration;

use etcd_client::{Client, GetOptions, WatchOptions};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 2 {
        eprintln!("usage: probe <endpoint> put|get|fill|count|watch|rev …");
        std::process::exit(2);
    }
    let mut c = Client::connect([a[0].as_str()], None).await?;
    match a[1].as_str() {
        "put" => {
            let r = c.put(a[2].as_str(), a[3].as_str(), None).await?;
            println!(
                "put {} rev {}",
                a[2],
                r.header().map_or(0, |h| h.revision())
            );
        }
        "get" => {
            let r = c.get(a[2].as_str(), None).await?;
            match r.kvs().first() {
                Some(kv) => println!(
                    "{} = {} mod_rev {} version {}",
                    a[2],
                    kv.value_str()?,
                    kv.mod_revision(),
                    kv.version()
                ),
                None => println!("{} absent", a[2]),
            }
        }
        "fill" => {
            let n: usize = a[3].parse()?;
            for i in 0..n {
                c.put(format!("{}{i}", a[2]), format!("v{i}"), None).await?;
            }
            println!("filled {n} keys under {}", a[2]);
        }
        "count" => {
            let r = c
                .get(
                    a[2].as_str(),
                    Some(GetOptions::new().with_prefix().with_count_only()),
                )
                .await?;
            println!(
                "{} keys under {} at rev {}",
                r.count(),
                a[2],
                r.header().map_or(0, |h| h.revision())
            );
        }
        "watch" => {
            let n: usize = a[3].parse()?;
            let secs: u64 = a[4].parse()?;
            let (_w, mut s) = c
                .watch(a[2].as_str(), Some(WatchOptions::new().with_prefix()))
                .await?;
            let mut seen = 0;
            let got = tokio::time::timeout(Duration::from_secs(secs), async {
                while let Some(resp) = s.message().await? {
                    for e in resp.events() {
                        if let Some(kv) = e.kv() {
                            println!(
                                "event {:?} {} rev {}",
                                e.event_type(),
                                kv.key_str()?,
                                kv.mod_revision()
                            );
                        }
                        seen += 1;
                    }
                    if seen >= n {
                        break;
                    }
                }
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await;
            println!(
                "watched {seen} of {n} events{}",
                if got.is_err() { " (timed out)" } else { "" }
            );
            if seen < n {
                std::process::exit(1);
            }
        }
        "rev" => {
            let r = c.status().await?;
            println!("rev {}", r.header().map_or(0, |h| h.revision()));
        }
        other => {
            eprintln!("unknown verb {other}");
            std::process::exit(2);
        }
    }
    Ok(())
}
