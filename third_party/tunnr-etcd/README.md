# tunnr-etcd

An etcd-shaped key-value store on [redb](https://github.com/cberner/redb), in two forms:

- **Built in**: a library inside your API server. Reads come from a RAM mirror, concurrent writes are group-committed (whatever is queued becomes one write-ahead-log record and one `fdatasync`), and the only dependency is redb.
- **Own host**: the `tunnr-etcd` binary (feature `server`) speaks the etcd v3 gRPC API, so etcd clients and kube-apiserver can use it like etcd.

Reads are zero-copy: keys and values are shared `Arc<[u8]>` from the moment a write is built, so a get, a range (also at an older revision) and a watch event hand out reference-counted handles, and one event is shared by every watcher. Over gRPC, requests decode into slices of the received buffer and answers are encoded straight from the stored bytes; a write copies its key and value once, into the store. `cargo run --release --features server --example allocbench` counts the allocations per operation.

Both forms give you etcd revisions (`create_revision`, `mod_revision`, `version`), transactions with compare-and-swap, ranges at older revisions, watches that replay from a revision and then stream with no gap, leases, and compaction. A **twin** can be attached: the main ships every write to the twin and waits for its ack before the write returns. A twin catches up from the log, or from a snapshot when the log was compacted past it. It is never promoted on its own; promotion is an operator step.

## Durability

A write returns once its batch is synced in the write-ahead log, `<file>.wal/` next to the redb file, as etcd does with its WAL. The WAL's segments are zeroed ahead of time, so a sync writes data and never file metadata. Writes that arrive during a sync go out together in the next one. redb is brought up to date in the background, every `Options::checkpoint_every` (100 ms), in one durable commit for all batches since the last checkpoint; then the WAL drops the segments that commit covered. Opening a store replays every WAL record above redb's revision, and a record torn by a crash ends the log (it was never acknowledged). A twin appends the main's WAL record, byte for byte, to its own WAL and syncs it before it acks.

## Built in

```toml
[dependencies]
tunnr-etcd = "0.3"
```

```rust
use tunnr_etcd::{Options, Store};

let store = Store::open("state.redb", Options::main())?;
let kv = store.create("/registry/pods/default/a", b"{...}")?;
store.update("/registry/pods/default/a", b"{...}", Some(kv.mod_rev))?; // CAS
let pods = store.list("/registry/pods/");
let mut w = store.watch("/registry/pods/", kv.mod_rev)?; // replay, then live
```

Rusternetes uses it this way through its `redb` storage feature.

## Own host

```sh
cargo install tunnr-etcd --features server

# a single node
tunnr-etcd --data-dir /var/lib/tunnr-etcd --listen 0.0.0.0:2379

# a main and its twin (run the replication link over WireGuard)
tunnr-etcd --role twin --data-dir /var/lib/tunnr-etcd --listen 0.0.0.0:2379 --twin-listen 10.9.0.2:2380
tunnr-etcd --data-dir /var/lib/tunnr-etcd --listen 0.0.0.0:2379 --twin-addr 10.9.0.2:2380
```

Point any etcd v3 client at `http://<host>:2379`. For Rusternetes, that is its existing etcd backend (`--storage-backend etcd --etcd-servers http://<host>:2379`), and nothing in Rusternetes changes.

What the server covers is what Kubernetes uses:

- **Ranges**: `range_end`, `limit`, `revision`, `keys_only`, `count_only`, sorting and the min/max filters.
- **Writes**: puts and range deletes with `prev_kv`.
- **Transactions**: compares on version, create, mod, value and lease.
- **Compaction.**
- **Watches**: `start_revision`, `prev_kv`, filters, cancel, and progress notifications (periodic and requested).
- **Leases** with keepalive.
- **`Status` and `MemberList`.**

Not covered: auth, multi-member clusters (outside Raft mode), snapshots and defragmentation, and the election and lock services.

## Mutual TLS (feature `tls`)

With feature `tls`, `serve` (and `serve_raft`) serves mutual TLS only: a client must present a certificate that chains to `client_ca_pem`. A plaintext client, a client without a certificate and a client with a certificate from another CA are refused (`tests/tls.rs`). Asking for TLS from a build without the feature is an error, never a plaintext listener.

```rust
use tunnr_etcd::server::{serve, ServeOptions, ServeTls};

let opts = ServeOptions {
    tls: Some(ServeTls { cert_pem, key_pem, client_ca_pem }),
    ..ServeOptions::default()
};
serve(store, listener, opts, shutdown).await?;
```

## Per-node limits (feature `authz`)

With feature `authz` (it implies `tls`), `ServeOptions::node_authz` limits each Kubernetes node by its client certificate, as kube-apiserver's Node authorizer and NodeRestriction do. A certificate `CN=system:node:<node>` writes only its own Node (it may drop a restricted `node-role.kubernetes.io/` or `node-restriction.kubernetes.io/` label but never add or change one), Lease and CSINode, and the status of pods bound to it. It reads only what a kubelet reads, and Secrets and ConfigMaps only when a pod bound to it refers to them. A certificate of the group `system:masters` (`O=`) is the control plane and keeps full access. Any other certificate is refused. A node certificate is checked on every request for expiry and against the deny list, the ConfigMap `kube-system/tunnr-revoked-nodes` (node name to a Unix time; certificates issued before it are refused; watch streams are rechecked every 10 s). In Raft mode the check reads committed state on every replica. `serve` refuses `node_authz` without `tls` (`tests/authz.rs`).

```rust
use tunnr_etcd::server::{serve, NodeAuthz, ServeOptions, ServeTls};

let opts = ServeOptions {
    tls: Some(ServeTls { cert_pem, key_pem, client_ca_pem }),
    node_authz: Some(NodeAuthz::default()),
    ..ServeOptions::default()
};
serve(store, listener, opts, shutdown).await?;
```

## Raft mode

With feature `raft`, three (or five) replicas form a cluster with [openraft](https://github.com/databendlabs/openraft) 0.9 (`server::raft`). Every write is committed by a majority before it returns, and a new leader is elected by itself when the old one is gone. It sits beside the main+twin model, which does not change: a twin is still never promoted on its own.

- **What is replicated:** the etcd write requests themselves (put, range delete, transaction, compaction, lease grant and revoke). Every replica applies the committed log in order through the same code the single server runs, so every replica has the same revisions.
- **Durability:** the Raft log and the vote are in `raft-log.redb` and are synced before they are acknowledged. The state machine is an ordinary `Store` opened without fsync. On every start it is rebuilt from the last snapshot (`snapshot.bin`, written durably every `snapshot_every` entries) plus the log after it.
- **Any replica answers:**
  - A write on a follower is forwarded to the leader.
  - A linearizable range (etcd's default) waits for the leader's read index (ReadIndex). A `serializable` range is read locally.
  - Watches run on the local replica.
  - Lease keepalives go to the leader, and only the leader expires leases (through the log). A new leader gives every lease its full TTL again.
- **Without a majority:** writes and linearizable reads answer `UNAVAILABLE` after `RaftConfig::wait` (8 s). A minority writes nothing.
- **The peer link:** one unary gRPC call on the peer address (port 2380 by convention). With `RaftConfig::tls` it is mutual TLS, and a peer must present a replica's certificate: by default any certificate from the CA with the same subject CN as this replica's (each control plane has its own key), or exactly the certificates in `RaftTls::peer_certs`. A node certificate from the same CA is refused.
- **Leader file:** `RaftConfig::leader_file` says `leader` while this replica leads and a quorum confirms it. A node uses it to follow the leader with a virtual IP.
- **Status file:** `RaftConfig::status_file` is rewritten every 500 ms with the id, role, term, leader, last log index, applied index, the last quorum ack and, on the leader, each follower's lag.

```rust
let node = tunnr_etcd::server::raft::start(RaftConfig::new(id, peers, "10.77.0.1:2380".parse()?, "/data/store")).await?;
tunnr_etcd::server::serve_raft(node, client_listener, ServeOptions::default(), shutdown).await?;
```

`tests/raft.rs` covers the following:
- a write on any replica is read back on every replica, with the same revision;
- the leader is stopped while six writers run, and no acknowledged write is lost (a keyset of about 1,800 keys);
- with two of three replicas stopped, nothing is written, and writes resume when one comes back;
- a replica that missed more than the kept log catches up from a snapshot, and every replica restarts from its own files;
- leases expire through the leader, and a keepalive on a follower keeps a lease alive;
- a watch on a follower sees the leader's writes;
- the TLS peer link refuses a node certificate.

Why openraft: it is a maintained Rust Raft library (0.9.x stable, with commits this week). It builds static musl with no C code, and the store stays our own redb `Store`. Xline was considered, but not for 1.0 (owner 2026-10-30).

## On a raw NVMe namespace

With feature `nvme`, the store can own an NVMe namespace with no kernel block layer and no filesystem in between. [`tunnr-nvme`](../tunnr-nvme) (started from [vroom](https://github.com/bootreer/vroom), MIT) drives the controller from this process through VFIO: BAR0 mapped, DMA memory mapped into the IOMMU, queues polled. `Store::open_nvme(namespace, options)`, or `tunnr-etcd --nvme 0000:00:04.0` (`--nvme-format` starts over), lays the namespace out as:

- block 0: a superblock (the layout and redb's length, with a crc32c);
- from 1 MiB: the WAL, 8 slots of 1/64 of the namespace (1 to 64 MiB). Each slot is one WAL segment, byte for byte the format of a `<seq>.wal` file. A slot is zeroed (Write Zeroes, then Flush) before it is used, and a checkpoint frees full slots for a background thread to zero;
- the rest: redb's file, behind redb's `StorageBackend`. Its `sync_data` is an NVMe Flush.

A batch is acknowledged only after its WAL write and a Flush have completed, when the controller has a volatile write cache. When it has none, completed writes are already durable. The write rewrites the last partial block, which still holds earlier records. That relies on a single-block write being atomic across a power loss, and the NVMe spec guarantees at least one block. Without the feature nothing changes.

`tests/nvme_store.rs` runs on tunnr-nvme's fake controller, whose volatile cache loses what was not flushed on a power cut; after the cut the controller does nothing more until it is enabled again, as a real one. It can also run on a real controller with `TE_NVME_PCI=<pci>`. It checks a reopen, slot rolls, a power cut, power cuts at random I/O commands (inside WAL appends, redb commits, checkpoints and slot zeroing, losing all or about half of the unflushed cache; `TE_NVME_CUTS` cases from `TE_NVME_SEED`), SIGKILL at random moments, aborts inside commit and checkpoint, and a torn last record. A control test checks that with fsync off the same power cut does lose acknowledged writes. `scripts/nvme-kvm.sh` runs all of this under QEMU on an emulated NVMe behind an emulated IOMMU (`-device intel-iommu,caching-mode=on`), with the guest scripts in `scripts/nvme-kvm/`.

Measured on dwarf under KVM (`scripts/nvme-kvm/bench.sh`, 2026-10-29) with 4 vCPUs and two emulated NVMe drives on raw images with `cache=none`. Each case ran on both servers in the same guest, alternating which went first. The table gives the median of 5 rounds, as ops/s and p99 latency. Emulated NVMe only shows the software path; real drives will differ.

| case | XFS (file WAL) | `--nvme` (userspace driver) |
|---|---|---|
| put, 1 client | 1137, p99 3.3 ms | 1143, p99 3.4 ms |
| put, 16 clients | 7605, p99 9.8 ms | 6376, p99 7.1 ms |
| put, 64 clients | 10671, p99 19.8 ms | 10043, p99 17.3 ms |
| get, 1 client | 8808 | 8631 |
| get, 16 clients | 26460 | 26708 |

A kernel for this path needs `CONFIG_VFIO`, `CONFIG_VFIO_GROUP`, `CONFIG_VFIO_CONTAINER`, `CONFIG_VFIO_IOMMU_TYPE1`, `CONFIG_VFIO_PCI` (with `VFIO_PCI_CORE`, `VFIO_VIRQFD`, `IRQ_BYPASS_MANAGER`, `EVENTFD`), `CONFIG_IOMMU_SUPPORT` with `CONFIG_INTEL_IOMMU` (it needs `ACPI`, `PCI_MSI`, `DMAR_TABLE`) and/or `CONFIG_AMD_IOMMU`, plus `SYSFS` and `DEVTMPFS` (for `/sys/bus/pci` and `/dev/vfio`). Boot it with `intel_iommu=on` unless `CONFIG_INTEL_IOMMU_DEFAULT_ON=y`; `iommu=pt` is fine. The controller has to reach vfio-pci: `tunnr-etcd --nvme` does that itself through sysfs (`driver_override`, unbind, `drivers_probe`), or boot with `vfio-pci.ids=<vendor>:<device>` and leave `CONFIG_BLK_DEV_NVME` out.

## As PID 1 on tunnr

With feature `pid1` the binary is the whole appliance on tunnr's korp boot chain: no OS, no shell. korp-start mounts the data partition at `/data` (XFS), checks the payload's blake3 root and ed25519 signature, and `fexecve`s `tunnr-etcd` as PID 1. The binary then brings up loopback and the static addresses in `TUNNR_ETCD_NET` (`eth0:<addr>/<prefix>[:<gateway>],eth1:…`), reaps orphans, and stops on SIGTERM or the ACPI power button: it leaves `/data` clean (sync, read-only remount) and powers off. A fault is written to `/data/crash/fault.txt` (code `TE-01`) and the box powers off rather than looping.

`.nornir/build-variants.toml` declares the payload (`tunnr-etcd-pid1`, static musl) and two installer media, `tunnr-etcd-main` and `tunnr-etcd-twin`, which differ only in their role, address and arguments. They are composed through the dwarves Build Thing door:

```sh
cargo build --release --target x86_64-unknown-linux-musl --features pid1 --bin tunnr-etcd
# pack it as the app .znippy (entry "tunnr-etcd"), then per role:
dwarves buildthing . --installer --variant tunnr-etcd-main --app tunnr-etcd-app.znippy --kernel <tunnr-kernel bzImage>
```

`scripts/kvm.sh` installs each ISO to a blank disk under QEMU/OVMF and boots the disks, and `scripts/kvm-scenario.sh` runs the whole check: replication, a write refused on the twin, a power cut of each box, the twin taking the restarted main, and a clean stop on the power button.

## The twin

A twin is a second copy that is always up to date. It works the same way in both modes:

- **Sync ack.** The main ships every change (puts, deletes, lease grants and revokes, compactions) to the twin and waits for the twin's ack before the write returns. Watchers on the main see the change only after the ack.
- **Reads on the twin.** The twin serves reads and watches. Writes, compactions and keepalives sent to it get `UNAVAILABLE` ("this node is a twin; writes go to the main"), so a client that knows both endpoints moves on to the main.
- **Catch-up.** When the twin restarts, the main reattaches within a second. It then sends the missing changes from its log, or a snapshot when the log has been compacted past the twin. A twin that is ahead of the main is refused: the two have diverged, and an operator has to decide which one is right.
- **A lost twin.** With the default policy, the main detaches the twin and keeps serving, and the twin catches up later. With `--twin-required` (`TwinPolicy::Required`), writes fail while no twin is attached, so no acknowledged write exists on only one box.
- **Manual promotion only.** A twin never promotes itself. To promote a running twin, send it `SIGUSR1`, or restart it with `--role main`. A twin started with `--twin-addr` begins replicating to that address once it is promoted, so the old main can come back as its twin. After promotion, the old main can no longer attach to it.

In built-in mode, attach a twin from your own code: start the twin as `tunnr-etcd --role twin --twin-listen ADDR` (or `spawn_twin_server` in-process), then call `spawn_twin_link(store, ADDR, retry)` on the main's `Store`. Rusternetes' `redb` backend exposes its store through `RedbStorage::store()` for this.

Where it differs from etcd: every change takes its own revision, so a transaction or range delete that changes `n` keys advances the revision by `n` instead of 1, and granting or revoking a lease takes a revision too. Revisions stay strictly increasing, which is all Kubernetes relies on.

## History

Reads at an older revision and watches that replay from one use a static revision index, the same pattern Skade uses for snapshot ids. The history since the last compaction is kept in RAM. Every 1,024 commits it is rebuilt in the background and swapped in whole. Each key event gets the composite `key id << 32 | revision offset`, with key ids in key order. A static S+ tree over those composites (Ragnar Groot Koerkamp's, see `src/stree.rs`) finds a key's first change after a revision in one lookup. A read at revision `R` undoes only the keys of its span that changed after `R`, instead of every event since `R`. Revisions above the index (the live tail) still come from the redb log, and compaction drops its history from the next build.

## Tests

The server tests use the generated tonic client and [`etcd-client`](https://crates.io/crates/etcd-client), the crate Rusternetes' etcd backend and leader election use. They make the same calls: create-if-absent and CAS transactions, paged prefix lists, watch from a revision with `prev_kv`, `current_revision`, `is_revision_compacted`, and lease-based leader election.

```sh
cargo test --features server
cargo run --release --example quickbench
```

## License

MIT OR Apache-2.0. The etcd API definitions in `proto/` come from etcd (Apache-2.0); see `NOTICE`. `src/stree.rs` is derived from Ragnar Groot Koerkamp's static-search-tree (MIT); see `LICENSE-stree`.
