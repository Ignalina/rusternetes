# Changelog

## 0.5.2 (2027-01-01)

- Raft: a new cluster has its leader by the first vote. Before, all replicas asked for the lead at once and could take it from each other; then nobody led until an election timeout was over (1 to 2 s). Now the first of the peer list asks, once a majority can hear it, and the next one only if the first is not there.

## 0.5.1 (2027-01-01)

- Raft: a linearizable read asks the peers again when they did not answer within one heartbeat, up to `RaftConfig::wait`. Before, it failed at once with "not enough for a quorum" on a busy machine.
- Raft: one connection per peer is kept. Before, every linearizable read opened a new one (with TLS, a new handshake) to every peer.

## 0.5.0 (2027-01-01)

- Breaking, `authz`: only a certificate of the group `system:masters` (`O=`) has full access to the store. Before, every certificate from the cluster CA that was not a node's had it. Any other certificate is refused now: give the API server a certificate with `O=system:masters` before you update.

## 0.4.0 (2027-01-01)

- redb 5 (5.0.1, before 4.4). A store that 0.3.x wrote opens as it is, also after a kill (`tests/from_redb_4.rs`). Do not open one store with 0.3.x and 0.4 at the same time: redb 5 locks its file in another way.
- Breaking: `Error`'s `From` impls are for redb 5's error types.

## 0.3.3 (2026-11-03)

- `authz`: a node reads RuntimeClasses. The Node authorizer allows get, list and watch under `/registry/runtimeclasses/` (cluster-scoped, read only), so a kubelet can resolve `pod.spec.runtimeClassName` to its handler.

## 0.3.2 (2026-11-03)

- `authz`: `ServeOptions::node_view` (`server::NodeView`): what a node certificate is handed of a stored value. A node reads values a control plane encrypts at rest (Secrets) through the view in ranges, transaction answers (range, put/delete prev) and watch events (kv, prev_kv); the control plane gets the stored bytes; a value the view cannot read fails the request (a watch ends with the error). Rusternetes' `etcd-authz` build needs it.
- `authz`: tunnr-disk's Kubernetes views (`/registry/disks_tunnr_io_tunnrdisks`, `/registry/disks_tunnr_io_tunnrvolumes`) are never a node's to read or write in the store, only through the API server's Node authorizer (a guard test; default deny already refused them).
- `ServeOptions` has the new public field `node_view`: a struct literal without `..ServeOptions::default()` must name it.

## 0.3.1 (2026-10-31)

- Feature `nvme` is no longer experimental. The power-cut flake of 0.3.0 (`a_power_cut_loses_no_acked_write`, about 1 run in 30) was in the test's fake controller, not in the store: after `power_cut()` the fake kept running, so a redb commit in flight lost its cached pages at the cut and then wrote its header and flushed after it (and the shutdown on drop wrote the rest back). No real device does work after its power is gone. tunnr-nvme 0.1.1's fake stops at the cut; the store's code is unchanged.
- `tests/nvme_store.rs` `random_power_cuts_lose_no_acked_write`: the power goes at a random I/O command with all or about half of the unflushed cache lost, and every acknowledged write is there after the reopen. Checked: the old test 1000 runs in a row, and 10 000 random cuts.
- The dev-dependency on tunnr-nvme is 0.1.1 (its fake has `power_cut_after`).

## 0.3.0 (2026-10-30)

New features, all off by default:

- `tls`: `ServeOptions::tls` (`ServeTls`) serves mutual TLS only, through rustls in tonic. Plaintext clients, clients without a certificate and clients with a certificate from another CA are refused. Without the feature, asking for TLS is an error, never a plaintext listener.
- `authz` (implies `tls`): `ServeOptions::node_authz` (`NodeAuthz`) limits a client certificate `CN=system:node:<node>` to that node's own objects, as kube-apiserver's Node authorizer and NodeRestriction do. Certificates are checked for expiry and against the deny list ConfigMap `kube-system/tunnr-revoked-nodes`. `serve` refuses `node_authz` without TLS.
- `raft`: three or five replicas on openraft 0.9 (`server::raft`, `serve_raft`), every write committed by a majority, automatic failover, follower writes forwarded to the leader, linearizable reads by ReadIndex, leases expired by the leader through the log, a mutual-TLS peer link (`RaftTls`), and a leader file and a status file for the node's tooling. The main+twin model is unchanged beside it.
- `nvme`: the store on a raw NVMe namespace through the userspace driver [`tunnr-nvme`](https://crates.io/crates/tunnr-nvme) (`Store::open_nvme`, `tunnr-etcd --nvme <pci>`).

Breaking: `ServeOptions` has the new public fields `tls` and `node_authz`, so a struct literal without `..ServeOptions::default()` no longer compiles.

Fixes: the checkpoint's pending-byte count could run below zero when a checkpoint popped a batch between its push and its count; debug builds panicked with an overflow (seen as a twin falling behind in `tests/history.rs`).

Known issue (fixed in 0.3.1, a test-only fault): feature `nvme` was marked experimental. `tests/nvme_store.rs` `a_power_cut_loses_no_acked_write` failed about 1 run in 25 on the fake controller (redb found a corrupt page on reopen after a power cut).

Other: `Store::expired_leases` and `Store::refresh_lease_deadlines` are public; the crate ships `LICENSE-MIT` and `LICENSE-APACHE`; docs.rs builds with all features.

## 0.2.1 (2026-10-29)

- Key order in plain Rust instead of libc `memcmp`, so a get no longer depends on where musl's `memcmp` lands.

## 0.2.0 (2026-10-28)

- A write-ahead log: one `fdatasync` per batch of queued writes, redb checkpointed in the background; opt-in pipelined group commit (`--pipeline`).

## 0.1.0 (2026-10-28)

- First release.
