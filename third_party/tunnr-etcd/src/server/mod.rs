//! **Own-host mode**: the etcd v3 gRPC API on top of a [`Store`].
//!
//! [`serve`] runs the KV, Watch, Lease, Cluster (`MemberList`) and
//! Maintenance (`Status`) services, so etcd clients (`etcdctl`, the Go and
//! Rust clients, kube-apiserver) can use the store as if it were etcd. It
//! also expires leases on a main, and compacts on a timer when asked to.
//!
//! What is covered is what Kubernetes uses: ranges with `range_end`, `limit`,
//! `revision`, `keys_only` and `count_only` (sorting and the min/max filters
//! too), puts and range deletes with `prev_kv`, transactions with compares on
//! version, create, mod, value and lease, compaction, watches with
//! `start_revision`, `prev_kv`, filters, cancel and progress notifications,
//! and leases with keepalive; with feature `authz`, per-node limits keyed by
//! the client certificate ([`authz`]). Not covered: etcd's own user/role
//! auth, members beyond the one
//! answering, snapshots and defragmentation, and election and lock services.
//!
//! A twin answers reads and watches; writes and keepalives on a twin get
//! `UNAVAILABLE`, so a client with both endpoints moves on to the main.
//!
//! Zero-copy: requests decode into `Bytes` slices of the received buffer,
//! and answers carry the store's shared keys and values ([`KeyValue`]),
//! written straight into the response buffer. A write copies its key and
//! value once, into the store.

#[allow(clippy::all, clippy::pedantic, missing_docs)]
pub mod pb {
    pub mod mvccpb {
        include!("gen/mvccpb.rs");
    }
    pub mod etcdserverpb {
        include!("gen/etcdserverpb.rs");
    }
}

pub mod authz;
mod keyvalue;
pub use authz::NodeAuthz;
pub use keyvalue::KeyValue;

#[cfg(feature = "raft")]
pub mod raft;

use std::cmp::Ordering as CmpOrdering;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{self, UnboundedSender};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::{Error, Event, KeySpan, Kv, Role, Store, Txn};
use authz::Access;
use pb::etcdserverpb as rpc;
use pb::etcdserverpb::{cluster_server, kv_server, lease_server, maintenance_server, watch_server};
use pb::mvccpb;

const COMPACTED: &str = "etcdserver: mvcc: required revision has been compacted";
const FUTURE_REV: &str = "etcdserver: mvcc: required revision is a future revision";
const LEASE_NOT_FOUND: &str = "etcdserver: requested lease not found";
const LEASE_EXISTS: &str = "etcdserver: lease already exists";
const KEY_NOT_FOUND: &str = "etcdserver: key not found";
const ON_TWIN: &str = "tunnr-etcd: this node is a twin; writes go to the main";

/// How the server describes itself and what it runs besides the services.
#[derive(Clone, Debug)]
pub struct ServeOptions {
    pub cluster_id: u64,
    pub member_id: u64,
    pub member_name: String,
    /// The URL clients reach this node at, reported by `MemberList`.
    pub client_url: String,
    /// The redb file, for the size `Status` reports.
    pub db_path: Option<PathBuf>,
    /// How often a watch created with `progress_notify` gets a progress
    /// notice (etcd's default is 10 minutes).
    pub progress_every: Duration,
    /// How often leases are checked for expiry.
    pub lease_check_every: Duration,
    /// Compact every interval, to the revision seen one interval earlier
    /// (etcd's periodic auto-compaction). `None`: never; kube-apiserver
    /// compacts by itself.
    pub auto_compact: Option<Duration>,
    /// Serve over TLS and require a client certificate (mutual TLS). `None`:
    /// plaintext. With `Some`, a plaintext connection is refused (it cannot
    /// complete a TLS handshake), and so is a client without a certificate
    /// or with one that does not chain to [`ServeTls::client_ca_pem`].
    /// Needs the `tls` feature: without it, [`serve`] refuses to start
    /// rather than serve plaintext.
    pub tls: Option<ServeTls>,
    /// Per-node limits ([`authz`]): a client certificate
    /// `CN=system:node:<node>` may only write that node's own objects and
    /// read what a kubelet reads; a certificate of the group `system:masters`
    /// has full access, and any other one none. Needs [`ServeOptions::tls`] (the identity is the
    /// client certificate) and the `authz` feature: without either, [`serve`]
    /// refuses to start rather than serve without the limits.
    pub node_authz: Option<NodeAuthz>,
    /// What a node certificate is handed of a stored value ([`NodeView`]):
    /// values a control plane encrypts at rest (Rusternetes'
    /// `--encryption-provider-config`) reach a node's kubelet, which never
    /// holds the key, decrypted here — only for what [`ServeOptions::node_authz`]
    /// lets that node read, over mutual TLS. The control plane gets the
    /// stored bytes. `None`: every caller gets the stored bytes.
    pub node_view: Option<NodeView>,
}

/// A node's view of a stored value: `f(key, stored)` is `Ok(None)` to hand
/// the stored bytes as they are, `Ok(Some(bytes))` to hand those instead, or
/// `Err(why)` to fail the request (never the stored bytes in their place).
#[derive(Clone)]
pub struct NodeView(pub Arc<dyn Fn(&[u8], &[u8]) -> Result<Option<Vec<u8>>, String> + Send + Sync>);

impl NodeView {
    pub fn new(f: impl Fn(&[u8], &[u8]) -> Result<Option<Vec<u8>>, String> + Send + Sync + 'static) -> Self {
        NodeView(Arc::new(f))
    }
}

impl std::fmt::Debug for NodeView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NodeView(..)")
    }
}

/// The PEM material of a mutual-TLS listener.
#[derive(Clone)]
pub struct ServeTls {
    /// The server's certificate chain (leaf first).
    pub cert_pem: Vec<u8>,
    /// The server certificate's private key.
    pub key_pem: Vec<u8>,
    /// The CA (or CAs) a client certificate must chain to.
    pub client_ca_pem: Vec<u8>,
}

impl std::fmt::Debug for ServeTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key.
        f.debug_struct("ServeTls")
            .field("cert_pem", &format_args!("{} bytes", self.cert_pem.len()))
            .field("client_ca_pem", &format_args!("{} bytes", self.client_ca_pem.len()))
            .finish_non_exhaustive()
    }
}

impl Default for ServeOptions {
    fn default() -> Self {
        ServeOptions {
            cluster_id: 0x7475_6e6e_7265_7464, // "tunnretd"
            member_id: 1,
            member_name: "tunnr-etcd".into(),
            client_url: "http://127.0.0.1:2379".into(),
            db_path: None,
            progress_every: Duration::from_secs(600),
            lease_check_every: Duration::from_millis(500),
            auto_compact: None,
            tls: None,
            node_authz: None,
            node_view: None,
        }
    }
}

/// The five etcd services over one store. Cheap to clone.
#[derive(Clone)]
pub struct EtcdService {
    store: Store,
    opts: Arc<ServeOptions>,
    #[cfg(feature = "authz")]
    checker: Option<Arc<authz::Checker>>,
    /// Raft mode: writes go through the log, linearizable reads through the
    /// leader's read index ([`raft`]).
    #[cfg(feature = "raft")]
    raft: Option<Arc<raft::RaftNode>>,
}

impl EtcdService {
    pub fn new(store: Store, opts: ServeOptions) -> Self {
        EtcdService {
            store,
            #[cfg(feature = "authz")]
            checker: opts.node_authz.clone().map(|a| Arc::new(authz::Checker::new(a))),
            opts: Arc::new(opts),
            #[cfg(feature = "raft")]
            raft: None,
        }
    }

    /// The services of a Raft replica ([`raft::start`]): its store, every
    /// write through the log.
    #[cfg(feature = "raft")]
    pub fn with_raft(node: Arc<raft::RaftNode>, mut opts: ServeOptions) -> Self {
        opts.member_id = node.id;
        EtcdService {
            store: node.store.clone(),
            #[cfg(feature = "authz")]
            checker: opts.node_authz.clone().map(|a| Arc::new(authz::Checker::new(a))),
            opts: Arc::new(opts),
            raft: Some(node),
        }
    }

    fn header(&self, revision: i64) -> Option<rpc::ResponseHeader> {
        #[cfg(feature = "raft")]
        let raft_term = self.raft.as_ref().map_or(1, |r| r.term());
        #[cfg(not(feature = "raft"))]
        let raft_term = 1;
        Some(rpc::ResponseHeader {
            cluster_id: self.opts.cluster_id,
            member_id: self.opts.member_id,
            revision,
            raft_term,
        })
    }

    fn current(&self) -> Option<rpc::ResponseHeader> {
        self.header(self.store.revision())
    }

    /// The router with every service, for callers that build their own
    /// tonic server.
    pub fn router(self) -> tonic::transport::server::Router {
        self.router_on(tonic::transport::Server::builder())
    }

    fn router_on(
        self,
        mut builder: tonic::transport::Server,
    ) -> tonic::transport::server::Router {
        builder
            .add_service(kv_server::KvServer::new(self.clone()))
            .add_service(watch_server::WatchServer::new(self.clone()))
            .add_service(lease_server::LeaseServer::new(self.clone()))
            .add_service(cluster_server::ClusterServer::new(self.clone()))
            .add_service(maintenance_server::MaintenanceServer::new(self))
    }
}

/// Serve the etcd API on `listener` until `shutdown` resolves. Also expires
/// leases (on a main) and runs the auto-compaction, if configured.
pub async fn serve(
    store: Store,
    listener: tokio::net::TcpListener,
    opts: ServeOptions,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_node_authz(&opts)?;
    let builder = server_builder(opts.tls.as_ref())?;
    let svc = EtcdService::new(store.clone(), opts.clone());
    let reaper = tokio::spawn(expire_leases_every(store.clone(), opts.lease_check_every));
    let compactor = opts
        .auto_compact
        .map(|every| tokio::spawn(compact_every(store.clone(), every)));
    // TCP_NODELAY on every accepted socket: without it small responses
    // wait out delayed ACKs (~40 ms per round trip).
    let incoming = tonic::transport::server::TcpIncoming::from_listener(listener, true, None)
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e })?;
    let r = svc
        .router_on(builder)
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await;
    reaper.abort();
    if let Some(c) = compactor {
        c.abort();
    }
    Ok(r?)
}

/// `node_authz` asked for: the feature and TLS must be there.
fn check_node_authz(opts: &ServeOptions) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if opts.node_authz.is_some() {
        if !cfg!(feature = "authz") {
            return Err("tunnr-etcd was built without the `authz` feature: refusing to serve without the per-node limits that were asked for".into());
        }
        if opts.tls.is_none() {
            return Err("node_authz needs tls: a node is known by its client certificate".into());
        }
    }
    Ok(())
}

/// Serve the etcd API of a Raft replica ([`raft::start`]) on `listener`
/// until `shutdown` resolves, then stop the replica. Lease expiry runs on
/// the leader (through the log); `opts.auto_compact` compacts through the
/// log too, on the leader.
#[cfg(feature = "raft")]
pub async fn serve_raft(
    node: Arc<raft::RaftNode>,
    listener: tokio::net::TcpListener,
    opts: ServeOptions,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    check_node_authz(&opts)?;
    let builder = server_builder(opts.tls.as_ref())?;
    let svc = EtcdService::with_raft(node.clone(), opts.clone());
    let compactor = opts.auto_compact.map(|every| {
        let node = node.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.tick().await;
            let mut seen = node.store.revision();
            loop {
                tick.tick().await;
                if node.is_leader() && seen > node.store.compacted_revision() {
                    let _ = node.write(raft::Cmd::Compact(seen)).await;
                }
                seen = node.store.revision();
            }
        })
    });
    let incoming = tonic::transport::server::TcpIncoming::from_listener(listener, true, None)
        .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { e })?;
    let r = svc
        .router_on(builder)
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await;
    if let Some(c) = compactor {
        c.abort();
    }
    node.shutdown().await;
    Ok(r?)
}

/// A tonic server builder, with mutual TLS when `tls` is given.
#[cfg(feature = "tls")]
fn server_builder(
    tls: Option<&ServeTls>,
) -> Result<tonic::transport::Server, Box<dyn std::error::Error + Send + Sync>> {
    use tonic::transport::{Certificate, Identity, ServerTlsConfig};
    let b = tonic::transport::Server::builder();
    let Some(t) = tls else { return Ok(b) };
    // client_auth_optional stays false: a client certificate is REQUIRED.
    let cfg = ServerTlsConfig::new()
        .identity(Identity::from_pem(&t.cert_pem, &t.key_pem))
        .client_ca_root(Certificate::from_pem(&t.client_ca_pem));
    Ok(b.tls_config(cfg)?)
}

/// Built without the `tls` feature: plaintext only, and a TLS request is
/// refused rather than quietly served in the clear.
#[cfg(not(feature = "tls"))]
fn server_builder(
    tls: Option<&ServeTls>,
) -> Result<tonic::transport::Server, Box<dyn std::error::Error + Send + Sync>> {
    if tls.is_some() {
        return Err("tunnr-etcd was built without the `tls` feature: refusing to serve plaintext when TLS was asked for".into());
    }
    Ok(tonic::transport::Server::builder())
}

async fn expire_leases_every(store: Store, every: Duration) {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        let s = store.clone();
        let _ = tokio::task::spawn_blocking(move || s.expire_leases()).await;
    }
}

async fn compact_every(store: Store, every: Duration) {
    let mut tick = tokio::time::interval(every);
    tick.tick().await;
    let mut seen = store.revision();
    loop {
        tick.tick().await;
        if store.role() == Role::Main && seen > store.compacted_revision() {
            let (s, rev) = (store.clone(), seen);
            let _ = tokio::task::spawn_blocking(move || s.compact(rev)).await;
        }
        seen = store.revision();
    }
}

fn status(e: Error) -> Status {
    match e {
        Error::Compacted { .. } => Status::out_of_range(COMPACTED),
        Error::FutureRevision { .. } => Status::out_of_range(FUTURE_REV),
        Error::LeaseNotFound(_) => Status::not_found(LEASE_NOT_FOUND),
        Error::LeaseExists(_) => Status::failed_precondition(LEASE_EXISTS),
        Error::Invalid(m) => Status::invalid_argument(m),
        Error::ReadOnlyTwin => Status::unavailable(ON_TWIN),
        Error::TwinRequired => Status::unavailable(format!("tunnr-etcd: {e}")),
        Error::Replication(_) => Status::unavailable(format!(
            "tunnr-etcd: the write is durable here but the twin did not ack it: {e}"
        )),
        other => Status::internal(format!("tunnr-etcd: {other}")),
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> crate::Result<T> + Send + 'static,
) -> Result<T, Status> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| Status::internal(format!("tunnr-etcd: worker failed: {e}")))?
        .map_err(status)
}

/// Keys are any bytes, as in etcd, except empty.
fn put_key(k: &[u8]) -> crate::Result<&[u8]> {
    if k.is_empty() {
        return Err(Error::Invalid("etcdserver: key is not provided".into()));
    }
    Ok(k)
}

/// An entry for an answer: the store's shared key and value, not copies.
fn key_value(key: &Arc<[u8]>, kv: &Kv, keys_only: bool) -> KeyValue {
    KeyValue {
        key: key.clone(),
        create_revision: kv.create_rev,
        mod_revision: kv.mod_rev,
        version: kv.version,
        value: if keys_only {
            keyvalue::empty()
        } else {
            kv.value.clone()
        },
        lease: kv.lease,
    }
}

// ── ranges ─────────────────────────────────────────────────────────────────

/// Sorting or the min/max filters need the whole span before `limit`.
fn needs_full_span(r: &rpc::RangeRequest) -> bool {
    r.sort_order != 0
        || r.sort_target != 0
        || r.min_mod_revision != 0
        || r.max_mod_revision != 0
        || r.min_create_revision != 0
        || r.max_create_revision != 0
}

/// Shape a range answer. `full`: `kvs` is the whole span, still to be
/// filtered, sorted and limited; otherwise the store already limited it and
/// `count` is the span's size.
fn finish_range(
    r: &rpc::RangeRequest,
    mut kvs: Vec<(Arc<[u8]>, Kv)>,
    mut count: usize,
    full: bool,
) -> rpc::RangeResponse {
    use rpc::range_request::{SortOrder, SortTarget};
    if full {
        kvs.retain(|(_, v)| {
            (r.min_mod_revision == 0 || v.mod_rev >= r.min_mod_revision)
                && (r.max_mod_revision == 0 || v.mod_rev <= r.max_mod_revision)
                && (r.min_create_revision == 0 || v.create_rev >= r.min_create_revision)
                && (r.max_create_revision == 0 || v.create_rev <= r.max_create_revision)
        });
        let target = SortTarget::try_from(r.sort_target).unwrap_or(SortTarget::Key);
        let mut order = SortOrder::try_from(r.sort_order).unwrap_or(SortOrder::None);
        if order == SortOrder::None && target != SortTarget::Key {
            order = SortOrder::Ascend;
        }
        if order != SortOrder::None {
            let cmp = |a: &(Arc<[u8]>, Kv), b: &(Arc<[u8]>, Kv)| -> CmpOrdering {
                match target {
                    SortTarget::Key => a.0.cmp(&b.0),
                    SortTarget::Version => a.1.version.cmp(&b.1.version),
                    SortTarget::Create => a.1.create_rev.cmp(&b.1.create_rev),
                    SortTarget::Mod => a.1.mod_rev.cmp(&b.1.mod_rev),
                    SortTarget::Value => a.1.value.cmp(&b.1.value),
                }
            };
            kvs.sort_by(cmp);
            if order == SortOrder::Descend {
                kvs.reverse();
            }
        }
        count = kvs.len();
        if r.limit > 0 {
            kvs.truncate(r.limit as usize);
        }
    }
    let more = count > kvs.len();
    rpc::RangeResponse {
        header: None,
        kvs: if r.count_only {
            Vec::new()
        } else {
            kvs.iter()
                .map(|(k, v)| key_value(k, v, r.keys_only))
                .collect()
        },
        more,
        count: count as i64,
    }
}

fn range_store(store: &Store, r: &rpc::RangeRequest) -> crate::Result<rpc::RangeResponse> {
    let span = KeySpan::etcd(&r.key, &r.range_end);
    let full = needs_full_span(r);
    let limit = if full { 0 } else { r.limit.max(0) as usize };
    let got = store.range(&span, r.revision, limit)?;
    let mut resp = finish_range(r, got.kvs, got.count, full);
    resp.header = Some(rpc::ResponseHeader {
        revision: got.rev,
        ..Default::default()
    });
    Ok(resp)
}

// ── who is asking ──────────────────────────────────────────────────────────

/// The caller of one request: with [`ServeOptions::node_authz`], a node and
/// the checker; otherwise (or the control plane) nobody to limit.
#[derive(Clone)]
struct Caller {
    #[cfg(feature = "authz")]
    node: Option<(Arc<authz::Checker>, authz::NodeCert)>,
}

fn denied(why: String) -> Status {
    Status::permission_denied(format!("etcdserver: permission denied: {why}"))
}

#[cfg(feature = "authz")]
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

impl EtcdService {
    /// Who sent `req`: its client certificate, checked (not expired, not
    /// revoked) when it is a node's.
    #[cfg(feature = "authz")]
    fn caller<T>(&self, req: &Request<T>) -> Result<Caller, Status> {
        let Some(checker) = &self.checker else {
            return Ok(Caller { node: None });
        };
        let certs = req
            .peer_certs()
            .ok_or_else(|| denied("no client certificate".into()))?;
        let leaf = certs.first().ok_or_else(|| denied("no client certificate".into()))?;
        match authz::identity(leaf).map_err(denied)? {
            authz::Identity::ControlPlane(_) => Ok(Caller { node: None }),
            authz::Identity::Node(n) => {
                checker.admit(&self.store, &n, unix_now()).map_err(denied)?;
                Ok(Caller {
                    node: Some((checker.clone(), n)),
                })
            }
        }
    }

    #[cfg(not(feature = "authz"))]
    fn caller<T>(&self, _req: &Request<T>) -> Result<Caller, Status> {
        Ok(Caller {})
    }

    /// Whether `req` comes from a node certificate (whose access is checked
    /// against the store).
    #[allow(unused_variables)]
    fn is_node_caller<T>(&self, req: &Request<T>) -> bool {
        #[cfg(feature = "authz")]
        if self.checker.is_some() {
            return req
                .peer_certs()
                .and_then(|c| c.first().map(|leaf| matches!(authz::identity(leaf), Ok(authz::Identity::Node(_)))))
                .unwrap_or(false);
        }
        false
    }

    /// In Raft mode, a node's access is checked against COMMITTED state: the
    /// replica first catches up with the leader's read index (the pods bound
    /// to the node, the revocation list), as a linearizable read does.
    #[allow(unused_variables)]
    async fn authz_barrier(&self, node_caller: bool) -> Result<(), Status> {
        #[cfg(feature = "raft")]
        if node_caller {
            if let Some(node) = &self.raft {
                node.read_barrier().await?;
            }
        }
        Ok(())
    }
}

impl Caller {
    fn is_node(&self) -> bool {
        #[cfg(feature = "authz")]
        return self.node.is_some();
        #[cfg(not(feature = "authz"))]
        false
    }

    /// May the caller do `a`? `Some(end)`: a read clamped to that range end.
    #[cfg_attr(not(feature = "authz"), allow(unused_variables))]
    fn allow(&self, store: &Store, a: Access<'_>) -> Result<Option<Vec<u8>>, Status> {
        #[cfg(feature = "authz")]
        if let Some((c, n)) = &self.node {
            return c.check(store, n, a).map_err(denied);
        }
        Ok(None)
    }

    /// The certificate again (a long stream): expired or revoked since?
    #[cfg_attr(not(feature = "authz"), allow(unused_variables))]
    fn readmit(&self, store: &Store) -> Result<(), Status> {
        #[cfg(feature = "authz")]
        if let Some((c, n)) = &self.node {
            return c.admit(store, n, unix_now()).map_err(denied);
        }
        Ok(())
    }

    fn allow_put(&self, store: &Store, p: &rpc::PutRequest) -> Result<(), Status> {
        if !self.is_node() {
            return Ok(());
        }
        // `ignore_value` writes the stored value again: check that one.
        let current = if p.ignore_value { store.get(&p.key[..]).map(|kv| kv.value) } else { None };
        let value = current.as_deref().unwrap_or(&p.value[..]);
        self.allow(store, Access::Put { key: &p.key, value }).map(|_| ())
    }

    /// Every op of a transaction, in both branches (which one runs is only
    /// known inside it). A range inside a transaction is not clamped: it
    /// must fit as asked.
    fn allow_txn(&self, store: &Store, t: &rpc::TxnRequest) -> Result<(), Status> {
        use rpc::request_op::Request as Op;
        if !self.is_node() {
            return Ok(());
        }
        for op in t.success.iter().chain(&t.failure) {
            match &op.request {
                Some(Op::RequestRange(r)) => {
                    if self.allow(store, Access::Read { key: &r.key, range_end: &r.range_end })?.is_some() {
                        return Err(denied("a range inside a transaction reaches past what this node may read".into()));
                    }
                }
                Some(Op::RequestPut(p)) => self.allow_put(store, p)?,
                Some(Op::RequestDeleteRange(d)) => {
                    self.allow(store, Access::Delete { key: &d.key, range_end: &d.range_end })?;
                }
                Some(Op::RequestTxn(inner)) => self.allow_txn(store, inner)?,
                None => {}
            }
        }
        Ok(())
    }
}

// ── transactions ───────────────────────────────────────────────────────────

fn compare_holds(tx: &Txn<'_>, c: &rpc::Compare) -> bool {
    use rpc::compare::{CompareResult, CompareTarget, TargetUnion};
    let target = CompareTarget::try_from(c.target).unwrap_or(CompareTarget::Version);
    let found: Vec<Kv> = if c.range_end.is_empty() {
        tx.get(&c.key).into_iter().collect()
    } else {
        tx.range(&KeySpan::etcd(&c.key, &c.range_end))
            .into_iter()
            .map(|(_, v)| v)
            .collect()
    };
    let one = |kv: &Kv| -> bool {
        let ord = match (&target, &c.target_union) {
            (CompareTarget::Value, Some(TargetUnion::Value(v))) => (*kv.value).cmp(&v[..]),
            (CompareTarget::Value, _) => (*kv.value).cmp(&[][..]),
            (t, u) => {
                let want = match u {
                    Some(TargetUnion::Version(x))
                    | Some(TargetUnion::CreateRevision(x))
                    | Some(TargetUnion::ModRevision(x))
                    | Some(TargetUnion::Lease(x)) => *x,
                    _ => 0,
                };
                let have = match t {
                    CompareTarget::Version => kv.version,
                    CompareTarget::Create => kv.create_rev,
                    CompareTarget::Mod => kv.mod_rev,
                    CompareTarget::Lease => kv.lease,
                    CompareTarget::Value => unreachable!("handled above"),
                };
                have.cmp(&want)
            }
        };
        match CompareResult::try_from(c.result).unwrap_or(CompareResult::Equal) {
            CompareResult::Equal => ord == CmpOrdering::Equal,
            CompareResult::Greater => ord == CmpOrdering::Greater,
            CompareResult::Less => ord == CmpOrdering::Less,
            CompareResult::NotEqual => ord != CmpOrdering::Equal,
        }
    };
    if found.is_empty() {
        // As etcd: a value never matches on a missing key; the numbers
        // compare against zero.
        return target != CompareTarget::Value
            && one(&Kv {
                value: keyvalue::empty(),
                create_rev: 0,
                mod_rev: 0,
                version: 0,
                lease: 0,
            });
    }
    found.iter().all(one)
}

fn do_put(tx: &mut Txn<'_>, p: &rpc::PutRequest) -> crate::Result<rpc::PutResponse> {
    let key = put_key(&p.key)?;
    let prev = tx.get(key);
    // The value is copied once, out of the request into the store; with
    // `ignore_value` the previous one is shared instead.
    let value: Arc<[u8]> = if p.ignore_value {
        match &prev {
            Some(v) => v.value.clone(),
            None => return Err(Error::Invalid(KEY_NOT_FOUND.into())),
        }
    } else {
        p.value[..].into()
    };
    let lease = if p.ignore_lease {
        match &prev {
            Some(v) => v.lease,
            None => return Err(Error::Invalid(KEY_NOT_FOUND.into())),
        }
    } else {
        p.lease
    };
    let (_, prev) = tx.put_shared(key, value, lease)?;
    Ok(rpc::PutResponse {
        header: None,
        prev_kv: if p.prev_kv {
            prev.map(|v| key_value(&key.into(), &v, false))
        } else {
            None
        },
    })
}

fn do_delete(
    tx: &mut Txn<'_>,
    d: &rpc::DeleteRangeRequest,
) -> crate::Result<rpc::DeleteRangeResponse> {
    let gone = tx.delete_span(&KeySpan::etcd(&d.key, &d.range_end));
    Ok(rpc::DeleteRangeResponse {
        header: None,
        deleted: gone.len() as i64,
        prev_kvs: if d.prev_kv {
            gone.iter().map(|(k, v)| key_value(k, v, false)).collect()
        } else {
            Vec::new()
        },
    })
}

fn do_txn(tx: &mut Txn<'_>, t: &rpc::TxnRequest) -> crate::Result<rpc::TxnResponse> {
    use rpc::request_op::Request as Op;
    use rpc::response_op::Response as Out;
    let succeeded = t.compare.iter().all(|c| compare_holds(tx, c));
    let ops = if succeeded { &t.success } else { &t.failure };
    let mut responses = Vec::with_capacity(ops.len());
    for op in ops {
        let out = match &op.request {
            Some(Op::RequestRange(r)) => {
                if r.revision != 0 && r.revision != tx.revision() {
                    return Err(Error::Invalid(
                        "tunnr-etcd: a range inside a txn reads the current revision only".into(),
                    ));
                }
                let kvs = tx.range(&KeySpan::etcd(&r.key, &r.range_end));
                let n = kvs.len();
                Out::ResponseRange(finish_range(r, kvs, n, true))
            }
            Some(Op::RequestPut(p)) => Out::ResponsePut(do_put(tx, p)?),
            Some(Op::RequestDeleteRange(d)) => Out::ResponseDeleteRange(do_delete(tx, d)?),
            Some(Op::RequestTxn(inner)) => Out::ResponseTxn(do_txn(tx, inner)?),
            None => return Err(Error::Invalid("etcdserver: empty request op".into())),
        };
        responses.push(rpc::ResponseOp {
            response: Some(out),
        });
    }
    Ok(rpc::TxnResponse {
        header: None,
        succeeded,
        responses,
    })
}

fn fill_txn_headers(t: &mut rpc::TxnResponse, h: Option<rpc::ResponseHeader>) {
    use rpc::response_op::Response as Out;
    t.header = h;
    for r in &mut t.responses {
        match &mut r.response {
            Some(Out::ResponseRange(x)) => x.header = h,
            Some(Out::ResponsePut(x)) => x.header = h,
            Some(Out::ResponseDeleteRange(x)) => x.header = h,
            Some(Out::ResponseTxn(x)) => fill_txn_headers(x, h),
            None => {}
        }
    }
}

/// One value through a node's view ([`NodeView`]).
fn view_kv(view: &NodeView, kv: &mut KeyValue) -> Result<(), Status> {
    if kv.value.is_empty() {
        return Ok(());
    }
    match (view.0)(&kv.key, &kv.value) {
        Ok(None) => Ok(()),
        Ok(Some(v)) => {
            kv.value = v.into();
            Ok(())
        }
        Err(why) => Err(Status::internal(format!(
            "tunnr-etcd: {}: the value cannot be read for this node: {why}",
            String::from_utf8_lossy(&kv.key)
        ))),
    }
}

/// Every value of a transaction's answers through a node's view.
fn view_txn(view: &NodeView, t: &mut rpc::TxnResponse) -> Result<(), Status> {
    use rpc::response_op::Response as Out;
    for r in &mut t.responses {
        match &mut r.response {
            Some(Out::ResponseRange(x)) => x.kvs.iter_mut().try_for_each(|kv| view_kv(view, kv))?,
            Some(Out::ResponsePut(x)) => x.prev_kv.iter_mut().try_for_each(|kv| view_kv(view, kv))?,
            Some(Out::ResponseDeleteRange(x)) => x.prev_kvs.iter_mut().try_for_each(|kv| view_kv(view, kv))?,
            Some(Out::ResponseTxn(x)) => view_txn(view, x)?,
            None => {}
        }
    }
    Ok(())
}

impl EtcdService {
    /// The view for this caller: a node's, when one is set.
    fn view_for(&self, caller: &Caller) -> Option<&NodeView> {
        self.opts.node_view.as_ref().filter(|_| caller.is_node())
    }
}

#[tonic::async_trait]
impl kv_server::Kv for EtcdService {
    async fn range(
        &self,
        req: Request<rpc::RangeRequest>,
    ) -> Result<Response<rpc::RangeResponse>, Status> {
        let caller = { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? };
        let mut r = req.into_inner();
        if let Some(end) = caller.allow(&self.store, Access::Read { key: &r.key, range_end: &r.range_end })? {
            r.range_end = end.into();
        }
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            if !r.serializable {
                node.read_barrier().await?;
            }
        }
        let mut resp = if r.revision == 0 {
            range_store(&self.store, &r).map_err(status)?
        } else {
            // An older revision reads the log from disk.
            let store = self.store.clone();
            blocking(move || range_store(&store, &r)).await?
        };
        if let Some(v) = self.view_for(&caller) {
            resp.kvs.iter_mut().try_for_each(|kv| view_kv(v, kv))?;
        }
        let rev = resp.header.map_or(0, |h| h.revision);
        resp.header = self.header(rev);
        Ok(Response::new(resp))
    }

    async fn put(
        &self,
        req: Request<rpc::PutRequest>,
    ) -> Result<Response<rpc::PutResponse>, Status> {
        let caller = { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? };
        let p = req.into_inner();
        caller.allow_put(&self.store, &p)?;
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            let (mut resp, rev) = node
                .write(raft::Cmd::Put(prost::Message::encode_to_vec(&p)))
                .await?
                .into_response::<rpc::PutResponse>()?;
            resp.header = self.header(rev);
            if let Some(v) = self.view_for(&caller) {
                resp.prev_kv.iter_mut().try_for_each(|kv| view_kv(v, kv))?;
            }
            return Ok(Response::new(resp));
        }
        let store = self.store.clone();
        let (mut resp, rev) = blocking(move || store.txn(|tx| do_put(tx, &p))).await?;
        resp.header = self.header(rev);
        if let Some(v) = self.view_for(&caller) {
            resp.prev_kv.iter_mut().try_for_each(|kv| view_kv(v, kv))?;
        }
        Ok(Response::new(resp))
    }

    async fn delete_range(
        &self,
        req: Request<rpc::DeleteRangeRequest>,
    ) -> Result<Response<rpc::DeleteRangeResponse>, Status> {
        let caller = { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? };
        let d = req.into_inner();
        caller.allow(&self.store, Access::Delete { key: &d.key, range_end: &d.range_end })?;
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            let (mut resp, rev) = node
                .write(raft::Cmd::DeleteRange(prost::Message::encode_to_vec(&d)))
                .await?
                .into_response::<rpc::DeleteRangeResponse>()?;
            resp.header = self.header(rev);
            if let Some(v) = self.view_for(&caller) {
                resp.prev_kvs.iter_mut().try_for_each(|kv| view_kv(v, kv))?;
            }
            return Ok(Response::new(resp));
        }
        let store = self.store.clone();
        let (mut resp, rev) = blocking(move || store.txn(|tx| do_delete(tx, &d))).await?;
        resp.header = self.header(rev);
        if let Some(v) = self.view_for(&caller) {
            resp.prev_kvs.iter_mut().try_for_each(|kv| view_kv(v, kv))?;
        }
        Ok(Response::new(resp))
    }

    async fn txn(
        &self,
        req: Request<rpc::TxnRequest>,
    ) -> Result<Response<rpc::TxnResponse>, Status> {
        let caller = { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? };
        let t = req.into_inner();
        caller.allow_txn(&self.store, &t)?;
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            let (mut resp, rev) = node
                .write(raft::Cmd::Txn(prost::Message::encode_to_vec(&t)))
                .await?
                .into_response::<rpc::TxnResponse>()?;
            fill_txn_headers(&mut resp, self.header(rev));
            if let Some(v) = self.view_for(&caller) {
                view_txn(v, &mut resp)?;
            }
            return Ok(Response::new(resp));
        }
        let store = self.store.clone();
        let (mut resp, rev) = blocking(move || store.txn(|tx| do_txn(tx, &t))).await?;
        fill_txn_headers(&mut resp, self.header(rev));
        if let Some(v) = self.view_for(&caller) {
            view_txn(v, &mut resp)?;
        }
        Ok(Response::new(resp))
    }

    async fn compact(
        &self,
        req: Request<rpc::CompactionRequest>,
    ) -> Result<Response<rpc::CompactionResponse>, Status> {
        { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? }.allow(&self.store, Access::Compact)?;
        let rev = req.into_inner().revision;
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            let (_, now) = node
                .write(raft::Cmd::Compact(rev))
                .await?
                .into_response::<rpc::CompactionResponse>()?;
            return Ok(Response::new(rpc::CompactionResponse {
                header: self.header(now),
            }));
        }
        if rev <= self.store.compacted_revision() {
            return Err(Status::out_of_range(COMPACTED));
        }
        let store = self.store.clone();
        blocking(move || store.compact(rev)).await?;
        Ok(Response::new(rpc::CompactionResponse {
            header: self.current(),
        }))
    }
}

// ── watch ──────────────────────────────────────────────────────────────────

type Out<T> = UnboundedSender<Result<T, Status>>;

struct OpenWatch {
    cancel: Arc<AtomicBool>,
    progress: bool,
}

fn watch_event(ev: &Event, with_prev: bool) -> Option<mvccpb::Event> {
    use mvccpb::event::EventType;
    match ev {
        Event::Put { key, kv, prev, .. } => Some(mvccpb::Event {
            r#type: EventType::Put as i32,
            kv: Some(key_value(key, kv, false)),
            prev_kv: if with_prev {
                prev.as_ref().map(|p| key_value(key, p, false))
            } else {
                None
            },
        }),
        Event::Delete { rev, key, prev } => Some(mvccpb::Event {
            r#type: EventType::Delete as i32,
            kv: Some(KeyValue {
                key: key.clone(),
                mod_revision: *rev,
                ..Default::default()
            }),
            prev_kv: with_prev.then(|| key_value(key, prev, false)),
        }),
        _ => None,
    }
}

impl EtcdService {
    async fn run_watch_stream(
        self,
        caller: Caller,
        mut inbound: Streaming<rpc::WatchRequest>,
        out: Out<rpc::WatchResponse>,
    ) {
        use rpc::watch_request::RequestUnion;
        let mut open: HashMap<i64, OpenWatch> = HashMap::new();
        let mut next_id = 0i64;
        let mut tick = tokio::time::interval(self.opts.progress_every);
        tick.tick().await;
        // A node's stream is cut when its certificate expires or is revoked.
        let mut recheck = tokio::time::interval(Duration::from_secs(10));
        recheck.tick().await;
        loop {
            tokio::select! {
                msg = inbound.message() => match msg {
                    Ok(Some(rpc::WatchRequest { request_union: Some(req) })) => match req {
                        RequestUnion::CreateRequest(mut c) => {
                            match caller.allow(&self.store, Access::Read { key: &c.key, range_end: &c.range_end }) {
                                Ok(Some(end)) => c.range_end = end.into(),
                                Ok(None) => {}
                                Err(e) => {
                                    let _ = out.send(Err(e));
                                    break;
                                }
                            }
                            let view = self.view_for(&caller).cloned();
                            self.create_watch(c, view, &mut open, &mut next_id, &out).await;
                        }
                        RequestUnion::CancelRequest(c) => {
                            if let Some(w) = open.remove(&c.watch_id) {
                                w.cancel.store(true, Ordering::SeqCst);
                            }
                            let _ = out.send(Ok(rpc::WatchResponse {
                                header: self.current(),
                                watch_id: c.watch_id,
                                canceled: true,
                                ..Default::default()
                            }));
                        }
                        RequestUnion::ProgressRequest(_) => {
                            self.send_progress(vec![-1], &out).await;
                        }
                    },
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break,
                },
                _ = tick.tick() => {
                    let ids: Vec<i64> = open
                        .iter()
                        .filter(|(_, w)| w.progress)
                        .map(|(id, _)| *id)
                        .collect();
                    if !ids.is_empty() {
                        self.send_progress(ids, &out).await;
                    }
                }
                _ = recheck.tick(), if caller.is_node() => {
                    if let Err(e) = caller.readmit(&self.store) {
                        let _ = out.send(Err(e));
                        break;
                    }
                }
                _ = out.closed() => break,
            }
        }
        for w in open.values() {
            w.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// Progress notices go out while the writer is held, so every event up to
    /// the reported revision is already ahead of them in the stream.
    async fn send_progress(&self, ids: Vec<i64>, out: &Out<rpc::WatchResponse>) {
        let (store, out, svc) = (self.store.clone(), out.clone(), self.clone());
        let _ = tokio::task::spawn_blocking(move || {
            store.revision_synced(|rev| {
                for id in ids {
                    let _ = out.send(Ok(rpc::WatchResponse {
                        header: svc.header(rev),
                        watch_id: id,
                        ..Default::default()
                    }));
                }
            })
        })
        .await;
    }

    async fn create_watch(
        &self,
        c: rpc::WatchCreateRequest,
        view: Option<NodeView>,
        open: &mut HashMap<i64, OpenWatch>,
        next_id: &mut i64,
        out: &Out<rpc::WatchResponse>,
    ) {
        let refuse = |id: i64, compact_revision: i64, reason: String| {
            let _ = out.send(Ok(rpc::WatchResponse {
                header: self.current(),
                watch_id: id,
                canceled: true,
                compact_revision,
                cancel_reason: reason,
                ..Default::default()
            }));
        };
        let id = if c.watch_id != 0 {
            if open.contains_key(&c.watch_id) {
                refuse(c.watch_id, 0, "etcdserver: duplicate watch ID".into());
                return;
            }
            c.watch_id
        } else {
            while open.contains_key(next_id) {
                *next_id += 1;
            }
            *next_id += 1;
            *next_id - 1
        };
        let cancel = Arc::new(AtomicBool::new(false));
        open.insert(
            id,
            OpenWatch {
                cancel: cancel.clone(),
                progress: c.progress_notify,
            },
        );
        let _ = out.send(Ok(rpc::WatchResponse {
            header: self.current(),
            watch_id: id,
            created: true,
            ..Default::default()
        }));

        use rpc::watch_create_request::FilterType;
        let no_put = c.filters.contains(&(FilterType::Noput as i32));
        let no_delete = c.filters.contains(&(FilterType::Nodelete as i32));
        let (with_prev, sink_out, svc) = (c.prev_kv, out.clone(), self.clone());
        let sink = move |ev: &Arc<Event>| -> bool {
            if cancel.load(Ordering::SeqCst) {
                return false;
            }
            let skip = match &**ev {
                Event::Put { .. } => no_put,
                Event::Delete { .. } => no_delete,
                _ => true,
            };
            let Some(mut e) = watch_event(ev, with_prev).filter(|_| !skip) else {
                return true;
            };
            if let Some(v) = &view {
                let seen = e.kv.iter_mut().chain(e.prev_kv.iter_mut()).try_for_each(|kv| view_kv(v, kv));
                if let Err(st) = seen {
                    let _ = sink_out.send(Err(st));
                    return false;
                }
            }
            sink_out
                .send(Ok(rpc::WatchResponse {
                    header: svc.header(ev.rev()),
                    watch_id: id,
                    events: vec![e],
                    ..Default::default()
                }))
                .is_ok()
        };
        let span = KeySpan::etcd(&c.key, &c.range_end);
        let store = self.store.clone();
        let from = c.start_revision;
        match blocking(move || store.watch_span_with(span, from, sink)).await {
            Ok(()) => {}
            Err(_) if from > 0 && from < self.store.compacted_revision() => {
                open.remove(&id);
                refuse(id, self.store.compacted_revision(), COMPACTED.into());
            }
            Err(e) => {
                open.remove(&id);
                refuse(id, 0, e.message().to_string());
            }
        }
    }
}

#[tonic::async_trait]
impl watch_server::Watch for EtcdService {
    type WatchStream = UnboundedReceiverStream<Result<rpc::WatchResponse, Status>>;

    async fn watch(
        &self,
        req: Request<Streaming<rpc::WatchRequest>>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let caller = { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? };
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(self.clone().run_watch_stream(caller, req.into_inner(), tx));
        Ok(Response::new(UnboundedReceiverStream::new(rx)))
    }
}

// ── leases ─────────────────────────────────────────────────────────────────

#[tonic::async_trait]
impl lease_server::Lease for EtcdService {
    async fn lease_grant(
        &self,
        req: Request<rpc::LeaseGrantRequest>,
    ) -> Result<Response<rpc::LeaseGrantResponse>, Status> {
        { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? }.allow(&self.store, Access::LeaseWrite)?;
        let r = req.into_inner();
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            let (mut resp, rev) = node
                .write(raft::Cmd::LeaseGrant { id: r.id, ttl: r.ttl })
                .await?
                .into_response::<rpc::LeaseGrantResponse>()?;
            resp.header = self.header(rev);
            return Ok(Response::new(resp));
        }
        let store = self.store.clone();
        let (id, ttl) = blocking(move || store.lease_grant(r.id, r.ttl)).await?;
        Ok(Response::new(rpc::LeaseGrantResponse {
            header: self.current(),
            id,
            ttl,
            error: String::new(),
        }))
    }

    async fn lease_revoke(
        &self,
        req: Request<rpc::LeaseRevokeRequest>,
    ) -> Result<Response<rpc::LeaseRevokeResponse>, Status> {
        { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? }.allow(&self.store, Access::LeaseWrite)?;
        let id = req.into_inner().id;
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            let (_, rev) = node
                .write(raft::Cmd::LeaseRevoke(id))
                .await?
                .into_response::<rpc::LeaseRevokeResponse>()?;
            return Ok(Response::new(rpc::LeaseRevokeResponse {
                header: self.header(rev),
            }));
        }
        let store = self.store.clone();
        blocking(move || store.lease_revoke(id)).await?;
        Ok(Response::new(rpc::LeaseRevokeResponse {
            header: self.current(),
        }))
    }

    type LeaseKeepAliveStream =
        UnboundedReceiverStream<Result<rpc::LeaseKeepAliveResponse, Status>>;

    async fn lease_keep_alive(
        &self,
        req: Request<Streaming<rpc::LeaseKeepAliveRequest>>,
    ) -> Result<Response<Self::LeaseKeepAliveStream>, Status> {
        { self.authz_barrier(self.is_node_caller(&req)).await?; self.caller(&req)? }.allow(&self.store, Access::LeaseWrite)?;
        let mut inbound = req.into_inner();
        let (tx, rx) = mpsc::unbounded_channel();
        let svc = self.clone();
        tokio::spawn(async move {
            while let Ok(Some(r)) = inbound.message().await {
                // In Raft mode the leader keeps the lease alive.
                #[cfg(feature = "raft")]
                if let Some(node) = &svc.raft {
                    let resp = match node.keepalive(r.id).await {
                        Ok(ttl) => Ok(rpc::LeaseKeepAliveResponse {
                            header: svc.current(),
                            id: r.id,
                            ttl,
                        }),
                        Err(s) => Err(s),
                    };
                    let failed = resp.is_err();
                    if tx.send(resp).is_err() || failed {
                        return;
                    }
                    continue;
                }
                // An unknown lease answers TTL 0, as etcd does.
                let ttl = match svc.store.lease_keepalive(r.id) {
                    Ok(ttl) => ttl,
                    Err(Error::LeaseNotFound(_)) => 0,
                    Err(e) => {
                        let _ = tx.send(Err(status(e)));
                        return;
                    }
                };
                let resp = rpc::LeaseKeepAliveResponse {
                    header: svc.current(),
                    id: r.id,
                    ttl,
                };
                if tx.send(Ok(resp)).is_err() {
                    return;
                }
            }
        });
        Ok(Response::new(UnboundedReceiverStream::new(rx)))
    }

    async fn lease_time_to_live(
        &self,
        req: Request<rpc::LeaseTimeToLiveRequest>,
    ) -> Result<Response<rpc::LeaseTimeToLiveResponse>, Status> {
        let r = req.into_inner();
        let resp = match self.store.lease_time_to_live(r.id) {
            Some(info) => rpc::LeaseTimeToLiveResponse {
                header: self.current(),
                id: r.id,
                ttl: info.remaining,
                granted_ttl: info.granted_ttl,
                keys: if r.keys {
                    info.keys
                        .into_iter()
                        .map(prost::bytes::Bytes::from_owner)
                        .collect()
                } else {
                    Vec::new()
                },
            },
            // etcd answers an unknown lease with TTL -1.
            None => rpc::LeaseTimeToLiveResponse {
                header: self.current(),
                id: r.id,
                ttl: -1,
                ..Default::default()
            },
        };
        Ok(Response::new(resp))
    }

    async fn lease_leases(
        &self,
        _req: Request<rpc::LeaseLeasesRequest>,
    ) -> Result<Response<rpc::LeaseLeasesResponse>, Status> {
        Ok(Response::new(rpc::LeaseLeasesResponse {
            header: self.current(),
            leases: self
                .store
                .leases()
                .into_iter()
                .map(|id| rpc::LeaseStatus { id })
                .collect(),
        }))
    }
}

// ── cluster and maintenance ────────────────────────────────────────────────

#[tonic::async_trait]
impl cluster_server::Cluster for EtcdService {
    async fn member_list(
        &self,
        _req: Request<rpc::MemberListRequest>,
    ) -> Result<Response<rpc::MemberListResponse>, Status> {
        #[cfg(feature = "raft")]
        if let Some(node) = &self.raft {
            return Ok(Response::new(rpc::MemberListResponse {
                header: self.current(),
                members: node
                    .peers
                    .iter()
                    .map(|(id, p)| rpc::Member {
                        id: *id,
                        name: format!("tunnr-etcd-{id}"),
                        peer_ur_ls: vec![format!("https://{}", p.raft_addr)],
                        client_ur_ls: vec![p.client_url.clone()],
                        is_learner: false,
                    })
                    .collect(),
            }));
        }
        Ok(Response::new(rpc::MemberListResponse {
            header: self.current(),
            members: vec![rpc::Member {
                id: self.opts.member_id,
                name: self.opts.member_name.clone(),
                peer_ur_ls: Vec::new(),
                client_ur_ls: vec![self.opts.client_url.clone()],
                is_learner: false,
            }],
        }))
    }
}

#[tonic::async_trait]
impl maintenance_server::Maintenance for EtcdService {
    async fn status(
        &self,
        _req: Request<rpc::StatusRequest>,
    ) -> Result<Response<rpc::StatusResponse>, Status> {
        let rev = self.store.revision();
        let db_size = self
            .opts
            .db_path
            .as_ref()
            .and_then(|p| std::fs::metadata(p).ok())
            .map_or(0, |m| m.len() as i64);
        #[cfg(feature = "raft")]
        let (leader, raft_index, raft_term, raft_applied_index) = match &self.raft {
            Some(n) => (n.leader().unwrap_or(0), n.last_log_index(), n.term(), n.applied_index()),
            None => (self.opts.member_id, rev as u64, 1, rev as u64),
        };
        #[cfg(not(feature = "raft"))]
        let (leader, raft_index, raft_term, raft_applied_index) =
            (self.opts.member_id, rev as u64, 1, rev as u64);
        Ok(Response::new(rpc::StatusResponse {
            header: self.header(rev),
            version: "3.5.0".into(),
            db_size,
            leader,
            raft_index,
            raft_term,
            raft_applied_index,
            errors: Vec::new(),
            db_size_in_use: db_size,
            is_learner: false,
        }))
    }
}
