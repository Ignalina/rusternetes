//! **Raft mode** (feature `raft`): the store replicated over three (or five)
//! replicas with [openraft](https://github.com/databendlabs/openraft). Every
//! write is committed by a majority before it returns, a new leader is
//! elected by itself when the old one is gone, and any replica answers any
//! client. It sits beside the main+twin model, which is unchanged: a twin is
//! still never promoted on its own; a Raft cluster always elects.
//!
//! **What is replicated.** The log carries the etcd write requests
//! themselves ([`Cmd`]: put, range delete, transaction, compaction, lease
//! grant and revoke), protobuf-encoded as the client sent them. Every
//! replica applies the committed log in order through the same code the
//! single-node server runs (`do_put`, `do_txn`, …), so
//! every replica assigns the same revisions. The answer of the leader's
//! apply is the client's answer ([`Reply`]).
//!
//! **Durability.** The Raft log and the vote live in `raft-log.redb` and
//! are synced before they are acknowledged (a write is durable on a majority
//! when it returns). The state machine is the ordinary [`Store`] in
//! `state.redb`, opened without fsync: on every start it is rebuilt from the
//! last snapshot (`snapshot.bin`, written durably, every
//! [`RaftConfig::snapshot_every`] entries) plus the log after it. Watches
//! from before the snapshot's revision answer "compacted", and Kubernetes
//! lists again.
//!
//! **Clients.** Any replica answers. A write on a follower is forwarded to
//! the leader over the peer link and answered from there. A linearizable
//! range (etcd's default) asks the leader for its read index (ReadIndex: the
//! leader confirms its leadership with a quorum) and waits until this
//! replica has applied that far; a `serializable` range reads locally.
//! Watches run on the local replica. Lease keepalives go to the leader,
//! which alone expires leases (through the log); a new leader gives every
//! lease its full TTL again, as etcd does.
//!
//! **Peers.** One unary gRPC call on the peer address ([`RaftConfig::listen`],
//! port 2380 by convention), the message kind in a tag and the body in
//! bincode. With TLS ([`RaftConfig::tls`]) the link is mutual TLS, and a peer
//! must present a replica's certificate: by default one from the CA with this
//! replica's subject CN (every control plane its own key), or one of
//! [`RaftTls::peer_certs`]. A client certificate from the same CA (a
//! worker's node certificate, the admin's) is refused on the peer link.
//!
//! **Without a majority** writes and linearizable reads fail with
//! `UNAVAILABLE` after a few seconds; nothing is written on a minority (no
//! split brain), and the cluster goes on when a majority is back.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Cursor;
use std::net::SocketAddr;
use std::ops::{Bound, RangeBounds};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openraft::error::{
    CheckIsLeaderError, ClientWriteError, InstallSnapshotError, NetworkError, RPCError, RaftError,
    RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{LogFlushed, LogState, RaftLogStorage, RaftStateMachine, Snapshot};
use openraft::{
    BasicNode, Entry, EntryPayload, LogId, RaftLogReader, RaftSnapshotBuilder, SnapshotMeta,
    StorageError, StorageIOError, StoredMembership, Vote,
};
use prost::Message as _;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use tonic::{Code, Request, Response, Status};

use super::pb::etcdserverpb as rpc;
use crate::{Error, Options, Store};

#[allow(clippy::all, clippy::pedantic, missing_docs)]
pub mod pb {
    include!("gen/tunnrraftpb.rs");
}

openraft::declare_raft_types!(
    /// The openraft types of a tunnr-etcd replica.
    pub TypeConfig:
        D = Cmd,
        R = Reply,
);

/// A replica's openraft handle.
pub type Raft = openraft::Raft<TypeConfig>;

/// One replicated write: the etcd request as the client sent it
/// (protobuf), or a lease or compaction step.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Cmd {
    Put(Vec<u8>),
    DeleteRange(Vec<u8>),
    Txn(Vec<u8>),
    Compact(i64),
    LeaseGrant { id: i64, ttl: i64 },
    LeaseRevoke(i64),
}

impl fmt::Display for Cmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cmd::Put(b) => write!(f, "put({} bytes)", b.len()),
            Cmd::DeleteRange(b) => write!(f, "delete_range({} bytes)", b.len()),
            Cmd::Txn(b) => write!(f, "txn({} bytes)", b.len()),
            Cmd::Compact(r) => write!(f, "compact({r})"),
            Cmd::LeaseGrant { id, ttl } => write!(f, "lease_grant({id}, {ttl})"),
            Cmd::LeaseRevoke(id) => write!(f, "lease_revoke({id})"),
        }
    }
}

/// What applying a [`Cmd`] answered: the response (protobuf, header left
/// out) and the revision after it, or the etcd error.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reply {
    pub rev: i64,
    pub body: Vec<u8>,
    /// gRPC status code and message.
    pub err: Option<(i32, String)>,
}

impl fmt::Display for Reply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.err {
            Some((c, m)) => write!(f, "rev {} error {c} {m}", self.rev),
            None => write!(f, "rev {} ({} bytes)", self.rev, self.body.len()),
        }
    }
}

impl Reply {
    /// The response, or the error the leader's apply answered.
    pub(crate) fn into_response<T: prost::Message + Default>(self) -> Result<(T, i64), Status> {
        if let Some((code, msg)) = self.err {
            return Err(Status::new(Code::from_i32(code), msg));
        }
        let t = T::decode(&self.body[..])
            .map_err(|e| Status::internal(format!("tunnr-etcd: raft reply: {e}")))?;
        Ok((t, self.rev))
    }
}

/// One replica of the cluster: its id, where its peers reach it and where
/// clients reach it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The peer link address (`host:port`, port 2380 by convention).
    pub raft_addr: String,
    /// The etcd client URL reported by `MemberList`.
    pub client_url: String,
}

/// The peer link's mutual TLS.
#[derive(Clone)]
pub struct RaftTls {
    /// This replica's certificate chain (leaf first), as server and as client.
    pub cert_pem: Vec<u8>,
    /// Its key.
    pub key_pem: Vec<u8>,
    /// The CA a peer's certificate must chain to.
    pub ca_pem: Vec<u8>,
    /// The leaf certificates a peer may present (PEM, several allowed). Empty:
    /// a certificate from the CA with this replica's own subject CN (every
    /// control plane's serving certificate carries the same CN, each with
    /// its own key; a node's `system:node:<node>` and the admin's differ).
    pub peer_certs: Vec<u8>,
}

impl fmt::Debug for RaftTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RaftTls").finish_non_exhaustive()
    }
}

/// How a replica runs.
#[derive(Clone, Debug)]
pub struct RaftConfig {
    /// This replica's id (a key of `peers`).
    pub id: u64,
    /// Every replica, this one included. The cluster is formed from this
    /// list on the first start; every replica must be given the same one.
    pub peers: BTreeMap<u64, Peer>,
    /// Where the peer link listens.
    pub listen: SocketAddr,
    /// Where the replica keeps its files (the Raft log, the snapshot, the
    /// state machine's store).
    pub dir: PathBuf,
    pub tls: Option<RaftTls>,
    /// Written (`leader` or `follower`, then a newline) whenever this
    /// replica's leadership changes: a node follows it with its virtual IP.
    pub leader_file: Option<PathBuf>,
    /// Written every half second: this replica's Raft state as `key=value`
    /// lines ([`status_text`]) — a node's console shows it.
    pub status_file: Option<PathBuf>,
    pub heartbeat: Duration,
    pub election_min: Duration,
    pub election_max: Duration,
    /// A snapshot every this many applied entries (the log before it is
    /// purged, keeping 1000).
    pub snapshot_every: u64,
    /// How long a write or a linearizable read waits for a leader with a
    /// quorum before it answers `UNAVAILABLE`.
    pub wait: Duration,
}

impl RaftConfig {
    /// Defaults for `id` among `peers`, listening on `listen`, files in `dir`.
    pub fn new(id: u64, peers: BTreeMap<u64, Peer>, listen: SocketAddr, dir: impl Into<PathBuf>) -> Self {
        RaftConfig {
            id,
            peers,
            listen,
            dir: dir.into(),
            tls: None,
            leader_file: None,
            status_file: None,
            heartbeat: Duration::from_millis(250),
            election_min: Duration::from_millis(1000),
            election_max: Duration::from_millis(2000),
            snapshot_every: 10_000,
            wait: Duration::from_secs(8),
        }
    }
}

/// Parse a peer list: `1=10.77.0.1,2=10.77.0.2,3=10.77.0.3` (the peer
/// link on port `raft_port`, clients on `https://<host>:client_port`), or
/// `1=10.77.0.1:2380` with an explicit peer port.
pub fn parse_peers(s: &str, raft_port: u16, client_scheme: &str, client_port: u16) -> Result<BTreeMap<u64, Peer>, String> {
    let mut out = BTreeMap::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (id, addr) = part.split_once('=').ok_or_else(|| format!("raft peer {part:?} is not <id>=<host>[:<port>]"))?;
        let id: u64 = id.trim().parse().map_err(|_| format!("raft peer {part:?}: the id is not a number"))?;
        if id == 0 {
            return Err(format!("raft peer {part:?}: ids start at 1"));
        }
        let addr = addr.trim();
        let (host, port) = match addr.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| format!("raft peer {part:?}: bad port"))?),
            None => (addr.to_string(), raft_port),
        };
        if host.is_empty() {
            return Err(format!("raft peer {part:?}: no host"));
        }
        let peer = Peer {
            raft_addr: format!("{host}:{port}"),
            client_url: format!("{client_scheme}://{host}:{client_port}"),
        };
        if out.insert(id, peer).is_some() {
            return Err(format!("raft peer id {id} given twice"));
        }
    }
    if out.is_empty() {
        return Err("no raft peers given".into());
    }
    Ok(out)
}

// ── applying a command ─────────────────────────────────────────────────────

fn decode<T: prost::Message + Default>(b: &[u8]) -> crate::Result<T> {
    T::decode(b).map_err(|e| Error::Invalid(format!("tunnr-etcd: raft command: {e}")))
}

/// Apply one command to the local store: what every replica does with every
/// committed entry, in log order.
pub(crate) fn exec(store: &Store, cmd: &Cmd) -> Reply {
    let r: crate::Result<(Vec<u8>, i64)> = match cmd {
        Cmd::Put(b) => decode::<rpc::PutRequest>(b)
            .and_then(|p| store.txn(|tx| super::do_put(tx, &p)))
            .map(|(r, rev)| (r.encode_to_vec(), rev)),
        Cmd::DeleteRange(b) => decode::<rpc::DeleteRangeRequest>(b)
            .and_then(|d| store.txn(|tx| super::do_delete(tx, &d)))
            .map(|(r, rev)| (r.encode_to_vec(), rev)),
        Cmd::Txn(b) => decode::<rpc::TxnRequest>(b)
            .and_then(|t| store.txn(|tx| super::do_txn(tx, &t)))
            .map(|(r, rev)| (r.encode_to_vec(), rev)),
        Cmd::Compact(rev) => {
            if *rev <= store.compacted_revision() {
                Err(Error::Compacted {
                    requested: *rev,
                    compacted: store.compacted_revision(),
                })
            } else {
                store
                    .compact(*rev)
                    .map(|()| (rpc::CompactionResponse::default().encode_to_vec(), store.revision()))
            }
        }
        Cmd::LeaseGrant { id, ttl } => store.lease_grant(*id, *ttl).map(|(id, ttl)| {
            let r = rpc::LeaseGrantResponse {
                id,
                ttl,
                ..Default::default()
            };
            (r.encode_to_vec(), store.revision())
        }),
        Cmd::LeaseRevoke(id) => store
            .lease_revoke(*id)
            .map(|()| (rpc::LeaseRevokeResponse::default().encode_to_vec(), store.revision())),
    };
    match r {
        Ok((body, rev)) => Reply { rev, body, err: None },
        Err(e) => {
            let st = super::status(e);
            Reply {
                rev: store.revision(),
                body: Vec::new(),
                err: Some((st.code() as i32, st.message().to_string())),
            }
        }
    }
}

// ── the Raft log on redb ───────────────────────────────────────────────────

const RLOG: TableDefinition<u64, &[u8]> = TableDefinition::new("raft_log");
const RMETA: TableDefinition<&str, &[u8]> = TableDefinition::new("raft_meta");

type SErr = StorageError<u64>;

fn enc<T: Serialize>(t: &T) -> Vec<u8> {
    bincode::serialize(t).expect("bincode encodes every raft type")
}

fn dec<T: for<'de> Deserialize<'de>>(b: &[u8]) -> Result<T, String> {
    bincode::deserialize(b).map_err(|e| e.to_string())
}

fn io_err(e: impl fmt::Display) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// The Raft log and the vote, in `raft-log.redb`; every write is a durable
/// redb commit (synced) before it is acknowledged.
#[derive(Clone)]
pub struct LogStore {
    db: Arc<Database>,
}

impl LogStore {
    fn open(path: &Path) -> std::io::Result<LogStore> {
        let db = Database::create(path).map_err(io_err)?;
        let w = db.begin_write().map_err(io_err)?;
        w.open_table(RLOG).map_err(io_err)?;
        w.open_table(RMETA).map_err(io_err)?;
        w.commit().map_err(io_err)?;
        Ok(LogStore { db: Arc::new(db) })
    }

    fn meta<T: for<'de> Deserialize<'de>>(&self, k: &str) -> std::io::Result<Option<T>> {
        let r = self.db.begin_read().map_err(io_err)?;
        let t = r.open_table(RMETA).map_err(io_err)?;
        let found = t.get(k).map_err(io_err)?;
        found.map(|v| dec(v.value())).transpose().map_err(io_err)
    }

    fn set_meta<T: Serialize>(&self, k: &str, v: &T) -> std::io::Result<()> {
        let w = self.db.begin_write().map_err(io_err)?;
        {
            let mut t = w.open_table(RMETA).map_err(io_err)?;
            t.insert(k, enc(v).as_slice()).map_err(io_err)?;
        }
        w.commit().map_err(io_err)
    }

    fn entries(&self, range: (Bound<u64>, Bound<u64>)) -> std::io::Result<Vec<Entry<TypeConfig>>> {
        let r = self.db.begin_read().map_err(io_err)?;
        let t = r.open_table(RLOG).map_err(io_err)?;
        let mut out = Vec::new();
        for row in t.range(range).map_err(io_err)? {
            let (_, v) = row.map_err(io_err)?;
            out.push(dec(v.value()).map_err(io_err)?);
        }
        Ok(out)
    }

    fn last(&self) -> std::io::Result<Option<LogId<u64>>> {
        let r = self.db.begin_read().map_err(io_err)?;
        let t = r.open_table(RLOG).map_err(io_err)?;
        let last = t.last().map_err(io_err)?;
        let out = match last {
            Some((_, v)) => {
                let e: Entry<TypeConfig> = dec(v.value()).map_err(io_err)?;
                Some(e.log_id)
            }
            None => None,
        };
        Ok(out)
    }
}

/// Run blocking redb work off the async workers.
async fn blocking_io<T: Send + 'static>(f: impl FnOnce() -> std::io::Result<T> + Send + 'static) -> std::io::Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(io_err)?
}

impl RaftLogReader<TypeConfig> for LogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + Send>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<TypeConfig>>, SErr> {
        let s = self.clone();
        let (a, b) = (range.start_bound().cloned(), range.end_bound().cloned());
        blocking_io(move || s.entries((a, b)))
            .await
            .map_err(|e| StorageIOError::read_logs(&e).into())
    }
}

impl RaftLogStorage<TypeConfig> for LogStore {
    type LogReader = LogStore;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, SErr> {
        let s = self.clone();
        blocking_io(move || {
            let purged: Option<LogId<u64>> = s.meta("purged")?.flatten();
            let last = s.last()?.or(purged);
            Ok(LogState {
                last_purged_log_id: purged,
                last_log_id: last,
            })
        })
        .await
        .map_err(|e| StorageIOError::read_logs(&e).into())
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<u64>) -> Result<(), SErr> {
        let (s, v) = (self.clone(), *vote);
        blocking_io(move || s.set_meta("vote", &v))
            .await
            .map_err(|e| StorageIOError::write_vote(&e).into())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<u64>>, SErr> {
        let s = self.clone();
        blocking_io(move || s.meta("vote"))
            .await
            .map_err(|e| StorageIOError::read_vote(&e).into())
    }

    async fn save_committed(&mut self, committed: Option<LogId<u64>>) -> Result<(), SErr> {
        let s = self.clone();
        blocking_io(move || s.set_meta("committed", &committed))
            .await
            .map_err(|e| StorageIOError::write(&e).into())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<u64>>, SErr> {
        let s = self.clone();
        blocking_io(move || Ok(s.meta::<Option<LogId<u64>>>("committed")?.flatten()))
            .await
            .map_err(|e| StorageIOError::read(&e).into())
    }

    async fn append<I>(&mut self, entries: I, callback: LogFlushed<TypeConfig>) -> Result<(), SErr>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
        I::IntoIter: Send,
    {
        let rows: Vec<(u64, Vec<u8>)> = entries.into_iter().map(|e| (e.log_id.index, enc(&e))).collect();
        let s = self.clone();
        let r = blocking_io(move || {
            let w = s.db.begin_write().map_err(io_err)?;
            {
                let mut t = w.open_table(RLOG).map_err(io_err)?;
                for (i, b) in &rows {
                    t.insert(*i, b.as_slice()).map_err(io_err)?;
                }
            }
            // Durable (fsync) before the entries count as appended.
            w.commit().map_err(io_err)
        })
        .await;
        match r {
            Ok(()) => {
                callback.log_io_completed(Ok(()));
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                callback.log_io_completed(Err(e));
                Err(StorageIOError::write_logs(&io_err(msg)).into())
            }
        }
    }

    async fn truncate(&mut self, log_id: LogId<u64>) -> Result<(), SErr> {
        let s = self.clone();
        blocking_io(move || {
            let w = s.db.begin_write().map_err(io_err)?;
            {
                let mut t = w.open_table(RLOG).map_err(io_err)?;
                t.retain_in(log_id.index.., |_, _| false).map_err(io_err)?;
            }
            w.commit().map_err(io_err)
        })
        .await
        .map_err(|e| StorageIOError::write_logs(&e).into())
    }

    async fn purge(&mut self, log_id: LogId<u64>) -> Result<(), SErr> {
        let s = self.clone();
        blocking_io(move || {
            let w = s.db.begin_write().map_err(io_err)?;
            {
                let mut m = w.open_table(RMETA).map_err(io_err)?;
                m.insert("purged", enc(&Some(log_id)).as_slice()).map_err(io_err)?;
                let mut t = w.open_table(RLOG).map_err(io_err)?;
                t.retain_in(..=log_id.index, |_, _| false).map_err(io_err)?;
            }
            w.commit().map_err(io_err)
        })
        .await
        .map_err(|e| StorageIOError::write_logs(&e).into())
    }
}

// ── the state machine: the Store, rebuilt from the last snapshot ───────────

const SNAPSHOT_FILE: &str = "snapshot.bin";

/// The snapshot file: openraft's metadata and the store's state.
#[derive(Serialize, Deserialize)]
struct SnapFile {
    meta: SnapshotMeta<u64, BasicNode>,
    data: Vec<u8>,
}

/// Write `bytes` to `dir/name` durably: a temporary file, synced, renamed
/// over the old one, the directory synced.
fn write_durably(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let tmp = dir.join(format!("{name}.tmp"));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, dir.join(name))?;
    std::fs::File::open(dir)?.sync_all()
}

#[derive(Default)]
struct SmState {
    applied: Option<LogId<u64>>,
    membership: StoredMembership<u64, BasicNode>,
}

/// The replica's state machine.
pub struct StateMachine {
    store: Store,
    dir: PathBuf,
    st: SmState,
    /// Snapshot ids made by this replica.
    seq: u64,
}

impl StateMachine {
    /// The store, rebuilt from `dir/snapshot.bin` if there is one: the old
    /// `state.redb` is dropped (it is never newer than what the log replays).
    fn open(dir: &Path) -> crate::Result<StateMachine> {
        let path = dir.join("state.redb");
        let _ = std::fs::remove_file(&path);
        let mut wal = path.as_os_str().to_owned();
        wal.push(".wal");
        let _ = std::fs::remove_dir_all(PathBuf::from(wal));
        // No fsync: the Raft log is the durable copy, the state is rebuilt.
        let store = Store::open(
            &path,
            Options {
                fsync: false,
                ..Options::main()
            },
        )?;
        let mut st = SmState::default();
        if let Ok(b) = std::fs::read(dir.join(SNAPSHOT_FILE)) {
            let f: SnapFile = dec(&b).map_err(|e| Error::Corrupt(format!("{SNAPSHOT_FILE}: {e}")))?;
            store.replace_with(crate::Snapshot::decode(&f.data)?)?;
            st.applied = f.meta.last_log_id;
            st.membership = f.meta.last_membership;
        }
        Ok(StateMachine {
            store,
            dir: dir.to_path_buf(),
            st,
            seq: 0,
        })
    }
}

/// Takes the state at the moment it is asked for, writes it later.
pub struct SnapBuilder {
    meta: SnapshotMeta<u64, BasicNode>,
    snap: Option<crate::Snapshot>,
    dir: PathBuf,
}

impl RaftSnapshotBuilder<TypeConfig> for SnapBuilder {
    async fn build_snapshot(&mut self) -> Result<Snapshot<TypeConfig>, SErr> {
        let snap = self.snap.take().ok_or_else(|| SErr::from(StorageIOError::write_snapshot(None, &io_err("snapshot built twice"))))?;
        let meta = self.meta.clone();
        let dir = self.dir.clone();
        let data = tokio::task::spawn_blocking(move || {
            let data = snap.encode();
            let file = SnapFile { meta, data };
            write_durably(&dir, SNAPSHOT_FILE, &enc(&file)).map(|()| file.data)
        })
        .await
        .map_err(io_err)
        .and_then(|r| r)
        .map_err(|e| SErr::from(StorageIOError::write_snapshot(None, &e)))?;
        Ok(Snapshot {
            meta: self.meta.clone(),
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotBuilder = SnapBuilder;

    async fn applied_state(&mut self) -> Result<(Option<LogId<u64>>, StoredMembership<u64, BasicNode>), SErr> {
        Ok((self.st.applied, self.st.membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<Reply>, SErr>
    where
        I: IntoIterator<Item = Entry<TypeConfig>> + Send,
        I::IntoIter: Send,
    {
        let mut out = Vec::new();
        for e in entries {
            self.st.applied = Some(e.log_id);
            match e.payload {
                EntryPayload::Blank => out.push(Reply {
                    rev: self.store.revision(),
                    ..Default::default()
                }),
                EntryPayload::Normal(cmd) => out.push(exec(&self.store, &cmd)),
                EntryPayload::Membership(m) => {
                    self.st.membership = StoredMembership::new(Some(e.log_id), m);
                    out.push(Reply {
                        rev: self.store.revision(),
                        ..Default::default()
                    });
                }
            }
        }
        Ok(out)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.seq += 1;
        let id = format!(
            "{}-{}",
            self.st.applied.map_or(0, |l| l.index),
            self.seq
        );
        SnapBuilder {
            meta: SnapshotMeta {
                last_log_id: self.st.applied,
                last_membership: self.st.membership.clone(),
                snapshot_id: id,
            },
            snap: Some(self.store.snapshot()),
            dir: self.dir.clone(),
        }
    }

    async fn begin_receiving_snapshot(&mut self) -> Result<Box<Cursor<Vec<u8>>>, SErr> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(&mut self, meta: &SnapshotMeta<u64, BasicNode>, snapshot: Box<Cursor<Vec<u8>>>) -> Result<(), SErr> {
        let data = snapshot.into_inner();
        let snap = crate::Snapshot::decode(&data).map_err(|e| SErr::from(StorageIOError::read_snapshot(None, &io_err(e))))?;
        let file = SnapFile {
            meta: meta.clone(),
            data,
        };
        let dir = self.dir.clone();
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            write_durably(&dir, SNAPSHOT_FILE, &enc(&file))?;
            store.replace_with(snap).map_err(io_err)
        })
        .await
        .map_err(io_err)
        .and_then(|r| r)
        .map_err(|e| SErr::from(StorageIOError::write_snapshot(None, &e)))?;
        self.st.applied = meta.last_log_id;
        self.st.membership = meta.last_membership.clone();
        Ok(())
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<Snapshot<TypeConfig>>, SErr> {
        let path = self.dir.join(SNAPSHOT_FILE);
        let b = match tokio::task::spawn_blocking(move || std::fs::read(&path)).await.map_err(io_err).and_then(|r| r) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StorageIOError::read_snapshot(None, &e).into()),
        };
        let f: SnapFile = dec(&b).map_err(|e| SErr::from(StorageIOError::read_snapshot(None, &io_err(e))))?;
        Ok(Some(Snapshot {
            meta: f.meta,
            snapshot: Box::new(Cursor::new(f.data)),
        }))
    }
}

// ── the peer link ──────────────────────────────────────────────────────────

/// Message kinds on the peer link.
mod kind {
    pub const APPEND: u32 = 1;
    pub const VOTE: u32 = 2;
    pub const SNAPSHOT: u32 = 3;
    /// A client write from a follower, for the leader to propose.
    pub const FORWARD: u32 = 4;
    /// The leader's read index, for a linearizable read on a follower.
    pub const READ_INDEX: u32 = 5;
    /// A lease keepalive, for the leader.
    pub const KEEPALIVE: u32 = 6;
}

/// How a forwarded request can fail on the leader.
#[derive(Serialize, Deserialize, Debug)]
enum Fwd<T> {
    Ok(T),
    /// Not the leader (any more): the follower asks again.
    NotLeader(Option<u64>),
    Err(i32, String),
}

#[derive(Clone)]
struct ClientTls {
    #[cfg(feature = "tls")]
    cfg: tonic::transport::ClientTlsConfig,
}

fn client_tls(tls: &Option<RaftTls>) -> Result<Option<ClientTls>, String> {
    let Some(t) = tls else { return Ok(None) };
    #[cfg(feature = "tls")]
    {
        use tonic::transport::{Certificate, ClientTlsConfig, Identity};
        let cfg = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&t.ca_pem))
            .identity(Identity::from_pem(&t.cert_pem, &t.key_pem));
        Ok(Some(ClientTls { cfg }))
    }
    #[cfg(not(feature = "tls"))]
    {
        let _ = t;
        Err("tunnr-etcd was built without the `tls` feature: refusing a plaintext peer link when TLS was asked for".into())
    }
}

type PeerClient = pb::raft_client::RaftClient<tonic::transport::Channel>;

fn connect(addr: &str, tls: &Option<ClientTls>) -> Result<PeerClient, String> {
    let scheme = if tls.is_some() { "https" } else { "http" };
    let ep = tonic::transport::Endpoint::from_shared(format!("{scheme}://{addr}"))
        .map_err(|e| format!("{addr}: {e}"))?
        .connect_timeout(Duration::from_millis(800))
        .tcp_nodelay(true)
        .http2_keep_alive_interval(Duration::from_secs(2))
        .keep_alive_timeout(Duration::from_secs(3));
    #[cfg(feature = "tls")]
    let ep = match tls {
        Some(t) => ep.tls_config(t.cfg.clone()).map_err(|e| format!("{addr}: {e}"))?,
        None => ep,
    };
    Ok(pb::raft_client::RaftClient::new(ep.connect_lazy()))
}

async fn call(client: &mut PeerClient, kind: u32, body: Vec<u8>, ttl: Duration) -> Result<Vec<u8>, Status> {
    let req = pb::Frame {
        kind,
        body: body.into(),
    };
    match tokio::time::timeout(ttl, client.call(Request::new(req))).await {
        Ok(Ok(r)) => Ok(r.into_inner().body.to_vec()),
        Ok(Err(s)) => Err(s),
        Err(_) => Err(Status::deadline_exceeded("tunnr-etcd: raft peer call timed out")),
    }
}

/// openraft's view of one peer.
pub struct PeerNet {
    target: u64,
    client: Result<PeerClient, String>,
}

/// Builds a [`PeerNet`] for every peer openraft talks to.
pub struct Network {
    tls: Option<ClientTls>,
    /// One connection per peer address, kept: openraft asks for a client at
    /// every linearizable read, and a new TLS connection each time does not
    /// answer within a heartbeat on a busy machine.
    clients: HashMap<String, PeerClient>,
}

impl Network {
    fn new(tls: Option<ClientTls>) -> Self {
        Network { tls, clients: HashMap::new() }
    }

    fn client(&mut self, addr: &str) -> Result<PeerClient, String> {
        if let Some(c) = self.clients.get(addr) {
            return Ok(c.clone());
        }
        let c = connect(addr, &self.tls)?;
        self.clients.insert(addr.to_string(), c.clone());
        Ok(c)
    }
}

impl RaftNetworkFactory<TypeConfig> for Network {
    type Network = PeerNet;

    async fn new_client(&mut self, target: u64, node: &BasicNode) -> PeerNet {
        PeerNet {
            target,
            client: self.client(&node.addr),
        }
    }
}

#[derive(Debug)]
struct Msg(String);
impl fmt::Display for Msg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Msg {}

impl PeerNet {
    async fn rpc<Req: Serialize, Resp: for<'de> Deserialize<'de>, E: std::error::Error + for<'de> Deserialize<'de>>(
        &mut self,
        kind: u32,
        req: &Req,
        ttl: Duration,
    ) -> Result<Resp, RPCError<u64, BasicNode, RaftError<u64, E>>> {
        let client = match &mut self.client {
            Ok(c) => c,
            Err(e) => return Err(RPCError::Unreachable(Unreachable::new(&Msg(e.clone())))),
        };
        let body = call(client, kind, enc(req), ttl)
            .await
            .map_err(|s| RPCError::Unreachable(Unreachable::new(&Msg(s.message().to_string()))))?;
        let r: Result<Resp, RaftError<u64, E>> = dec(&body).map_err(|e| RPCError::Network(NetworkError::new(&Msg(e))))?;
        r.map_err(|e| RPCError::RemoteError(RemoteError::new(self.target, e)))
    }
}

impl RaftNetwork<TypeConfig> for PeerNet {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        self.rpc(kind::APPEND, &rpc, option.hard_ttl()).await
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<TypeConfig>,
        option: RPCOption,
    ) -> Result<InstallSnapshotResponse<u64>, RPCError<u64, BasicNode, RaftError<u64, InstallSnapshotError>>> {
        self.rpc(kind::SNAPSHOT, &rpc, option.hard_ttl()).await
    }

    async fn vote(&mut self, rpc: VoteRequest<u64>, option: RPCOption) -> Result<VoteResponse<u64>, RPCError<u64, BasicNode, RaftError<u64>>> {
        self.rpc(kind::VOTE, &rpc, option.hard_ttl()).await
    }
}

/// Decode a PEM bundle's certificates into DER, for comparing a peer's
/// certificate byte for byte.
fn pem_certs(pem: &[u8]) -> Vec<Vec<u8>> {
    fn b64(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    }
    let text = String::from_utf8_lossy(pem);
    let mut out = Vec::new();
    let mut cur: Option<Vec<u8>> = None;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            cur = Some(Vec::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(b) = cur.take() {
                let mut der = Vec::with_capacity(b.len() * 3 / 4);
                for chunk in b.chunks(4) {
                    let v: Vec<u32> = chunk.iter().filter_map(|c| b64(*c)).collect();
                    let n = v.len();
                    let mut acc = 0u32;
                    for (i, x) in v.iter().enumerate() {
                        acc |= x << (18 - 6 * i);
                    }
                    let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
                    der.extend_from_slice(&bytes[..n.saturating_sub(1)]);
                }
                out.push(der);
            }
        } else if let Some(b) = cur.as_mut() {
            b.extend(line.bytes().filter(|c| *c != b'='));
        }
    }
    out
}

/// Who may speak on the peer link (the TLS handshake has already checked
/// the certificate against the CA).
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
enum PeerRule {
    /// These leaf certificates (DER), byte for byte.
    Certs(Vec<Vec<u8>>),
    /// Any certificate whose subject CN is this one.
    Cn(String),
}

/// A certificate's subject CN.
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
fn subject_cn(der: &[u8]) -> Option<String> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let cn = c.subject().iter_common_name().next()?.as_str().ok()?.to_string();
    Some(cn)
}

/// The peer link's server side.
struct PeerService {
    node: Arc<RaftNode>,
    /// Who may speak; `None`: no TLS.
    allowed: Option<PeerRule>,
}

impl PeerService {
    #[allow(unused_variables)]
    fn check_peer<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let Some(allowed) = &self.allowed else { return Ok(()) };
        #[cfg(feature = "tls")]
        {
            let ok = req
                .peer_certs()
                .and_then(|c| {
                    c.first().map(|leaf| match allowed {
                        PeerRule::Certs(v) => v.iter().any(|a| a.as_slice() == leaf.as_ref()),
                        PeerRule::Cn(cn) => subject_cn(leaf.as_ref()).as_deref() == Some(cn.as_str()),
                    })
                })
                .unwrap_or(false);
            if ok {
                return Ok(());
            }
        }
        Err(Status::permission_denied("tunnr-etcd: the raft peer link takes a replica's certificate only"))
    }
}

fn ok_frame(body: Vec<u8>) -> Result<Response<pb::Frame>, Status> {
    Ok(Response::new(pb::Frame { kind: 0, body: body.into() }))
}

fn bad(e: String) -> Status {
    Status::invalid_argument(format!("tunnr-etcd: raft peer message: {e}"))
}

#[tonic::async_trait]
impl pb::raft_server::Raft for PeerService {
    async fn call(&self, req: Request<pb::Frame>) -> Result<Response<pb::Frame>, Status> {
        self.check_peer(&req)?;
        let f = req.into_inner();
        let raft = &self.node.raft;
        match f.kind {
            kind::APPEND => {
                let r: AppendEntriesRequest<TypeConfig> = dec(&f.body).map_err(bad)?;
                ok_frame(enc(&raft.append_entries(r).await))
            }
            kind::VOTE => {
                let r: VoteRequest<u64> = dec(&f.body).map_err(bad)?;
                ok_frame(enc(&raft.vote(r).await))
            }
            kind::SNAPSHOT => {
                let r: InstallSnapshotRequest<TypeConfig> = dec(&f.body).map_err(bad)?;
                ok_frame(enc(&raft.install_snapshot(r).await))
            }
            kind::FORWARD => {
                let cmd: Cmd = dec(&f.body).map_err(bad)?;
                let out = match tokio::time::timeout(self.node.wait, raft.client_write(cmd)).await {
                    Ok(Ok(r)) => Fwd::Ok(r.data),
                    Ok(Err(RaftError::APIError(ClientWriteError::ForwardToLeader(l)))) => Fwd::NotLeader(l.leader_id),
                    Ok(Err(e)) => Fwd::Err(Code::Unavailable as i32, format!("tunnr-etcd: {e}")),
                    Err(_) => Fwd::Err(Code::Unavailable as i32, "tunnr-etcd: the write was not committed in time (no quorum?)".into()),
                };
                ok_frame(enc(&out))
            }
            kind::READ_INDEX => {
                let out = match tokio::time::timeout(self.node.wait, self.node.read_index()).await {
                    Ok(Ok(index)) => Fwd::Ok(index),
                    Ok(Err(RaftError::APIError(CheckIsLeaderError::ForwardToLeader(l)))) => Fwd::NotLeader(l.leader_id),
                    Ok(Err(e)) => Fwd::Err(Code::Unavailable as i32, format!("tunnr-etcd: {e}")),
                    Err(_) => Fwd::Err(Code::Unavailable as i32, "tunnr-etcd: no quorum for a read".into()),
                };
                ok_frame(enc(&out))
            }
            kind::KEEPALIVE => {
                let id: i64 = dec(&f.body).map_err(bad)?;
                let out = if self.node.is_leader() {
                    match self.node.store.lease_keepalive(id) {
                        Ok(ttl) => Fwd::Ok(ttl),
                        Err(Error::LeaseNotFound(_)) => Fwd::Ok(0),
                        Err(e) => {
                            let s = super::status(e);
                            Fwd::Err(s.code() as i32, s.message().to_string())
                        }
                    }
                } else {
                    Fwd::NotLeader(self.node.leader())
                };
                ok_frame(enc(&out))
            }
            k => Err(Status::invalid_argument(format!("tunnr-etcd: unknown raft message kind {k}"))),
        }
    }
}

// ── the replica ────────────────────────────────────────────────────────────

/// A running replica: the openraft node, its store and its peers. The etcd
/// service holds one in Raft mode.
pub struct RaftNode {
    pub id: u64,
    pub raft: Raft,
    pub store: Store,
    pub peers: BTreeMap<u64, Peer>,
    wait: Duration,
    tls: Option<ClientTls>,
    clients: Mutex<HashMap<u64, PeerClient>>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Tells the peer link to stop (it closes its connections too).
    stop: tokio::sync::watch::Sender<bool>,
}

impl fmt::Debug for RaftNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RaftNode").field("id", &self.id).finish_non_exhaustive()
    }
}

fn unavailable(m: impl fmt::Display) -> Status {
    Status::unavailable(format!("tunnr-etcd: {m}"))
}

impl RaftNode {
    /// The current leader, as this replica knows it.
    pub fn leader(&self) -> Option<u64> {
        self.raft.metrics().borrow().current_leader
    }

    pub fn is_leader(&self) -> bool {
        let m = self.raft.metrics();
        let m = m.borrow();
        m.current_leader == Some(self.id) && m.state == openraft::ServerState::Leader
    }

    pub fn term(&self) -> u64 {
        self.raft.metrics().borrow().current_term
    }

    pub fn last_log_index(&self) -> u64 {
        self.raft.metrics().borrow().last_log_index.unwrap_or(0)
    }

    pub fn applied_index(&self) -> u64 {
        self.raft.metrics().borrow().last_applied.map_or(0, |l| l.index)
    }

    fn peer_client(&self, id: u64) -> Result<PeerClient, Status> {
        let mut c = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cl) = c.get(&id) {
            return Ok(cl.clone());
        }
        let peer = self.peers.get(&id).ok_or_else(|| unavailable(format!("raft leader {id} is not a known peer")))?;
        let cl = connect(&peer.raft_addr, &self.tls).map_err(unavailable)?;
        c.insert(id, cl.clone());
        Ok(cl)
    }

    async fn forward<T: for<'de> Deserialize<'de>>(&self, leader: u64, kind: u32, body: Vec<u8>) -> Result<Fwd<T>, Status> {
        let mut cl = self.peer_client(leader)?;
        let b = call(&mut cl, kind, body, self.wait + Duration::from_secs(1)).await?;
        dec(&b).map_err(|e| Status::internal(format!("tunnr-etcd: raft forward answer: {e}")))
    }

    /// Commit `cmd` through the leader and return what applying it answered.
    /// A follower forwards it. Without a leader that has a quorum it answers
    /// `UNAVAILABLE` after [`RaftConfig::wait`]; a write that may have reached
    /// the leader is never sent twice.
    pub async fn write(&self, cmd: Cmd) -> Result<Reply, Status> {
        let deadline = tokio::time::Instant::now() + self.wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let leader = match tokio::time::timeout(left, self.raft.client_write(cmd.clone())).await {
                Err(_) => return Err(unavailable("the write was not committed in time (no quorum?)")),
                Ok(Ok(r)) => return Ok(r.data),
                Ok(Err(RaftError::APIError(ClientWriteError::ForwardToLeader(f)))) => f.leader_id,
                Ok(Err(e)) => return Err(unavailable(e)),
            };
            if let Some(l) = leader.filter(|l| *l != self.id) {
                match self.forward::<Reply>(l, kind::FORWARD, enc(&cmd)).await? {
                    Fwd::Ok(r) => return Ok(r),
                    Fwd::NotLeader(_) => {}
                    Fwd::Err(c, m) => return Err(Status::new(Code::from_i32(c), m)),
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(unavailable("no Raft leader with a quorum"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The leader's read index. openraft asks the peers once and waits one
    /// heartbeat; peers that were slow once are asked again, so the caller
    /// sets the time limit.
    async fn read_index(&self) -> Result<Option<u64>, RaftError<u64, CheckIsLeaderError<u64, BasicNode>>> {
        loop {
            match self.raft.get_read_log_id().await {
                Ok((read, _)) => return Ok(read.map(|l| l.index)),
                Err(RaftError::APIError(CheckIsLeaderError::QuorumNotEnough(_))) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Wait until `index` is applied on this replica.
    async fn applied(&self, index: Option<u64>, deadline: tokio::time::Instant) -> Result<(), Status> {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        let applied = self.raft.wait(Some(left)).applied_index_at_least(index, "read index").await;
        applied
            .map(|_| ())
            .map_err(|e| unavailable(format!("this replica did not catch up with the leader: {e}")))
    }

    /// Wait until a read on this replica is linearizable: the leader's read
    /// index, applied here.
    pub async fn read_barrier(&self) -> Result<(), Status> {
        let deadline = tokio::time::Instant::now() + self.wait;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let leader = match tokio::time::timeout(left, self.read_index()).await {
                Err(_) => return Err(unavailable("no quorum for a linearizable read")),
                Ok(Ok(index)) => return self.applied(index, deadline).await,
                Ok(Err(RaftError::APIError(CheckIsLeaderError::ForwardToLeader(f)))) => f.leader_id,
                Ok(Err(e)) => return Err(unavailable(e)),
            };
            if let Some(l) = leader.filter(|l| *l != self.id) {
                match self.forward::<Option<u64>>(l, kind::READ_INDEX, Vec::new()).await {
                    Ok(Fwd::Ok(index)) => return self.applied(index, deadline).await,
                    Ok(Fwd::NotLeader(_)) => {}
                    Ok(Fwd::Err(c, m)) => return Err(Status::new(Code::from_i32(c), m)),
                    Err(s) if tokio::time::Instant::now() >= deadline => return Err(s),
                    Err(_) => {}
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(unavailable("no Raft leader for a linearizable read"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// A lease keepalive, on the leader. Answers the granted TTL (0 for an
    /// unknown lease).
    pub async fn keepalive(&self, id: i64) -> Result<i64, Status> {
        let deadline = tokio::time::Instant::now() + self.wait;
        loop {
            if self.is_leader() {
                return match self.store.lease_keepalive(id) {
                    Ok(ttl) => Ok(ttl),
                    Err(Error::LeaseNotFound(_)) => Ok(0),
                    Err(e) => Err(super::status(e)),
                };
            }
            if let Some(l) = self.leader().filter(|l| *l != self.id) {
                match self.forward::<i64>(l, kind::KEEPALIVE, enc(&id)).await {
                    Ok(Fwd::Ok(ttl)) => return Ok(ttl),
                    Ok(Fwd::NotLeader(_)) => {}
                    Ok(Fwd::Err(c, m)) => return Err(Status::new(Code::from_i32(c), m)),
                    Err(s) if tokio::time::Instant::now() >= deadline => return Err(s),
                    Err(_) => {}
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(unavailable("no Raft leader for the keepalive"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Stop the replica: openraft, the peer link and the leader tasks.
    pub async fn shutdown(&self) {
        let _ = self.stop.send(true);
        let tasks: Vec<_> = self.tasks.lock().unwrap_or_else(|e| e.into_inner()).drain(..).collect();
        for mut t in tasks {
            if tokio::time::timeout(Duration::from_secs(2), &mut t).await.is_err() {
                t.abort();
            }
        }
        let _ = self.raft.shutdown().await;
    }
}

/// This replica's Raft state as `key=value` lines: `id`, `role`
/// (`leader`, `follower`, `candidate`, `learner`, `shutdown`), `confirmed`
/// (a leader whose quorum answered the last heartbeat round), `term`,
/// `leader` (its id, 0 when unknown), `last_log`, `applied`, `quorum_ack_ms`
/// (a leader: since the quorum last acknowledged it) and, on a leader,
/// `lag.<id>` per other replica (entries it has not matched yet).
pub fn status_text(m: &openraft::RaftMetrics<u64, BasicNode>, confirmed: bool) -> String {
    let role = match m.state {
        openraft::ServerState::Leader => "leader",
        openraft::ServerState::Follower => "follower",
        openraft::ServerState::Candidate => "candidate",
        openraft::ServerState::Learner => "learner",
        openraft::ServerState::Shutdown => "shutdown",
    };
    let last = m.last_log_index.unwrap_or(0);
    let mut out = format!(
        "id={}\nrole={role}\nconfirmed={confirmed}\nterm={}\nleader={}\nlast_log={last}\napplied={}\n",
        m.id,
        m.current_term,
        m.current_leader.unwrap_or(0),
        m.last_applied.map_or(0, |l| l.index)
    );
    if let Some(ms) = m.millis_since_quorum_ack {
        out.push_str(&format!("quorum_ack_ms={ms}\n"));
    }
    if let Some(r) = &m.replication {
        for (id, matched) in r {
            if *id != m.id {
                out.push_str(&format!("lag.{id}={}\n", last.saturating_sub(matched.map_or(0, |l| l.index))));
            }
        }
    }
    out
}

fn write_status_file(path: &Path, text: &str) {
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

fn write_leader_file(path: &Path, leader: bool) {
    let tmp = path.with_extension("tmp");
    let text = if leader { "leader\n" } else { "follower\n" };
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Form the cluster: one replica, the first of the list, asks for the first vote, once a majority can
/// hear it. Replicas that all ask at once take the lead from each other, and then nobody leads until
/// an election timeout is over. The leader brings in the others. Should the first one not be there,
/// the next one asks `step` later, and so on: with one and the same list, several may ask.
async fn form(raft: &openraft::Raft<TypeConfig>, id: u64, peers: &BTreeMap<u64, Peer>, step: Duration) {
    const AGAIN: Duration = Duration::from_millis(20);
    let fresh = || async { matches!(raft.is_initialized().await, Ok(false)) };
    while fresh().await && !a_majority_listens(id, peers).await {
        tokio::time::sleep(AGAIN).await;
    }
    let before = peers.keys().take_while(|p| **p != id).count();
    let turn = tokio::time::Instant::now() + step * before as u32;
    while fresh().await {
        if tokio::time::Instant::now() >= turn {
            let members: BTreeMap<u64, BasicNode> =
                peers.iter().map(|(id, p)| (*id, BasicNode::new(p.raft_addr.clone()))).collect();
            let _ = raft.initialize(members).await;
            return;
        }
        tokio::time::sleep(AGAIN).await;
    }
}

/// Whether the peer links of so many others are open that they are a majority with this replica.
async fn a_majority_listens(id: u64, peers: &BTreeMap<u64, Peer>) -> bool {
    let mut asked = tokio::task::JoinSet::new();
    for (_, peer) in peers.iter().filter(|(other, _)| **other != id) {
        let to = tokio::net::TcpStream::connect(peer.raft_addr.clone());
        asked.spawn(tokio::time::timeout(Duration::from_millis(500), to));
    }
    let mut missing = peers.len() / 2;
    while missing > 0 {
        match asked.join_next().await {
            Some(Ok(Ok(Ok(_)))) => missing -= 1,
            Some(_) => {}
            None => return false,
        }
    }
    true
}

/// Open the replica in `cfg.dir`, form the cluster on the first start, and
/// start the peer link on `cfg.listen`. The etcd client service is separate
/// ([`super::serve_raft`]).
pub async fn start(cfg: RaftConfig) -> Result<Arc<RaftNode>, Box<dyn std::error::Error + Send + Sync>> {
    if !cfg.peers.contains_key(&cfg.id) {
        return Err(format!("raft id {} is not in the peer list", cfg.id).into());
    }
    std::fs::create_dir_all(&cfg.dir)?;
    let log = LogStore::open(&cfg.dir.join("raft-log.redb"))?;
    let sm = StateMachine::open(&cfg.dir)?;
    let store = sm.store.clone();
    let tls = client_tls(&cfg.tls)?;
    let config = openraft::Config {
        cluster_name: "tunnr-etcd".into(),
        heartbeat_interval: cfg.heartbeat.as_millis() as u64,
        election_timeout_min: cfg.election_min.as_millis() as u64,
        election_timeout_max: cfg.election_max.as_millis() as u64,
        snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(cfg.snapshot_every),
        max_in_snapshot_log_to_keep: 1000,
        ..Default::default()
    }
    .validate()?;
    let raft = openraft::Raft::new(cfg.id, Arc::new(config), Network::new(tls.clone()), log, sm).await?;
    let node = Arc::new(RaftNode {
        id: cfg.id,
        raft: raft.clone(),
        store: store.clone(),
        peers: cfg.peers.clone(),
        wait: cfg.wait,
        tls,
        clients: Mutex::new(HashMap::new()),
        tasks: Mutex::new(Vec::new()),
        stop: tokio::sync::watch::channel(false).0,
    });

    // The peer link.
    let allowed = match cfg.tls.as_ref() {
        None => None,
        Some(t) => {
            let v = pem_certs(&t.peer_certs);
            if !v.is_empty() {
                Some(PeerRule::Certs(v))
            } else {
                let own = pem_certs(&t.cert_pem).into_iter().next().ok_or("raft tls: no certificate in cert_pem")?;
                let cn = subject_cn(&own).ok_or("raft tls: this replica's certificate has no subject CN")?;
                Some(PeerRule::Cn(cn))
            }
        }
    };
    let svc = PeerService {
        node: node.clone(),
        allowed,
    };
    let builder = super::server_builder(
        cfg.tls
            .as_ref()
            .map(|t| super::ServeTls {
                cert_pem: t.cert_pem.clone(),
                key_pem: t.key_pem.clone(),
                client_ca_pem: t.ca_pem.clone(),
            })
            .as_ref(),
    )?;
    let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
    let incoming = tonic::transport::server::TcpIncoming::from_listener(listener, true, None)?;
    let mut stopped = node.stop.subscribe();
    let peer_task = tokio::spawn(async move {
        let mut b = builder;
        let _ = b
            .add_service(pb::raft_server::RaftServer::new(svc).max_decoding_message_size(1 << 30))
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = stopped.wait_for(|s| *s).await;
            })
            .await;
    });

    // Form the cluster on the first start; a replica that already holds a log or a vote refuses,
    // which is fine.
    let form_task = tokio::spawn({
        let (raft, id, peers, step) = (raft.clone(), cfg.id, cfg.peers.clone(), cfg.election_max);
        let mut stopped = node.stop.subscribe();
        async move {
            tokio::select! {
                _ = form(&raft, id, &peers, step) => {}
                _ = stopped.wait_for(|s| *s) => {}
            }
        }
    });

    // Leadership: a new leader gives every lease its full TTL and expires
    // leases through the log. The leader file says `leader` only while this
    // replica is the leader AND a quorum confirms it (a heartbeat round), so
    // a node's virtual IP never stays on a leader cut off from the others.
    let leader_task = {
        let node = node.clone();
        let file = cfg.leader_file.clone();
        let status_file = cfg.status_file.clone();
        let confirm = cfg.election_min;
        tokio::spawn(async move {
            let (mut was_leader, mut was_confirmed) = (false, None);
            let mut tick = tokio::time::interval(Duration::from_millis(500));
            let mut stopped = node.stop.subscribe();
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = stopped.wait_for(|s| *s) => return,
                }
                let leader = node.is_leader();
                if leader && !was_leader {
                    node.store.refresh_lease_deadlines();
                }
                was_leader = leader;
                let confirmed = leader
                    && matches!(tokio::time::timeout(confirm, node.raft.get_read_log_id()).await, Ok(Ok(_)));
                if was_confirmed != Some(confirmed) {
                    if let Some(f) = &file {
                        write_leader_file(f, confirmed);
                    }
                    was_confirmed = Some(confirmed);
                }
                if let Some(f) = &status_file {
                    let m = node.raft.metrics().borrow().clone();
                    write_status_file(f, &status_text(&m, confirmed));
                }
                if confirmed {
                    for id in node.store.expired_leases() {
                        let _ = node.write(Cmd::LeaseRevoke(id)).await;
                    }
                }
            }
        })
    };
    node.tasks.lock().unwrap_or_else(|e| e.into_inner()).extend([peer_task, form_task, leader_task]);
    Ok(node)
}
