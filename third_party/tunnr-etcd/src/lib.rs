//! # tunnr-etcd
//!
//! An **etcd-shaped key-value store on redb**. Keys are strings, values are
//! bytes, and every write gets the next **revision**, exactly like etcd's
//! `mod_revision`. It runs two ways:
//!
//! * **Built in**: a library inside the API server ([`Store`]). Reads come
//!   from RAM, and concurrent writes are **group-committed**: whatever is
//!   queued becomes one record in the write-ahead log with one `fdatasync`
//!   (see the `wal` module), and redb is brought up to date in the
//!   background. Its only dependency is redb.
//! * **Own host**: with the `server` feature, the `tunnr-etcd` binary serves
//!   the etcd v3 gRPC API ([`server`]), so any etcd client, including
//!   kube-apiserver, can use it.
//!
//! What the store does:
//!
//! * `create` / `put` / `update` (compare-and-swap on `mod_rev`) / `delete`,
//!   and [`Store::txn`] for etcd-style transactions: compares and several
//!   writes, persisted together.
//! * `get`, `list(prefix)` and [`Store::range`] from RAM: a `BTreeMap` mirror
//!   of the current state, loaded when the store is opened. A range at an
//!   older revision is rebuilt from the log.
//! * **Zero-copy reads**: keys and values are shared `Arc<[u8]>` from the
//!   moment a write is built, so a read, a range at an older revision and a
//!   watch event hand out reference-counted handles, never copies. Each
//!   event is built once and shared by every watcher ([`Watcher`] yields
//!   `Arc<Event>`).
//! * `watch(prefix, from_rev)`: replays the log from a revision, then streams
//!   live events, with no gap and no duplicate between the two.
//! * `compact(rev)`: drops log entries below `rev`. Reads and watches from
//!   below the compacted revision are refused with [`Error::Compacted`].
//! * **Leases**: a key can be attached to a lease; when the lease expires or
//!   is revoked, its keys are deleted through the normal write path, so
//!   watches and the twin see the deletes.
//! * **Twin replication** (see [`twin`]): the main ships every event to a twin
//!   over TCP (WireGuard in production) and waits for its ack **before the
//!   write returns and before watchers see it**. A twin that was away catches
//!   up from the log, or from a snapshot when the log was compacted past it.
//!   A twin is never promoted automatically: [`Store::promote_to_main`] is an
//!   explicit operator step.
//!
//! On disk: the redb file, with `kv` (key → entry), `log` (revision →
//! event), `leases` (lease → TTL) and `meta` (checkpointed and compacted
//! revision), and next to it the write-ahead log, `<file>.wal/`. A write is
//! durable once its WAL record is synced; the checkpoint writes batches
//! into redb every [`Options::checkpoint_every`] (one durable commit for
//! all of them) and then drops the WAL segments it covered. Opening the
//! store replays every WAL record above the checkpointed revision.
//!
//! Where it differs from etcd: every change takes its own revision, so a
//! transaction or a range delete that changes `n` keys advances the revision
//! by `n` (etcd advances it by one), and granting or revoking a lease takes a
//! revision too. Revisions stay strictly increasing, which is all Kubernetes
//! relies on.

mod codec;
mod history;
mod key;
mod span;
mod stree;
pub mod twin;
mod wal;

#[cfg(feature = "nvme")]
pub mod nvme;
// gRPC handlers return tonic::Status, a large error by clippy's measure.
#[cfg(feature = "server")]
#[allow(clippy::result_large_err)]
pub mod server;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use history::History;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

pub use span::KeySpan;
pub use twin::{
    serve_twin, serve_twin_connection, spawn_twin_link, spawn_twin_server, TwinLink, TwinServer,
};

const KV: TableDefinition<&[u8], &[u8]> = TableDefinition::new("kv");
const LOG: TableDefinition<i64, &[u8]> = TableDefinition::new("log");
const LEASES: TableDefinition<i64, i64> = TableDefinition::new("leases");
const META: TableDefinition<&str, i64> = TableDefinition::new("meta");
/// The last revision redb holds (the checkpointed one; the WAL holds the rest).
const META_REV: &str = "rev";
const META_COMPACTED: &str = "compacted";
/// A random id for this database; its WAL segments carry it.
const META_WAL_ID: &str = "wal_id";

/// One stored value with etcd's `create_revision`, `mod_revision`, `version`
/// (writes since the key was created, 1 on create) and `lease` (0 for none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kv {
    pub value: Arc<[u8]>,
    pub create_rev: i64,
    pub mod_rev: i64,
    pub version: i64,
    pub lease: i64,
}

/// One change. Every change produces exactly one event, and its `rev` is the
/// store's revision after the change. Watches only see key events
/// (`Put`, `Delete`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    Put {
        rev: i64,
        key: Arc<[u8]>,
        kv: Kv,
        prev: Option<Kv>,
    },
    Delete {
        rev: i64,
        key: Arc<[u8]>,
        prev: Kv,
    },
    LeaseGrant {
        rev: i64,
        id: i64,
        ttl: i64,
    },
    LeaseRevoke {
        rev: i64,
        id: i64,
    },
}

impl Event {
    pub fn rev(&self) -> i64 {
        match self {
            Event::Put { rev, .. }
            | Event::Delete { rev, .. }
            | Event::LeaseGrant { rev, .. }
            | Event::LeaseRevoke { rev, .. } => *rev,
        }
    }

    /// The key a key event changes; `None` for lease events.
    pub fn key(&self) -> Option<&[u8]> {
        match self {
            Event::Put { key, .. } | Event::Delete { key, .. } => Some(key),
            Event::LeaseGrant { .. } | Event::LeaseRevoke { .. } => None,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    NotFound(String),
    AlreadyExists(String),
    /// Compare-and-swap failed: the key's `mod_rev` was not the expected one.
    Conflict {
        key: String,
        expected: i64,
        current: i64,
    },
    /// The requested revision is below the compacted revision.
    Compacted {
        requested: i64,
        compacted: i64,
    },
    /// The revision asked for is past the current revision.
    FutureRevision {
        requested: i64,
        current: i64,
    },
    LeaseNotFound(i64),
    LeaseExists(i64),
    /// A request the store cannot take as given (for example an empty key
    /// over gRPC).
    Invalid(String),
    /// A client write reached a twin. Twins only take replicated events.
    ReadOnlyTwin,
    /// The policy is [`TwinPolicy::Required`] and no twin is attached.
    TwinRequired,
    /// A replication failure. From a write under [`TwinPolicy::Required`]: the
    /// write is durable on the main but the twin did not ack it; the twin was
    /// detached and catches up when it is attached again.
    Replication(String),
    Corrupt(String),
    Db(String),
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotFound(k) => write!(f, "key not found: {k}"),
            Error::AlreadyExists(k) => write!(f, "key already exists: {k}"),
            Error::Conflict {
                key,
                expected,
                current,
            } => write!(
                f,
                "conflict on {key}: expected mod_rev {expected}, current {current}"
            ),
            Error::Compacted {
                requested,
                compacted,
            } => write!(
                f,
                "revision {requested} is compacted (oldest kept is {compacted})"
            ),
            Error::FutureRevision { requested, current } => {
                write!(
                    f,
                    "revision {requested} is past the current revision {current}"
                )
            }
            Error::LeaseNotFound(id) => write!(f, "lease {id} not found"),
            Error::LeaseExists(id) => write!(f, "lease {id} already exists"),
            Error::Invalid(m) => write!(f, "invalid request: {m}"),
            Error::ReadOnlyTwin => write!(f, "this store is a twin: client writes go to the main"),
            Error::TwinRequired => write!(f, "no twin attached and the policy requires one"),
            Error::Replication(m) => write!(f, "replication: {m}"),
            Error::Corrupt(m) => write!(f, "corrupt record: {m}"),
            Error::Db(m) => write!(f, "redb: {m}"),
            Error::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for Error {
            fn from(e: $t) -> Self { Error::Db(e.to_string()) }
        }
    )*};
}
from_redb!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    redb::SetDurabilityError
);

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Which side of a main/twin pair a store is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Main,
    Twin,
}

/// What a main does when no twin is attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwinPolicy {
    /// Wait for the twin's ack when one is attached; keep serving without one.
    /// The twin catches up from the log when it comes back.
    AckWhenAttached,
    /// Refuse writes while no twin is attached, so no acked write exists on
    /// only one box.
    Required,
}

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub role: Role,
    pub policy: TwinPolicy,
    /// `true` (the default): every commit is synced to the WAL before it
    /// returns. `false` is for tests: nothing is synced until the store is
    /// closed, and a crash may lose acknowledged writes.
    pub fsync: bool,
    /// How long the main waits for a twin's ack before detaching it.
    pub ack_timeout: Duration,
    /// How often the checkpoint writes the WAL's batches into redb (one
    /// durable redb commit for all of them). Longer means fewer redb commits
    /// and more WAL to replay after a crash.
    pub checkpoint_every: Duration,
    /// Preallocate WAL segments (zeroed ahead of time, so a sync never
    /// touches file metadata). Off grows plain files; only for measuring.
    #[doc(hidden)]
    pub wal_prealloc: bool,
    /// Pipeline the group commit: the next batch syncs while the one before
    /// it is applied and acknowledged. Off by default: on loki it measured
    /// within noise of the plain group commit (the sync dominates, and
    /// pipelining splits the writers into two smaller alternating batches).
    #[doc(hidden)]
    pub pipeline: bool,
}

impl Options {
    pub fn main() -> Self {
        Options {
            role: Role::Main,
            policy: TwinPolicy::AckWhenAttached,
            fsync: true,
            ack_timeout: Duration::from_secs(5),
            checkpoint_every: Duration::from_millis(100),
            wal_prealloc: true,
            pipeline: false,
        }
    }
    pub fn twin() -> Self {
        Options {
            role: Role::Twin,
            ..Options::main()
        }
    }
}

struct State {
    map: BTreeMap<key::Key, Kv>,
    rev: i64,
    compacted: i64,
    /// Lease → granted TTL in seconds.
    leases: BTreeMap<i64, i64>,
    /// Lease → the keys attached to it.
    lease_keys: HashMap<i64, BTreeSet<Arc<[u8]>>>,
}

/// Held while a write is built. Writes that are built but not yet durable
/// are *staged* here, so the next write is checked against them (a
/// compare-and-swap sees the write queued just before it), and wait in
/// `queue` for the next group commit.
pub(crate) struct Writer {
    staged: Staged,
    queue: Vec<Queued>,
}

/// The changes of the queued writes, keyed by what they touch. Each entry
/// carries the revision that wrote it, so a commit can drop exactly what it
/// made durable.
#[derive(Default)]
struct Staged {
    /// The revision after the last queued write. Below `State::rev` when
    /// nothing is queued (a twin applies without staging).
    rev: i64,
    keys: HashMap<Arc<[u8]>, (i64, Option<Kv>)>,
    leases: HashMap<i64, (i64, Option<i64>)>,
}

/// One write's events waiting for the group commit, and where its outcome goes.
struct Queued {
    events: Vec<Event>,
    done: Arc<Done>,
}

/// A write's outcome, filled in by whichever thread committed its batch.
#[derive(Default)]
struct Done(Mutex<Option<Result<()>>>);

impl Done {
    fn set(&self, r: Result<()>) {
        *lock(&self.0) = Some(r);
    }
    fn take(&self) -> Option<Result<()>> {
        lock(&self.0).take()
    }
    fn is_set(&self) -> bool {
        lock(&self.0).is_some()
    }
}

/// The queued writes taken as one batch: their outcomes, the events, the
/// batch encoded once, and its last revision.
type Taken = (Vec<Queued>, Vec<Arc<Event>>, codec::Batch, i64);

/// A batch that stage one has synced (or failed to), on its way to stage
/// two, which lands batches in the order stage one finished them.
struct InFlight {
    seq: u64,
    batch: Vec<Queued>,
    events: Vec<Arc<Event>>,
    encoded: codec::Batch,
    last_rev: i64,
    persisted: Result<()>,
    shipped: Result<()>,
}

/// Held while a batch is committed, and by everything that must not
/// interleave with a commit: watch setup, twin attach, compaction, the twin
/// applying the main's batches.
pub(crate) struct Flusher {
    /// The last batch stage two landed.
    turn: u64,
}

type Sink = Box<dyn FnMut(&Arc<Event>) -> bool + Send>;

struct Sub {
    span: KeySpan,
    min_rev: i64,
    sink: Sink,
}

struct Inner {
    db: Arc<Database>,
    opts: Options,
    role: AtomicU8,
    state: RwLock<State>,
    writer: Mutex<Writer>,
    flusher: Mutex<Flusher>,
    /// Wakes batches waiting for their turn under the flusher.
    turn: Condvar,
    /// Batches stage one has finished so far (their sequence).
    appended: AtomicU64,
    /// The attached twin, used by stage one (under the WAL lock).
    pub(crate) twin: Mutex<Option<twin::TwinConn>>,
    /// Whether a twin is attached, readable without the flusher.
    twin_present: AtomicBool,
    /// Batches made durable (one WAL record and one sync each).
    commits: AtomicU64,
    subs: Mutex<Vec<Sub>>,
    /// When each lease expires. Kept in RAM only: after a restart or a
    /// promotion every lease gets its full TTL again, as in etcd.
    deadlines: Mutex<HashMap<i64, Instant>>,
    hist: Arc<history::Hist>,
    ckpt: Arc<Ckpt>,
    ckpt_thread: Mutex<Option<JoinHandle<()>>>,
    /// A WAL write or sync failed. What reached the file is unknown, so no
    /// later write is taken until the store is reopened (and replays it).
    broken: AtomicBool,
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.ckpt.stop.store(true, Ordering::SeqCst);
        self.ckpt.wake.notify_all();
        if let Some(h) = lock(&self.ckpt_thread).take() {
            let _ = h.join();
        }
        // Whatever is left goes into redb durably, so a clean close leaves
        // nothing to replay.
        if !self.ckpt.abandon.load(Ordering::SeqCst) {
            let _ = self.ckpt.checkpoint(true);
        }
    }
}

/// A batch the WAL holds durably that redb may not hold yet.
struct Pending {
    first: i64,
    last: i64,
    events: Vec<Arc<Event>>,
    batch: codec::Batch,
}

/// The checkpoint: writes the WAL's batches into redb in the background,
/// then drops the WAL segments they filled.
struct Ckpt {
    /// Pending WAL bytes past which the checkpoint runs early.
    early_bytes: u64,
    /// The revision redb holds durably, for a log that can wait for room.
    durable_hint: Option<Arc<AtomicI64>>,
    db: Arc<Database>,
    /// Lock it with [`Ckpt::lock_wal`], so that letting go wakes the
    /// writers waiting to lead the next commit.
    wal: Mutex<wal::Wal>,
    /// Bumped whenever someone lets go of the WAL or a batch lands; writers
    /// waiting on someone else's commit sleep on `woken`.
    led: Mutex<u64>,
    woken: Condvar,
    /// Durable in the WAL, not yet in redb; oldest first.
    pending: Mutex<VecDeque<Arc<Pending>>>,
    pending_bytes: AtomicU64,
    wake: Condvar,
    stop: AtomicBool,
    /// Close as if the process died: no more checkpoints (tests).
    abandon: AtomicBool,
    /// One redb writer at a time among the checkpoint, compaction and a
    /// twin's snapshot load.
    writing: Mutex<()>,
    /// The compaction floor: log rows below it are not written.
    compacted: AtomicI64,
    every: Duration,
    sync: bool,
    /// A checkpoint ran with fsync off, so redb has commits that are not
    /// durable yet; closing makes them durable.
    lazy: AtomicBool,
    /// The last error a background checkpoint hit (it retries next time).
    failed: Mutex<Option<String>>,
}

/// Pending WAL bytes past which the checkpoint runs early.
const CHECKPOINT_BYTES: u64 = 64 << 20;

/// The WAL, locked; letting go of it wakes the waiting writers.
pub(crate) struct WalGuard<'a> {
    g: Option<MutexGuard<'a, wal::Wal>>,
    ck: &'a Ckpt,
}

impl std::ops::Deref for WalGuard<'_> {
    type Target = wal::Wal;
    fn deref(&self) -> &wal::Wal {
        self.g.as_ref().expect("held")
    }
}

impl std::ops::DerefMut for WalGuard<'_> {
    fn deref_mut(&mut self) -> &mut wal::Wal {
        self.g.as_mut().expect("held")
    }
}

impl Drop for WalGuard<'_> {
    fn drop(&mut self) {
        drop(self.g.take());
        self.ck.wake_all();
    }
}

impl Ckpt {
    pub(crate) fn lock_wal(&self) -> WalGuard<'_> {
        WalGuard {
            g: Some(lock(&self.wal)),
            ck: self,
        }
    }

    fn try_lock_wal(&self) -> Option<WalGuard<'_>> {
        let g = match self.wal.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        Some(WalGuard {
            g: Some(g),
            ck: self,
        })
    }

    fn wake_all(&self) {
        *lock(&self.led) += 1;
        self.woken.notify_all();
    }

    fn run(self: Arc<Self>) {
        loop {
            {
                let q = lock(&self.pending);
                if !self.stop.load(Ordering::SeqCst) {
                    let _ = self.wake.wait_timeout(q, self.every);
                }
            }
            let stop = self.stop.load(Ordering::SeqCst);
            if self.abandon.load(Ordering::SeqCst) {
                return;
            }
            match self.checkpoint(false) {
                Ok(()) => *lock(&self.failed) = None,
                Err(e) => *lock(&self.failed) = Some(e.to_string()),
            }
            if stop {
                return;
            }
        }
    }

    fn push(&self, p: Pending) {
        let n = p.batch.payload.len() as u64;
        // Counted under the queue's lock: a checkpoint pops and subtracts
        // under it too, so the count never runs below zero.
        let total = {
            let mut q = lock(&self.pending);
            q.push_back(Arc::new(p));
            self.pending_bytes.fetch_add(n, Ordering::Relaxed) + n
        };
        if total > self.early_bytes {
            self.wake.notify_all();
        }
    }

    /// The pending batches that hold revisions in `from..=to`.
    fn pending_between(&self, from: i64, to: i64) -> Vec<Arc<Pending>> {
        lock(&self.pending)
            .iter()
            .filter(|p| p.last >= from && p.first <= to)
            .cloned()
            .collect()
    }

    fn clear(&self) {
        lock(&self.pending).clear();
        self.pending_bytes.store(0, Ordering::Relaxed);
    }

    /// Write every pending batch into redb in one commit (durable when
    /// `durable` or fsync is on), then let the WAL drop what it covered.
    fn checkpoint(&self, durable: bool) -> Result<()> {
        // The WAL lock is taken only after the writing lock is released:
        // stage one holds the WAL lock, and nothing may wait on the WAL
        // while holding what a commit needs.
        let release = self.write_pending(durable)?;
        if let Some(rev) = release {
            if let Some(h) = &self.durable_hint {
                // A bounded log waiting for room sees this without the lock.
                h.fetch_max(rev, Ordering::SeqCst);
            }
            self.lock_wal().release(rev)?;
        }
        Ok(())
    }

    /// The checkpoint's redb part; the revision the WAL may drop up to.
    fn write_pending(&self, durable: bool) -> Result<Option<i64>> {
        let _w = lock(&self.writing);
        let batches: Vec<Arc<Pending>> = lock(&self.pending).iter().cloned().collect();
        let durable = durable || self.sync;
        let Some(last) = batches.last().map(|p| p.last) else {
            if durable && self.lazy.swap(false, Ordering::SeqCst) {
                // Make the earlier lazy commits durable.
                self.db.begin_write()?.commit()?;
            }
            return Ok(None);
        };
        crash_point("checkpoint_before_commit");
        let mut tx = self.db.begin_write()?;
        if !durable {
            tx.set_durability(Durability::None)?;
            self.lazy.store(true, Ordering::SeqCst);
        }
        let floor = self.compacted.load(Ordering::SeqCst);
        write_batches(
            &tx,
            batches
                .iter()
                .flat_map(|p| p.events.iter().map(|e| &**e).zip(p.batch.rows())),
            floor,
        )?;
        tx.commit()?;
        if durable {
            self.lazy.store(false, Ordering::SeqCst);
        }
        crash_point("checkpoint_after_commit");
        {
            let mut q = lock(&self.pending);
            for _ in 0..batches.len() {
                if let Some(p) = q.pop_front() {
                    self.pending_bytes
                        .fetch_sub(p.batch.payload.len() as u64, Ordering::Relaxed);
                }
            }
        }
        Ok(durable.then_some(last))
    }
}

/// Apply events (each with its encoded row) to redb's tables in `tx`: the
/// entries, the leases, the log rows at or above `floor`, and the revision.
fn write_batches<'a>(
    tx: &redb::WriteTransaction,
    items: impl Iterator<Item = (&'a Event, codec::Row<'a>)>,
    floor: i64,
) -> Result<()> {
    let mut kv = tx.open_table(KV)?;
    let mut leases = tx.open_table(LEASES)?;
    let mut log = tx.open_table(LOG)?;
    let mut last = None;
    for (ev, row) in items {
        match ev {
            Event::Put { key, .. } => {
                kv.insert(&**key, row.entry()?)?;
            }
            Event::Delete { key, .. } => {
                kv.remove(&**key)?;
            }
            Event::LeaseGrant { id, ttl, .. } => {
                leases.insert(*id, *ttl)?;
            }
            Event::LeaseRevoke { id, .. } => {
                leases.remove(*id)?;
            }
        }
        if ev.rev() >= floor {
            log.insert(ev.rev(), row.bytes)?;
        }
        last = Some(ev.rev());
    }
    if let Some(last) = last {
        let mut meta = tx.open_table(META)?;
        meta.insert(META_REV, last)?;
    }
    Ok(())
}

/// An id no other database is likely to have: the clock, the process and a
/// stack address, mixed.
fn fresh_id() -> i64 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let here = &t as *const u64 as u64;
    let mut x = t ^ (u64::from(std::process::id()) << 32) ^ here.rotate_left(17);
    // splitmix64
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    (x ^ (x >> 31)) as i64
}

/// Where a store's WAL lives: next to the redb file.
fn wal_dir(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".wal");
    PathBuf::from(p)
}

/// Put every WAL record above redb's revision into redb, durably.
fn replay(db: &Database, records: Vec<Vec<u8>>) -> Result<()> {
    let (rev, compacted) = {
        let r = db.begin_read()?;
        let meta = r.open_table(META)?;
        let rev = meta.get(META_REV)?.map(|g| g.value()).unwrap_or(0);
        let compacted = meta.get(META_COMPACTED)?.map(|g| g.value()).unwrap_or(0);
        (rev, compacted)
    };
    let mut batches = Vec::with_capacity(records.len());
    for rec in records {
        batches.push(codec::Batch::decode(rec)?);
    }
    let mut next = rev + 1;
    for (evs, _) in &batches {
        for ev in evs.iter().filter(|e| e.rev() > rev) {
            if ev.rev() != next {
                return Err(Error::Corrupt(format!(
                    "WAL gap: expected revision {next}, found {}",
                    ev.rev()
                )));
            }
            next += 1;
        }
    }
    if next == rev + 1 {
        return Ok(());
    }
    let tx = db.begin_write()?;
    write_batches(
        &tx,
        batches
            .iter()
            .flat_map(|(evs, b)| evs.iter().zip(b.rows()))
            .filter(|(e, _)| e.rev() > rev),
        compacted,
    )?;
    tx.commit()?;
    Ok(())
}

fn broken_error() -> Error {
    Error::Io(std::io::Error::other(
        "an earlier WAL write failed; reopen the store",
    ))
}

static CRASH_ARMED: AtomicBool = AtomicBool::new(false);
static CRASH_AT: Mutex<Option<&'static str>> = Mutex::new(None);

/// Abort the process when it reaches the named point (crash tests run the
/// store in a child process). `None` disarms it.
#[doc(hidden)]
pub fn set_crash_point(point: Option<&'static str>) {
    *lock(&CRASH_AT) = point;
    CRASH_ARMED.store(point.is_some(), Ordering::SeqCst);
}

fn crash_point(name: &str) {
    if CRASH_ARMED.load(Ordering::Relaxed) && *lock(&CRASH_AT) == Some(name) {
        std::process::abort();
    }
}

/// The store. Cheap to clone; all clones share one database.
#[derive(Clone)]
pub struct Store {
    inner: Arc<Inner>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The result of [`Store::range`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    /// The store's current revision (etcd's response header revision).
    pub rev: i64,
    /// How many keys the span holds at the requested revision.
    pub count: usize,
    /// Whether `limit` cut the result short.
    pub more: bool,
    pub kvs: Vec<(Arc<[u8]>, Kv)>,
}

/// What [`Store::lease_time_to_live`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseInfo {
    pub id: i64,
    pub granted_ttl: i64,
    /// Seconds left before it expires.
    pub remaining: i64,
    pub keys: Vec<Arc<[u8]>>,
}

impl Store {
    /// Open (or create) the store at `path` and load the current state into RAM.
    pub fn open(path: impl AsRef<Path>, opts: Options) -> Result<Store> {
        let path = path.as_ref();
        let db = Arc::new(Database::create(path)?);
        let at = wal::WalAt::Dir(wal_dir(path));
        Store::open_on(db, at, opts)
    }

    /// The part of opening that does not care where the database and the
    /// log live.
    pub(crate) fn open_on(db: Arc<Database>, at: wal::WalAt, opts: Options) -> Result<Store> {
        {
            let w = db.begin_write()?;
            w.open_table(KV)?;
            w.open_table(LOG)?;
            w.open_table(LEASES)?;
            let mut meta = w.open_table(META)?;
            if meta.get(META_WAL_ID)?.is_none() {
                meta.insert(META_WAL_ID, fresh_id())?;
            }
            drop(meta);
            w.commit()?;
        }
        let id = {
            let r = db.begin_read()?;
            let meta = r.open_table(META)?;
            let id = meta.get(META_WAL_ID)?.map_or(0, |g| g.value());
            id as u64
        };
        replay(&db, wal::Wal::recover(&at, id)?.records)?;
        let wal = wal::Wal::start(&at, id, opts.fsync, opts.fsync && opts.wal_prealloc)?;
        let mut state = State {
            map: BTreeMap::new(),
            rev: 0,
            compacted: 0,
            leases: BTreeMap::new(),
            lease_keys: HashMap::new(),
        };
        {
            let r = db.begin_read()?;
            let kv = r.open_table(KV)?;
            for row in kv.iter()? {
                let (k, v) = row?;
                let kv = codec::decode_kv(v.value())?;
                let key: Arc<[u8]> = k.value().into();
                if kv.lease != 0 {
                    state
                        .lease_keys
                        .entry(kv.lease)
                        .or_default()
                        .insert(key.clone());
                }
                state.map.insert(key::Key(key), kv);
            }
            let leases = r.open_table(LEASES)?;
            for row in leases.iter()? {
                let (id, ttl) = row?;
                state.leases.insert(id.value(), ttl.value());
            }
            let meta = r.open_table(META)?;
            state.rev = meta.get(META_REV)?.map(|g| g.value()).unwrap_or(0);
            state.compacted = meta.get(META_COMPACTED)?.map(|g| g.value()).unwrap_or(0);
        }
        let deadlines = full_ttl_deadlines(&state.leases);
        // A bounded log (a raw region) must be checkpointed before it fills.
        let early_bytes = wal
            .capacity()
            .map_or(CHECKPOINT_BYTES, |c| (c / 4).min(CHECKPOINT_BYTES));
        let durable_hint = wal.durable_hint();
        let ckpt = Arc::new(Ckpt {
            db: db.clone(),
            wal: Mutex::new(wal),
            led: Mutex::new(0),
            woken: Condvar::new(),
            pending: Mutex::new(VecDeque::new()),
            pending_bytes: AtomicU64::new(0),
            early_bytes,
            durable_hint,
            wake: Condvar::new(),
            stop: AtomicBool::new(false),
            abandon: AtomicBool::new(false),
            writing: Mutex::new(()),
            compacted: AtomicI64::new(state.compacted),
            every: opts.checkpoint_every,
            sync: opts.fsync,
            lazy: AtomicBool::new(false),
            failed: Mutex::new(None),
        });
        let ckpt_thread = {
            let c = ckpt.clone();
            std::thread::Builder::new()
                .name("tunnr-etcd-checkpoint".into())
                .spawn(move || c.run())?
        };
        let store = Store {
            inner: Arc::new(Inner {
                db,
                opts,
                role: AtomicU8::new(role_to_u8(opts.role)),
                state: RwLock::new(state),
                writer: Mutex::new(Writer {
                    staged: Staged::default(),
                    queue: Vec::new(),
                }),
                flusher: Mutex::new(Flusher { turn: 0 }),
                twin: Mutex::new(None),
                turn: Condvar::new(),
                appended: AtomicU64::new(0),
                twin_present: AtomicBool::new(false),
                commits: AtomicU64::new(0),
                subs: Mutex::new(Vec::new()),
                deadlines: Mutex::new(deadlines),
                hist: Arc::new(history::Hist::default()),
                ckpt,
                ckpt_thread: Mutex::new(Some(ckpt_thread)),
                broken: AtomicBool::new(false),
            }),
        };
        // Warm the index from the log that is already on disk.
        store.inner.hist.set_floor(store.read().compacted);
        let log = store.log_range(i64::MIN, i64::MAX)?;
        store.inner.hist.install(History::build(log));
        Ok(store)
    }

    pub fn role(&self) -> Role {
        if self.inner.role.load(Ordering::SeqCst) == 0 {
            Role::Main
        } else {
            Role::Twin
        }
    }

    /// Turn a twin into a main. This crate never calls it by itself: it is the
    /// operator's step when the old main is gone and is being rebuilt. Every
    /// lease gets its full TTL again, since the twin never saw keepalives.
    pub fn promote_to_main(&self) {
        let _f = self.flusher();
        *lock(&self.inner.deadlines) = full_ttl_deadlines(&self.read().leases);
        self.inner
            .role
            .store(role_to_u8(Role::Main), Ordering::SeqCst);
    }

    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.inner.state.read().unwrap_or_else(|e| e.into_inner())
    }
    fn write_state(&self) -> RwLockWriteGuard<'_, State> {
        self.inner.state.write().unwrap_or_else(|e| e.into_inner())
    }
    fn writer(&self) -> MutexGuard<'_, Writer> {
        lock(&self.inner.writer)
    }
    pub(crate) fn flusher(&self) -> MutexGuard<'_, Flusher> {
        lock(&self.inner.flusher)
    }

    /// How many batches have been committed to redb since the store was
    /// opened. With concurrent writers it is below the number of writes:
    /// that is the group commit.
    pub fn commits(&self) -> u64 {
        self.inner.commits.load(Ordering::Relaxed)
    }
    pub(crate) fn ack_timeout(&self) -> Duration {
        self.inner.opts.ack_timeout
    }

    // ── reads: RAM only ────────────────────────────────────────────────────

    pub fn get(&self, key: impl AsRef<[u8]>) -> Option<Kv> {
        self.read().map.get(key::K::new(key.as_ref())).cloned()
    }

    /// Every key starting with `prefix`, in key order.
    pub fn list(&self, prefix: impl AsRef<[u8]>) -> Vec<(Arc<[u8]>, Kv)> {
        let s = self.read();
        KeySpan::prefix(prefix)
            .iter(&s.map)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    pub fn count(&self, prefix: impl AsRef<[u8]>) -> usize {
        let s = self.read();
        KeySpan::prefix(prefix).iter(&s.map).count()
    }

    pub fn revision(&self) -> i64 {
        self.read().rev
    }

    /// The oldest revision a watch may start from. 0 means nothing was compacted.
    pub fn compacted_revision(&self) -> i64 {
        self.read().compacted
    }

    /// The keys in `span` as they were at revision `at_rev` (0 = now), at most
    /// `limit` of them (0 = no limit). An older revision is rebuilt by undoing
    /// what changed after it: through the static revision index, only the
    /// span's keys that changed are undone; the live tail above the index
    /// comes from the log.
    pub fn range(&self, span: &KeySpan, at_rev: i64, limit: usize) -> Result<Range> {
        let s = self.read();
        let take = |count: &mut usize, kvs: &mut Vec<(Arc<[u8]>, Kv)>, k: &Arc<[u8]>, v: &Kv| {
            *count += 1;
            if limit == 0 || kvs.len() < limit {
                kvs.push((k.clone(), v.clone()));
            }
        };
        let (mut count, mut kvs) = (0, Vec::new());
        if at_rev <= 0 || at_rev == s.rev {
            // One allocation for the answer: size it first.
            let n = span.iter(&s.map).count();
            kvs.reserve(if limit == 0 { n } else { n.min(limit) });
            for (k, v) in span.iter(&s.map) {
                take(&mut count, &mut kvs, k, v);
            }
        } else if at_rev > s.rev {
            return Err(Error::FutureRevision {
                requested: at_rev,
                current: s.rev,
            });
        } else if at_rev < s.compacted {
            return Err(Error::Compacted {
                requested: at_rev,
                compacted: s.compacted,
            });
        } else {
            let mut then: BTreeMap<Arc<[u8]>, Kv> = span
                .iter(&s.map)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            // The index covers `lo..=top`; the live tail above it comes from
            // the log. Holding the state lock keeps compaction from removing
            // these rows.
            let index = self.history_covering(at_rev + 1);
            let top = index.as_ref().map_or(at_rev, |h| h.hi.clamp(at_rev, s.rev));
            for ev in self.log_range(top + 1, s.rev)?.iter().rev() {
                history::undo(&mut then, span, ev);
            }
            if let Some(h) = index.filter(|_| at_rev < top) {
                h.undo_to(&mut then, span, at_rev, top);
            }
            kvs.reserve(if limit == 0 {
                then.len()
            } else {
                then.len().min(limit)
            });
            for (k, v) in &then {
                take(&mut count, &mut kvs, k, v);
            }
        }
        Ok(Range {
            rev: s.rev,
            more: count > kvs.len(),
            count,
            kvs,
        })
    }

    // ── writes ─────────────────────────────────────────────────────────────

    /// Insert `key`; fails with [`Error::AlreadyExists`] if it is there.
    pub fn create(&self, key: impl AsRef<[u8]>, value: &[u8]) -> Result<Kv> {
        let key = key.as_ref();
        self.txn(|tx| {
            if tx.get(key).is_some() {
                return Err(Error::AlreadyExists(show(key)));
            }
            Ok(tx.put(key, value, 0)?.0)
        })
        .map(|(kv, _)| kv)
    }

    /// Insert or overwrite `key`.
    pub fn put(&self, key: impl AsRef<[u8]>, value: &[u8]) -> Result<Kv> {
        self.put_with_lease(key, value, 0)
    }

    /// Insert or overwrite `key`, attached to `lease` (0 for none).
    pub fn put_with_lease(&self, key: impl AsRef<[u8]>, value: &[u8], lease: i64) -> Result<Kv> {
        let key = key.as_ref();
        self.txn(|tx| Ok(tx.put(key, value, lease)?.0))
            .map(|(kv, _)| kv)
    }

    /// Overwrite an existing `key`, keeping its lease. With `expected_mod_rev`,
    /// it is a compare-and-swap: [`Error::Conflict`] unless the key's
    /// `mod_rev` matches (this is how Kubernetes' `resourceVersion` is
    /// enforced).
    pub fn update(
        &self,
        key: impl AsRef<[u8]>,
        value: &[u8],
        expected_mod_rev: Option<i64>,
    ) -> Result<Kv> {
        let key = key.as_ref();
        self.txn(|tx| {
            let prev = tx.get(key).ok_or_else(|| Error::NotFound(show(key)))?;
            check_expected(key, &prev, expected_mod_rev)?;
            Ok(tx.put(key, value, prev.lease)?.0)
        })
        .map(|(kv, _)| kv)
    }

    /// Delete `key` and return its last value. `expected_mod_rev` works as in
    /// [`Store::update`].
    pub fn delete(&self, key: impl AsRef<[u8]>, expected_mod_rev: Option<i64>) -> Result<Kv> {
        let key = key.as_ref();
        self.txn(|tx| {
            let prev = tx.get(key).ok_or_else(|| Error::NotFound(show(key)))?;
            check_expected(key, &prev, expected_mod_rev)?;
            tx.delete(key);
            Ok(prev)
        })
        .map(|(kv, _)| kv)
    }

    /// Run `f` as one transaction: it sees its own writes, nothing else lands
    /// in between, and all its changes are persisted in one redb commit (and
    /// none if `f` fails). Returns `f`'s result and the revision afterwards.
    pub fn txn<R>(&self, f: impl FnOnce(&mut Txn<'_>) -> Result<R>) -> Result<(R, i64)> {
        if self.role() == Role::Twin {
            return Err(Error::ReadOnlyTwin);
        }
        let (r, rev, done) = {
            let mut w = self.writer();
            let (r, events, rev) = {
                let s = self.read();
                let mut tx = Txn {
                    state: &s,
                    staged: &w.staged,
                    base_rev: w.staged.rev.max(s.rev),
                    overlay: HashMap::new(),
                    leases: HashMap::new(),
                    events: Vec::new(),
                };
                let r = f(&mut tx)?;
                let rev = tx.revision();
                (r, tx.events, rev)
            };
            if events.is_empty() {
                // A read-only transaction may have read queued writes: it
                // answers once they are durable, like any write would.
                match w.queue.last() {
                    Some(q) => (r, rev, q.done.clone()),
                    None => return Ok((r, rev)),
                }
            } else {
                w.staged.stage(&events);
                let done = Arc::new(Done::default());
                w.queue.push(Queued {
                    events,
                    done: done.clone(),
                });
                (r, rev, done)
            }
        };
        self.wait_durable(&done).map(|()| (r, rev))
    }

    /// Block until the write behind `done` is committed.
    ///
    /// Whoever gets the WAL lock leads: it takes whatever is queued, appends
    /// it as one record and syncs it while the twin gets it (stage one).
    /// Everyone else sleeps until the leader lets go or a batch lands, then
    /// returns if its write is done, or tries to lead the next batch: the
    /// writes that queued up during a sync go out together in the next one.
    ///
    /// Pipelined ([`Options::pipeline`]), the leader lets go of the WAL before it
    /// lands its batch (stage two: apply, tell the watchers and the callers,
    /// in stage-one order under the flusher), so the next batch syncs
    /// meanwhile. Not pipelined, it lands the batch first.
    fn wait_durable(&self, done: &Done) -> Result<()> {
        loop {
            if let Some(r) = done.take() {
                return r;
            }
            let ck = &self.inner.ckpt;
            let seen = *lock(&ck.led);
            let Some(mut w) = ck.try_lock_wal() else {
                // Someone else holds the WAL; wait for it to let go, or for
                // a batch to land.
                let mut g = lock(&ck.led);
                while *g == seen && !done.is_set() {
                    g = ck.woken.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                continue;
            };
            if self.inner.opts.pipeline {
                let b = self.sync_locked(&mut w);
                drop(w);
                if let Some(b) = b {
                    self.land_in_turn(b);
                    ck.wake_all();
                }
            } else {
                let mut f = self.flusher();
                if let Some(b) = self.sync_locked(&mut w) {
                    self.land(&mut f, b);
                }
                drop(f);
                drop(w);
            }
        }
    }

    /// Take the queued writes as one batch, encoded once. `None` when the
    /// queue is empty.
    fn take_queued(&self) -> Option<Taken> {
        let mut batch = std::mem::take(&mut self.writer().queue);
        if batch.is_empty() {
            return None;
        }
        // Each event is built into one shared `Arc<Event>` (what the state,
        // the watchers and the index hold) and encoded once: the WAL record,
        // the twin's frame and the log rows are the same bytes.
        let events: Vec<Arc<Event>> = batch
            .iter_mut()
            .flat_map(|q| std::mem::take(&mut q.events))
            .map(Arc::new)
            .collect();
        let encoded = codec::Batch::encode(events.iter().map(|e| &**e));
        let last_rev = events.last().map_or(0, |e| e.rev());
        Some((batch, events, encoded, last_rev))
    }

    /// Stage one, the caller holding the WAL lock: take the queue, append it
    /// to the WAL and sync it, shipping it to the twin meanwhile. `None` when
    /// there was nothing to take, or the batch failed before it was written.
    fn sync_locked(&self, w: &mut wal::Wal) -> Option<InFlight> {
        let (batch, events, encoded, last_rev) = self.take_queued()?;
        let mut twin = lock(&self.inner.twin);
        if self.inner.opts.policy == TwinPolicy::Required && twin.is_none() {
            drop(twin);
            self.fail_batch(batch, &Error::TwinRequired);
            return None;
        }
        let (persisted, shipped) = std::thread::scope(|sc| {
            let ship = twin
                .as_mut()
                .map(|t| sc.spawn(|| t.ship_batch(&encoded.payload, encoded.len(), last_rev)));
            let persisted = self.wal_write(w, &encoded.payload, last_rev);
            let shipped = match ship {
                Some(h) => h
                    .join()
                    .unwrap_or_else(|_| Err(Error::Replication("twin ship panicked".into()))),
                None => Ok(()),
            };
            (persisted, shipped)
        });
        if persisted.is_err() || shipped.is_err() {
            // A failed ship detaches the twin; it catches up on the next
            // attach. After a failed sync the twin may hold a batch the main
            // does not, and is refused as diverged until an operator decides.
            *twin = None;
            self.inner.twin_present.store(false, Ordering::SeqCst);
        }
        drop(twin);
        let seq = self.inner.appended.fetch_add(1, Ordering::SeqCst) + 1;
        Some(InFlight {
            seq,
            batch,
            events,
            encoded,
            last_rev,
            persisted,
            shipped,
        })
    }

    /// Pipelined stage two: wait for this batch's turn under the flusher,
    /// then land it.
    fn land_in_turn(&self, b: InFlight) {
        let mut f = self.flusher();
        while f.turn + 1 != b.seq {
            f = self.inner.turn.wait(f).unwrap_or_else(|e| e.into_inner());
        }
        self.land(&mut f, b);
        drop(f);
        self.inner.turn.notify_all();
    }

    /// Stage two: a batch whose sync and ship are done. Fail it, or apply
    /// it, tell the watchers and the callers, and hand it to the checkpoint.
    /// The caller holds the flusher.
    fn land(&self, f: &mut Flusher, b: InFlight) {
        let InFlight {
            seq,
            batch,
            events,
            encoded,
            last_rev,
            persisted,
            shipped,
        } = b;
        f.turn = seq;
        if let Err(e) = persisted {
            return self.fail_batch(batch, &e);
        }
        self.inner.commits.fetch_add(1, Ordering::Relaxed);
        crash_point("wal_after_sync");
        self.inner.ckpt.push(Pending {
            first: events.first().map_or(0, |e| e.rev()),
            last: last_rev,
            events: events.clone(),
            batch: encoded,
        });
        {
            let mut w = self.writer();
            self.apply_to_state(&events);
            w.staged.unstage(last_rev);
        }
        for ev in &events {
            self.notify(ev);
        }
        self.record_history(events);
        // Under `AckWhenAttached` a lost twin does not fail the write (it is
        // durable here); under `Required` every caller in the batch hears it.
        let outcome = match shipped {
            Err(e) if self.inner.opts.policy == TwinPolicy::Required => Err(e),
            _ => Ok(()),
        };
        for q in batch {
            q.done.set(outcome.as_ref().map(|_| ()).map_err(Error::dup));
        }
    }

    /// Wait until every batch that stage one finished has been landed. The
    /// caller holds the WAL lock, so no new one starts; the flusher is
    /// returned held.
    pub(crate) fn drained(&self) -> MutexGuard<'_, Flusher> {
        let target = self.inner.appended.load(Ordering::SeqCst);
        let mut f = self.flusher();
        while f.turn < target {
            f = self.inner.turn.wait(f).unwrap_or_else(|e| e.into_inner());
        }
        f
    }

    /// Nothing of `batch` is durable. Every write queued after it was built
    /// on top of it, so those fail too and the staged state starts over from
    /// the committed one.
    fn fail_batch(&self, batch: Vec<Queued>, e: &Error) {
        let later = {
            let mut w = self.writer();
            w.staged = Staged::default();
            std::mem::take(&mut w.queue)
        };
        for q in batch.into_iter().chain(later) {
            q.done.set(Err(e.dup()));
        }
    }

    /// Drop log entries below `rev`. Reads and watches from below `rev` are
    /// refused afterwards. The current state is untouched. Replicated: an
    /// attached twin compacts to the same revision before this returns.
    pub fn compact(&self, rev: i64) -> Result<()> {
        if self.role() == Role::Twin {
            return Err(Error::ReadOnlyTwin);
        }
        let _f = self.flusher();
        if !self.compact_local(rev)? {
            return Ok(());
        }
        let shipped = match lock(&self.inner.twin).as_mut() {
            Some(t) => t.ship_compact(rev),
            None => Ok(()),
        };
        if shipped.is_err() {
            self.set_twin(None);
        }
        self.after_ship(shipped)
    }

    /// A twin that did not ack has been detached; it catches up on the next
    /// attach. Under [`TwinPolicy::AckWhenAttached`] the write still succeeds
    /// (it is durable here, and the policy is to keep serving without a
    /// twin); under [`TwinPolicy::Required`] the caller hears about it.
    fn after_ship(&self, shipped: Result<()>) -> Result<()> {
        match shipped {
            Err(e) if self.inner.opts.policy == TwinPolicy::Required => Err(e),
            _ => Ok(()),
        }
    }

    /// Compaction without the role check or the twin; the caller holds the
    /// flusher. `Ok(false)` when `rev` was already compacted.
    fn compact_local(&self, rev: i64) -> Result<bool> {
        {
            let mut s = self.write_state();
            if rev <= s.compacted {
                return Ok(false);
            }
            if rev > s.rev {
                return Err(Error::FutureRevision {
                    requested: rev,
                    current: s.rev,
                });
            }
            // Raise the floor before the rows go, so a reader that passed the
            // check under the state lock still finds its rows.
            s.compacted = rev;
        }
        {
            // Not while a checkpoint writes rows: from here on it leaves out
            // the rows below `rev`.
            let _w = lock(&self.inner.ckpt.writing);
            self.inner.ckpt.compacted.store(rev, Ordering::SeqCst);
            let w = self.begin_write()?;
            {
                let mut log = w.open_table(LOG)?;
                log.retain_in(..rev, |_, _| false)?;
                let mut meta = w.open_table(META)?;
                meta.insert(META_COMPACTED, rev)?;
            }
            w.commit()?;
        }
        // The next index leaves out what compaction dropped.
        self.inner.hist.set_floor(rev);
        history::Hist::spawn_rebuild(&self.inner.hist);
        Ok(true)
    }

    /// A compaction shipped by the main.
    pub(crate) fn compact_replicated(&self, rev: i64) -> Result<()> {
        if self.role() != Role::Twin {
            return Err(Error::Replication(
                "only a twin applies replicated compactions".into(),
            ));
        }
        let _f = self.flusher();
        self.compact_local(rev).map(|_| ())
    }

    /// Call `f` with the current revision at a moment when every event up to
    /// it has been handed to the watches. A watch's progress notice is sent
    /// from here, so no event at or below it can follow it.
    pub fn revision_synced<R>(&self, f: impl FnOnce(i64) -> R) -> R {
        let _f = self.flusher();
        f(self.read().rev)
    }

    fn begin_write(&self) -> Result<redb::WriteTransaction> {
        let mut w = self.inner.db.begin_write()?;
        if !self.inner.opts.fsync {
            w.set_durability(Durability::None)?;
        }
        Ok(w)
    }

    /// Attach or drop the twin link.
    pub(crate) fn set_twin(&self, twin: Option<twin::TwinConn>) {
        let mut t = lock(&self.inner.twin);
        self.inner
            .twin_present
            .store(twin.is_some(), Ordering::SeqCst);
        *t = twin;
    }

    /// Append a batch to the WAL and sync it: after this the batch is
    /// durable. A failure leaves the WAL in an unknown state, so the store
    /// takes no more writes until it is reopened.
    fn wal_write(&self, w: &mut wal::Wal, payload: &[u8], last_rev: i64) -> Result<()> {
        if self.inner.broken.load(Ordering::SeqCst) {
            return Err(broken_error());
        }
        let r = w.append(payload, last_rev).and_then(|()| {
            crash_point("wal_after_write");
            w.sync()
        });
        if r.is_err() {
            self.inner.broken.store(true, Ordering::SeqCst);
        }
        r
    }

    /// Close this handle as a crash would leave the files: no checkpoint
    /// runs any more, so whatever only the WAL holds stays only there and
    /// the next open replays it. For tests (the last clone must be this one).
    #[doc(hidden)]
    pub fn close_as_crashed(self) {
        self.inner.ckpt.abandon.store(true, Ordering::SeqCst);
        let _f = self.flusher();
        drop(_f);
    }

    /// Write every batch the WAL holds into redb now, durably, instead of
    /// waiting for the background checkpoint.
    pub fn checkpoint(&self) -> Result<()> {
        self.inner.ckpt.checkpoint(true)
    }

    fn apply_to_state(&self, events: &[Arc<Event>]) {
        let mut s = self.write_state();
        let mut deadlines = lock(&self.inner.deadlines);
        for ev in events {
            match &**ev {
                Event::Put { key, kv, prev, .. } => {
                    if let Some(p) = prev {
                        detach_key(&mut s, p.lease, key);
                    }
                    if kv.lease != 0 {
                        s.lease_keys
                            .entry(kv.lease)
                            .or_default()
                            .insert(key.clone());
                    }
                    s.map.insert(key::Key(key.clone()), kv.clone());
                }
                Event::Delete { key, prev, .. } => {
                    detach_key(&mut s, prev.lease, key);
                    s.map.remove(key::K::new(key));
                }
                Event::LeaseGrant { id, ttl, .. } => {
                    s.leases.insert(*id, *ttl);
                    deadlines.insert(*id, Instant::now() + ttl_duration(*ttl));
                }
                Event::LeaseRevoke { id, .. } => {
                    s.leases.remove(id);
                    s.lease_keys.remove(id);
                    deadlines.remove(id);
                }
            }
            s.rev = ev.rev();
        }
    }

    fn notify(&self, ev: &Arc<Event>) {
        let Some(key) = ev.key() else { return };
        lock(&self.inner.subs)
            .retain_mut(|sub| ev.rev() < sub.min_rev || !sub.span.contains(key) || (sub.sink)(ev));
    }

    // ── leases ─────────────────────────────────────────────────────────────

    /// Grant a lease of `ttl` seconds (at least 1). `id == 0` picks an id.
    /// Returns the id and the granted TTL.
    pub fn lease_grant(&self, id: i64, ttl: i64) -> Result<(i64, i64)> {
        self.txn(|tx| tx.lease_grant(id, ttl)).map(|(r, _)| r)
    }

    /// Revoke a lease and delete every key attached to it.
    pub fn lease_revoke(&self, id: i64) -> Result<()> {
        self.txn(|tx| tx.lease_revoke(id)).map(|_| ())
    }

    /// Restart a lease's TTL. Returns the granted TTL.
    pub fn lease_keepalive(&self, id: i64) -> Result<i64> {
        if self.role() == Role::Twin {
            return Err(Error::ReadOnlyTwin);
        }
        let ttl = *self
            .read()
            .leases
            .get(&id)
            .ok_or(Error::LeaseNotFound(id))?;
        lock(&self.inner.deadlines).insert(id, Instant::now() + ttl_duration(ttl));
        Ok(ttl)
    }

    pub fn lease_time_to_live(&self, id: i64) -> Option<LeaseInfo> {
        let s = self.read();
        let granted_ttl = *s.leases.get(&id)?;
        let remaining = lock(&self.inner.deadlines)
            .get(&id)
            .map(|d| d.saturating_duration_since(Instant::now()).as_secs() as i64)
            .unwrap_or(granted_ttl);
        let keys = s
            .lease_keys
            .get(&id)
            .map(|k| k.iter().cloned().collect())
            .unwrap_or_default();
        Some(LeaseInfo {
            id,
            granted_ttl,
            remaining,
            keys,
        })
    }

    /// Every live lease id.
    pub fn leases(&self) -> Vec<i64> {
        self.read().leases.keys().copied().collect()
    }

    /// The leases whose TTL ran out, without revoking them: a Raft leader
    /// revokes each through the log (feature `raft`).
    pub fn expired_leases(&self) -> Vec<i64> {
        let now = Instant::now();
        let mut due: Vec<i64> = lock(&self.inner.deadlines)
            .iter()
            .filter(|(_, d)| **d <= now)
            .map(|(id, _)| *id)
            .collect();
        due.sort_unstable();
        due
    }

    /// Give every lease its full TTL again from now, as a promoted twin or a
    /// new Raft leader does: it never saw the keepalives that went elsewhere.
    pub fn refresh_lease_deadlines(&self) {
        *lock(&self.inner.deadlines) = full_ttl_deadlines(&self.read().leases);
    }

    /// Revoke every lease whose TTL ran out. Only a main expires leases; the
    /// revokes reach the twin as ordinary events. Returns how many expired.
    pub fn expire_leases(&self) -> Result<usize> {
        if self.role() != Role::Main {
            return Ok(0);
        }
        let now = Instant::now();
        let due: Vec<i64> = lock(&self.inner.deadlines)
            .iter()
            .filter(|(_, d)| **d <= now)
            .map(|(id, _)| *id)
            .collect();
        let mut n = 0;
        for id in due {
            let revoked = self.txn(|tx| {
                // A keepalive may have landed since the scan.
                let still_due = lock(&self.inner.deadlines)
                    .get(&id)
                    .is_some_and(|d| *d <= Instant::now());
                if !still_due || tx.lease_ttl(id).is_none() {
                    return Ok(false);
                }
                tx.lease_revoke(id)?;
                Ok(true)
            });
            match revoked {
                Ok((true, _)) | Err(Error::Replication(_)) => n += 1,
                Ok((false, _)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    // ── watch ──────────────────────────────────────────────────────────────

    /// Watch every key under `prefix` with a blocking [`Watcher`].
    /// `from_rev == 0` streams only new events; otherwise the log is replayed
    /// from `from_rev` (inclusive) first.
    pub fn watch(&self, prefix: impl AsRef<[u8]>, from_rev: i64) -> Result<Watcher> {
        let (tx, rx) = mpsc::channel();
        self.watch_with(prefix, from_rev, move |ev| tx.send(Arc::clone(ev)).is_ok())?;
        Ok(Watcher { rx })
    }

    /// Watch with a callback: `sink` gets the replayed events, then every live
    /// event under `prefix`, in revision order. Every watcher gets the same
    /// shared event (clone the `Arc` to keep it). Returning `false` ends the
    /// watch. The sink runs on the writer's thread while the writer is held,
    /// so it must not block: hand the event to a channel (for example a tokio
    /// `UnboundedSender`) and return. (The writer here is the thread doing
    /// the group commit.)
    pub fn watch_with(
        &self,
        prefix: impl AsRef<[u8]>,
        from_rev: i64,
        sink: impl FnMut(&Arc<Event>) -> bool + Send + 'static,
    ) -> Result<()> {
        self.watch_span_with(KeySpan::prefix(prefix), from_rev, sink)
    }

    /// [`Store::watch_with`] over any [`KeySpan`]. A `from_rev` past the
    /// current revision waits for that revision.
    pub fn watch_span_with(
        &self,
        span: KeySpan,
        from_rev: i64,
        mut sink: impl FnMut(&Arc<Event>) -> bool + Send + 'static,
    ) -> Result<()> {
        // Holding the flusher means no batch lands between the replay and the
        // live subscription, and no compaction removes replay rows under us.
        let _f = self.flusher();
        let (cur, compacted) = {
            let s = self.read();
            (s.rev, s.compacted)
        };
        let start = if from_rev > 0 { from_rev } else { cur + 1 };
        if from_rev > 0 && from_rev < compacted {
            return Err(Error::Compacted {
                requested: from_rev,
                compacted,
            });
        }
        if start <= cur {
            for ev in self.span_events(&span, start, cur)? {
                if !sink(&ev) {
                    return Ok(());
                }
            }
        }
        lock(&self.inner.subs).push(Sub {
            span,
            min_rev: start,
            sink: Box::new(sink),
        });
        Ok(())
    }

    /// Events with `from <= rev <= to`: from redb's log, and the newest
    /// from the batches the checkpoint has not written yet. The pending list
    /// is read first: a batch the checkpoint moves meanwhile is then found
    /// in redb, and is not taken twice.
    pub(crate) fn log_range(&self, from: i64, to: i64) -> Result<Vec<Arc<Event>>> {
        let pending = self.inner.ckpt.pending_between(from, to);
        let r = self.inner.db.begin_read()?;
        let log = r.open_table(LOG)?;
        let mut out = Vec::new();
        for row in log.range(from..=to)? {
            let (_, v) = row?;
            out.push(Arc::new(codec::decode_event(v.value())?));
        }
        let seen = out.last().map_or(i64::MIN, |e| e.rev());
        for p in &pending {
            out.extend(
                p.events
                    .iter()
                    .filter(|e| e.rev() > seen && (from..=to).contains(&e.rev()))
                    .cloned(),
            );
        }
        Ok(out)
    }

    /// The log rows with `from <= rev <= to` as stored, for a twin's
    /// catch-up: shipped without decoding them.
    pub(crate) fn log_rows(&self, from: i64, to: i64) -> Result<Vec<(i64, Vec<u8>)>> {
        let pending = self.inner.ckpt.pending_between(from, to);
        let r = self.inner.db.begin_read()?;
        let log = r.open_table(LOG)?;
        let mut out = Vec::new();
        for row in log.range(from..=to)? {
            let (rev, v) = row?;
            out.push((rev.value(), v.value().to_vec()));
        }
        let seen = out.last().map_or(i64::MIN, |(rev, _)| *rev);
        for p in &pending {
            for (ev, row) in p.events.iter().zip(p.batch.rows()) {
                if ev.rev() > seen && (from..=to).contains(&ev.rev()) {
                    out.push((ev.rev(), row.bytes.to_vec()));
                }
            }
        }
        Ok(out)
    }

    /// The key events inside `span` with `from <= rev <= to`: from the index
    /// where it covers them, the rest from the on-disk log.
    fn span_events(&self, span: &KeySpan, from: i64, to: i64) -> Result<Vec<Arc<Event>>> {
        let index = self.history_covering(from);
        let top = index.as_ref().map_or(from - 1, |h| h.hi.min(to));
        let mut out = match &index {
            Some(h) if from <= top => h.span_events(span, from, top),
            _ => Vec::new(),
        };
        out.extend(
            self.log_range(top.max(from - 1) + 1, to)?
                .into_iter()
                .filter(|ev| ev.key().is_some_and(|k| span.contains(k))),
        );
        Ok(out)
    }

    /// The index, if it holds every event from revision `from` up to its
    /// last one. A read it cannot serve counts as a tail miss.
    fn history_covering(&self, from: i64) -> Option<Arc<History>> {
        self.inner.hist.covering(from)
    }

    /// Hand a committed batch to the index (the caller holds the flusher, so
    /// batches arrive in revision order), and every
    /// [`history::REBUILD_EVERY`] commits rebuild it in the background.
    fn record_history(&self, events: Vec<Arc<Event>>) {
        let h = &self.inner.hist;
        h.push(events);
        if h.note_commit() {
            history::Hist::spawn_rebuild(h);
        }
    }

    /// Rebuild the static revision index and swap it in, on this thread. The
    /// store does this by itself in the background; this is for tests and
    /// benchmarks.
    #[doc(hidden)]
    pub fn rebuild_history_now(&self) {
        let _f = self.flusher();
        self.inner.hist.rebuild();
    }

    /// The revisions the static revision index covers (`lo..=hi`), if built.
    #[doc(hidden)]
    pub fn history_index_span(&self) -> Option<(i64, i64)> {
        self.inner.hist.span()
    }

    /// How many events the static revision index holds.
    #[doc(hidden)]
    pub fn history_index_len(&self) -> usize {
        self.inner.hist.len()
    }

    /// Older-revision reads and replays served from the on-disk log alone.
    #[doc(hidden)]
    pub fn history_tail_misses(&self) -> u64 {
        self.inner.hist.tail_misses()
    }

    /// Turn the static revision index off or on (for comparing both paths).
    #[doc(hidden)]
    pub fn set_history_index_enabled(&self, on: bool) {
        self.inner.hist.set_enabled(on);
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        let s = self.read();
        Snapshot {
            rev: s.rev,
            entries: s
                .map
                .iter()
                .map(|(k, v)| (k.0.clone(), v.clone()))
                .collect(),
            leases: s.leases.iter().map(|(id, ttl)| (*id, *ttl)).collect(),
        }
    }

    // ── the twin side ──────────────────────────────────────────────────────

    /// Apply a batch shipped by the main: one WAL record and one sync, as on
    /// the main. Events at or below the current revision are duplicates from
    /// a retried link and are skipped; the rest must follow on without a
    /// gap. `encoded` is `batch` as the main encoded it, stored as is.
    pub(crate) fn apply_replicated(&self, batch: Vec<Event>, encoded: codec::Batch) -> Result<()> {
        if self.role() != Role::Twin {
            return Err(Error::Replication(
                "only a twin applies replicated events".into(),
            ));
        }
        // The WAL lock first, then the flusher: the order stage one uses.
        let mut w = self.inner.ckpt.lock_wal();
        let _f = self.flusher();
        let cur = self.read().rev;
        let skip = batch.iter().take_while(|ev| ev.rev() <= cur).count();
        if encoded.len() != batch.len() {
            return Err(Error::Replication(
                "batch rows do not match its events".into(),
            ));
        }
        let encoded = encoded.skip(skip);
        let evs: Vec<Arc<Event>> = batch.into_iter().skip(skip).map(Arc::new).collect();
        if evs.iter().any(|ev| ev.rev() <= cur) {
            return Err(Error::Replication("batch out of order".into()));
        }
        let Some(first) = evs.first() else {
            return Ok(());
        };
        if first.rev() != cur + 1 {
            return Err(Error::Replication(format!(
                "gap: twin is at {cur}, main sent {}",
                first.rev()
            )));
        }
        if let Some(w) = evs.windows(2).find(|w| w[1].rev() != w[0].rev() + 1) {
            return Err(Error::Replication(format!(
                "gap inside a batch: {} then {}",
                w[0].rev(),
                w[1].rev()
            )));
        }
        let last_rev = evs.last().map_or(cur, |e| e.rev());
        self.wal_write(&mut w, &encoded.payload, last_rev)?;
        self.inner.commits.fetch_add(1, Ordering::Relaxed);
        self.inner.ckpt.push(Pending {
            first: first.rev(),
            last: last_rev,
            events: evs.clone(),
            batch: encoded,
        });
        self.apply_to_state(&evs);
        for ev in &evs {
            self.notify(ev);
        }
        self.record_history(evs);
        Ok(())
    }

    /// Replace the whole state with the main's snapshot. Open watches on the
    /// twin are closed (their receivers end), as they would miss events.
    pub(crate) fn load_snapshot(&self, snap: Snapshot) -> Result<()> {
        if self.role() != Role::Twin {
            return Err(Error::Replication("only a twin loads a snapshot".into()));
        }
        self.replace_with(snap)
    }

    /// Replace the whole state with `snap`, whatever the role: a twin's
    /// snapshot load, and a Raft replica's state machine rebuilt from its
    /// last snapshot (feature `raft`). Open watches are closed.
    pub(crate) fn replace_with(&self, snap: Snapshot) -> Result<()> {
        let mut wal = self.inner.ckpt.lock_wal();
        let _f = self.flusher();
        // The snapshot replaces everything: the batches not yet written to
        // redb, the WAL, and redb's tables. redb takes it durably first, then
        // the WAL starts over.
        let _w = lock(&self.inner.ckpt.writing);
        self.inner.ckpt.clear();
        self.inner
            .ckpt
            .compacted
            .store(snap.rev + 1, Ordering::SeqCst);
        let w = self.inner.db.begin_write()?;
        {
            let mut kv = w.open_table(KV)?;
            kv.retain(|_, _| false)?;
            for (k, v) in &snap.entries {
                kv.insert(&**k, codec::encode_kv(v).as_slice())?;
            }
            let mut leases = w.open_table(LEASES)?;
            leases.retain(|_, _| false)?;
            for (id, ttl) in &snap.leases {
                leases.insert(*id, *ttl)?;
            }
            let mut log = w.open_table(LOG)?;
            log.retain(|_, _| false)?;
            let mut meta = w.open_table(META)?;
            meta.insert(META_REV, snap.rev)?;
            meta.insert(META_COMPACTED, snap.rev + 1)?;
        }
        w.commit()?;
        wal.reset()?;
        let snap_rev;
        {
            let mut s = self.write_state();
            s.lease_keys.clear();
            for (k, v) in &snap.entries {
                if v.lease != 0 {
                    s.lease_keys.entry(v.lease).or_default().insert(k.clone());
                }
            }
            s.map = snap
                .entries
                .into_iter()
                .map(|(k, v)| (key::Key(k), v))
                .collect();
            s.leases = snap.leases.into_iter().collect();
            s.rev = snap.rev;
            s.compacted = snap.rev + 1;
            snap_rev = snap.rev;
            *lock(&self.inner.deadlines) = full_ttl_deadlines(&s.leases);
        }
        lock(&self.inner.subs).clear();
        self.inner.hist.reset(snap_rev + 1);
        Ok(())
    }

    /// Whether a twin is attached right now.
    pub fn twin_attached(&self) -> bool {
        self.inner.twin_present.load(Ordering::SeqCst)
    }

    /// Drop the twin link (the twin catches up on the next attach).
    pub fn detach_twin(&self) {
        self.set_twin(None);
    }
}

/// The whole state at one revision, as shipped to a twin that is too far
/// behind for the log (and kept as a Raft replica's snapshot).
pub(crate) struct Snapshot {
    pub(crate) rev: i64,
    pub(crate) entries: Vec<(Arc<[u8]>, Kv)>,
    pub(crate) leases: Vec<(i64, i64)>,
}

impl Snapshot {
    /// The twin's `SNAPSHOT` payload: revision, entries, leases.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut e = codec::Enc::new();
        e.i64(self.rev);
        e.i64(self.entries.len() as i64);
        for (k, v) in &self.entries {
            e.bytes(k);
            e.kv(v);
        }
        e.i64(self.leases.len() as i64);
        for (id, ttl) in &self.leases {
            e.i64(*id);
            e.i64(*ttl);
        }
        e.finish()
    }

    pub(crate) fn decode(p: &[u8]) -> Result<Snapshot> {
        let mut d = codec::Dec::new(p);
        let rev = d.i64()?;
        let n = d.i64()?;
        let mut entries = Vec::with_capacity(n.clamp(0, 1 << 20) as usize);
        for _ in 0..n {
            let k = d.key()?;
            entries.push((k, d.kv()?));
        }
        let n = d.i64()?;
        let mut leases = Vec::with_capacity(n.clamp(0, 1 << 20) as usize);
        for _ in 0..n {
            leases.push((d.i64()?, d.i64()?));
        }
        d.end()?;
        Ok(Snapshot { rev, entries, leases })
    }
}

/// One transaction, handed to the closure of [`Store::txn`]. Reads see the
/// transaction's own earlier writes.
pub struct Txn<'a> {
    state: &'a State,
    /// Writes queued before this one, not yet durable: seen as if committed.
    staged: &'a Staged,
    /// The revision after the last committed or queued write.
    base_rev: i64,
    /// Keys written so far: the new entry, or `None` once deleted.
    overlay: HashMap<Arc<[u8]>, Option<Kv>>,
    /// Leases granted (`Some(ttl)`) or revoked (`None`) so far.
    leases: HashMap<i64, Option<i64>>,
    events: Vec<Event>,
}

impl Txn<'_> {
    /// The revision as this transaction sees it so far.
    pub fn revision(&self) -> i64 {
        self.base_rev + self.events.len() as i64
    }

    fn next_rev(&self) -> i64 {
        self.revision() + 1
    }

    pub fn get(&self, key: impl AsRef<[u8]>) -> Option<Kv> {
        let key = key.as_ref();
        match self.overlay.get(key) {
            Some(v) => v.clone(),
            None => match self.staged.keys.get(key) {
                Some((_, v)) => v.clone(),
                None => self.state.map.get(key::K::new(key)).cloned(),
            },
        }
    }

    /// The shared handle for `key` if the store, the queued writes or this
    /// transaction already hold one; a new one otherwise.
    fn shared_key(&self, key: &[u8]) -> Arc<[u8]> {
        if let Some((k, _)) = self.overlay.get_key_value(key) {
            return k.clone();
        }
        if let Some((k, _)) = self.staged.keys.get_key_value(key) {
            return k.clone();
        }
        match self.state.map.get_key_value(key::K::new(key)) {
            Some((k, _)) => k.0.clone(),
            None => key.into(),
        }
    }

    /// The keys in `span`, in key order.
    pub fn range(&self, span: &KeySpan) -> Vec<(Arc<[u8]>, Kv)> {
        let mut out: BTreeMap<Arc<[u8]>, Kv> = span
            .iter(&self.state.map)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        // Staged writes over the committed state, this transaction's own over both.
        let staged = self.staged.keys.iter().map(|(k, (_, v))| (k, v));
        for (k, v) in staged.chain(self.overlay.iter()) {
            if !span.contains(k) {
                continue;
            }
            match v {
                Some(v) => out.insert(k.clone(), v.clone()),
                None => out.remove(k),
            };
        }
        out.into_iter().collect()
    }

    /// The granted TTL of a live lease.
    pub fn lease_ttl(&self, id: i64) -> Option<i64> {
        match self.leases.get(&id) {
            Some(t) => *t,
            None => match self.staged.leases.get(&id) {
                Some((_, t)) => *t,
                None => self.state.leases.get(&id).copied(),
            },
        }
    }

    /// Write `key`, attached to `lease` (0 for none). Returns the new entry and
    /// the previous one.
    pub fn put(
        &mut self,
        key: impl AsRef<[u8]>,
        value: &[u8],
        lease: i64,
    ) -> Result<(Kv, Option<Kv>)> {
        self.put_shared(key, value.into(), lease)
    }

    /// [`Txn::put`] with a value already shared: no copy at all (for
    /// example a put that keeps the previous value).
    pub fn put_shared(
        &mut self,
        key: impl AsRef<[u8]>,
        value: Arc<[u8]>,
        lease: i64,
    ) -> Result<(Kv, Option<Kv>)> {
        let key = key.as_ref();
        if lease != 0 && self.lease_ttl(lease).is_none() {
            return Err(Error::LeaseNotFound(lease));
        }
        let rev = self.next_rev();
        let prev = self.get(key);
        let kv = Kv {
            value,
            create_rev: prev.as_ref().map_or(rev, |p| p.create_rev),
            mod_rev: rev,
            version: prev.as_ref().map_or(1, |p| p.version + 1),
            lease,
        };
        let key = self.shared_key(key);
        self.overlay.insert(key.clone(), Some(kv.clone()));
        self.events.push(Event::Put {
            rev,
            key,
            kv: kv.clone(),
            prev: prev.clone(),
        });
        Ok((kv, prev))
    }

    /// Delete `key` if it is there; returns what it held.
    pub fn delete(&mut self, key: impl AsRef<[u8]>) -> Option<Kv> {
        let key = key.as_ref();
        let prev = self.get(key)?;
        let rev = self.next_rev();
        let key = self.shared_key(key);
        self.overlay.insert(key.clone(), None);
        self.events.push(Event::Delete {
            rev,
            key,
            prev: prev.clone(),
        });
        Some(prev)
    }

    /// Delete every key in `span`; returns what they held.
    pub fn delete_span(&mut self, span: &KeySpan) -> Vec<(Arc<[u8]>, Kv)> {
        let gone = self.range(span);
        for (k, _) in &gone {
            self.delete(k);
        }
        gone
    }

    /// Grant a lease (`id == 0` picks one). Returns the id and the TTL.
    pub fn lease_grant(&mut self, id: i64, ttl: i64) -> Result<(i64, i64)> {
        let ttl = ttl.max(1);
        let rev = self.next_rev();
        let id = if id == 0 {
            let mut c = rev;
            while self.lease_ttl(c).is_some() {
                c += 1;
            }
            c
        } else if self.lease_ttl(id).is_some() {
            return Err(Error::LeaseExists(id));
        } else {
            id
        };
        if id < 0 {
            return Err(Error::Invalid(format!("lease id {id} is negative")));
        }
        self.leases.insert(id, Some(ttl));
        self.events.push(Event::LeaseGrant { rev, id, ttl });
        Ok((id, ttl))
    }

    /// Revoke a lease and delete the keys attached to it.
    pub fn lease_revoke(&mut self, id: i64) -> Result<()> {
        if self.lease_ttl(id).is_none() {
            return Err(Error::LeaseNotFound(id));
        }
        let mut keys: BTreeSet<Arc<[u8]>> =
            self.state.lease_keys.get(&id).cloned().unwrap_or_default();
        let staged = self.staged.keys.iter().map(|(k, (_, v))| (k, v));
        for (k, v) in staged.chain(self.overlay.iter()) {
            if v.as_ref().is_some_and(|v| v.lease == id) {
                keys.insert(k.clone());
            }
        }
        for k in keys {
            if self.get(&k).is_some_and(|v| v.lease == id) {
                self.delete(&k);
            }
        }
        let rev = self.next_rev();
        self.leases.insert(id, None);
        self.events.push(Event::LeaseRevoke { rev, id });
        Ok(())
    }
}

impl Staged {
    fn stage(&mut self, events: &[Event]) {
        for ev in events {
            let rev = ev.rev();
            match ev {
                Event::Put { key, kv, .. } => {
                    self.keys.insert(key.clone(), (rev, Some(kv.clone())));
                }
                Event::Delete { key, .. } => {
                    self.keys.insert(key.clone(), (rev, None));
                }
                Event::LeaseGrant { id, ttl, .. } => {
                    self.leases.insert(*id, (rev, Some(*ttl)));
                }
                Event::LeaseRevoke { id, .. } => {
                    self.leases.insert(*id, (rev, None));
                }
            }
            self.rev = rev;
        }
    }

    /// Forget what is committed now (up to `rev`); later queued writes stay.
    fn unstage(&mut self, rev: i64) {
        self.keys.retain(|_, (r, _)| *r > rev);
        self.leases.retain(|_, (r, _)| *r > rev);
    }
}

impl Error {
    /// The same error again, for every caller in a batch.
    fn dup(&self) -> Error {
        match self {
            Error::NotFound(k) => Error::NotFound(k.clone()),
            Error::AlreadyExists(k) => Error::AlreadyExists(k.clone()),
            Error::Conflict {
                key,
                expected,
                current,
            } => Error::Conflict {
                key: key.clone(),
                expected: *expected,
                current: *current,
            },
            Error::Compacted {
                requested,
                compacted,
            } => Error::Compacted {
                requested: *requested,
                compacted: *compacted,
            },
            Error::FutureRevision { requested, current } => Error::FutureRevision {
                requested: *requested,
                current: *current,
            },
            Error::LeaseNotFound(id) => Error::LeaseNotFound(*id),
            Error::LeaseExists(id) => Error::LeaseExists(*id),
            Error::Invalid(m) => Error::Invalid(m.clone()),
            Error::ReadOnlyTwin => Error::ReadOnlyTwin,
            Error::TwinRequired => Error::TwinRequired,
            Error::Replication(m) => Error::Replication(m.clone()),
            Error::Corrupt(m) => Error::Corrupt(m.clone()),
            Error::Db(m) => Error::Db(m.clone()),
            Error::Io(e) => Error::Io(std::io::Error::new(e.kind(), e.to_string())),
        }
    }
}

fn detach_key(s: &mut State, lease: i64, key: &[u8]) {
    if lease == 0 {
        return;
    }
    if let Some(set) = s.lease_keys.get_mut(&lease) {
        set.remove(key);
        if set.is_empty() {
            s.lease_keys.remove(&lease);
        }
    }
}

/// A key for an error message: keys are bytes, usually UTF-8.
fn show(key: &[u8]) -> String {
    String::from_utf8_lossy(key).into_owned()
}

fn ttl_duration(ttl: i64) -> Duration {
    Duration::from_secs(ttl.max(1) as u64)
}

fn full_ttl_deadlines(leases: &BTreeMap<i64, i64>) -> HashMap<i64, Instant> {
    let now = Instant::now();
    leases
        .iter()
        .map(|(id, ttl)| (*id, now + ttl_duration(*ttl)))
        .collect()
}

fn role_to_u8(r: Role) -> u8 {
    match r {
        Role::Main => 0,
        Role::Twin => 1,
    }
}

fn check_expected(key: &[u8], prev: &Kv, expected: Option<i64>) -> Result<()> {
    match expected {
        Some(e) if e != prev.mod_rev => Err(Error::Conflict {
            key: show(key),
            expected: e,
            current: prev.mod_rev,
        }),
        _ => Ok(()),
    }
}

/// A background thread that expires leases on a main every `period`.
/// Dropping it stops the thread.
pub struct LeaseReaper {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

pub fn spawn_lease_reaper(store: Store, period: Duration) -> LeaseReaper {
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    let handle = std::thread::spawn(move || {
        while !s.load(Ordering::SeqCst) {
            let _ = store.expire_leases();
            std::thread::sleep(period);
        }
    });
    LeaseReaper {
        stop,
        handle: Some(handle),
    }
}

impl Drop for LeaseReaper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// A watch: the replayed events first, then live ones. Every watcher gets
/// the same shared event.
pub struct Watcher {
    rx: mpsc::Receiver<Arc<Event>>,
}

impl Watcher {
    /// The next event, blocking. `None` once the watch is closed (the store
    /// was dropped, or a twin loaded a snapshot).
    pub fn recv(&mut self) -> Option<Arc<Event>> {
        self.rx.recv().ok()
    }

    /// The next event, waiting at most `timeout`.
    pub fn recv_timeout(&mut self, timeout: Duration) -> Option<Arc<Event>> {
        self.rx.recv_timeout(timeout).ok()
    }

    /// The next event if one is ready.
    pub fn try_recv(&mut self) -> Option<Arc<Event>> {
        self.rx.try_recv().ok()
    }
}

impl Iterator for Watcher {
    type Item = Arc<Event>;
    fn next(&mut self) -> Option<Arc<Event>> {
        self.recv()
    }
}
