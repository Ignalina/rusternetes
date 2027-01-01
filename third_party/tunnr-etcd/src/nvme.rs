//! The store on a raw NVMe namespace (feature `nvme`): no kernel block
//! layer, no filesystem. [`tunnr_nvme`] drives the controller from this
//! process through VFIO; this module lays the namespace out and puts both
//! halves of the store on it:
//!
//! ```text
//! block 0         superblock: TNRDISK1, layout, redb's length, crc32c
//! 1 MiB           the WAL: N slots, each one WAL segment, byte for byte
//!                 the format of a `<seq>.wal` file (24-byte header, then
//!                 length · crc32c · payload records)
//! after the WAL   redb's file, through redb's StorageBackend
//! ```
//!
//! A slot is zeroed (Write Zeroes, then Flush) before it is used, so its
//! records end at the first zero length exactly as a preallocated segment
//! file's do. The active slot's tail is staged in DMA memory and written at
//! each sync: the blocks from the last partial one to the end, then one
//! Flush when the controller has a volatile write cache. A batch is acked
//! only after that Flush completed. Rewriting the partial block that holds
//! earlier acked records relies on single-block writes being atomic across
//! a power loss (AWUPF is at least one block by the spec). A checkpoint
//! releases full slots; a background thread zeroes them for reuse.

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use redb::BackendError;
use tunnr_nvme::{DmaBuf, Namespace};

use crate::wal::{crc32c, parse_records, Recovered, HEADER, MAGIC, RECORD_HEAD};
use crate::{Error, Options, Result, Store};

const SB_MAGIC: &[u8; 8] = b"TNRDISK1";
const SB_VERSION: u32 = 1;
const MIB: u64 = 1 << 20;
/// Slots in the WAL region.
const SLOTS: u64 = 8;

impl From<tunnr_nvme::Error> for Error {
    fn from(e: tunnr_nvme::Error) -> Error {
        Error::Io(e.into())
    }
}

/// Where things are on the namespace, in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub block_size: u64,
    pub wal_off: u64,
    pub slot: u64,
    pub slots: u64,
    pub db_off: u64,
    pub db_cap: u64,
}

impl Layout {
    /// The layout for a namespace of `size` bytes: 8 WAL slots of 1/64 of
    /// the namespace (1 to 64 MiB each), redb in the rest.
    pub fn for_size(size: u64, block_size: u64) -> Result<Layout> {
        let slot = (size / 64 / MIB).clamp(1, 64) * MIB;
        let wal_off = MIB;
        let db_off = wal_off + SLOTS * slot;
        if size < db_off + 4 * MIB {
            return Err(Error::Invalid(format!(
                "namespace of {size} bytes is too small"
            )));
        }
        Ok(Layout {
            block_size,
            wal_off,
            slot,
            slots: SLOTS,
            db_off,
            db_cap: (size - db_off) / MIB * MIB,
        })
    }
}

/// The namespace with its layout; shared by redb's backend and the WAL.
pub struct Disk {
    ns: Namespace,
    layout: Layout,
    db_len: AtomicU64,
    /// Serialises superblock writes and read-modify-writes of partial
    /// blocks.
    meta: Mutex<()>,
    /// The revision redb holds durably (the checkpoint sets it).
    durable: Arc<AtomicI64>,
}

impl std::fmt::Debug for Disk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Disk")
            .field("layout", &self.layout)
            .field("db_len", &self.db_len.load(Ordering::Relaxed))
            .finish()
    }
}

impl Disk {
    /// Open the store's layout on `ns`, formatting it if it has none.
    pub fn open(ns: Namespace) -> Result<Arc<Disk>> {
        let bs = ns.block_size() as u64;
        let mut b = vec![0u8; bs as usize];
        ns.read(0, &mut b)?;
        if &b[..8] == SB_MAGIC {
            let u = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().expect("8"));
            let crc = u32::from_le_bytes(b[64..68].try_into().expect("4"));
            if crc32c(&b[..64]) != crc {
                return Err(Error::Corrupt("NVMe superblock checksum".into()));
            }
            let version = u32::from_le_bytes(b[8..12].try_into().expect("4"));
            if version != SB_VERSION
                || u32::from_le_bytes(b[12..16].try_into().expect("4")) as u64 != bs
            {
                return Err(Error::Corrupt(format!(
                    "NVMe superblock version {version} / block size"
                )));
            }
            let layout = Layout {
                block_size: bs,
                wal_off: u(16),
                slot: u(24),
                slots: u(32),
                db_off: u(40),
                db_cap: u(48),
            };
            return Ok(Arc::new(Disk {
                ns,
                layout,
                db_len: AtomicU64::new(u(56)),
                meta: Mutex::new(()),
                durable: Arc::new(AtomicI64::new(0)),
            }));
        }
        let layout = Layout::for_size(ns.size(), bs)?;
        let d = Disk {
            ns,
            layout,
            db_len: AtomicU64::new(0),
            meta: Mutex::new(()),
            durable: Arc::new(AtomicI64::new(0)),
        };
        // No slot header may survive from whatever was here before.
        for s in 0..layout.slots {
            d.ns.write_zeroes(d.slot_lba(s), 1)?;
        }
        d.write_superblock()?;
        d.ns.flush()?;
        Ok(Arc::new(d))
    }

    /// Forget the store on `ns`: the next [`Disk::open`] formats it.
    pub fn wipe(ns: &Namespace) -> Result<()> {
        ns.write_zeroes(0, 1)?;
        ns.flush()?;
        Ok(())
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    pub fn namespace(&self) -> &Namespace {
        &self.ns
    }

    fn write_superblock(&self) -> Result<()> {
        let l = &self.layout;
        let mut b = vec![0u8; l.block_size as usize];
        b[..8].copy_from_slice(SB_MAGIC);
        b[8..12].copy_from_slice(&SB_VERSION.to_le_bytes());
        b[12..16].copy_from_slice(&(l.block_size as u32).to_le_bytes());
        for (i, v) in [
            l.wal_off,
            l.slot,
            l.slots,
            l.db_off,
            l.db_cap,
            self.db_len.load(Ordering::SeqCst),
        ]
        .into_iter()
        .enumerate()
        {
            b[16 + i * 8..24 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        let crc = crc32c(&b[..64]);
        b[64..68].copy_from_slice(&crc.to_le_bytes());
        // One block: written whole or not at all across a power loss.
        self.ns.write(0, &b)?;
        Ok(())
    }

    fn slot_lba(&self, slot: u64) -> u64 {
        (self.layout.wal_off + slot * self.layout.slot) / self.layout.block_size
    }

    fn zero_slot(&self, slot: u64) -> Result<()> {
        self.ns.write_zeroes(
            self.slot_lba(slot),
            self.layout.slot / self.layout.block_size,
        )?;
        self.ns.flush()?;
        Ok(())
    }

    /// Read `out.len()` bytes at byte `off` of the redb region.
    fn db_read(&self, off: u64, out: &mut [u8]) -> io::Result<()> {
        let bs = self.layout.block_size;
        let abs = self.layout.db_off + off;
        if abs.is_multiple_of(bs) && (out.len() as u64).is_multiple_of(bs) {
            return Ok(self.ns.read(abs / bs, out)?);
        }
        let start = abs / bs * bs;
        let end = (abs + out.len() as u64).div_ceil(bs) * bs;
        let mut tmp = vec![0u8; (end - start) as usize];
        self.ns.read(start / bs, &mut tmp)?;
        let at = (abs - start) as usize;
        out.copy_from_slice(&tmp[at..at + out.len()]);
        Ok(())
    }

    /// Write `data` at byte `off` of the redb region (read-modify-write of
    /// the partial blocks at either end).
    fn db_write(&self, off: u64, data: &[u8]) -> io::Result<()> {
        let bs = self.layout.block_size;
        let abs = self.layout.db_off + off;
        if abs.is_multiple_of(bs) && (data.len() as u64).is_multiple_of(bs) {
            return Ok(self.ns.write(abs / bs, data)?);
        }
        let _g = self.meta.lock().unwrap_or_else(|e| e.into_inner());
        let start = abs / bs * bs;
        let end = (abs + data.len() as u64).div_ceil(bs) * bs;
        let mut tmp = vec![0u8; (end - start) as usize];
        let b = bs as usize;
        self.ns.read(start / bs, &mut tmp[..b])?;
        if end - start > bs {
            let n = tmp.len();
            self.ns.read(end / bs - 1, &mut tmp[n - b..])?;
        }
        let at = (abs - start) as usize;
        tmp[at..at + data.len()].copy_from_slice(data);
        Ok(self.ns.write(start / bs, &tmp)?)
    }
}

/// redb's file, on the namespace.
#[derive(Debug)]
pub struct DbBackend(pub Arc<Disk>);

impl redb::StorageBackend for DbBackend {
    fn len(&self) -> std::result::Result<u64, BackendError> {
        Ok(self.0.db_len.load(Ordering::SeqCst))
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> std::result::Result<(), BackendError> {
        if offset + out.len() as u64 > self.0.db_len.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read past the end of redb's region",
            )
            .into());
        }
        Ok(self.0.db_read(offset, out)?)
    }

    fn set_len(&self, len: u64) -> std::result::Result<(), BackendError> {
        let d = &self.0;
        if len > d.layout.db_cap {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "redb wants {len} bytes; its NVMe region holds {}",
                    d.layout.db_cap
                ),
            )
            .into());
        }
        let old = d.db_len.load(Ordering::SeqCst);
        if len > old {
            // New bytes read as zero (StorageBackend's contract).
            let bs = d.layout.block_size;
            let first_full = old.div_ceil(bs) * bs;
            if first_full > old {
                d.db_write(old, &vec![0u8; (first_full.min(len) - old) as usize])?;
            }
            let last_full = len / bs * bs;
            if last_full > first_full {
                let lba = (d.layout.db_off + first_full) / bs;
                d.ns.write_zeroes(lba, (last_full - first_full) / bs)
                    .map_err(io::Error::from)?;
            }
            if len > last_full && last_full >= first_full {
                d.db_write(last_full, &vec![0u8; (len - last_full) as usize])?;
            }
        }
        let _g = d.meta.lock().unwrap_or_else(|e| e.into_inner());
        d.db_len.store(len, Ordering::SeqCst);
        Ok(d.write_superblock().map_err(io::Error::other)?)
    }

    fn sync_data(&self) -> std::result::Result<(), BackendError> {
        Ok(self.0.ns.flush().map_err(io::Error::from)?)
    }

    fn write(&self, offset: u64, data: &[u8]) -> std::result::Result<(), BackendError> {
        if offset + data.len() as u64 > self.0.db_len.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write past the end of redb's region",
            )
            .into());
        }
        Ok(self.0.db_write(offset, data)?)
    }
}

/// The WAL on the namespace's WAL region.
pub(crate) struct RawWal {
    disk: Arc<Disk>,
    id: u64,
    sync: bool,
    slot: u64,
    seq: u64,
    /// Where the next record goes, in bytes from the slot's start.
    off: u64,
    last_rev: i64,
    /// Full slots still needed: `(slot, last revision in it)`.
    sealed: Vec<(u64, i64)>,
    /// Zeroed slots ready for use.
    free: VecDeque<u64>,
    /// Released slots waiting to be zeroed.
    dirty: VecDeque<u64>,
    zeroer: Option<(u64, JoinHandle<Result<()>>)>,
    /// The slot's bytes from `stage_at` (block aligned) to `off`, as they
    /// will be written; zero past `off`.
    stage: DmaBuf,
    stage_at: u64,
    /// Bytes of `stage` written to the device already (all but the last
    /// partial block is then dropped from the stage).
    flushed_to: u64,
}

impl RawWal {
    fn read_header(disk: &Disk, slot: u64) -> Result<Option<u64>> {
        let mut b = vec![0u8; disk.layout.block_size as usize];
        disk.ns.read(disk.slot_lba(slot), &mut b)?;
        Ok(header_seq(&b))
    }

    pub(crate) fn recover(disk: &Arc<Disk>, id: u64) -> Result<Recovered> {
        let l = disk.layout;
        let bs = l.block_size as usize;
        let mut slots = Vec::new();
        for s in 0..l.slots {
            let mut b = vec![0u8; bs];
            disk.ns.read(disk.slot_lba(s), &mut b)?;
            if let Some(seq) = header_seq(&b) {
                if b[16..24] == id.to_le_bytes() {
                    slots.push((seq, s));
                }
            }
        }
        slots.sort_unstable();
        let mut records = Vec::new();
        let chunk = (4 * MIB).min(l.slot) as usize;
        for (_, s) in slots {
            let mut data: Vec<u8> = Vec::new();
            let mut p = HEADER as usize;
            loop {
                let have = data.len();
                if have as u64 >= l.slot {
                    break;
                }
                let n = chunk.min(l.slot as usize - have);
                data.resize(have + n, 0);
                disk.ns
                    .read(disk.slot_lba(s) + (have / bs) as u64, &mut data[have..])?;
                let (next, more) = parse_records(&data, p, &mut records);
                p = next;
                if !more {
                    break;
                }
            }
        }
        Ok(Recovered { records })
    }

    pub(crate) fn start(disk: Arc<Disk>, id: u64, sync: bool) -> Result<RawWal> {
        let l = disk.layout;
        let mut max_seq = 0;
        for s in 0..l.slots {
            if let Some(seq) = RawWal::read_header(&disk, s)? {
                max_seq = max_seq.max(seq);
                // Its records are in redb now: drop the slot.
                disk.ns.write_zeroes(disk.slot_lba(s), 1)?;
            }
        }
        disk.zero_slot(0)?;
        let stage = disk.ns.alloc((4 * MIB).min(l.slot) as usize)?;
        let mut w = RawWal {
            disk,
            id,
            sync,
            slot: 0,
            seq: max_seq + 1,
            off: 0,
            last_rev: 0,
            sealed: Vec::new(),
            free: VecDeque::new(),
            dirty: (1..l.slots).collect(),
            zeroer: None,
            stage,
            stage_at: 0,
            flushed_to: 0,
        };
        w.begin_slot();
        w.kick();
        Ok(w)
    }

    /// The active slot starts over: its header staged at offset 0.
    fn begin_slot(&mut self) {
        let n = self.stage.len();
        self.stage[..n].fill(0);
        self.stage[..8].copy_from_slice(MAGIC);
        self.stage[8..16].copy_from_slice(&self.seq.to_le_bytes());
        self.stage[16..24].copy_from_slice(&self.id.to_le_bytes());
        self.stage_at = 0;
        self.flushed_to = 0;
        self.off = HEADER;
        self.last_rev = 0;
    }

    /// Start zeroing the next dirty slot in the background.
    fn kick(&mut self) {
        if let Some((s, h)) = self.zeroer.take() {
            if !h.is_finished() {
                self.zeroer = Some((s, h));
                return;
            }
            match h.join() {
                Ok(Ok(())) => self.free.push_back(s),
                _ => self.dirty.push_back(s),
            }
        }
        if let Some(s) = self.dirty.pop_front() {
            let d = self.disk.clone();
            let h = std::thread::Builder::new()
                .name("tunnr-etcd-wal-zero".into())
                .spawn(move || d.zero_slot(s));
            match h {
                Ok(h) => self.zeroer = Some((s, h)),
                Err(_) => self.dirty.push_front(s),
            }
        }
    }

    /// A zeroed slot, waiting for the zeroer if it has one in hand.
    fn take_free(&mut self) -> Result<u64> {
        loop {
            if let Some(s) = self.free.pop_front() {
                return Ok(s);
            }
            match self.zeroer.take() {
                Some((s, h)) => match h.join() {
                    Ok(Ok(())) => self.free.push_back(s),
                    Ok(Err(e)) => {
                        self.dirty.push_back(s);
                        return Err(e);
                    }
                    Err(_) => return Err(Error::Io(io::Error::other("WAL zeroing thread died"))),
                },
                None => match self.dirty.pop_front() {
                    Some(s) => {
                        self.disk.zero_slot(s)?;
                        self.free.push_back(s);
                    }
                    None => {
                        // Every slot holds records redb does not have yet:
                        // wait for the checkpoint (it runs early once a
                        // quarter of the region is pending, and needs
                        // nothing this thread holds).
                        let t = Instant::now();
                        loop {
                            let rev = self.disk.durable.load(Ordering::SeqCst);
                            if self.sealed.iter().any(|&(_, last)| last <= rev) {
                                self.release(rev)?;
                                break;
                            }
                            if t.elapsed() > Duration::from_secs(60) {
                                return Err(Error::Io(io::Error::new(
                                    io::ErrorKind::StorageFull,
                                    "WAL region full: the checkpoint has not freed a slot in 60 s",
                                )));
                            }
                            std::thread::sleep(Duration::from_micros(200));
                        }
                    }
                },
            }
        }
    }

    pub(crate) fn append(&mut self, payload: &[u8], last_rev: i64) -> Result<()> {
        let len = u32::try_from(payload.len())
            .map_err(|_| Error::Invalid("batch too large for one WAL record".into()))?;
        let need = RECORD_HEAD + payload.len() as u64;
        let slot = self.disk.layout.slot;
        if HEADER + need > slot {
            return Err(Error::Invalid(format!(
                "a WAL record of {need} bytes does not fit a {slot}-byte slot"
            )));
        }
        if self.off + need > slot {
            self.roll()?;
        }
        let bs = self.disk.layout.block_size;
        if self.off + need - self.stage_at > self.stage.len() as u64 {
            // Write what is staged and keep only the last partial block.
            self.write_stage()?;
            self.compact();
            let want = (self.off + need - self.stage_at).div_ceil(bs) * bs;
            if want > self.stage.len() as u64 {
                let mut bigger = self.disk.ns.alloc(want.next_power_of_two() as usize)?;
                let keep = (self.off - self.stage_at) as usize;
                bigger[..keep].copy_from_slice(&self.stage[..keep]);
                self.stage = bigger;
            }
        }
        let at = (self.off - self.stage_at) as usize;
        self.stage[at..at + 4].copy_from_slice(&len.to_le_bytes());
        self.stage[at + 4..at + 8].copy_from_slice(&crc32c(payload).to_le_bytes());
        self.stage[at + 8..at + 8 + payload.len()].copy_from_slice(payload);
        self.off += need;
        self.last_rev = last_rev;
        Ok(())
    }

    /// Write the staged blocks not yet written (from the last partial one).
    fn write_stage(&mut self) -> Result<()> {
        if self.flushed_to == self.off {
            return Ok(());
        }
        let bs = self.disk.layout.block_size;
        let from = self.flushed_to.max(self.stage_at) / bs * bs;
        let to = self.off.div_ceil(bs) * bs;
        if to > from {
            let lba = self.disk.slot_lba(self.slot) + from / bs;
            let o = (from - self.stage_at) as usize;
            self.disk
                .ns
                .write_dma(lba, &self.stage, o, (to - from) as usize)?;
        }
        self.flushed_to = self.off;
        Ok(())
    }

    /// Drop the written blocks from the stage, keeping the last partial one.
    fn compact(&mut self) {
        let bs = self.disk.layout.block_size;
        let new_at = self.off / bs * bs;
        if new_at == self.stage_at {
            return;
        }
        let from = (new_at - self.stage_at) as usize;
        let used = (self.off - self.stage_at) as usize;
        self.stage.copy_within(from..used, 0);
        self.stage[used - from..used].fill(0);
        self.stage_at = new_at;
    }

    /// Make every appended record durable: write the tail, one Flush.
    pub(crate) fn sync(&mut self) -> Result<()> {
        self.write_stage()?;
        if self.sync {
            self.disk.ns.flush()?;
        }
        self.compact();
        Ok(())
    }

    fn roll(&mut self) -> Result<()> {
        // The full slot is durable before the log moves on.
        self.sync()?;
        let next = self.take_free()?;
        self.sealed.push((self.slot, self.last_rev));
        self.slot = next;
        self.seq += 1;
        self.begin_slot();
        self.kick();
        Ok(())
    }

    pub(crate) fn release(&mut self, rev: i64) -> Result<()> {
        let mut kept = Vec::with_capacity(self.sealed.len());
        for (s, last) in std::mem::take(&mut self.sealed) {
            if last <= rev {
                self.dirty.push_back(s);
            } else {
                kept.push((s, last));
            }
        }
        self.sealed = kept;
        self.kick();
        Ok(())
    }

    pub(crate) fn durable_hint(&self) -> Arc<AtomicI64> {
        self.disk.durable.clone()
    }

    pub(crate) fn capacity(&self) -> u64 {
        self.disk.layout.slot * self.disk.layout.slots
    }

    pub(crate) fn reset(&mut self) -> Result<()> {
        if let Some((_, h)) = self.zeroer.take() {
            let _ = h.join();
        }
        *self = RawWal::start(self.disk.clone(), self.id, self.sync)?;
        Ok(())
    }
}

impl Drop for RawWal {
    fn drop(&mut self) {
        if let Some((_, h)) = self.zeroer.take() {
            let _ = h.join();
        }
    }
}

fn header_seq(b: &[u8]) -> Option<u64> {
    (&b[..8] == MAGIC).then(|| u64::from_le_bytes(b[8..16].try_into().expect("8")))
}

impl Store {
    /// Open (or create) the store on a raw NVMe namespace: redb and the WAL
    /// both live on it (see [`crate::nvme`]); no filesystem is involved.
    pub fn open_nvme(ns: Namespace, opts: Options) -> Result<Store> {
        let disk = Disk::open(ns)?;
        let db = redb::Builder::new().create_with_backend(DbBackend(disk.clone()))?;
        Store::open_on(Arc::new(db), crate::wal::WalAt::Raw(disk), opts)
    }
}
