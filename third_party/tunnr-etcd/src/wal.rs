//! The write-ahead log: what makes a write durable.
//!
//! Each group-commit batch is appended as one record and the file is
//! `fdatasync`ed once; only then is the batch acknowledged. redb is brought up
//! to date later, by the checkpoint ([`crate::Store`] runs it every
//! [`crate::Options::checkpoint_every`]), in one durable commit for many
//! batches. A record is dropped with its segment once a checkpoint covers it,
//! and on open every record above the checkpointed revision is replayed into
//! redb. This is how etcd does it too: its WAL is what it syncs, and its
//! database is written in the background.
//!
//! Layout: a directory of segments `<seq>.wal`. A segment is preallocated
//! (zeros, written and synced by a background thread before it is needed:
//! 4 MiB for the first, doubling up to 64 MiB), so syncing a record never has to change the file's size or
//! extents: `fdatasync` writes the data and nothing else. A segment starts
//! with a 24-byte header (`TNRWAL01`, its sequence number, and the id of the
//! redb file it belongs to, so a WAL left next to a deleted and recreated
//! database is never replayed into it); then records:
//! `u32 LE length` · `u32 LE crc32c` · payload, the payload being the batch
//! exactly as [`crate::codec::Batch`] encodes it. A zero length ends a
//! segment's records. On open, the first record that is short or fails its
//! checksum ends the log: it was being written when the process died, so it
//! was never acknowledged.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;

use crate::{Error, Result};

pub(crate) const MAGIC: &[u8; 8] = b"TNRWAL01";
pub(crate) const HEADER: u64 = 24;
pub(crate) const RECORD_HEAD: u64 = 8;
/// The first preallocated segment's size; each next one doubles, up to
/// [`SEGMENT_SIZE`]. A store that writes little never zeroes 64 MiB.
const FIRST_SEGMENT: u64 = 4 << 20;
/// The largest segment (and where a grown, not preallocated, one rolls).
pub(crate) const SEGMENT_SIZE: u64 = 64 << 20;
const ZEROS: usize = 1 << 20;

/// Where a store's log lives: a directory of segment files next to the
/// redb file, or (feature `nvme`) a region of a raw NVMe namespace.
pub(crate) enum WalAt {
    Dir(PathBuf),
    #[cfg(feature = "nvme")]
    Raw(Arc<crate::nvme::Disk>),
}

/// The log, on whichever medium. Both keep the same segment format: a
/// 24-byte header, then `length · crc32c · payload` records.
pub(crate) enum Wal {
    File(FileWal),
    #[cfg(feature = "nvme")]
    Raw(crate::nvme::RawWal),
}

impl Wal {
    pub(crate) fn recover(at: &WalAt, id: u64) -> Result<Recovered> {
        match at {
            WalAt::Dir(d) => FileWal::recover(d, id),
            #[cfg(feature = "nvme")]
            WalAt::Raw(disk) => crate::nvme::RawWal::recover(disk, id),
        }
    }

    pub(crate) fn start(at: &WalAt, id: u64, sync: bool, prealloc: bool) -> Result<Wal> {
        match at {
            WalAt::Dir(d) => Ok(Wal::File(FileWal::start(d, id, sync, prealloc)?)),
            #[cfg(feature = "nvme")]
            WalAt::Raw(disk) => {
                let _ = prealloc; // a raw region is preallocated by nature
                Ok(Wal::Raw(crate::nvme::RawWal::start(
                    disk.clone(),
                    id,
                    sync,
                )?))
            }
        }
    }

    pub(crate) fn append(&mut self, payload: &[u8], last_rev: i64) -> Result<()> {
        match self {
            Wal::File(w) => w.append(payload, last_rev),
            #[cfg(feature = "nvme")]
            Wal::Raw(w) => w.append(payload, last_rev),
        }
    }

    pub(crate) fn sync(&mut self) -> Result<()> {
        match self {
            Wal::File(w) => w.sync(),
            #[cfg(feature = "nvme")]
            Wal::Raw(w) => w.sync(),
        }
    }

    pub(crate) fn release(&mut self, rev: i64) -> Result<()> {
        match self {
            Wal::File(w) => w.release(rev),
            #[cfg(feature = "nvme")]
            Wal::Raw(w) => w.release(rev),
        }
    }

    /// Where the checkpoint publishes the revision redb holds durably, for a
    /// bounded log that waits for room.
    pub(crate) fn durable_hint(&self) -> Option<Arc<std::sync::atomic::AtomicI64>> {
        match self {
            Wal::File(_) => None,
            #[cfg(feature = "nvme")]
            Wal::Raw(w) => Some(w.durable_hint()),
        }
    }

    /// How many bytes the log can hold, when it is bounded (a raw region).
    pub(crate) fn capacity(&self) -> Option<u64> {
        match self {
            Wal::File(_) => None,
            #[cfg(feature = "nvme")]
            Wal::Raw(w) => Some(w.capacity()),
        }
    }

    pub(crate) fn reset(&mut self) -> Result<()> {
        match self {
            Wal::File(w) => w.reset(),
            #[cfg(feature = "nvme")]
            Wal::Raw(w) => w.reset(),
        }
    }
}

/// Parse the records of one segment (`data` from its first byte): every
/// complete one, up to the first short, zero-length or corrupt record.
/// Returns them and whether the end of `data` cut the walk short (so the
/// caller can read more).
pub(crate) fn parse_records(data: &[u8], from: usize, out: &mut Vec<Vec<u8>>) -> (usize, bool) {
    let mut p = from;
    loop {
        if p + RECORD_HEAD as usize > data.len() {
            return (p, true);
        }
        let len = u32::from_le_bytes(data[p..p + 4].try_into().expect("4")) as usize;
        let crc = u32::from_le_bytes(data[p + 4..p + 8].try_into().expect("4"));
        let body = p + RECORD_HEAD as usize;
        if len == 0 {
            return (p, false);
        }
        if body + len > data.len() {
            return (p, true);
        }
        if crc32c(&data[body..body + len]) != crc {
            return (p, false);
        }
        out.push(data[body..body + len].to_vec());
        p = body + len;
    }
}

pub(crate) struct FileWal {
    dir: PathBuf,
    id: u64,
    sync: bool,
    prealloc: bool,
    active: Segment,
    /// Full segments still needed: `(seq, last revision in it)`.
    sealed: Vec<(u64, i64)>,
    /// The next preallocated segment, being prepared in the background.
    spare: Option<Spare>,
    /// The size the next preallocated segment gets.
    next_size: u64,
}

struct Segment {
    seq: u64,
    file: Arc<File>,
    /// Where the next record goes.
    off: u64,
    /// Bytes the file holds (preallocated or not).
    size: u64,
    last_rev: i64,
}

struct Spare {
    size: u64,
    rx: mpsc::Receiver<io::Result<File>>,
    handle: JoinHandle<()>,
}

/// What a recovering open found: every complete record, in order.
pub(crate) struct Recovered {
    pub(crate) records: Vec<Vec<u8>>,
}

fn seg_path(dir: &Path, seq: u64) -> PathBuf {
    dir.join(format!("{seq:016}.wal"))
}

fn spare_path(dir: &Path) -> PathBuf {
    dir.join("spare.tmp")
}

fn segments(dir: &Path) -> Result<Vec<u64>> {
    let mut seqs = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if let Some(seq) = name.strip_suffix(".wal").and_then(|s| s.parse().ok()) {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    Ok(seqs)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// A segment file of `size` zero bytes, synced, so later writes into it only
/// change data.
fn prepare(path: &Path, size: u64) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    let zeros = vec![0u8; ZEROS];
    let mut w = &file;
    let mut left = size;
    while left > 0 {
        let n = left.min(ZEROS as u64) as usize;
        w.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    file.sync_all()?;
    Ok(file)
}

impl FileWal {
    /// Read every complete record in `dir` (creating it if needed). The log
    /// is not opened for writing yet: [`Wal::start`] does that once the
    /// records are safely in redb.
    pub(crate) fn recover(dir: &Path, id: u64) -> Result<Recovered> {
        fs::create_dir_all(dir)?;
        let mut records = Vec::new();
        for seq in segments(dir)? {
            let data = fs::read(seg_path(dir, seq))?;
            if data.len() < HEADER as usize
                || &data[..8] != MAGIC
                || data[16..24] != id.to_le_bytes()
            {
                // A segment whose header never made it (nothing in it was
                // acknowledged), or one of another database.
                continue;
            }
            parse_records(&data, HEADER as usize, &mut records);
        }
        Ok(Recovered { records })
    }

    /// Drop every old segment (their records are in redb now) and start a
    /// fresh log. `sync` off skips the `fdatasync` (tests only); `prealloc`
    /// off grows plain files instead (to measure what preallocation buys).
    pub(crate) fn start(dir: &Path, id: u64, sync: bool, prealloc: bool) -> Result<FileWal> {
        fs::create_dir_all(dir)?;
        let old = segments(dir)?;
        let seq = old.last().map_or(1, |s| s + 1);
        let _ = fs::remove_file(spare_path(dir));
        let mut wal = FileWal {
            dir: dir.to_path_buf(),
            id,
            sync,
            prealloc,
            active: Segment {
                seq,
                file: Arc::new(File::create(seg_path(dir, seq))?),
                off: 0,
                size: 0,
                last_rev: 0,
            },
            sealed: Vec::new(),
            spare: None,
            next_size: FIRST_SEGMENT,
        };
        let first = wal.new_segment(seq, 0)?;
        wal.active = first;
        for s in old {
            fs::remove_file(seg_path(dir, s))?;
        }
        sync_dir(dir)?;
        wal.prepare_spare();
        Ok(wal)
    }

    fn prepare_spare(&mut self) {
        if !self.prealloc || self.spare.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let path = spare_path(&self.dir);
        let size = self.next_size;
        let spawned = std::thread::Builder::new()
            .name("tunnr-etcd-wal-spare".into())
            .spawn(move || {
                let _ = tx.send(prepare(&path, size));
            });
        if let Ok(handle) = spawned {
            self.spare = Some(Spare { size, rx, handle });
        }
    }

    /// A segment `seq` big enough for a first record of `need` bytes: the
    /// prepared spare when it fits, otherwise one made here.
    fn new_segment(&mut self, seq: u64, need: u64) -> Result<Segment> {
        let path = seg_path(&self.dir, seq);
        let spare = match self.spare.take() {
            Some(s) if HEADER + need <= s.size => Some(s),
            Some(s) => {
                // Too small for this record: let it finish, then drop it.
                let _ = s.handle.join();
                let _ = fs::remove_file(spare_path(&self.dir));
                None
            }
            None => None,
        };
        let (file, size) = match spare {
            Some(spare) => {
                let file = spare
                    .rx
                    .recv()
                    .map_err(|_| Error::Io(io::Error::other("WAL spare segment thread died")))??;
                let _ = spare.handle.join();
                fs::rename(spare_path(&self.dir), &path)?;
                (file, spare.size)
            }
            None if self.prealloc => {
                let size = self.next_size.max(HEADER + need);
                (prepare(&path, size)?, size)
            }
            None => (
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&path)?,
                0,
            ),
        };
        let mut header = [0u8; HEADER as usize];
        header[..8].copy_from_slice(MAGIC);
        header[8..16].copy_from_slice(&seq.to_le_bytes());
        header[16..].copy_from_slice(&self.id.to_le_bytes());
        file.write_all_at(&header, 0)?;
        file.sync_data()?;
        // The new name must survive a crash before a record in it is acked.
        sync_dir(&self.dir)?;
        Ok(Segment {
            seq,
            file: Arc::new(file),
            off: HEADER,
            size: size.max(HEADER),
            last_rev: 0,
        })
    }

    /// Append one record (not yet durable: see [`Wal::sync`]). `last_rev` is
    /// the batch's last revision, so a checkpoint knows when a segment is no
    /// longer needed.
    pub(crate) fn append(&mut self, payload: &[u8], last_rev: i64) -> Result<()> {
        let len = u32::try_from(payload.len())
            .map_err(|_| Error::Invalid("batch too large for one WAL record".into()))?;
        let need = RECORD_HEAD + payload.len() as u64;
        if self.prealloc && self.active.off + need > self.active.size {
            self.roll(need)?;
        }
        let mut head = [0u8; RECORD_HEAD as usize];
        head[..4].copy_from_slice(&len.to_le_bytes());
        head[4..].copy_from_slice(&crc32c(payload).to_le_bytes());
        let off = self.active.off;
        let f = &self.active.file;
        f.write_all_at(&head, off)?;
        f.write_all_at(payload, off + RECORD_HEAD)?;
        self.active.off += need;
        self.active.size = self.active.size.max(self.active.off);
        self.active.last_rev = last_rev;
        if !self.prealloc && self.active.off >= SEGMENT_SIZE {
            // A grown segment rolls once it reaches the same size.
            self.roll(0)?;
        }
        Ok(())
    }

    /// Make every appended record durable: one `fdatasync`.
    pub(crate) fn sync(&self) -> Result<()> {
        if self.sync {
            self.active.file.sync_data()?;
        }
        Ok(())
    }

    fn roll(&mut self, need: u64) -> Result<()> {
        // What is in the full segment must be durable before the log moves
        // on: recovery reads segments in order.
        self.active.file.sync_data()?;
        let seq = self.active.seq + 1;
        let next = self.new_segment(seq, need)?;
        let full = std::mem::replace(&mut self.active, next);
        self.sealed.push((full.seq, full.last_rev));
        self.next_size = (self.next_size * 2).min(SEGMENT_SIZE);
        self.prepare_spare();
        Ok(())
    }

    /// A checkpoint made every revision up to `rev` durable in redb: drop
    /// the full segments that hold nothing above it.
    pub(crate) fn release(&mut self, rev: i64) -> Result<()> {
        let mut kept = Vec::with_capacity(self.sealed.len());
        for (seq, last) in std::mem::take(&mut self.sealed) {
            if last <= rev {
                let _ = fs::remove_file(seg_path(&self.dir, seq));
            } else {
                kept.push((seq, last));
            }
        }
        self.sealed = kept;
        Ok(())
    }

    /// Replace the whole log with an empty one (a twin loaded a snapshot that
    /// redb now holds durably).
    pub(crate) fn reset(&mut self) -> Result<()> {
        let fresh = FileWal::start(&self.dir, self.id, self.sync, self.prealloc)?;
        if let Some(spare) = self.spare.take() {
            let _ = spare.handle.join();
        }
        *self = fresh;
        Ok(())
    }
}

impl Drop for FileWal {
    fn drop(&mut self) {
        if let Some(spare) = self.spare.take() {
            let _ = spare.handle.join();
        }
    }
}

/// CRC-32C (Castagnoli), as etcd's WAL uses: the SSE4.2 instruction where the
/// CPU has it, a table otherwise.
pub(crate) fn crc32c(data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            // SAFETY: the CPU supports SSE4.2, checked just above.
            return unsafe { crc32c_sse42(data) };
        }
    }
    crc32c_table(data)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(data: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut crc: u64 = 0xffff_ffff;
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        crc = _mm_crc32_u64(crc, u64::from_le_bytes(c.try_into().expect("8")));
    }
    let mut crc = crc as u32;
    for &b in chunks.remainder() {
        crc = _mm_crc32_u8(crc, b);
    }
    !crc
}

fn crc32c_table(data: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0x82f6_3b78 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        t
    });
    let mut crc = !0u32;
    for &b in data {
        crc = t[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_the_reference() {
        // RFC 3720's check value, and both implementations agree.
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c_table(b"123456789"), 0xe306_9283);
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        for n in [0, 1, 7, 8, 9, 63, 64, 999, 1000] {
            assert_eq!(crc32c(&data[..n]), crc32c_table(&data[..n]), "len {n}");
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tunnr-wal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn records_survive_and_a_torn_tail_ends_the_log() {
        for prealloc in [true, false] {
            let dir = tmp(&format!("torn-{prealloc}"));
            {
                let mut w = FileWal::start(&dir, 9, true, prealloc).unwrap();
                for i in 0..5i64 {
                    w.append(&vec![i as u8; 100 + i as usize], i + 1).unwrap();
                }
                w.sync().unwrap();
            }
            let got = FileWal::recover(&dir, 9).unwrap().records;
            assert_eq!(got.len(), 5);
            assert_eq!(got[3], vec![3u8; 103]);

            // Tear the last record: flip a byte in its body.
            let seg = seg_path(&dir, segments(&dir).unwrap()[0]);
            let data = fs::read(&seg).unwrap();
            let last_body =
                HEADER as usize + (0..4).map(|i| 8 + 100 + i).sum::<usize>() + RECORD_HEAD as usize;
            let f = OpenOptions::new().write(true).open(&seg).unwrap();
            f.write_all_at(&[data[last_body] ^ 0xff], last_body as u64)
                .unwrap();
            let got = FileWal::recover(&dir, 9).unwrap().records;
            assert_eq!(
                got.len(),
                4,
                "the torn record and nothing after it is dropped"
            );
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn segments_roll_and_release() {
        let dir = tmp("roll");
        let mut w = FileWal::start(&dir, 9, false, false).unwrap();
        let big = vec![7u8; 1 << 20];
        for i in 0..70i64 {
            w.append(&big, i + 1).unwrap();
        }
        assert!(segments(&dir).unwrap().len() >= 2);
        let got = FileWal::recover(&dir, 9).unwrap().records;
        assert_eq!(got.len(), 70);
        w.release(70).unwrap();
        assert_eq!(
            segments(&dir).unwrap().len(),
            1,
            "only the active segment stays"
        );
        drop(w);
        let _ = fs::remove_dir_all(&dir);
    }
}
