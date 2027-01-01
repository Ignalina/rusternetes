//! **Main → twin replication** over one TCP connection (run it over WireGuard).
//!
//! The twin listens; the main connects. On connect the twin says which
//! revision it holds and which protocol it speaks (`HELLO rev proto`). The
//! main then, while holding its flusher so no batch lands in between:
//!
//! * twin at the main's revision → nothing to send;
//! * twin behind, and the main's log still reaches back to it → the missing
//!   events, in batches, each acked;
//! * twin behind the main's compaction → one `SNAPSHOT` of the whole state;
//! * twin AHEAD of the main → refused: the two have diverged and an operator
//!   has to decide which one is right.
//!
//! From then on every group commit on the main is shipped as one `BATCH`
//! (lease grants and revokes included), every compaction as `COMPACT`, and
//! the main waits for `ACK rev` (the batch's last revision) before the writes
//! return. The main syncs its WAL while the batch is on its way, so a write
//! costs about one sync, not two; the twin appends the batch to its own WAL
//! (the frame's payload is the main's WAL record, byte for byte) and syncs
//! once. A failed or late ack
//! detaches the twin; the write stays durable on the main and the twin catches
//! up on the next attach ([`spawn_twin_link`] keeps re-attaching).
//!
//! Frame: `u32 LE length` (tag + payload) · `u8 tag` · payload. A `BATCH`
//! payload is the event count followed by the events exactly as the log
//! stores them: the main encodes each event once (for its own log and for
//! the frame), catch-up ships log rows without decoding them, and the twin
//! stores the rows it received as they are.

use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::codec::{Batch, Dec, Enc};
use crate::{Error, Result, Role, Snapshot, Store};

const HELLO: u8 = 1;
const BATCH: u8 = 2;
const SNAPSHOT: u8 = 3;
const ACK: u8 = 4;
const REFUSE: u8 = 5;
const COMPACT: u8 = 6;
const MAX_FRAME: usize = 1 << 30;
/// Bumped whenever the frames change. 2: batches, and `HELLO` carries it.
const PROTO: i64 = 3;
/// Catch-up ships the log in batches of at most this many events.
const CATCH_UP_BATCH: usize = 1024;

fn write_frame(w: &mut impl Write, tag: u8, payload: &[u8]) -> Result<()> {
    write_frame_parts(w, tag, payload, &[])
}

/// One frame whose payload is `head` and then `parts` back to back, written
/// without joining them first.
fn write_frame_parts(w: &mut impl Write, tag: u8, head: &[u8], parts: &[&[u8]]) -> Result<()> {
    let n: usize = head.len() + parts.iter().map(|p| p.len()).sum::<usize>();
    let len = u32::try_from(n + 1)
        .ok()
        .filter(|l| *l as usize <= MAX_FRAME)
        .ok_or_else(|| Error::Replication(format!("frame of {n} bytes is too large")))?;
    w.write_all(&len.to_le_bytes())?;
    w.write_all(&[tag])?;
    w.write_all(head)?;
    for p in parts {
        w.write_all(p)?;
    }
    w.flush()?;
    Ok(())
}

/// `Ok(None)` on a clean end of stream before a frame starts.
fn read_frame(r: &mut impl Read) -> Result<Option<(u8, Vec<u8>)>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(Error::Replication(format!("bad frame length {len}")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let tag = buf.remove(0);
    Ok(Some((tag, buf)))
}

fn rev_payload(rev: i64) -> Vec<u8> {
    let mut e = Enc::new();
    e.i64(rev);
    e.finish()
}

fn decode_rev(p: &[u8]) -> Result<i64> {
    let mut d = Dec::new(p);
    let r = d.i64()?;
    d.end()?;
    Ok(r)
}

/// The main's end of an attached twin.
pub(crate) struct TwinConn {
    r: BufReader<TcpStream>,
    w: BufWriter<TcpStream>,
}

impl TwinConn {
    fn expect_ack(&mut self, rev: i64) -> Result<()> {
        match read_frame(&mut self.r)? {
            Some((ACK, p)) if decode_rev(&p)? == rev => Ok(()),
            Some((ACK, p)) => Err(Error::Replication(format!(
                "twin acked {} for {rev}",
                decode_rev(&p)?
            ))),
            Some((REFUSE, p)) => Err(Error::Replication(format!(
                "twin refused: {}",
                String::from_utf8_lossy(&p)
            ))),
            Some((t, _)) => Err(Error::Replication(format!(
                "unexpected frame {t} from twin"
            ))),
            None => Err(Error::Replication("twin closed the link".into())),
        }
    }

    pub(crate) fn ship_compact(&mut self, rev: i64) -> Result<()> {
        write_frame(&mut self.w, COMPACT, &rev_payload(rev))
            .and_then(|()| self.expect_ack(rev))
            .map_err(|e| match e {
                Error::Replication(_) => e,
                other => Error::Replication(other.to_string()),
            })
    }

    /// Ship a batch as encoded for the WAL (count, then events; ascending,
    /// gap-free, the last one at `last_rev`) as one frame, the payload being
    /// those same bytes, and wait for the ack of the last one.
    pub(crate) fn ship_batch(&mut self, payload: &[u8], n: usize, last_rev: i64) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        write_frame(&mut self.w, BATCH, payload)
            .and_then(|()| self.expect_ack(last_rev))
            .map_err(|e| match e {
                Error::Replication(_) => e,
                other => Error::Replication(other.to_string()),
            })
    }

    fn ship_encoded<'a>(
        &mut self,
        rows: impl Iterator<Item = &'a [u8]>,
        n: usize,
        last_rev: i64,
    ) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        let parts: Vec<&[u8]> = rows.collect();
        write_frame_parts(&mut self.w, BATCH, &(n as i64).to_le_bytes(), &parts)
            .and_then(|()| self.expect_ack(last_rev))
            .map_err(|e| match e {
                Error::Replication(_) => e,
                other => Error::Replication(other.to_string()),
            })
    }
}

impl Store {
    /// Connect to the twin at `addr`, bring it up to date, and from now on
    /// ship every write to it before the write returns.
    pub fn attach_twin(&self, addr: impl ToSocketAddrs) -> Result<()> {
        if self.role() != Role::Main {
            return Err(Error::Replication("only a main attaches a twin".into()));
        }
        let addr: SocketAddr = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| Error::Replication("twin address resolved to nothing".into()))?;
        let t = self.ack_timeout();
        let stream = TcpStream::connect_timeout(&addr, t)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(t))?;
        stream.set_write_timeout(Some(t))?;
        let mut conn = TwinConn {
            r: BufReader::new(stream.try_clone()?),
            w: BufWriter::new(stream),
        };

        // No batch may be synced but not yet applied while the twin is
        // brought up to date: stop stage one, and let stage two drain.
        let _w = self.inner.ckpt.lock_wal();
        let _f = self.drained();
        let twin_rev = match read_frame(&mut conn.r)? {
            Some((HELLO, p)) => {
                let mut d = Dec::new(&p);
                let rev = d.i64()?;
                let proto = d.i64().unwrap_or(1);
                if proto != PROTO {
                    return Err(Error::Replication(format!(
                        "twin speaks replication protocol {proto}, this main {PROTO}"
                    )));
                }
                rev
            }
            Some((REFUSE, p)) => {
                return Err(Error::Replication(format!(
                    "twin refused: {}",
                    String::from_utf8_lossy(&p)
                )))
            }
            _ => return Err(Error::Replication("twin sent no HELLO".into())),
        };
        let (cur, compacted) = (self.revision(), self.compacted_revision());
        if twin_rev > cur {
            return Err(Error::Replication(format!(
                "twin is at {twin_rev}, ahead of the main at {cur}: diverged, refusing to attach"
            )));
        }
        if twin_rev < cur {
            if twin_rev + 1 >= compacted {
                for chunk in self.log_rows(twin_rev + 1, cur)?.chunks(CATCH_UP_BATCH) {
                    let last = chunk.last().map_or(cur, |(rev, _)| *rev);
                    conn.ship_encoded(chunk.iter().map(|(_, b)| b.as_slice()), chunk.len(), last)?;
                }
            } else {
                let snap = self.snapshot();
                write_frame(&mut conn.w, SNAPSHOT, &snap.encode())?;
                conn.expect_ack(snap.rev)?;
            }
        }
        self.set_twin(Some(conn));
        Ok(())
    }
}

/// Serve one connection from a main until it closes. The store must be a twin.
pub fn serve_twin_connection(store: &Store, stream: TcpStream) -> Result<()> {
    stream.set_nodelay(true)?;
    let mut r = BufReader::new(stream.try_clone()?);
    let mut w = BufWriter::new(stream);
    if store.role() != Role::Twin {
        write_frame(&mut w, REFUSE, b"this store is not a twin")?;
        return Err(Error::Replication("not a twin".into()));
    }
    let mut hello = Enc::new();
    hello.i64(store.revision());
    hello.i64(PROTO);
    write_frame(&mut w, HELLO, &hello.finish())?;
    loop {
        let Some((tag, p)) = read_frame(&mut r)? else {
            return Ok(());
        };
        let applied = match tag {
            BATCH => {
                // The payload is the main's WAL record; the twin's WAL takes
                // the same bytes.
                let (evs, encoded) = Batch::decode(p)?;
                let last = evs.last().map_or(store.revision(), |e| e.rev());
                store.apply_replicated(evs, encoded).map(|()| last)
            }
            SNAPSHOT => {
                let snap = Snapshot::decode(&p)?;
                let rev = snap.rev;
                store
                    .load_snapshot(snap)
                    .map(|()| rev)
            }
            COMPACT => decode_rev(&p).and_then(|rev| store.compact_replicated(rev).map(|()| rev)),
            t => Err(Error::Replication(format!(
                "unexpected frame {t} from main"
            ))),
        };
        match applied {
            Ok(rev) => write_frame(&mut w, ACK, &rev_payload(rev))?,
            Err(e) => {
                let _ = write_frame(&mut w, REFUSE, e.to_string().as_bytes());
                return Err(e);
            }
        }
    }
}

/// Accept mains on `listener` forever, one at a time. A connection that fails
/// is dropped and the next one is served.
pub fn serve_twin(store: Store, listener: TcpListener) -> Result<()> {
    accept_mains(store, listener, None, Arc::default());
    Ok(())
}

/// The twin's accept loop: **the newest main wins**. A main that died
/// without closing its socket (a power cut, a killed VM) leaves its
/// connection open on the twin, and the twin would sit reading it until TCP
/// gave up hours later, refusing the restarted main all that time. So a new
/// connection shuts the previous one, waits for its thread to finish, and
/// only then is served: two connections never apply at once.
fn accept_mains(
    store: Store,
    listener: TcpListener,
    stop: Option<Arc<AtomicBool>>,
    current: Arc<Mutex<Option<TcpStream>>>,
) {
    let stopped = || stop.as_ref().is_some_and(|s| s.load(Ordering::SeqCst));
    let lock = |c: &Mutex<Option<TcpStream>>| c.lock().unwrap_or_else(|e| e.into_inner()).take();
    let mut serving: Option<JoinHandle<()>> = None;
    for stream in listener.incoming() {
        if stopped() {
            break;
        }
        let Ok(stream) = stream else { continue };
        if let Some(old) = lock(&current) {
            let _ = old.shutdown(std::net::Shutdown::Both);
        }
        if let Some(h) = serving.take() {
            let _ = h.join();
        }
        *current.lock().unwrap_or_else(|e| e.into_inner()) = stream.try_clone().ok();
        // A stop between the accept and the line above leaves no handle
        // for Drop to shut, so look again.
        if stopped() {
            break;
        }
        let st = store.clone();
        serving = Some(std::thread::spawn(move || {
            let _ = serve_twin_connection(&st, stream);
        }));
    }
    if let Some(old) = lock(&current) {
        let _ = old.shutdown(std::net::Shutdown::Both);
    }
    if let Some(h) = serving.take() {
        let _ = h.join();
    }
}

/// [`serve_twin`] on a background thread that can be stopped: dropping the
/// handle closes the listener and the main's connection, so the twin can be
/// restarted on the same file.
pub struct TwinServer {
    stop: Arc<AtomicBool>,
    addr: SocketAddr,
    current: Arc<Mutex<Option<TcpStream>>>,
    handle: Option<JoinHandle<()>>,
}

pub fn spawn_twin_server(store: Store, listener: TcpListener) -> Result<TwinServer> {
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let current: Arc<Mutex<Option<TcpStream>>> = Arc::default();
    let (s, cur) = (stop.clone(), current.clone());
    let handle = std::thread::spawn(move || accept_mains(store, listener, Some(s), cur));
    Ok(TwinServer {
        stop,
        addr,
        current,
        handle: Some(handle),
    })
}

impl TwinServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for TwinServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(s) = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
        // Wake the accept loop.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(1));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// A background thread that keeps the main's twin attached: whenever the
/// link is down it tries again every `retry`. Dropping it stops the thread.
pub struct TwinLink {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

pub fn spawn_twin_link(store: Store, addr: SocketAddr, retry: Duration) -> TwinLink {
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    let handle = std::thread::spawn(move || {
        while !s.load(Ordering::SeqCst) {
            if !store.twin_attached() {
                let _ = store.attach_twin(addr);
            }
            std::thread::sleep(retry);
        }
    });
    TwinLink {
        stop,
        handle: Some(handle),
    }
}

impl Drop for TwinLink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}
