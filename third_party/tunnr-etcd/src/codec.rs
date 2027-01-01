//! A tiny binary codec for entries, events and twin frames.
//!
//! Fixed-width little-endian integers and length-prefixed byte strings. It is
//! hand-written so the crate needs no serde: redb is its only dependency.

use std::ops::Range;
use std::sync::Arc;

use crate::{Error, Event, Kv};

/// One event encoded on its own (tests; the store encodes whole batches with
/// [`Batch`]).
#[cfg(test)]
pub(crate) struct Encoded {
    bytes: Vec<u8>,
    entry: Option<Range<usize>>,
}

#[cfg(test)]
impl Encoded {
    pub(crate) fn row(&self) -> Row<'_> {
        Row {
            bytes: &self.bytes,
            entry: self.entry.clone(),
        }
    }
}

/// An encoded event, borrowed: from a batch built here, or straight out of
/// the main's frame on a twin. Persisted as is.
pub(crate) struct Row<'a> {
    pub(crate) bytes: &'a [u8],
    entry: Option<Range<usize>>,
}

impl Row<'_> {
    /// A put's entry, encoded as the `kv` table stores it.
    pub(crate) fn entry(&self) -> Result<&[u8], Error> {
        self.entry
            .clone()
            .and_then(|r| self.bytes.get(r))
            .ok_or_else(|| Error::Corrupt("put row without an entry".into()))
    }
}

pub(crate) struct Enc(Vec<u8>);

impl Enc {
    pub(crate) fn new() -> Self {
        Enc(Vec::with_capacity(64))
    }
    pub(crate) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub(crate) fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(&(b.len() as u64).to_le_bytes());
        self.0.extend_from_slice(b);
    }
    pub(crate) fn kv(&mut self, kv: &Kv) {
        self.i64(kv.create_rev);
        self.i64(kv.mod_rev);
        self.i64(kv.version);
        self.i64(kv.lease);
        self.bytes(&kv.value);
    }
    /// Encode `ev`; for a put, returns where its entry sits.
    pub(crate) fn event(&mut self, ev: &Event) -> Option<Range<usize>> {
        let mut entry = None;
        match ev {
            Event::Put { rev, key, kv, prev } => {
                self.u8(1);
                self.i64(*rev);
                self.bytes(key);
                let at = self.0.len();
                self.kv(kv);
                entry = Some(at..self.0.len());
                match prev {
                    Some(p) => {
                        self.u8(1);
                        self.kv(p);
                    }
                    None => self.u8(0),
                }
            }
            Event::Delete { rev, key, prev } => {
                self.u8(2);
                self.i64(*rev);
                self.bytes(key);
                self.kv(prev);
            }
            Event::LeaseGrant { rev, id, ttl } => {
                self.u8(3);
                self.i64(*rev);
                self.i64(*id);
                self.i64(*ttl);
            }
            Event::LeaseRevoke { rev, id } => {
                self.u8(4);
                self.i64(*rev);
                self.i64(*id);
            }
        }
        entry
    }
    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub(crate) struct Dec<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Dec<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Dec { b, p: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .p
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| Error::Corrupt(format!("short record: need {n} bytes at {}", self.p)))?;
        let s = &self.b[self.p..end];
        self.p = end;
        Ok(s)
    }
    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn i64(&mut self) -> Result<i64, Error> {
        Ok(i64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = u64::from_le_bytes(self.take(8)?.try_into().expect("8 bytes"));
        let n = usize::try_from(n).map_err(|_| Error::Corrupt("length overflows usize".into()))?;
        self.take(n)
    }
    pub(crate) fn key(&mut self) -> Result<Arc<[u8]>, Error> {
        Ok(self.bytes()?.into())
    }
    pub(crate) fn kv(&mut self) -> Result<Kv, Error> {
        Ok(Kv {
            create_rev: self.i64()?,
            mod_rev: self.i64()?,
            version: self.i64()?,
            lease: self.i64()?,
            value: self.bytes()?.into(),
        })
    }
    pub(crate) fn event(&mut self) -> Result<Event, Error> {
        self.event_row().map(|(ev, _)| ev)
    }
    /// The next event and its encoded form, borrowed from the input.
    pub(crate) fn event_row(&mut self) -> Result<(Event, Row<'a>), Error> {
        let start = self.p;
        let mut entry = None;
        let ev = self.event_at(start, &mut entry)?;
        let row = Row {
            bytes: &self.b[start..self.p],
            entry,
        };
        Ok((ev, row))
    }
    fn event_at(&mut self, start: usize, entry: &mut Option<Range<usize>>) -> Result<Event, Error> {
        match self.u8()? {
            1 => {
                let rev = self.i64()?;
                let key = self.key()?;
                let at = self.p - start;
                let kv = self.kv()?;
                *entry = Some(at..self.p - start);
                let prev = match self.u8()? {
                    0 => None,
                    1 => Some(self.kv()?),
                    t => return Err(Error::Corrupt(format!("bad prev tag {t}"))),
                };
                Ok(Event::Put { rev, key, kv, prev })
            }
            2 => Ok(Event::Delete {
                rev: self.i64()?,
                key: self.key()?,
                prev: self.kv()?,
            }),
            3 => Ok(Event::LeaseGrant {
                rev: self.i64()?,
                id: self.i64()?,
                ttl: self.i64()?,
            }),
            4 => Ok(Event::LeaseRevoke {
                rev: self.i64()?,
                id: self.i64()?,
            }),
            t => Err(Error::Corrupt(format!("bad event tag {t}"))),
        }
    }
    pub(crate) fn end(&self) -> Result<(), Error> {
        if self.p == self.b.len() {
            Ok(())
        } else {
            Err(Error::Corrupt(format!(
                "{} trailing bytes",
                self.b.len() - self.p
            )))
        }
    }
}

pub(crate) fn encode_kv(kv: &Kv) -> Vec<u8> {
    let mut e = Enc::new();
    e.kv(kv);
    e.finish()
}

pub(crate) fn decode_kv(b: &[u8]) -> Result<Kv, Error> {
    let mut d = Dec::new(b);
    let kv = d.kv()?;
    d.end()?;
    Ok(kv)
}

#[cfg(test)]
pub(crate) fn encode_event(ev: &Event) -> Encoded {
    let mut e = Enc::new();
    let entry = e.event(ev);
    Encoded {
        bytes: e.finish(),
        entry,
    }
}

/// A batch of events encoded once into one buffer: the event count, then the
/// events back to back. These exact bytes are the WAL record, the twin's
/// `BATCH` frame payload, and (row by row) the log rows the checkpoint
/// writes, so a batch is never encoded twice.
pub(crate) struct Batch {
    pub(crate) payload: Vec<u8>,
    /// Each event's row inside `payload`, and where a put's entry sits in it.
    spans: Vec<(Range<usize>, Option<Range<usize>>)>,
}

impl Batch {
    pub(crate) fn encode<'a>(events: impl ExactSizeIterator<Item = &'a Event>) -> Batch {
        let mut e = Enc(Vec::with_capacity(64 * events.len() + 8));
        e.i64(events.len() as i64);
        let mut spans = Vec::with_capacity(events.len());
        for ev in events {
            let start = e.0.len();
            let entry = e.event(ev).map(|r| r.start - start..r.end - start);
            spans.push((start..e.0.len(), entry));
        }
        Batch {
            payload: e.0,
            spans,
        }
    }

    /// Parse a payload made by [`Batch::encode`] (a twin frame or a WAL
    /// record), keeping the bytes as they are.
    pub(crate) fn decode(payload: Vec<u8>) -> Result<(Vec<Event>, Batch), Error> {
        let mut d = Dec::new(&payload);
        let n = d.i64()?;
        let cap = n.clamp(0, 1 << 16) as usize;
        let (mut evs, mut spans) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
        for _ in 0..n {
            let start = d.p;
            let mut entry = None;
            let ev = d.event_at(start, &mut entry)?;
            evs.push(ev);
            spans.push((start..d.p, entry));
        }
        d.end()?;
        Ok((evs, Batch { payload, spans }))
    }

    pub(crate) fn len(&self) -> usize {
        self.spans.len()
    }

    pub(crate) fn row(&self, i: usize) -> Row<'_> {
        let (r, entry) = &self.spans[i];
        Row {
            bytes: &self.payload[r.clone()],
            entry: entry.clone(),
        }
    }

    pub(crate) fn rows(&self) -> impl Iterator<Item = Row<'_>> {
        (0..self.len()).map(|i| self.row(i))
    }

    /// The same batch without its first `skip` events (re-encoded only when
    /// something is skipped: a twin receiving a batch it partly holds).
    pub(crate) fn skip(self, skip: usize) -> Batch {
        if skip == 0 {
            return self;
        }
        let mut e = Enc(Vec::with_capacity(self.payload.len()));
        e.i64(self.len().saturating_sub(skip) as i64);
        let mut spans = Vec::new();
        for (r, entry) in self.spans.iter().skip(skip) {
            let start = e.0.len();
            e.0.extend_from_slice(&self.payload[r.clone()]);
            spans.push((start..e.0.len(), entry.clone()));
        }
        Batch {
            payload: e.0,
            spans,
        }
    }
}

pub(crate) fn decode_event(b: &[u8]) -> Result<Event, Error> {
    let mut d = Dec::new(b);
    let ev = d.event()?;
    d.end()?;
    Ok(ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_round_trip() {
        let kv = Kv {
            value: b"{\"a\":1}".as_slice().into(),
            create_rev: 3,
            mod_rev: 7,
            version: 2,
            lease: 9,
        };
        for ev in [
            Event::Put {
                rev: 7,
                key: b"/registry/pods/default/p".as_slice().into(),
                kv: kv.clone(),
                prev: None,
            },
            Event::Put {
                rev: 8,
                key: b"k".as_slice().into(),
                kv: kv.clone(),
                prev: Some(kv.clone()),
            },
            Event::Delete {
                rev: 9,
                key: b"k".as_slice().into(),
                prev: kv.clone(),
            },
            Event::LeaseGrant {
                rev: 10,
                id: 9,
                ttl: 60,
            },
            Event::LeaseRevoke { rev: 11, id: 9 },
        ] {
            let enc = encode_event(&ev);
            assert_eq!(decode_event(&enc.bytes).unwrap(), ev);
            if let Event::Put { kv, .. } = &ev {
                assert_eq!(decode_kv(enc.row().entry().unwrap()).unwrap(), *kv);
            }
        }
    }

    #[test]
    fn truncated_records_are_refused_not_misread() {
        let kv = Kv {
            value: b"abc".as_slice().into(),
            create_rev: 1,
            mod_rev: 1,
            version: 1,
            lease: 0,
        };
        let b = encode_kv(&kv);
        for n in 0..b.len() {
            assert!(decode_kv(&b[..n]).is_err(), "prefix of {n} bytes decoded");
        }
        let mut long = b.clone();
        long.push(0);
        assert!(decode_kv(&long).is_err());
    }
}
