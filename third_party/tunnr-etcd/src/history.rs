//! The static revision index: the log since the last compaction, held in RAM
//! and indexed by key and revision, so a read at an older revision and a watch
//! replay from one need not decode the on-disk log.
//!
//! The same pattern as Skade's snapshot-id index: an immutable structure built
//! in the background from the durable log every [`REBUILD_EVERY`] commits and
//! swapped in whole; anything above its last revision (the live tail) is read
//! from the redb log as before.
//!
//! Every event has its own revision and the log has no gaps, so revision →
//! event is `events[rev - lo]`. What needs a search is "the events of this key
//! after that revision": each key event gets the composite
//! `key id << 32 | (rev - lo)`, with key ids in key order, and an [`STree64`]
//! over the sorted composites answers it in one `lower_bound`. A key span is a
//! run of key ids, found by binary search in the sorted key list.

use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::span::KeySpan;
use crate::stree::STree64;
use crate::{Event, Kv};

/// Commits between background rebuilds, as Skade's `COMPACT_THRESHOLD`.
pub(crate) const REBUILD_EVERY: u64 = 1024;

/// Revisions per index: the offset must fit the low 32 bits of a composite.
const MAX_EVENTS: usize = 1 << 31;

const OFF_MASK: i64 = 0xffff_ffff;

/// The index and what feeds it. Committed batches are pushed here in
/// revision order; a rebuild folds them into a new index together with the
/// old one's events, so it never reads the database (a thread holding the
/// database open would keep it from being reopened).
#[derive(Default)]
pub(crate) struct Hist {
    index: RwLock<Option<Arc<History>>>,
    /// Committed events not yet in the index.
    pending: Mutex<Vec<Arc<Event>>>,
    /// Commits since the last rebuild was started.
    since: AtomicU64,
    /// A background rebuild is queued or running.
    building: AtomicBool,
    /// Serialises rebuilds, so each one starts from the previous result.
    build: Mutex<()>,
    /// Bumped when the log is replaced (a twin loading a snapshot); a rebuild
    /// that started before is thrown away.
    generation: AtomicU64,
    /// The compaction floor: events below it leave the next index.
    floor: AtomicI64,
    /// Older-revision reads and watch replays the index could not serve,
    /// answered from the on-disk log alone (Skade's live-tail misses).
    tail_misses: AtomicU64,
    disabled: AtomicBool,
}

fn rd<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(|e| e.into_inner())
}

fn wr<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(|e| e.into_inner())
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Hist {
    /// The index, if it holds every event from `from` up to its last one.
    pub(crate) fn covering(&self, from: i64) -> Option<Arc<History>> {
        if self.disabled.load(Ordering::Relaxed) {
            return None;
        }
        match rd(&self.index).clone() {
            Some(i) if i.lo <= from => Some(i),
            _ => {
                self.tail_misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// A committed batch, in revision order after the previous one.
    pub(crate) fn push(&self, events: Vec<Arc<Event>>) {
        lock(&self.pending).extend(events);
    }

    /// Count a commit; true when a rebuild is due.
    pub(crate) fn note_commit(&self) -> bool {
        self.since.fetch_add(1, Ordering::Relaxed) + 1 >= REBUILD_EVERY
    }

    /// Rebuild on a background thread unless one is already queued; then the
    /// next commit asks again.
    pub(crate) fn spawn_rebuild(this: &Arc<Hist>) {
        if this.building.swap(true, Ordering::AcqRel) {
            this.since.store(REBUILD_EVERY, Ordering::Relaxed);
            return;
        }
        this.since.store(0, Ordering::Relaxed);
        let h = Arc::clone(this);
        let spawned = std::thread::Builder::new()
            .name("tunnr-etcd-history".into())
            .spawn(move || {
                h.rebuild();
                h.building.store(false, Ordering::Release);
            });
        if spawned.is_err() {
            this.building.store(false, Ordering::Release);
        }
    }

    /// Fold the pending events into a new index and swap it in.
    pub(crate) fn rebuild(&self) {
        let _b = lock(&self.build);
        let generation = self.generation.load(Ordering::Acquire);
        let old = rd(&self.index).clone();
        let pending = std::mem::take(&mut *lock(&self.pending));
        let floor = self.floor.load(Ordering::Acquire);
        let mut events = match &old {
            Some(o) => {
                let from = floor.clamp(o.lo, o.hi + 1);
                o.events[(from - o.lo) as usize..].to_vec()
            }
            None => Vec::new(),
        };
        events.extend(pending);
        if let Some(cut) = events.iter().position(|e| e.rev() >= floor) {
            events.drain(..cut);
        } else {
            events.clear();
        }
        let built = History::build(events).map(Arc::new);
        let mut slot = wr(&self.index);
        if self.generation.load(Ordering::Acquire) == generation {
            *slot = built;
        }
    }

    /// Install an index built from the on-disk log (at open).
    pub(crate) fn install(&self, h: Option<History>) {
        *wr(&self.index) = h.map(Arc::new);
    }

    pub(crate) fn set_floor(&self, floor: i64) {
        self.floor.fetch_max(floor, Ordering::AcqRel);
    }

    /// The log was replaced; everything indexed or pending is stale.
    pub(crate) fn reset(&self, floor: i64) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let mut slot = wr(&self.index);
        *slot = None;
        lock(&self.pending).clear();
        self.floor.store(floor, Ordering::Release);
    }

    pub(crate) fn span(&self) -> Option<(i64, i64)> {
        rd(&self.index).as_ref().map(|i| (i.lo, i.hi))
    }

    pub(crate) fn len(&self) -> usize {
        rd(&self.index).as_ref().map_or(0, |i| i.events.len())
    }

    pub(crate) fn tail_misses(&self) -> u64 {
        self.tail_misses.load(Ordering::Relaxed)
    }

    pub(crate) fn set_enabled(&self, on: bool) {
        self.disabled.store(!on, Ordering::Relaxed);
    }
}

pub(crate) struct History {
    /// The revision of `events[0]`.
    pub(crate) lo: i64,
    /// The revision of the last event.
    pub(crate) hi: i64,
    /// Shared with the state, the watchers and the batches that made them.
    events: Vec<Arc<Event>>,
    /// Every key the window touches, sorted; a key's id is its position.
    keys: Vec<Arc<[u8]>>,
    /// `key id << 32 | (rev - lo)` for every key event, sorted.
    comp: Vec<i64>,
    tree: Option<STree64>,
}

impl History {
    /// Index `events`, which must be the log in revision order. `None` when
    /// there is nothing to index or the revisions are not contiguous.
    pub(crate) fn build(mut events: Vec<Arc<Event>>) -> Option<History> {
        if events.len() > MAX_EVENTS {
            events.drain(..events.len() - MAX_EVENTS);
        }
        let lo = events.first()?.rev();
        if events
            .iter()
            .enumerate()
            .any(|(i, e)| e.rev() != lo + i as i64)
        {
            return None;
        }
        let hi = lo + events.len() as i64 - 1;
        let mut keys: Vec<Arc<[u8]>> = events
            .iter()
            .filter_map(|e| match &**e {
                Event::Put { key, .. } | Event::Delete { key, .. } => Some(key.clone()),
                _ => None,
            })
            .collect();
        keys.sort_unstable();
        keys.dedup();
        let mut comp: Vec<i64> = events
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                let key = e.key()?;
                let kid = keys.binary_search_by(|k| (**k).cmp(key)).ok()?;
                Some((kid as i64) << 32 | i as i64)
            })
            .collect();
        comp.sort_unstable();
        let tree = (!comp.is_empty()).then(|| STree64::new(&comp));
        Some(History {
            lo,
            hi,
            events,
            keys,
            comp,
            tree,
        })
    }

    /// The ids of the window's keys inside `span`.
    fn kids(&self, span: &KeySpan) -> Range<usize> {
        span.ids_in(&self.keys)
    }

    fn lower_bound(&self, q: i64) -> usize {
        self.tree.as_ref().map_or(0, |t| t.lower_bound(q))
    }

    /// Positions in `events` of key `kid`'s events with revision in `from..=to`.
    fn key_events(&self, kid: usize, from: i64, to: i64) -> impl Iterator<Item = usize> + '_ {
        let kid = kid as i64;
        let start = self.lower_bound(kid << 32 | (from - self.lo));
        let last = to - self.lo;
        self.comp[start..]
            .iter()
            .take_while(move |c| **c >> 32 == kid && (**c & OFF_MASK) <= last)
            .map(|c| (c & OFF_MASK) as usize)
    }

    fn slice(&self, from: i64, to: i64) -> &[Arc<Event>] {
        &self.events[(from - self.lo) as usize..=(to - self.lo) as usize]
    }

    /// Turn `then`, the span's entries as they were at revision `top`, into
    /// the entries as they were at `at` (`lo - 1 <= at < top <= hi`).
    pub(crate) fn undo_to(
        &self,
        then: &mut std::collections::BTreeMap<Arc<[u8]>, Kv>,
        span: &KeySpan,
        at: i64,
        top: i64,
    ) {
        let kids = self.kids(span);
        if (top - at) as usize <= kids.len() {
            for ev in self.slice(at + 1, top).iter().rev() {
                undo(then, span, ev);
            }
            return;
        }
        // A key's value at `at` is what its first change after `at` replaced.
        for kid in kids {
            if let Some(i) = self.key_events(kid, at + 1, top).next() {
                undo(then, span, &self.events[i]);
            }
        }
    }

    /// The key events inside `span` with revision in `from..=to`
    /// (`lo <= from <= to <= hi`), in revision order.
    pub(crate) fn span_events(&self, span: &KeySpan, from: i64, to: i64) -> Vec<Arc<Event>> {
        let kids = self.kids(span);
        let len = (to - from + 1) as usize;
        if kids.len().saturating_mul(4) >= len {
            return self
                .slice(from, to)
                .iter()
                .filter(|e| e.key().is_some_and(|k| span.contains(k)))
                .cloned()
                .collect();
        }
        let mut at: Vec<usize> = kids
            .flat_map(|kid| self.key_events(kid, from, to))
            .collect();
        at.sort_unstable();
        at.into_iter().map(|i| self.events[i].clone()).collect()
    }
}

/// Undo one event on `then`: the key goes back to what the event replaced.
pub(crate) fn undo(
    then: &mut std::collections::BTreeMap<Arc<[u8]>, Kv>,
    span: &KeySpan,
    ev: &Event,
) {
    match ev {
        Event::Put { key, prev, .. } if span.contains(key) => match prev {
            Some(p) => {
                then.insert(key.clone(), p.clone());
            }
            None => {
                then.remove(key);
            }
        },
        Event::Delete { key, prev, .. } if span.contains(key) => {
            then.insert(key.clone(), prev.clone());
        }
        _ => {}
    }
}
