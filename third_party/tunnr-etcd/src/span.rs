//! Key spans: one key, a prefix, or a half-open range, compared as bytes the
//! way etcd compares keys.

use std::collections::BTreeMap;
use std::ops::Bound;

use crate::key::{self, Key, K};
use crate::Kv;

/// Which keys a read, a delete or a watch covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySpan {
    start: Vec<u8>,
    end: End,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum End {
    /// Only `start` itself.
    Single,
    /// `start <= k < end`.
    Before(Vec<u8>),
    /// `start <= k`.
    Unbounded,
}

impl KeySpan {
    /// Exactly one key.
    pub fn key(k: impl AsRef<[u8]>) -> Self {
        KeySpan {
            start: k.as_ref().to_vec(),
            end: End::Single,
        }
    }

    /// Every key starting with `p`. The empty prefix covers every key.
    pub fn prefix(p: impl AsRef<[u8]>) -> Self {
        let p = p.as_ref();
        KeySpan {
            start: p.to_vec(),
            end: match prefix_end(p) {
                Some(e) => End::Before(e),
                None => End::Unbounded,
            },
        }
    }

    /// `start <= k < end`.
    pub fn range(start: impl AsRef<[u8]>, end: impl AsRef<[u8]>) -> Self {
        KeySpan {
            start: start.as_ref().to_vec(),
            end: End::Before(end.as_ref().to_vec()),
        }
    }

    /// Every key from `start` on.
    pub fn from(start: impl AsRef<[u8]>) -> Self {
        KeySpan {
            start: start.as_ref().to_vec(),
            end: End::Unbounded,
        }
    }

    /// etcd's `key` + `range_end` convention: an empty `range_end` is the
    /// single key, `"\0"` means every key from `key` on, anything else is the
    /// half-open range.
    pub fn etcd(key: &[u8], range_end: &[u8]) -> Self {
        match range_end {
            [] => KeySpan::key(key),
            [0] => KeySpan::from(key),
            end => KeySpan::range(key, end),
        }
    }

    pub fn contains(&self, k: &[u8]) -> bool {
        !key::lt(k, &self.start) && self.below_end(k)
    }

    fn below_end(&self, k: &[u8]) -> bool {
        match &self.end {
            End::Single => !key::lt(&self.start, k),
            End::Before(e) => key::lt(k, e),
            End::Unbounded => true,
        }
    }

    /// The positions in sorted `keys` of the keys inside the span.
    pub(crate) fn ids_in(&self, keys: &[std::sync::Arc<[u8]>]) -> std::ops::Range<usize> {
        let a = keys.partition_point(|k| key::lt(k, &self.start));
        a..a + keys[a..].partition_point(|k| self.below_end(k))
    }

    /// The entries of `map` inside the span, in key order.
    pub(crate) fn iter<'a>(
        &'a self,
        map: &'a BTreeMap<Key, Kv>,
    ) -> impl Iterator<Item = (&'a std::sync::Arc<[u8]>, &'a Kv)> + 'a {
        map.range::<K, _>((Bound::Included(K::new(&self.start)), Bound::Unbounded))
            .map(|(k, v)| (&k.0, v))
            .take_while(move |(k, _)| self.below_end(k))
    }
}

/// The smallest key greater than every key with prefix `p`, or `None` when no
/// such key exists (`p` is empty or all `0xff`).
fn prefix_end(p: &[u8]) -> Option<Vec<u8>> {
    let mut e = p.to_vec();
    while let Some(last) = e.pop() {
        if last < 0xff {
            e.push(last + 1);
            return Some(e);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans_follow_etcd_rules() {
        let p = KeySpan::prefix("/registry/pods/");
        assert!(p.contains(b"/registry/pods/a"));
        assert!(!p.contains(b"/registry/pods"));
        assert!(!p.contains(b"/registry/podsX"));
        assert!(KeySpan::prefix("").contains(b"anything"));
        assert!(KeySpan::etcd(b"a", b"").contains(b"a"));
        assert!(!KeySpan::etcd(b"a", b"").contains(b"ab"));
        assert!(KeySpan::etcd(b"b", b"\0").contains(b"zzz"));
        assert!(!KeySpan::etcd(b"b", b"\0").contains(b"a"));
        assert!(KeySpan::etcd(b"a", b"c").contains(b"b"));
        assert!(!KeySpan::etcd(b"a", b"c").contains(b"c"));
        assert_eq!(prefix_end(b"a\xff"), Some(b"b".to_vec()));
        assert_eq!(prefix_end(b"\xff\xff"), None);
    }
}
