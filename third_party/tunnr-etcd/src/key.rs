//! Key order without libc's `memcmp`.
//!
//! Keys are compared as bytes, the way etcd compares them. `<[u8] as
//! Ord>::cmp` hands that to libc's `memcmp`; musl's is a byte-at-a-time loop,
//! and how fast it runs depends on where the linker happens to place it (a
//! loop across a cache-line boundary made a get 70 % slower with no change to
//! the store's code). Kubernetes keys share long prefixes (`/registry/pods/`),
//! so a lookup compares a dozen of them. [`cmp`] compares eight bytes at a
//! time in plain Rust, the same order on every libc and every link.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::sync::Arc;

/// Byte-wise lexicographic order (exactly `a.cmp(b)` on `[u8]`), eight bytes
/// at a time.
#[inline]
pub(crate) fn cmp(a: &[u8], b: &[u8]) -> Ordering {
    let n = a.len().min(b.len());
    let word = |s: &[u8], i: usize| u64::from_be_bytes(s[i..i + 8].try_into().unwrap());
    let mut i = 0;
    while i + 8 <= n {
        let (x, y) = (word(a, i), word(b, i));
        if x != y {
            return x.cmp(&y);
        }
        i += 8;
    }
    if i < n {
        if n >= 8 {
            // The last eight bytes of the common part, overlapping bytes
            // already found equal.
            let (x, y) = (word(a, n - 8), word(b, n - 8));
            if x != y {
                return x.cmp(&y);
            }
        } else {
            while i < n {
                if a[i] != b[i] {
                    return a[i].cmp(&b[i]);
                }
                i += 1;
            }
        }
    }
    a.len().cmp(&b.len())
}

#[inline]
pub(crate) fn lt(a: &[u8], b: &[u8]) -> bool {
    cmp(a, b) == Ordering::Less
}

/// A key as the store's map holds it: the shared bytes, ordered by [`cmp`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Key(pub(crate) Arc<[u8]>);

impl Ord for Key {
    #[inline]
    fn cmp(&self, o: &Self) -> Ordering {
        cmp(&self.0, &o.0)
    }
}
impl PartialOrd for Key {
    #[inline]
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(Ord::cmp(self, o))
    }
}

/// A borrowed key, for looking up a [`Key`] map by `&[u8]`.
#[derive(Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub(crate) struct K([u8]);

impl K {
    #[inline]
    pub(crate) fn new(b: &[u8]) -> &K {
        // SAFETY: `K` is `repr(transparent)` over `[u8]`.
        unsafe { &*(b as *const [u8] as *const K) }
    }
}

impl Ord for K {
    #[inline]
    fn cmp(&self, o: &Self) -> Ordering {
        cmp(&self.0, &o.0)
    }
}
impl PartialOrd for K {
    #[inline]
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(Ord::cmp(self, o))
    }
}

impl Borrow<K> for Key {
    #[inline]
    fn borrow(&self) -> &K {
        K::new(&self.0)
    }
}

impl From<Arc<[u8]>> for Key {
    fn from(k: Arc<[u8]>) -> Key {
        Key(k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_order_as_slices() {
        let keys: Vec<&[u8]> = vec![
            b"",
            b"\0",
            b"a",
            b"ab",
            b"abcdefg",
            b"abcdefgh",
            b"abcdefgh\0",
            b"abcdefgi",
            b"abcdefghijklmnop",
            b"abcdefghijklmnoq",
            b"abcdefghijklmno",
            b"\xff",
            b"\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            b"/registry/pods/ns7/pod-7",
            b"/registry/pods/ns7/pod-70",
            b"/registry/pods/ns70",
            b"/registry/pods/ns8/",
            b"/registry/pods/ns7/pod-6\xff\xff\xff",
        ];
        for a in &keys {
            for b in &keys {
                assert_eq!(cmp(a, b), a.cmp(b), "{a:?} vs {b:?}");
            }
        }
        // Every pair of short random-ish keys, differing at every position.
        let mut v: Vec<Vec<u8>> = Vec::new();
        for len in 0..20u8 {
            for at in 0..len {
                let mut k: Vec<u8> = (0..len).map(|i| i.wrapping_mul(37)).collect();
                v.push(k.clone());
                k[at as usize] ^= 0x80;
                v.push(k);
            }
        }
        for a in &v {
            for b in &v {
                assert_eq!(cmp(a, b), a.as_slice().cmp(b.as_slice()));
            }
        }
    }
}
