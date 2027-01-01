//! A static S+ tree over sorted `i64` keys: Ragnar Groot Koerkamp's
//! cache-line-packed implicit B-tree.
//!
//! Original design and code: Ragnar Groot Koerkamp, `static-search-tree`
//! (<https://github.com/RagnarGrootKoerkamp/static-search-tree>), written up in
//! "Static search trees: 40× faster than binary search"
//! (<https://curiouscoding.nl/posts/static-search-tree/>). MIT licensed,
//! Copyright (c) 2025 Ragnar Groot Koerkamp; the notice is in
//! `LICENSE-stree` next to this crate's manifest.
//!
//! This is a trimmed copy of the `i64` port in znippy-zoomies (`stree.rs`, as
//! Skade uses it), vendored so the core keeps redb as its only dependency:
//! eight `i64` per node (one 64-byte cache line), branching factor nine, an
//! AVX2 node compare chosen at run time with a portable fallback, and only
//! the one query this crate needs, `lower_bound`.

/// Keys per node, which is also one less than the branching factor.
const B: usize = 8;
/// Fills unused slots; compares above every real key.
const PAD: i64 = i64::MAX;

/// One node: a cache line of keys.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct Node([i64; B]);

/// An immutable S+ tree. Keys must be sorted and below `i64::MAX`.
pub(crate) struct STree64 {
    nodes: Vec<Node>,
    /// Where each layer starts in `nodes`, root first, leaves last.
    offsets: Vec<usize>,
    n: usize,
}

impl STree64 {
    /// Build from a sorted slice in O(n).
    pub(crate) fn new(vals: &[i64]) -> Self {
        debug_assert!(vals.windows(2).all(|w| w[0] <= w[1]), "keys not sorted");
        let n = vals.len();
        let height = height(n);
        let sizes = layer_sizes(n, height);
        let mut offsets = Vec::with_capacity(height);
        let mut acc = 0;
        for &s in &sizes {
            offsets.push(acc);
            acc += s;
        }
        let mut nodes = vec![Node([PAD; B]); acc.max(1)];
        let leaf = offsets[height - 1];
        for (i, &v) in vals.iter().enumerate() {
            nodes[leaf + i / B].0[i % B] = v;
        }
        // Each internal slot holds the first key of the leaf block that
        // starts the subtree to its right.
        for h in (0..height - 1).rev() {
            let o = offsets[h];
            for i in 0..B * sizes[h] {
                let mut k = (i / B) * (B + 1) + i % B + 1;
                for _ in h..height - 2 {
                    k *= B + 1;
                }
                nodes[o + i / B].0[i % B] = if k * B < n { nodes[leaf + k].0[0] } else { PAD };
            }
        }
        STree64 { nodes, offsets, n }
    }

    /// The index of the first key `>= q`, or the number of keys when every
    /// key is below `q` (what `slice::partition_point(|k| *k < q)` returns).
    pub(crate) fn lower_bound(&self, q: i64) -> usize {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: the CPU has AVX2, checked just above.
            return unsafe { self.lower_bound_avx2(q) };
        }
        self.walk(q, count_lt)
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn lower_bound_avx2(&self, q: i64) -> usize {
        // SAFETY: only reached when the CPU has AVX2.
        self.walk(q, |n, q| unsafe { count_lt_avx2(n, q) })
    }

    #[inline(always)]
    fn walk(&self, q: i64, cnt: impl Fn(&Node, i64) -> usize) -> usize {
        let height = self.offsets.len();
        let mut k = 0;
        for h in 0..height - 1 {
            k = k * (B + 1) + cnt(&self.nodes[self.offsets[h] + k], q);
        }
        // Past the last slot of a leaf the answer is the next leaf's start,
        // which `k * B + B` already is.
        let idx = cnt(&self.nodes[self.offsets[height - 1] + k], q);
        (k * B + idx).min(self.n)
    }
}

fn blocks(n: usize) -> usize {
    n.div_ceil(B)
}

fn prev_keys(n: usize) -> usize {
    blocks(n).div_ceil(B + 1) * B
}

fn height(n: usize) -> usize {
    if n <= B {
        1
    } else {
        height(prev_keys(n)) + 1
    }
}

fn layer_size(mut n: usize, h: usize, height: usize) -> usize {
    for _ in h..height - 1 {
        n = prev_keys(n);
    }
    n
}

fn layer_sizes(n: usize, height: usize) -> Vec<usize> {
    (0..height)
        .map(|h| layer_size(n, h, height).div_ceil(B))
        .collect()
}

/// How many keys of the node are below `q`. LLVM vectorises this well.
#[inline(always)]
fn count_lt(node: &Node, q: i64) -> usize {
    node.0.iter().filter(|&&x| x < q).count()
}

/// Two 4-lane compares, packed into one mask, counted with one popcount.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_lt_avx2(node: &Node, q: i64) -> usize {
    use std::arch::x86_64::*;
    // SAFETY: `Node` is 64 bytes, so both 32-byte loads are in bounds.
    unsafe {
        let qv = _mm256_set1_epi64x(q);
        let p = node.0.as_ptr();
        let lo = _mm256_cmpgt_epi64(qv, _mm256_loadu_si256(p as *const __m256i));
        let hi = _mm256_cmpgt_epi64(qv, _mm256_loadu_si256(p.add(4) as *const __m256i));
        let packed = _mm256_packs_epi32(lo, hi);
        (_mm256_movemask_ps(_mm256_castsi256_ps(packed)) as u32).count_ones() as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lower_bound_matches_partition_point() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for n in (0..200).chain([511, 512, 513, 729, 730, 6561, 6562, 59_049, 100_003]) {
            let mut v: Vec<i64> = (0..n).map(|_| (next() % 1_000_000) as i64 * 3).collect();
            v.sort_unstable();
            v.dedup();
            if v.is_empty() {
                continue;
            }
            let t = STree64::new(&v);
            let probe = |q: i64| {
                assert_eq!(
                    t.lower_bound(q),
                    v.partition_point(|k| *k < q),
                    "n={n} q={q}"
                )
            };
            for &k in v.iter().step_by(1 + v.len() / 500) {
                probe(k - 1);
                probe(k);
                probe(k + 1);
            }
            probe(i64::MIN);
            probe(i64::MAX - 1);
            for _ in 0..500 {
                probe((next() % 3_100_000) as i64 - 10);
            }
        }
    }
}
