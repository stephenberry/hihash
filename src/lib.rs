//! hihash is a very fast, portable, non-cryptographic hasher for hash tables.
//!
//! It is built for peak hash-table performance on stable Rust: low latency for
//! the lookup that waits on a hash, high throughput across mixed key lengths,
//! identical output on every platform, and integer widths and write order kept
//! distinct. It makes **no** claim of HashDoS resistance: do not use it where
//! an adversary chooses the keys and slow lookups would hurt you, and never
//! for anything cryptographic.
//!
//! # Usage
//!
//! The quickest start is the [`HashMap`] and [`HashSet`] aliases with the
//! [`HashMapExt`] and [`HashSetExt`] traits, which make `new` and
//! `with_capacity` work:
//!
//! ```rust
//! # #[cfg(feature = "std")] {
//! use hihash::{HashMap, HashMapExt};
//!
//! let mut map = HashMap::new();
//! map.insert("answer", 42);
//! assert_eq!(map["answer"], 42);
//! # }
//! ```
//!
//! Any map that takes a [`BuildHasher`](core::hash::BuildHasher) works with
//! [`RandomState`], for example [`hashbrown`](https://docs.rs/hashbrown):
//!
//! ```rust
//! let mut map = hashbrown::HashMap::with_hasher(hihash::RandomState::default());
//! map.insert(7_u32, "seven");
//! ```
//!
//! # Which state to use
//!
//! - [`RandomState`] (8 bytes) gives every map its own per-hasher seed and
//!   shares one process-wide secret. Prefer it: distinct seeds keep copying
//!   entries from one map into another linear rather than quadratic. (On
//!   targets without atomics it falls back to the fixed secrets and a
//!   per-hasher seed taken from the stack address.)
//! - [`FixedState`] (8 bytes) is fully deterministic. Its hashes are the same in
//!   every run and on every platform (see [Portability](#portability)).
//! - [`SeedableRandomState`] (16 bytes) takes both seeds from you, including a
//!   [`SharedSeed`] of your own, so even the collision pattern is yours to pick.
//!
//! # Portability
//!
//! For given seeds, a [`HiHasher`] produces the same `u64` on every target: 64-
//! and 32-bit (`usize` and `isize` are hashed as 64-bit values), little- and
//! big-endian (bytes are read little-endian), with or without a native
//! 64×64→128-bit multiply (the 32-bit path computes the exact product). This
//! covers the hasher; a type's [`Hash`](core::hash::Hash) impl decides what is
//! fed to it, and the standard library does not promise that stays the same
//! across platforms or Rust versions (`[u32]` slices, for example, are hashed
//! as their native-endian bytes). Output may change between hihash versions
//! that are not semver-compatible.
//!
//! # Threads
//!
//! Every state is `Send + Sync + Clone`, so maps built with them can be moved
//! between threads, shared behind locks, or collected in parallel. For
//! example, rayon's `collect` into a `HashMap<K, V, hihash::RandomState>` works
//! as it does for std's map. Maps built on different threads get different
//! per-hasher seeds (a fresh stream per thread, re-seeded for each new thread
//! even when a pool reuses its stack), which keeps merging them fast.
//!
//! # Features
//!
//! - `std` (default): the map and set aliases, and per-thread seed streams.
//!   Without it the crate is `#![no_std]`. hihash itself never allocates, so a
//!   global allocator may itself use a [`RandomState`].
//! - `getrandom`: seed the process-wide secret and the per-hasher seed stream
//!   from the operating system's random source, in addition to address-space
//!   layout and the clock.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

mod bytes;
mod hasher;
mod seed;
mod state;

#[cfg(feature = "std")]
mod convenience;

pub use hasher::HiHasher;
pub use seed::SharedSeed;
pub use state::{FixedState, RandomState, SeedableRandomState};

#[cfg(feature = "std")]
pub use convenience::{HashMap, HashMapExt, HashSet, HashSetExt};

/// Multiplies `x` by `y` into the full 128-bit product and folds that to 64
/// bits by XOR-ing its two halves.
///
/// The middle bits of a product depend on the most input bits, and they sit at
/// the top of the low half and the bottom of the high half, so the fold spreads
/// every input bit across the whole output. The result is exact on every
/// target, which is what makes the hasher portable.
#[inline(always)]
const fn fold(x: u64, y: u64) -> u64 {
    // A native widening multiply is one `mul` on x86-64 and `mul` + `umulh` on
    // AArch64. Pointer width alone is not the test: ILP32 ABIs on 64-bit ISAs
    // have one, while 64-bit SPARC and wasm64 (without `wide-arithmetic`)
    // would lower a `u128` multiply to a library call.
    const NATIVE_WIDE_MUL: bool = cfg!(any(
        all(
            target_pointer_width = "64",
            not(any(target_arch = "sparc64", target_arch = "wasm64"))
        ),
        target_arch = "aarch64",
        target_arch = "x86_64",
        all(target_family = "wasm", target_feature = "wide-arithmetic"),
    ));
    if NATIVE_WIDE_MUL {
        fold_wide(x, y)
    } else {
        fold_narrow(x, y)
    }
}

/// [`fold`] through a `u128` multiply.
#[inline(always)]
const fn fold_wide(x: u64, y: u64) -> u64 {
    let product = (x as u128).wrapping_mul(y as u128);
    (product as u64) ^ ((product >> 64) as u64)
}

/// [`fold`] from four 32×32→64-bit multiplies, for targets without a native
/// widening 64-bit multiply. Every step is exact, so it equals [`fold_wide`].
#[inline(always)]
const fn fold_narrow(x: u64, y: u64) -> u64 {
    const LOW: u64 = 0xffff_ffff;
    let (xl, xh) = (x & LOW, x >> 32);
    let (yl, yh) = (y & LOW, y >> 32);

    // Each partial product of two 32-bit values fits in 64 bits.
    let ll = xl.wrapping_mul(yl);
    let lh = xl.wrapping_mul(yh);
    let hl = xh.wrapping_mul(yl);
    let hh = xh.wrapping_mul(yh);

    // Bits 32..96 of the product before the carry into the high word: three
    // terms below 2^32 each, so no overflow.
    let mid = (ll >> 32).wrapping_add(lh & LOW).wrapping_add(hl & LOW);
    let lo = (ll & LOW) | (mid << 32);
    let hi = hh
        .wrapping_add(lh >> 32)
        .wrapping_add(hl >> 32)
        .wrapping_add(mid >> 32);
    lo ^ hi
}

#[cfg(test)]
mod tests {
    use super::{fold_narrow, fold_wide};

    #[test]
    fn narrow_fold_matches_wide_fold() {
        let edges = [
            0,
            1,
            2,
            0xffff_ffff,
            0x1_0000_0000,
            0x8000_0000_0000_0000,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &x in &edges {
            for &y in &edges {
                assert_eq!(fold_narrow(x, y), fold_wide(x, y), "{x:#x} * {y:#x}");
            }
        }
        // A splitmix64 stream for broad coverage.
        let mut s = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        for _ in 0..100_000 {
            let (x, y) = (next(), next());
            assert_eq!(fold_narrow(x, y), fold_wide(x, y), "{x:#x} * {y:#x}");
        }
    }
}
