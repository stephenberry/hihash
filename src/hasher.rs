//! [`HiHasher`], the [`Hasher`] implementation.

use core::hash::Hasher;

use crate::bytes::hash_bytes;
use crate::fold;
use crate::seed::{SharedSeed, condition_seed, prepare_seed};

/// The hihash [`Hasher`].
///
/// Usually made by a [`BuildHasher`](core::hash::BuildHasher) such as
/// [`RandomState`](crate::RandomState) or [`FixedState`](crate::FixedState)
/// rather than by hand.
///
/// # How it works
///
/// An accumulator starts at the per-hasher seed. Integer writes collect in a
/// 16-byte buffer, which is multiplied into the accumulator only when the next
/// write does not fit, so a key of up to 16 integer bytes costs one multiply,
/// in `finish`. A full buffer waits for the next write rather than being
/// absorbed at once: on a run of small writes, that keeps one branch per write
/// where it is not inlined away. Byte-string writes are hashed straight into
/// the accumulator.
///
/// The order and widths of writes stay distinguishable: every operation draws
/// its secret from a table indexed by how many integer bytes are pending, so
/// `1u8` and `1u16`, a `u64` followed by a string and the string followed by
/// the `u64`, or a flushed buffer and an unflushed one, hash differently.
#[derive(Clone)]
pub struct HiHasher<'a> {
    /// Everything absorbed so far, starting from the per-hasher seed.
    acc: u64,
    /// Pending integer bytes, least significant first.
    pending: u128,
    /// How many bytes of `pending` are filled, 0 to 16. A full buffer is
    /// absorbed by the next write, or by `finish`.
    pending_len: u8,
    seeds: &'a SharedSeed,
}

impl<'a> HiHasher<'a> {
    /// Creates a hasher from a per-hasher seed and shared secrets.
    ///
    /// Any seed works, `0` and `u64::MAX` included: it is mixed before use, so
    /// distinct seeds make unrelated hashers. The states hash exactly like
    /// this: [`SeedableRandomState::with_seed(s, shared)`] and, with the fixed
    /// secrets, [`FixedState::with_seed(s)`].
    ///
    /// The mix costs two multiplies, which a constant seed folds away at
    /// compile time. The states mix their seed once, when made, so building
    /// hashers from them costs nothing.
    ///
    /// [`SeedableRandomState::with_seed(s, shared)`]: crate::SeedableRandomState::with_seed
    /// [`FixedState::with_seed(s)`]: crate::FixedState::with_seed
    #[inline(always)]
    #[must_use]
    pub const fn with_seed(per_hasher_seed: u64, shared_seed: &'a SharedSeed) -> HiHasher<'a> {
        HiHasher::with_prepared_seed(prepare_seed(per_hasher_seed), shared_seed)
    }

    /// Creates a hasher from a seed already passed through [`prepare_seed`]
    /// or [`condition_seed`], as the states store theirs, so building a hasher
    /// costs nothing.
    #[inline(always)]
    pub(crate) const fn with_prepared_seed(seed: u64, shared_seed: &'a SharedSeed) -> HiHasher<'a> {
        debug_assert!(seed == condition_seed(seed));
        HiHasher {
            acc: seed,
            pending: 0,
            pending_len: 0,
            seeds: shared_seed,
        }
    }

    /// Appends an integer of `BYTES` bytes to the pending buffer, absorbing the
    /// buffer first if the integer does not fit.
    ///
    /// Inlined with a fresh hasher, `pending_len` is a constant at every call,
    /// so all of the branching here folds away.
    #[inline(always)]
    fn write_int<const BYTES: usize>(&mut self, value: u128) {
        let len = self.pending_len as usize;
        if len + BYTES > 16 {
            self.absorb_pending(len);
            self.pending = value;
            self.pending_len = BYTES as u8;
        } else {
            self.pending |= value << (8 * len);
            self.pending_len = (len + BYTES) as u8;
        }
    }

    /// Multiplies the `len` (1 to 16) pending bytes into the accumulator.
    #[inline(always)]
    fn absorb_pending(&mut self, len: usize) {
        let lo = self.pending as u64;
        let hi = (self.pending >> 64) as u64;
        let secret = self.seeds.flush[(len - 1) & 15];
        self.acc = fold(lo ^ self.acc, hi.wrapping_add(secret));
    }
}

impl Hasher for HiHasher<'_> {
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        // A full buffer is absorbed first, so the pending count below is 0 to
        // 15 and an integer write ahead of the string still differs from one
        // after it.
        if self.pending_len == 16 {
            self.absorb_pending(16);
            self.pending = 0;
            self.pending_len = 0;
        }
        // Rotating the key by the length keeps strings that share a prefix or
        // suffix under overlapping reads apart; the pending count picks the
        // secret, which places the write among the integer writes around it.
        let key = self.acc.rotate_right(bytes.len() as u32);
        let secret = self.seeds.write[self.pending_len as usize & 15];
        self.acc = hash_bytes(bytes, key, secret, self.seeds);
    }

    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        self.write_int::<1>(i as u128);
    }

    #[inline(always)]
    fn write_u16(&mut self, i: u16) {
        self.write_int::<2>(i as u128);
    }

    #[inline(always)]
    fn write_u32(&mut self, i: u32) {
        self.write_int::<4>(i as u128);
    }

    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.write_int::<8>(i as u128);
    }

    #[inline(always)]
    fn write_u128(&mut self, i: u128) {
        self.write_int::<16>(i);
    }

    /// Hashed as a `u64` on every target, so 32- and 64-bit builds agree.
    #[inline(always)]
    fn write_usize(&mut self, i: usize) {
        self.write_int::<8>(i as u64 as u128);
    }

    /// Hashed as an `i64` on every target, so 32- and 64-bit builds agree.
    /// (The default would zero-extend a 32-bit `usize`.)
    #[inline(always)]
    fn write_isize(&mut self, i: isize) {
        self.write_int::<8>(i as i64 as u64 as u128);
    }

    #[inline(always)]
    fn finish(&self) -> u64 {
        let len = self.pending_len as usize;
        if len == 0 {
            return self.acc;
        }
        let lo = self.pending as u64;
        let hi = (self.pending >> 64) as u64;
        let secret = self.seeds.finish[(len - 1) & 15];
        fold(lo ^ self.acc, hi.wrapping_add(secret))
    }
}

impl core::fmt::Debug for HiHasher<'_> {
    /// Prints no state: it is a function of the secrets.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HiHasher").finish_non_exhaustive()
    }
}
