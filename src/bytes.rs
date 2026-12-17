//! Hashing of byte strings, the `Hasher::write` path.
//!
//! Every block of input is absorbed with the same step,
//! `fold(data_lo ^ secret_lo, data_hi + secret_hi)`. Mixing the two halves in
//! with different operations is deliberate: with XOR on both sides (as in
//! foldhash, wyhash and rapidhash), complementing an input complements both
//! multiplicands, and `fold(!a, !b) == fold(a, b)` holds for roughly
//! `(3/4)^64 ≈ 2^-26.6` of all secrets. Adding on one side removes that
//! symmetry at no cost (`add` and `xor` take one cycle everywhere).

use crate::fold;
use crate::seed::SharedSeed;

/// Reads 8 bytes at `offset` as a little-endian `u64`.
///
/// # Safety
/// `offset + 8 <= bytes.len()`.
#[inline(always)]
unsafe fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    debug_assert!(offset + 8 <= bytes.len());
    // SAFETY: the caller guarantees the 8 bytes are in bounds, and
    // `read_unaligned` has no alignment requirement.
    let raw = unsafe { bytes.as_ptr().add(offset).cast::<u64>().read_unaligned() };
    u64::from_le(raw)
}

/// Reads 4 bytes at `offset` as a little-endian `u32`, widened to `u64`.
///
/// # Safety
/// `offset + 4 <= bytes.len()`.
#[inline(always)]
unsafe fn read_u32(bytes: &[u8], offset: usize) -> u64 {
    debug_assert!(offset + 4 <= bytes.len());
    // SAFETY: as for `read_u64`, with 4 bytes.
    let raw = unsafe { bytes.as_ptr().add(offset).cast::<u32>().read_unaligned() };
    u32::from_le(raw) as u64
}

/// Hashes `bytes` under the lane secret `key` (already length-dependent) and
/// the high-side secret `secret`.
#[inline(always)]
pub(crate) fn hash_bytes(bytes: &[u8], key: u64, secret: u64, seeds: &SharedSeed) -> u64 {
    if bytes.len() <= 16 {
        hash_short(bytes, key, secret)
    } else {
        unlikely();
        hash_beyond_short(bytes, key ^ secret, seeds)
    }
}

/// Marks the branch that calls it as the unlikely one, so the hot path is laid
/// out straight. Unlike `#[cold]` on the callee, it does not also make the
/// callee optimize for size.
#[cold]
#[inline(always)]
fn unlikely() {}

/// Hashes 0 to 16 bytes with one multiply.
///
/// Two overlapping reads, one from each end, cover every byte: 8 bytes each
/// for lengths 8 to 16, 4 bytes each for 4 to 7. Their addresses need only the
/// length, so the loads issue at once.
#[inline(always)]
fn hash_short(bytes: &[u8], key: u64, secret: u64) -> u64 {
    let len = bytes.len();
    debug_assert!(len <= 16);
    let (lo, hi);
    if len >= 8 {
        // SAFETY: 8 <= len, so both 8-byte reads are in bounds.
        unsafe {
            lo = read_u64(bytes, 0);
            hi = read_u64(bytes, len - 8);
        }
    } else if len >= 4 {
        // SAFETY: 4 <= len, so both 4-byte reads are in bounds.
        unsafe {
            lo = read_u32(bytes, 0);
            hi = read_u32(bytes, len - 4);
        }
    } else if len > 0 {
        // First, middle and last byte: all of them for lengths 1 to 3. Split
        // across the operands, the bytes reach the multiply with fewer steps.
        lo = bytes[0] as u64;
        hi = (bytes[len / 2] as u64) | ((bytes[len - 1] as u64) << 8);
    } else {
        lo = 0;
        hi = 0;
    }
    fold(lo ^ key, hi.wrapping_add(secret))
}

/// Hashes more than 16 bytes. Kept out of line so the short path, and the
/// `Hash` impls that call it, stay small enough to inline.
#[inline(never)]
fn hash_beyond_short(bytes: &[u8], key: u64, seeds: &SharedSeed) -> u64 {
    if bytes.len() <= 128 {
        hash_medium(bytes, key, seeds)
    } else {
        hash_long(bytes, key, seeds)
    }
}

/// Hashes 17 to 128 bytes as independent 16-byte lanes XOR-ed together, so the
/// latency is one multiply however many lanes there are.
///
/// Lanes read forward from the start and backward from the end; together they
/// cover every byte. Each lane has its own secret, so moving a block from one
/// lane to another changes the hash.
///
/// At some lengths a forward and a backward lane read the very same block (at
/// 48 bytes, both read bytes 16 to 32). Were the two keyed alike, the block
/// would enter both multiplies as `x * (y + s1)` and `x * (y + s2)`, products
/// a constant apart, and their XOR would keep only a fraction of the entropy
/// in `y`. The backward lanes take a key of their own, so a shared block meets
/// two unrelated multiplicands.
#[inline(always)]
fn hash_medium(bytes: &[u8], key: u64, seeds: &SharedSeed) -> u64 {
    let len = bytes.len();
    debug_assert!((17..=128).contains(&len));
    let s = &seeds.lanes;
    let back_key = key ^ seeds.backward_key;
    let lane = |lo: u64, hi: u64, secret: u64| fold(lo ^ key, hi.wrapping_add(secret));
    let back = |lo: u64, hi: u64, secret: u64| fold(lo ^ back_key, hi.wrapping_add(secret));
    // SAFETY: every read below is guarded by a length that keeps it inside
    // `bytes`: with len >= 17, `len - 16 >= 1`; with len > 32, offsets up to 24
    // and `len - 32 >= 1`; with len > 64, offsets up to 56 and `len - 64 >= 1`.
    unsafe {
        let mut h = lane(read_u64(bytes, 0), read_u64(bytes, 8), s[0])
            ^ back(read_u64(bytes, len - 16), read_u64(bytes, len - 8), s[1]);
        if len > 32 {
            h ^= lane(read_u64(bytes, 16), read_u64(bytes, 24), s[2])
                ^ back(read_u64(bytes, len - 32), read_u64(bytes, len - 24), s[3]);
            if len > 64 {
                h ^= lane(read_u64(bytes, 32), read_u64(bytes, 40), s[4])
                    ^ lane(read_u64(bytes, 48), read_u64(bytes, 56), s[5])
                    ^ back(read_u64(bytes, len - 64), read_u64(bytes, len - 56), s[6])
                    ^ back(read_u64(bytes, len - 48), read_u64(bytes, len - 40), s[7]);
            }
        }
        h
    }
}

/// Hashes more than 128 bytes: eight chained lanes take 128 bytes a round,
/// enough independent multiplies to keep the multipliers busy through their
/// latency, and the last 1 to 128 bytes go through [`hash_medium`], so no input
/// pays for more multiplies than its length needs. The tail does not wait for
/// the rounds: the two are XOR-ed. When the tail's window reaches back into
/// the only round (129 bytes: both then read bytes 112 to 128), the rounds'
/// own key and secrets keep that block from entering both alike.
///
/// Out of line, so the medium path it shares a caller with is not burdened
/// with eight lanes' worth of registers.
#[inline(never)]
fn hash_long(bytes: &[u8], key: u64, seeds: &SharedSeed) -> u64 {
    let len = bytes.len();
    debug_assert!(len > 128);
    let s = &seeds.rounds;
    let mut lanes = [key ^ seeds.round_key; 8];
    let mut rest = bytes;
    while let Some((block, tail)) = rest.split_first_chunk::<128>() {
        for i in 0..8 {
            // SAFETY: `block` holds 128 bytes and `16 * i + 16 <= 128`.
            let (lo, hi) = unsafe { (read_u64(block, 16 * i), read_u64(block, 16 * i + 8)) };
            lanes[i] = fold(lo ^ lanes[i], hi.wrapping_add(s[i]));
        }
        rest = tail;
        if rest.len() <= 128 {
            break;
        }
    }
    // At least one round ran, so the remainder is 1 to 128 bytes; below 17,
    // widen the window back over bytes already absorbed.
    let window = rest.len().max(17);
    let tail = hash_medium(&bytes[len - window..], key, seeds);
    tail ^ (lanes[0] ^ lanes[1])
        ^ (lanes[2] ^ lanes[3])
        ^ (lanes[4] ^ lanes[5])
        ^ (lanes[6] ^ lanes[7])
}

#[cfg(test)]
mod tests {
    //! Differentials: input pairs that collide far more often than 2^-64 over
    //! random secrets. foldhash issue #50 measured `fold(k ^ w, s ^ w)` against
    //! its complement at 2^-26.6; these check that the XOR/add step has no such
    //! pair among structured differences, and that the harness does find the
    //! XOR/XOR one, so a zero count means something.

    use super::hash_short;
    use crate::fold;

    struct SplitMix(u64);

    impl SplitMix {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    /// How often `a` and `b` collide under `trials` random (key, secret) pairs.
    fn collisions(a: &[u8], b: &[u8], trials: u64, step: impl Fn(&[u8], u64, u64) -> u64) -> u64 {
        let mut rng = SplitMix(0x5eed ^ trials);
        let mut count = 0;
        for _ in 0..trials {
            let (key, secret) = (rng.next(), rng.next());
            count += (step(a, key, secret) == step(b, key, secret)) as u64;
        }
        count
    }

    /// The 0-to-16-byte step with XOR on both sides, as foldhash has it.
    fn xor_xor(bytes: &[u8], key: u64, secret: u64) -> u64 {
        let len = bytes.len();
        let lo = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let hi = u64::from_le_bytes(bytes[len - 8..].try_into().unwrap());
        fold(lo ^ key, hi ^ secret)
    }

    /// Structured differences of a length-`len` input: complements of all or
    /// part, high-bit flips, and every single-bit flip.
    fn differences(len: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
        let zero = vec![0_u8; len];
        let pattern: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
        let mut pairs = vec![
            (zero.clone(), vec![0xff; len]),
            (pattern.clone(), pattern.iter().map(|b| !b).collect()),
            (pattern.clone(), pattern.iter().map(|b| b ^ 0x80).collect()),
            (
                pattern.clone(),
                pattern
                    .iter()
                    .enumerate()
                    .map(|(i, b)| if i < len / 2 { !b } else { *b })
                    .collect(),
            ),
            (
                pattern.clone(),
                pattern
                    .iter()
                    .enumerate()
                    .map(|(i, b)| if i >= len / 2 { !b } else { *b })
                    .collect(),
            ),
        ];
        for bit in 0..len * 8 {
            let mut flipped = pattern.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            pairs.push((pattern.clone(), flipped));
        }
        // A half of a 1-byte input is empty, leaving the pair identical.
        pairs.retain(|(a, b)| a != b);
        pairs
    }

    #[test]
    fn short_inputs_have_no_strong_differential() {
        let trials = if cfg!(miri) {
            16
        } else if cfg!(debug_assertions) {
            1 << 12
        } else {
            1 << 16
        };
        for len in [1, 3, 4, 5, 7, 8, 9, 12, 15, 16] {
            for (a, b) in differences(len) {
                let n = collisions(&a, &b, trials, hash_short);
                assert_eq!(
                    n, 0,
                    "len {len}: {a:02x?} and {b:02x?} collide {n} times in {trials}"
                );
            }
        }
    }

    /// The pair from foldhash issue #50 at the rate it measured. Slow; run
    /// with `cargo test --release -- --ignored`.
    #[test]
    #[ignore = "2^32 trials: minutes in release, hours in debug"]
    fn complement_pair_collision_rate() {
        let trials = 1 << 32;
        let (a, b) = ([0_u8; 8], [0xff_u8; 8]);
        // The control: 2^32 * 2^-26.6 ≈ 84 expected.
        let xor = collisions(&a, &b, trials, xor_xor);
        assert!(
            xor > 20,
            "the harness missed the XOR/XOR differential ({xor} collisions)"
        );
        let ours = collisions(&a, &b, trials, hash_short);
        assert_eq!(
            ours, 0,
            "XOR/add collides {ours} times in 2^32 (XOR/XOR: {xor})"
        );
        let utf8 = (
            "!A!A!A!A".as_bytes(),
            "\u{7be}\u{7be}\u{7be}\u{7be}".as_bytes(),
        );
        assert_eq!(collisions(utf8.0, utf8.1, trials, hash_short), 0);
    }
}
