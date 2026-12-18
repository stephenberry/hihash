//! Write streams that must hash differently, for any seed.
//!
//! foldhash issue #50 lists every-instance collisions between different
//! widths and orders of writes (`1u8` vs `1u16`, a `str` vs the same bytes as
//! `[u8]`, ...). hihash tells all of these apart; each check runs under many
//! seeds, since a collision for every seed is the failure being ruled out.
//!
//! Streams of the same bytes cut into different integer writes (`u64, u64`
//! against one `u128`) may collide: std's `Hasher` model treats an integer
//! write as its bytes, so those are the same input.

use std::hash::{BuildHasher, Hasher};

use hihash::{FixedState, HiHasher, SeedableRandomState, SharedSeed};

/// One call on a [`Hasher`].
#[derive(Clone, Copy, Debug)]
enum Write<'a> {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    Usize(usize),
    Bytes(&'a [u8]),
}

fn run(hasher: &mut HiHasher<'_>, stream: &[Write<'_>]) -> u64 {
    for write in stream {
        match *write {
            Write::U8(v) => hasher.write_u8(v),
            Write::U16(v) => hasher.write_u16(v),
            Write::U32(v) => hasher.write_u32(v),
            Write::U64(v) => hasher.write_u64(v),
            Write::U128(v) => hasher.write_u128(v),
            Write::Usize(v) => hasher.write_usize(v),
            Write::Bytes(v) => hasher.write(v),
        }
    }
    hasher.finish()
}

const SEEDS: u64 = if cfg!(miri) { 10 } else { 1000 };

/// The seeds to try: per-hasher seeds, each with its own shared secrets.
fn seeds() -> impl Iterator<Item = (u64, SharedSeed)> {
    (0..SEEDS).map(|i| {
        (
            i.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            SharedSeed::from_u64(i),
        )
    })
}

#[track_caller]
fn assert_distinct(streams: &[&[Write<'_>]]) {
    for (seed, shared) in seeds() {
        let hashes: Vec<u64> = streams
            .iter()
            .map(|s| run(&mut HiHasher::with_seed(seed, &shared), s))
            .collect();
        for i in 0..hashes.len() {
            for j in i + 1..hashes.len() {
                assert_ne!(
                    hashes[i], hashes[j],
                    "{:?} and {:?} collide under per-hasher seed {seed:#x}",
                    streams[i], streams[j]
                );
            }
        }
    }
}

#[test]
fn integer_widths_are_distinct() {
    use Write::*;
    assert_distinct(&[&[U8(1)], &[U16(1)], &[U32(1)], &[U64(1)], &[U128(1)]]);
    assert_distinct(&[&[U8(0)], &[U16(0)], &[U32(0)], &[U64(0)], &[U128(0)], &[]]);
}

#[test]
fn zero_padding_is_distinct() {
    use Write::*;
    // `(a, b, c)` against `(a, b, 0, c)`: the second's extra zero lands where
    // the first's buffer would have been padded before being absorbed.
    let (a, b, c) = (0x0123_4567_89ab_cdef, 0x7654_3210, 0xfedc_ba98_7654_3210);
    assert_distinct(&[&[U64(a), U32(b), U64(c)], &[U64(a), U32(b), U32(0), U64(c)]]);
    assert_distinct(&[
        &[U64(a), U32(b)],
        &[U64(a), U32(b), U32(0)],
        &[U64(a), U32(b), U16(0)],
    ]);
}

#[test]
fn str_and_slice_are_distinct() {
    use Write::*;
    // How std hashes a `str` (bytes then 0xff) and a `[u8]` (length then bytes).
    let bytes = [b'x'; 255];
    assert_distinct(&[&[Bytes(&bytes), U8(0xff)], &[Usize(255), Bytes(&bytes)]]);
    let short = b"abcdefgh";
    assert_distinct(&[&[Bytes(short), U8(0xff)], &[Usize(8), Bytes(short)]]);
}

#[test]
fn byte_and_integer_order_is_distinct() {
    use Write::*;
    for len in [0, 3, 8, 16, 17, 40, 100, 200] {
        let bytes = vec![0x5a_u8; len];
        let b = &bytes[..];
        assert_distinct(&[
            &[U64(7), Bytes(b)],
            &[Bytes(b), U64(7)],
            &[U32(7), Bytes(b), U32(0)],
        ]);
        // A full integer buffer is still pending when the string arrives.
        assert_distinct(&[&[U128(7), Bytes(b)], &[Bytes(b), U128(7)]]);
        assert_distinct(&[&[U64(7), U64(9), Bytes(b)], &[Bytes(b), U64(7), U64(9)]]);
    }
}

#[test]
fn flushed_blocks_keep_their_order() {
    use Write::*;
    let (a, b, c, d) = (1, 2, 3, 4);
    assert_distinct(&[
        &[U64(a), U64(b), U64(c), U64(d)],
        &[U64(c), U64(d), U64(a), U64(b)],
        &[U64(b), U64(a), U64(c), U64(d)],
    ]);
    assert_distinct(&[
        &[U64(a), U64(b), U64(c), U64(d), U64(5), U64(6)],
        &[U64(5), U64(6), U64(c), U64(d), U64(a), U64(b)],
        &[U64(a), U64(b), U64(5), U64(6), U64(c), U64(d)],
    ]);
}

#[test]
fn byte_string_boundaries_are_distinct() {
    use Write::*;
    assert_distinct(&[
        &[Bytes(b"ab"), Bytes(b"c")],
        &[Bytes(b"a"), Bytes(b"bc")],
        &[Bytes(b"abc")],
        &[Bytes(b"abc"), Bytes(b"")],
        &[Bytes(b""), Bytes(b"abc")],
    ]);
    let long = [7_u8; 300];
    assert_distinct(&[
        &[Bytes(&long[..150]), Bytes(&long[150..])],
        &[Bytes(&long[..149]), Bytes(&long[149..])],
        &[Bytes(&long)],
    ]);
}

#[test]
fn length_extension_is_distinct() {
    use Write::*;
    // Overlapping reads see the same words for these pairs; the length must
    // still separate them.
    let data = [0_u8; 400];
    let lens = [
        0, 1, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 192, 256, 257, 384,
    ];
    let streams: Vec<[Write<'_>; 1]> = lens.iter().map(|&n| [Bytes(&data[..n])]).collect();
    let refs: Vec<&[Write<'_>]> = streams.iter().map(|s| &s[..]).collect();
    assert_distinct(&refs);
}

static SHARED: [SharedSeed; 3] = [
    SharedSeed::from_u64(0),
    SharedSeed::from_u64(1),
    SharedSeed::from_u64(u64::MAX),
];

#[test]
fn constructors_with_the_same_seeds_agree() {
    let hash = |mut h: HiHasher<'_>, key: &str| {
        h.write(key.as_bytes());
        h.finish()
    };
    for seed in [0, 1, 42, u64::MAX, 0x0123_4567_89ab_cdef] {
        for key in ["", "a", "hello world", "a string longer than sixteen bytes"] {
            for shared in &SHARED {
                assert_eq!(
                    hash(
                        SeedableRandomState::with_seed(seed, shared).build_hasher(),
                        key
                    ),
                    hash(HiHasher::with_seed(seed, shared), key)
                );
            }
            let fixed = hash(HiHasher::with_seed(seed, SharedSeed::global_fixed()), key);
            assert_eq!(hash(FixedState::with_seed(seed).build_hasher(), key), fixed);
            let seedable = SeedableRandomState::with_seed(seed, SharedSeed::global_fixed());
            assert_eq!(hash(seedable.build_hasher(), key), fixed);
        }
    }
    assert_eq!(
        FixedState::default().hash_one(1_u64),
        FixedState::with_seed(0).hash_one(1_u64)
    );
    assert_eq!(
        FixedState::default().hash_one(1_u64),
        SeedableRandomState::fixed().hash_one(1_u64)
    );
}

/// Byte strings key their reads by the accumulator rotated by their length,
/// so an accumulator equal to one of its rotations would hash `"a"` like
/// `"aa"`. Seeds are mixed and conditioned so that none, however patterned,
/// starts one.
#[test]
fn patterned_seeds_keep_lengths_apart() {
    let patterned = [
        0,
        1,
        u64::MAX,
        u64::MAX >> 1,
        1 << 63,
        0xaaaa_aaaa_aaaa_aaaa,
        0x5555_5555_5555_5555,
        0x8080_8080_8080_8080,
        0x0101_0101_0101_0101,
        0xffff_ffff,
        0xffff_ffff_0000_0000,
        0x8000_0000_8000_0000,
    ];
    let max_len = if cfg!(miri) { 20 } else { 200 };
    for seed in patterned {
        for shared in [SharedSeed::global_fixed(), &SharedSeed::from_u64(seed)] {
            for byte in [b'a', 0] {
                let mut hashes: Vec<u64> = (0..=max_len)
                    .map(|n| {
                        let mut h = HiHasher::with_seed(seed, shared);
                        h.write(&vec![byte; n]);
                        h.finish()
                    })
                    .collect();
                hashes.sort_unstable();
                hashes.dedup();
                assert_eq!(
                    hashes.len(),
                    max_len + 1,
                    "seed {seed:#x}, byte {byte}: lengths collide"
                );
            }
        }
        // Through `Hash for str`, which appends a terminator byte.
        let state = FixedState::with_seed(seed);
        assert_ne!(state.hash_one("a"), state.hash_one("aa"), "seed {seed:#x}");
        assert_ne!(state.hash_one(""), state.hash_one("\0"), "seed {seed:#x}");
    }
}

/// Seeds are mixed, so seeds that differ in one bit, top bit included, give
/// unrelated hashers.
#[test]
fn nearby_seeds_give_different_hashers() {
    let fingerprint = |seed: u64| {
        let state = FixedState::with_seed(seed);
        (state.hash_one(0_u64), state.hash_one("key"))
    };
    let mut seen = std::collections::HashSet::new();
    let n = if cfg!(miri) { 8 } else { 256 };
    for seed in 0..n {
        for bit in 0..64 {
            let neighbor = seed ^ (1 << bit);
            assert_ne!(
                fingerprint(seed),
                fingerprint(neighbor),
                "{seed:#x} and {neighbor:#x}"
            );
        }
        assert!(
            seen.insert(fingerprint(seed)),
            "seed {seed} repeats a hasher"
        );
    }
}

#[test]
fn debug_output_shows_no_seed() {
    assert_eq!(
        format!("{:?}", FixedState::with_seed(7)),
        "FixedState { .. }"
    );
    assert_eq!(
        format!("{:?}", hihash::RandomState::new()),
        "RandomState { .. }"
    );
    assert_eq!(
        format!("{:?}", SeedableRandomState::fixed()),
        "SeedableRandomState { .. }"
    );
    assert_eq!(
        format!("{:?}", SharedSeed::from_u64(7)),
        "SharedSeed { .. }"
    );
}
