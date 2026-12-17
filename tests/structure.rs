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

#[test]
fn fixed_state_matches_seedable_fixed() {
    let fixed = FixedState::with_seed(42);
    let seedable = SeedableRandomState::with_seed(42, SharedSeed::global_fixed());
    for key in ["", "a", "hello world", "a string longer than sixteen bytes"] {
        assert_eq!(fixed.hash_one(key), seedable.hash_one(key));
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
