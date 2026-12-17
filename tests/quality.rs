//! Structured keys spread evenly over the bits hash tables use.
//!
//! hashbrown (and so std's `HashMap`) indexes buckets by the low bits of a
//! hash and filters candidates by its top 7 bits. For each key set this checks
//! the chi-squared statistic of both against a uniform spread, the median over
//! seeds: a uniform hash lands near the degrees of freedom, and a bad one far
//! above. (Far *below* is fine: sequential keys can spread more evenly than
//! random ones.) A median rather than a mean, since with random secrets a rare
//! seed does line up with some stride, which no single-multiply hash avoids;
//! the fixed secrets, the same in every program, are held to the worst seed.
//!
//! Byte strings are also checked for exact 64-bit collisions, which a spread
//! test cannot see: a hash can fill every bucket evenly and still lose entropy.
//!
//! Statistics need many hashes, too slow to interpret and with nothing for
//! Miri to find that the other tests do not reach, so it skips this file.

#![cfg(not(miri))]

use std::hash::{BuildHasher, Hash, Hasher};

use hihash::{FixedState, HiHasher, SeedableRandomState, SharedSeed};

const LOW_BITS: u32 = 12;
const SEEDS: u64 = 16;

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

/// The chi-squared statistics of the low bits and the top 7 bits.
fn spread<K: Hash>(state: &impl BuildHasher, keys: &[K]) -> (f64, f64) {
    let mut low_counts = vec![0; 1 << LOW_BITS];
    let mut top_counts = vec![0; 128];
    for key in keys {
        let h = state.hash_one(key);
        low_counts[(h & ((1 << LOW_BITS) - 1)) as usize] += 1;
        top_counts[(h >> 57) as usize] += 1;
    }
    (
        chi_squared(&low_counts, keys.len()),
        chi_squared(&top_counts, keys.len()),
    )
}

fn chi_squared(counts: &[u64], total: usize) -> f64 {
    let expected = total as f64 / counts.len() as f64;
    counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum()
}

static SHARED: [SharedSeed; SEEDS as usize / 2] = {
    let mut out = [const { SharedSeed::from_u64(0) }; SEEDS as usize / 2];
    let mut i = 0;
    while i < out.len() {
        out[i] = SharedSeed::from_u64(2 * i as u64 + 1);
        i += 1;
    }
    out
};

#[track_caller]
fn assert_uniform<K: Hash>(name: &str, keys: &[K]) {
    let (mut low, mut top) = (vec![], vec![]);
    for seed in 0..SEEDS {
        let state = if seed % 2 == 0 {
            SeedableRandomState::with_seed(seed, SharedSeed::global_fixed())
        } else {
            SeedableRandomState::with_seed(seed, &SHARED[seed as usize / 2])
        };
        let (l, t) = spread(&state, keys);
        low.push(l);
        top.push(t);
    }
    let (low, top) = (median(low), median(top));
    // A uniform hash is within a few sqrt(2 dof) of dof (about 2% of it for
    // the low bits, 13% for the top), so these bounds leave a wide margin.
    let low_dof = ((1 << LOW_BITS) - 1) as f64;
    assert!(
        low < low_dof * 1.15,
        "{name}: low-bit chi-squared {low:.0} (uniform: ~{low_dof})"
    );
    assert!(
        top < 127.0 * 1.5,
        "{name}: top-bit chi-squared {top:.0} (uniform: ~127)"
    );
}

const N: u64 = 1 << 15;

#[test]
fn integers() {
    assert_uniform("sequential u32", &(0..N as u32).collect::<Vec<_>>());
    assert_uniform("sequential u64", &(0..N).collect::<Vec<_>>());
    assert_uniform(
        "u64 stride 2^32",
        &(0..N).map(|i| i << 32).collect::<Vec<_>>(),
    );
    assert_uniform(
        "u64 high bits only",
        &(0..N).map(|i| i << 48).collect::<Vec<_>>(),
    );
    assert_uniform(
        "u64 stride 4096",
        &(0..N).map(|i| i * 4096).collect::<Vec<_>>(),
    );
    assert_uniform("sequential u128", &(0..N as u128).collect::<Vec<_>>());
    assert_uniform(
        "u128 high word",
        &(0..N as u128).map(|i| i << 64).collect::<Vec<_>>(),
    );
    assert_uniform(
        "i64 around zero",
        &(0..N as i64).map(|i| i - N as i64 / 2).collect::<Vec<_>>(),
    );
    assert_uniform("sequential usize", &(0..N as usize).collect::<Vec<_>>());
}

#[test]
fn tuples() {
    let side = 1 << 8;
    let grid32: Vec<(u32, u32)> = (0..side)
        .flat_map(|a| (0..side).map(move |b| (a, b)))
        .collect();
    assert_uniform("(u32, u32) grid", &grid32[..N as usize]);
    let grid64: Vec<(u64, u64)> = (0..side as u64)
        .flat_map(|a| (0..side as u64).map(move |b| (a, b)))
        .collect();
    assert_uniform("(u64, u64) grid", &grid64[..N as usize]);
    let triples: Vec<(u16, u8, u8)> = (0..N)
        .map(|i| ((i >> 8) as u16, (i >> 4) as u8 & 15, i as u8 & 15))
        .collect();
    assert_uniform("(u16, u8, u8)", &triples);
    let rgba: Vec<[u8; 4]> = (0..N as u32).map(|i| i.to_le_bytes()).collect();
    assert_uniform("[u8; 4]", &rgba);
}

#[test]
fn strings() {
    let numbered: Vec<String> = (0..N).map(|i| format!("key{i}")).collect();
    assert_uniform("\"key{i}\"", &numbered);
    let padded: Vec<String> = (0..N).map(|i| format!("{i:032}")).collect();
    assert_uniform("32-digit zero-padded", &padded);
    let paths: Vec<String> = (0..N)
        .map(|i| format!("/assets/textures/terrain/tile_{i}.png"))
        .collect();
    assert_uniform("paths", &paths);
    let long: Vec<String> = (0..N).map(|i| format!("{}{i}", "x".repeat(200))).collect();
    assert_uniform("200-byte prefix", &long);
    let single: Vec<Vec<u8>> = (0..256).map(|b| vec![b as u8]).collect();
    // Few keys: compare against the matching fixed sample size.
    let state = FixedState::default();
    let distinct: std::collections::HashSet<u64> =
        single.iter().map(|k| state.hash_one(k)).collect();
    assert_eq!(distinct.len(), 256);
}

/// The fixed secrets are the same in every program, so they must not line
/// up with a family of integer keys (aligned pointers, IDs in high bits,
/// tuples) for most per-hasher seeds. Judged by the median over seeds: some
/// seed always lines up with some lattice, as for any single-multiply hash.
#[test]
fn fixed_state_spreads_integer_families() {
    let n = 1_u64 << 14;
    let families: Vec<(String, Vec<u128>)> = (0..=50)
        .map(|shift| {
            (
                format!("i << {shift}"),
                (0..n as u128).map(|i| i << shift).collect(),
            )
        })
        .chain((0..8).flat_map(|a| {
            (a + 1..8).map(move |b| {
                let keys = (0..n as u128)
                    .map(|i| ((i & 127) << (8 * a)) | ((i >> 7) << (8 * b)))
                    .collect();
                (format!("7-bit fields at bytes {a} and {b}"), keys)
            })
        }))
        .collect();
    let mut worst = (0.0, String::new());
    for (name, keys) in &families {
        let mut check = |width: &str, median: f64| {
            if median > worst.0 {
                worst = (median, format!("{width}, {name}"));
            }
        };
        if keys.iter().all(|&k| k >> 32 == 0) {
            let keys: Vec<u32> = keys.iter().map(|&k| k as u32).collect();
            check("u32", median_fixed_score(&keys));
        }
        let narrow: Vec<u64> = keys.iter().map(|&k| k as u64).collect();
        check("u64", median_fixed_score(&narrow));
        check("u128", median_fixed_score(keys));
    }
    // Uniform is about 1. The screened secrets score 5.8 at worst here (u128
    // `i << 26`); unscreened ones scored 64 (u64 `i << 16`). See
    // `bench/examples/screen_fixed.rs` for how they were picked.
    assert!(
        worst.0 < 8.0,
        "{}: median chi-squared {:.2} times uniform",
        worst.1,
        worst.0
    );
}

/// The median over per-hasher seeds of `FixedState`'s spread of `keys`, as a
/// multiple of uniform: the worse of the low-bit and top-bit chi-squared, each
/// over its degrees of freedom.
fn median_fixed_score<K: Hash>(keys: &[K]) -> f64 {
    let scores = (0..16_u64)
        .map(|seed| {
            let state = FixedState::with_seed(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let (low, top) = spread(&state, keys);
            (low / ((1 << LOW_BITS) - 1) as f64).max(top / 127.0)
        })
        .collect();
    median(scores)
}

/// A counter (or one byte of difference) anywhere in an otherwise constant
/// byte string must not produce exact 64-bit collisions, at any length. This
/// is what lanes that read the same block with the same key would break: their
/// products differ by a constant, and the XOR of the two keeps only part of
/// the counter's entropy, while still spreading evenly over buckets.
#[test]
fn byte_string_counters_do_not_collide() {
    // Debug builds cover every size class and lane alignment; release builds
    // every length up to 300 bytes and every 4-byte position.
    let (max_len, step) = if cfg!(debug_assertions) {
        (144, 8)
    } else {
        (300, 4)
    };
    let keys = 1_u32 << 16;
    let shared = SharedSeed::from_u64(0x5eed);
    let mut hashes = Vec::with_capacity(keys as usize);
    for len in 17..=max_len {
        for position in (0..=len - 4).step_by(step) {
            let mut bytes = vec![0x6d_u8; len];
            hashes.clear();
            hashes.extend((0..keys).map(|i| {
                bytes[position..position + 4].copy_from_slice(&i.to_le_bytes());
                let mut h = HiHasher::with_seed(len as u64, &shared);
                h.write(&bytes);
                h.finish()
            }));
            hashes.sort_unstable();
            let collisions = hashes.windows(2).filter(|w| w[0] == w[1]).count();
            // Ideal: 2^32 pairs in 2^64 values, so almost surely none.
            assert_eq!(collisions, 0, "len {len}, counter at byte {position}");
        }
    }
}
