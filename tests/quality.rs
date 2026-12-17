//! Structured keys spread evenly over the bits hash tables use.
//!
//! hashbrown (and so std's `HashMap`) indexes buckets by the low bits of a
//! hash and filters candidates by its top 7 bits. For each key set this checks
//! the chi-squared statistic of both against a uniform spread, averaged over
//! seeds: a uniform hash lands near the degrees of freedom, and a bad one far
//! above. (Far *below* is fine: sequential keys can spread more evenly than
//! random ones.)
//!
//! Statistics need many hashes, too slow to interpret and with nothing for
//! Miri to find that the other tests do not reach, so it skips this file.

#![cfg(not(miri))]

use std::hash::{BuildHasher, Hash};

use hihash::{FixedState, SeedableRandomState, SharedSeed};

const LOW_BITS: u32 = 12;
const SEEDS: u64 = 16;

fn chi_squared(counts: &[u64], total: usize) -> f64 {
    let expected = total as f64 / counts.len() as f64;
    counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum()
}

#[track_caller]
fn assert_uniform<K: Hash>(name: &str, keys: &[K]) {
    let (mut low, mut top) = (0.0, 0.0);
    for seed in 0..SEEDS {
        let state = if seed % 2 == 0 {
            SeedableRandomState::with_seed(seed, SharedSeed::global_fixed())
        } else {
            SeedableRandomState::with_seed(seed, Box::leak(Box::new(SharedSeed::from_u64(seed))))
        };
        let mut low_counts = vec![0; 1 << LOW_BITS];
        let mut top_counts = vec![0; 128];
        for key in keys {
            let h = state.hash_one(key);
            low_counts[(h & ((1 << LOW_BITS) - 1)) as usize] += 1;
            top_counts[(h >> 57) as usize] += 1;
        }
        low += chi_squared(&low_counts, keys.len());
        top += chi_squared(&top_counts, keys.len());
    }
    let (low, top) = (low / SEEDS as f64, top / SEEDS as f64);
    // Means of SEEDS samples: a uniform hash is within a few
    // sqrt(2 dof / SEEDS) of dof, so these bounds leave a wide margin.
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
