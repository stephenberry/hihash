//! How evenly hashers spread real keys over hashbrown's index and tag bits.
//!
//! hashbrown places a key by the low bits of its hash and filters candidates
//! by the top 7 bits, so uneven low bits lengthen probe sequences and uneven
//! top bits cause wasted key comparisons. For each hasher this reports the
//! chi-squared statistic of both against a uniform spread (lower is better;
//! for a uniform hash it hovers around the degrees of freedom), averaged over
//! many seeds.
//!
//! `cargo run -p hihash-bench --release --example spread` (after `tools/fetch-bench-data.sh`)

use std::hash::{BuildHasher, Hash};

fn chi_squared(counts: &[u64], total: u64) -> f64 {
    let expected = total as f64 / counts.len() as f64;
    counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum()
}

/// Mean chi-squared over `seeds` hashers: (low `bits` bits, top 7 bits).
fn spread<K: Hash, S: BuildHasher>(
    keys: &[K],
    bits: u32,
    make: impl Fn(u64) -> S,
    seeds: u64,
) -> (f64, f64) {
    let (mut low, mut top) = (0.0, 0.0);
    for seed in 0..seeds {
        let state = make(seed);
        let mut low_counts = vec![0_u64; 1 << bits];
        let mut top_counts = vec![0_u64; 128];
        for key in keys {
            let h = state.hash_one(key);
            low_counts[(h & ((1 << bits) - 1)) as usize] += 1;
            top_counts[(h >> 57) as usize] += 1;
        }
        low += chi_squared(&low_counts, keys.len() as u64);
        top += chi_squared(&top_counts, keys.len() as u64);
    }
    (low / seeds as f64, top / seeds as f64)
}

fn report<K: Hash>(name: &str, keys: &[K], bits: u32) {
    let seeds = 50;
    println!(
        "{name}: {} keys into 2^{bits} buckets (uniform: ~{} and ~127)",
        keys.len(),
        (1u64 << bits) - 1
    );
    let rows: [(&str, (f64, f64)); 4] = [
        (
            "hihash",
            spread(keys, bits, hihash::FixedState::with_seed, seeds),
        ),
        (
            "foldhash",
            spread(keys, bits, foldhash::fast::FixedState::with_seed, seeds),
        ),
        (
            "rapidhash",
            spread(keys, bits, rapidhash::fast::SeedableState::new, seeds),
        ),
        (
            "siphash",
            spread(
                keys,
                bits,
                |s| {
                    #[allow(deprecated)]
                    std::hash::BuildHasherDefault::<std::hash::SipHasher>::default();
                    SipState(s)
                },
                seeds,
            ),
        ),
    ];
    for (hasher, (low, top)) in rows {
        println!("  {hasher:>10}  low bits {low:>9.1}  top 7 bits {top:>7.1}");
    }
}

/// SipHash-1-3 keyed by a seed, as a reference for a near-ideal spread.
struct SipState(u64);

impl BuildHasher for SipState {
    #[allow(deprecated)]
    type Hasher = std::hash::SipHasher;

    fn build_hasher(&self) -> Self::Hasher {
        #[allow(deprecated)]
        std::hash::SipHasher::new_with_keys(self.0, !self.0)
    }
}

fn load(file: &str) -> Vec<String> {
    let path = format!("{}/data/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.split_whitespace().map(str::to_owned).collect()
}

fn main() {
    let words = load("google-10000-english.txt");
    let urls = load("urls-10000.txt");
    report("english words", &words, 13);
    report("urls", &urls, 13);
    let ints: Vec<u64> = (0..10_000).collect();
    report("sequential u64", &ints, 13);
    let pairs: Vec<(u32, u32)> = (0..100)
        .flat_map(|a| (0..100).map(move |b| (a, b)))
        .collect();
    report("(u32, u32) grid", &pairs, 13);
    let uuids: Vec<String> = (0..10_000_u128)
        .map(|i| {
            format!(
                "{:032x}",
                i.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835)
            )
        })
        .collect();
    report("hex ids (32 bytes)", &uuids, 13);
    let paths: Vec<String> = (0..1 << 15)
        .map(|i| format!("/assets/textures/terrain/tile_{i}.png"))
        .collect();
    report("paths (35-40 bytes)", &paths, 12);
    for width in [3, 4, 5, 7, 8, 9, 10, 12, 15, 16] {
        let padded: Vec<String> = (0..1 << 15).map(|i| format!("{i:0width$}")).collect();
        report(&format!("{width}-digit zero-padded strings"), &padded, 12);
        // The counter in the last two bytes, the rest zero.
        let bytes: Vec<Vec<u8>> = (0..1_u16 << 15)
            .map(|i| {
                let mut key = vec![0_u8; width.max(2)];
                key[width.max(2) - 2..].copy_from_slice(&i.to_le_bytes());
                key
            })
            .collect();
        report(&format!("{width}-byte slices, top bytes vary"), &bytes, 12);
    }
    for (lo, hi) in [
        (17, 32),
        (33, 48),
        (49, 64),
        (65, 96),
        (97, 128),
        (129, 200),
    ] {
        let keys: Vec<String> = (0..1 << 15)
            .map(|i: usize| format!("{}{i:05}", "p".repeat(lo - 5 + i * 7919 % (hi - lo + 1))))
            .collect();
        report(&format!("prefix + counter, {lo}..{hi} bytes"), &keys, 12);
    }
}
