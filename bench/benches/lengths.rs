//! Nanoseconds per hash by input size, for hihash and the hashers it is
//! measured against.
//!
//! Each size is measured two ways: *throughput*, hashing independent keys
//! back to back as a set build does, and *latency*, where the next key depends
//! on the last hash as a lookup's probe does. Sizes are run both fixed and
//! shuffled within a range, since a fixed size flatters a hasher whose
//! branches a mix of sizes would mispredict.
//!
//! ```text
//! cargo bench -p hihash-bench --bench lengths              # everything
//! cargo bench -p hihash-bench --bench lengths -- str       # string keys only
//! cargo bench -p hihash-bench --bench lengths -- int       # integer keys only
//! cargo bench -p hihash-bench --bench lengths -- struct    # derived struct keys only
//! ```

use std::hash::{BuildHasher, Hash};
use std::hint::black_box;
use std::time::Instant;

use rand::prelude::*;

/// Keys per fixed-size set: few enough to stay in L1.
const KEYS: usize = 1024;
/// Keys per mixed-size set. A short cycle of random sizes is learnable: with
/// 1024 keys, M1's branch predictor learns enough of the cycle to make some
/// hashers look several times faster on mixed sizes than they are.
const MIXED_KEYS: usize = 1 << 16;
const HASHES: usize = 2_000_000;
const REPEATS: usize = 7;

/// The fastest of several runs, in nanoseconds per hash.
fn time<K: Hash, S: BuildHasher>(state: &S, keys: &[K], latency: bool) -> f64 {
    let mask = keys.len() - 1;
    let mut best = f64::INFINITY;
    for _ in 0..REPEATS {
        let start = Instant::now();
        if latency {
            let mut index = 0;
            for _ in 0..HASHES {
                let hash = state.hash_one(&keys[index]);
                // The next key depends on this hash, so hashes cannot overlap.
                index = (index + 1 + (hash & 1) as usize) & mask;
            }
            black_box(index);
        } else {
            for i in 0..HASHES {
                black_box(state.hash_one(&keys[i & mask]));
            }
        }
        best = best.min(start.elapsed().as_secs_f64() * 1e9 / HASHES as f64);
    }
    best
}

struct Hashers {
    names: &'static [&'static str],
}

const NAMES: &[&str] = &["hihash", "foldhash", "rapidhash", "fxhash"];

fn row<K: Hash>(label: &str, keys: &[K]) {
    let hihash = hihash::RandomState::default();
    let foldhash = foldhash::fast::RandomState::default();
    let rapidhash = rapidhash::fast::RandomState::default();
    let fxhash = rustc_hash::FxBuildHasher;
    for latency in [false, true] {
        let times = [
            time(&hihash, keys, latency),
            time(&foldhash, keys, latency),
            time(&rapidhash, keys, latency),
            time(&fxhash, keys, latency),
        ];
        let mode = if latency { "lat" } else { "tput" };
        let best_other = times[1..3].iter().copied().fold(f64::INFINITY, f64::min);
        print!("{label:>12} {mode:>4} ");
        for t in times {
            print!("{t:>10.3}");
        }
        println!("   hihash/best(fold,rapid) {:>5.2}", times[0] / best_other);
    }
}

fn header(hashers: &Hashers) {
    print!("{:>12} {:>4} ", "keys", "mode");
    for name in hashers.names {
        print!("{name:>10}");
    }
    println!();
}

/// A small derived key: an id, a size and a style, as caches are often keyed.
#[derive(Hash)]
struct Small {
    id: u32,
    size: u16,
    style: u8,
}

/// A derived key of a dozen mixed-width fields, as many `#[derive(Hash)]` map
/// keys are: 43 integer bytes, written as twelve separate integers.
#[derive(Hash)]
struct Mixed {
    id: u64,
    kind: u8,
    flags: u16,
    x: i32,
    y: i32,
    z: i32,
    version: u32,
    owner: u64,
    active: bool,
    tag: char,
    scale: u16,
    slot: u8,
}

/// [`Mixed`] with an array field, which `Hash` writes as a length prefix and
/// then one byte-string write.
#[derive(Hash)]
struct MixedArray {
    fields: Mixed,
    coords: [u32; 4],
}

fn small(rng: &mut StdRng) -> Small {
    Small {
        id: rng.random(),
        size: rng.random(),
        style: rng.random(),
    }
}

fn mixed(rng: &mut StdRng) -> Mixed {
    Mixed {
        id: rng.random(),
        kind: rng.random(),
        flags: rng.random(),
        x: rng.random(),
        y: rng.random(),
        z: rng.random(),
        version: rng.random(),
        owner: rng.random(),
        active: rng.random(),
        tag: rng.random(),
        scale: rng.random(),
        slot: rng.random(),
    }
}

fn random_string(rng: &mut StdRng, len: usize) -> String {
    (0..len)
        .map(|_| rng.random_range(b'a'..=b'z') as char)
        .collect()
}

fn strings(rng: &mut StdRng, lens: std::ops::RangeInclusive<usize>) -> Vec<String> {
    let count = if lens.start() == lens.end() {
        KEYS
    } else {
        MIXED_KEYS
    };
    (0..count)
        .map(|_| {
            let len = rng.random_range(lens.clone());
            random_string(rng, len)
        })
        .collect()
}

fn main() {
    let filter: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with("--"))
        .collect();
    let wants = |group: &str| filter.is_empty() || filter.iter().any(|f| f == group);
    let hashers = Hashers { names: NAMES };
    let mut rng = StdRng::seed_from_u64(0x5eed);

    if wants("int") {
        header(&hashers);
        let u32s: Vec<u32> = (0..KEYS).map(|_| rng.random()).collect();
        let u64s: Vec<u64> = (0..KEYS).map(|_| rng.random()).collect();
        let pairs: Vec<(u32, u32)> = (0..KEYS).map(|_| rng.random()).collect();
        let wide: Vec<(u64, u64)> = (0..KEYS).map(|_| rng.random()).collect();
        let triples: Vec<(u64, u64, u64)> = (0..KEYS).map(|_| rng.random()).collect();
        let u128s: Vec<u128> = (0..KEYS).map(|_| rng.random()).collect();
        row("u32", &u32s);
        row("u64", &u64s);
        row("(u32,u32)", &pairs);
        row("(u64,u64)", &wide);
        row("(u64,u64,u64)", &triples);
        row("u128", &u128s);
        println!();
    }

    if wants("struct") {
        header(&hashers);
        let smalls: Vec<Small> = (0..KEYS).map(|_| small(&mut rng)).collect();
        let mixeds: Vec<Mixed> = (0..KEYS).map(|_| mixed(&mut rng)).collect();
        let arrays: Vec<MixedArray> = (0..KEYS)
            .map(|_| MixedArray {
                fields: mixed(&mut rng),
                coords: rng.random(),
            })
            .collect();
        row("struct 3", &smalls);
        row("struct 12", &mixeds);
        row("struct 12+[]", &arrays);
        println!();
    }

    if wants("str") {
        header(&hashers);
        for len in [
            0, 1, 3, 4, 7, 8, 12, 16, 17, 24, 32, 33, 48, 64, 65, 96, 128, 129, 256, 1024, 4096,
        ] {
            row(&format!("str {len}"), &strings(&mut rng, len..=len));
        }
        for (lo, hi) in [
            (1, 8),
            (1, 16),
            (4, 16),
            (8, 24),
            (1, 32),
            (16, 64),
            (1, 128),
        ] {
            row(&format!("str {lo}..{hi}"), &strings(&mut rng, lo..=hi));
        }
        println!();
    }

    if wants("real") {
        header(&hashers);
        let load = |file: &str| -> Vec<String> {
            let path = format!("{}/data/{file}", env!("CARGO_MANIFEST_DIR"));
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("{path}: {e}; run tools/fetch-bench-data.sh first"));
            text.split_whitespace().map(str::to_owned).collect()
        };
        let sample = |rng: &mut StdRng, list: &[String]| -> Vec<String> {
            (0..MIXED_KEYS)
                .map(|_| list.choose(rng).unwrap().clone())
                .collect()
        };
        let words = load("google-10000-english.txt");
        let urls = load("urls-10000.txt");
        row("words", &sample(&mut rng, &words));
        row("urls", &sample(&mut rng, &urls));
        let uuids: Vec<String> = (0..KEYS)
            .map(|_| {
                let hex = format!("{:032x}", rng.random::<u128>());
                format!(
                    "{}-{}-{}-{}-{}",
                    &hex[..8],
                    &hex[8..12],
                    &hex[12..16],
                    &hex[16..20],
                    &hex[20..]
                )
            })
            .collect();
        row("uuid strs", &uuids);
        println!();
    }

    if wants("mid") {
        header(&hashers);
        for (lo, hi) in [
            (17, 32),
            (33, 64),
            (17, 48),
            (16, 64),
            (24, 40),
            (40, 72),
            (65, 128),
            (100, 200),
        ] {
            row(&format!("str {lo}..{hi}"), &strings(&mut rng, lo..=hi));
        }
        println!();
    }
}
