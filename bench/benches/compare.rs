//! hihash against other hashers on realistic keys, in four workloads: hashing
//! alone, lookups that hit and miss, and building a set.
//!
//! The key distributions and workloads follow foldhash's benchmark suite
//! (<https://github.com/orlp/foldhash>, Zlib license) so results line up with
//! its published numbers. Two changes: 16384 precomputed keys instead of 1024,
//! since a short repeating cycle of random-length keys lets the branch
//! predictor learn it, and every distribution is built without extra
//! dependencies.
//!
//! The string distributions read `bench/data/`; fetch it first with
//! `tools/fetch-bench-data.sh`. Filter with criterion's usual syntax:
//!
//! ```text
//! cargo bench -p hihash-bench --bench compare -- StrUrl/hashonly
//! ```

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash};
use std::hint::black_box;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::Rc;
use std::time::{Duration, Instant};

use criterion::measurement::WallTime;
use criterion::{BenchmarkGroup, Criterion, criterion_group, criterion_main};
use rand::prelude::*;

const PRECOMPUTED_KEYS: usize = 16384;
const MAP_SIZE: usize = 1000;

trait Distribution: Clone {
    type Value: Hash + Eq + Clone;
    fn name(&self) -> &str;
    fn sample(&mut self, rng: &mut StdRng) -> Self::Value;
    /// A key that `sample` never produces, for lookups that miss.
    fn sample_missing(&mut self, rng: &mut StdRng) -> Self::Value;
}

macro_rules! distribution {
    ($name:ident, $type:ty, $rng:ident, $sample:expr, $missing:expr) => {
        #[derive(Clone)]
        struct $name;

        impl Distribution for $name {
            type Value = $type;

            fn name(&self) -> &str {
                stringify!($name)
            }

            fn sample(&mut self, $rng: &mut StdRng) -> $type {
                $sample
            }

            fn sample_missing(&mut self, $rng: &mut StdRng) -> $type {
                $missing
            }
        }
    };
}

// Present keys have the low bit set, missing keys have it clear.
distribution!(
    U32,
    u32,
    rng,
    rng.random::<u32>() | 1,
    rng.random::<u32>() & !1
);
distribution!(
    U64,
    u64,
    rng,
    rng.random::<u64>() | 1,
    rng.random::<u64>() & !1
);
distribution!(
    U64LoBits,
    u64,
    rng,
    (rng.random::<u16>() as u64) | (1 << 63),
    rng.random::<u16>() as u64
);
distribution!(
    U64HiBits,
    u64,
    rng,
    ((rng.random::<u16>() as u64) << 48) | 1,
    (rng.random::<u16>() as u64) << 48
);
distribution!(
    U32Pair,
    (u32, u32),
    rng,
    (rng.random(), rng.random::<u32>() | 1),
    (rng.random(), rng.random::<u32>() & !1)
);
distribution!(
    U64Pair,
    (u64, u64),
    rng,
    (rng.random(), rng.random::<u64>() | 1),
    (rng.random(), rng.random::<u64>() & !1)
);
distribution!(
    Rgba,
    (u8, u8, u8, u8),
    rng,
    (
        rng.random(),
        rng.random(),
        rng.random(),
        rng.random::<u8>() | 1
    ),
    (
        rng.random(),
        rng.random(),
        rng.random(),
        rng.random::<u8>() & !1
    )
);
distribution!(
    Ipv4,
    Ipv4Addr,
    rng,
    rng.random::<[u8; 4]>().map(|c| c | 1).into(),
    rng.random::<[u8; 4]>().map(|c| c & !1).into()
);
distribution!(
    Ipv6,
    Ipv6Addr,
    rng,
    rng.random::<[u8; 16]>().map(|c| c | 1).into(),
    rng.random::<[u8; 16]>().map(|c| c & !1).into()
);
distribution!(
    StrUuid,
    String,
    rng,
    uuid_string(rng.random::<u128>() | 1),
    uuid_string(rng.random::<u128>() & !1)
);
distribution!(
    StrDate,
    String,
    rng,
    date_string(rng, 1..=14),
    date_string(rng, 15..=28)
);
// (resource id, user id, days since the epoch as `chrono::NaiveDate` stores them, success).
distribution!(
    AccessLog,
    (u128, u32, i32, bool),
    rng,
    (
        rng.random(),
        rng.random::<u32>() | 1,
        rng.random_range(0..36500),
        rng.random()
    ),
    (
        rng.random(),
        rng.random::<u32>() & !1,
        rng.random_range(0..36500),
        rng.random()
    )
);
distribution!(
    Kilobyte,
    Vec<u8>,
    rng,
    (0..1024).map(|_| rng.random::<u8>() | 1).collect(),
    (0..1024).map(|_| rng.random::<u8>() & !1).collect()
);
distribution!(
    TenKilobyte,
    Vec<u8>,
    rng,
    (0..10240).map(|_| rng.random::<u8>() | 1).collect(),
    (0..10240).map(|_| rng.random::<u8>() & !1).collect()
);

fn uuid_string(v: u128) -> String {
    let hex = format!("{v:032x}");
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn date_string(rng: &mut StdRng, days: std::ops::RangeInclusive<u32>) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        rng.random_range(1950..=2050),
        rng.random_range(1..=12),
        rng.random_range(days)
    )
}

/// Keys drawn from a word list: the first half present, the second missing.
#[derive(Clone)]
struct WordList {
    name: &'static str,
    words: Rc<Vec<String>>,
}

impl WordList {
    fn load(name: &'static str, file: &str) -> WordList {
        let path = format!("{}/data/{file}", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{path}: {e}; run tools/fetch-bench-data.sh first"));
        WordList {
            name,
            words: Rc::new(text.split_whitespace().map(str::to_owned).collect()),
        }
    }
}

impl Distribution for WordList {
    type Value = String;

    fn name(&self) -> &str {
        self.name
    }

    fn sample(&mut self, rng: &mut StdRng) -> String {
        self.words[..self.words.len() / 2]
            .choose(rng)
            .unwrap()
            .clone()
    }

    fn sample_missing(&mut self, rng: &mut StdRng) -> String {
        self.words[self.words.len() / 2..]
            .choose(rng)
            .unwrap()
            .clone()
    }
}

fn rng() -> StdRng {
    StdRng::seed_from_u64(0x1234_5678_9abc_def0)
}

fn hash_only<S: BuildHasher + Default, D: Distribution>(
    name: &str,
    mut distr: D,
    group: &mut BenchmarkGroup<'_, WallTime>,
) {
    let mut rng = rng();
    let keys: Vec<D::Value> = (0..PRECOMPUTED_KEYS)
        .map(|_| distr.sample(&mut rng))
        .collect();
    let state = S::default();
    group.bench_function(format!("hashonly/{name}"), |b| {
        b.iter_custom(|iters| {
            let keys = black_box(&keys);
            let start = Instant::now();
            for i in 0..iters as usize {
                black_box(state.hash_one(&keys[i % PRECOMPUTED_KEYS]));
            }
            start.elapsed()
        });
    });
}

fn lookup<S: BuildHasher + Default, D: Distribution>(
    name: &str,
    mut distr: D,
    hit: bool,
    group: &mut BenchmarkGroup<'_, WallTime>,
) {
    let mut rng = rng();
    let mut map: HashMap<D::Value, u64, S> = HashMap::with_hasher(S::default());
    for i in 0..MAP_SIZE {
        map.insert(distr.sample(&mut rng), i as u64);
    }
    let present: Vec<D::Value> = map.keys().cloned().collect();
    let lookups: Vec<D::Value> = (0..PRECOMPUTED_KEYS)
        .map(|_| {
            if hit {
                present.choose(&mut rng).unwrap().clone()
            } else {
                distr.sample_missing(&mut rng)
            }
        })
        .collect();
    let label = if hit { "lookuphit" } else { "lookupmiss" };
    group.bench_function(format!("{label}/{name}"), |b| {
        b.iter_custom(|iters| {
            let lookups = black_box(&lookups);
            let start = Instant::now();
            let mut sum = 0_u64;
            for i in 0..iters as usize {
                if let Some(v) = map.get(&lookups[i % PRECOMPUTED_KEYS]) {
                    sum = sum.wrapping_add(*v);
                }
            }
            black_box(sum);
            start.elapsed()
        });
    });
}

fn set_build<S: BuildHasher + Default, D: Distribution>(
    name: &str,
    mut distr: D,
    group: &mut BenchmarkGroup<'_, WallTime>,
) {
    let mut rng = rng();
    // Each key ten times, shuffled; no reservation, so rehashing is measured.
    let unique: Vec<D::Value> = (0..MAP_SIZE).map(|_| distr.sample(&mut rng)).collect();
    let mut keys: Vec<D::Value> = unique.iter().cycle().take(10 * MAP_SIZE).cloned().collect();
    keys.shuffle(&mut rng);
    group.bench_function(format!("setbuild/{name}"), |b| {
        b.iter_custom(|iters| {
            let keys = black_box(&keys);
            let start = Instant::now();
            for _ in 0..iters {
                let mut set = HashSet::with_hasher(S::default());
                for key in keys {
                    set.insert(key);
                }
                black_box(set);
            }
            start.elapsed()
        });
    });
}

fn each_hasher<D: Distribution>(distr: D, c: &mut Criterion) {
    let mut group = c.benchmark_group(distr.name().to_owned());
    group.sampling_mode(criterion::SamplingMode::Flat);

    macro_rules! all {
        ($bench:ident $(, $arg:expr)*) => {
            $bench::<hihash::RandomState, _>("hihash", distr.clone(), $($arg,)* &mut group);
            $bench::<foldhash::fast::RandomState, _>("foldhash", distr.clone(), $($arg,)* &mut group);
            $bench::<rapidhash::fast::RandomState, _>("rapidhash", distr.clone(), $($arg,)* &mut group);
            $bench::<rustc_hash::FxBuildHasher, _>("fxhash", distr.clone(), $($arg,)* &mut group);
            $bench::<ahash::RandomState, _>("ahash", distr.clone(), $($arg,)* &mut group);
            $bench::<std::hash::RandomState, _>("siphash", distr.clone(), $($arg,)* &mut group);
        };
    }
    all!(hash_only);
    all!(lookup, true);
    all!(lookup, false);
    all!(set_build);
    group.finish();
}

fn benches(c: &mut Criterion) {
    each_hasher(U32, c);
    each_hasher(U64, c);
    each_hasher(U64LoBits, c);
    each_hasher(U64HiBits, c);
    each_hasher(U32Pair, c);
    each_hasher(U64Pair, c);
    each_hasher(Rgba, c);
    each_hasher(Ipv4, c);
    each_hasher(Ipv6, c);
    each_hasher(StrUuid, c);
    each_hasher(StrDate, c);
    each_hasher(AccessLog, c);
    each_hasher(
        WordList::load("StrEnglishWord", "google-10000-english.txt"),
        c,
    );
    each_hasher(WordList::load("StrUrl", "urls-10000.txt"), c);
    each_hasher(Kilobyte, c);
    each_hasher(TenKilobyte, c);
}

criterion_group!(
    name = compare;
    config = Criterion::default()
        .warm_up_time(Duration::from_millis(300))
        .measurement_time(Duration::from_millis(1200));
    targets = benches
);
criterion_main!(compare);
