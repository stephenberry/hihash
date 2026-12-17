//! Screens candidate inputs to `SharedSeed::from_u64` for `FixedState`.
//!
//! An integer key of up to 8 bytes hashes as `fold(value ^ seed, m)`, with `m`
//! a secret fixed by the key's width; a 16-byte one whose top half is zero
//! does too. The per-hasher seed only XORs into the value, so the spread of
//! strided keys (aligned pointers, IDs in high bits) rests on `m`, and with
//! the fixed secrets that `m` is the same in every program. A random `m` puts
//! some family of keys on a bad lattice for most per-hasher seeds; this
//! program picks a seed whose multipliers do that to none it tries.
//!
//! For each candidate it hashes, at every width that meets a fixed multiplier,
//! `i << k` for every shift that leaves room for the keys, and grids of two
//! and three small fields at byte offsets (the shape of tuple keys), under
//! several per-hasher seeds. A family's score is the median over seeds of the
//! chi-squared per degree of freedom, the worse of the low bits (bucket index)
//! and the top 7 (hashbrown's tag); a candidate's is its worst family's. A
//! uniform hash scores about 1.
//!
//! The median, not the worst seed: whatever the multiplier, now and then one
//! per-hasher seed lines up with some lattice, as it does for random secrets
//! and any single-multiply hash. What a fixed multiplier can and must avoid is
//! a family that is bad under most seeds, and so in every program.
//!
//! ```sh
//! cargo run --release -p hihash-bench --example screen_fixed [candidates] [extra candidate...]
//! ```
//!
//! Extra candidates (such as a previous choice) are re-checked alongside the
//! best ones.

use std::hash::Hasher;

use hihash::{HiHasher, SharedSeed};

/// Keys per family and the low-bit buckets they fall in: 8 keys a bucket.
const KEY_BITS: u32 = 14;
const LOW_BITS: u32 = 11;
/// Per-hasher seeds to screen with, then to re-check the best few with (seeds
/// the screen did not see, so the winner is not fitted to its seeds).
const SCREEN_SEEDS: core::ops::Range<u64> = 0..8;
const CHECK_SEEDS: core::ops::Range<u64> = 1000..1032;
const CHECKED: usize = 8;

/// A key shape that meets a fixed multiplier: its width in bytes, and how to
/// write a value of that many bytes.
struct Width {
    name: &'static str,
    bits: u32,
    write: fn(&mut HiHasher<'_>, u128),
}

const WIDTHS: [Width; 8] = [
    Width {
        name: "u16",
        bits: 16,
        write: |h, v| h.write_u16(v as u16),
    },
    Width {
        name: "(u16, u8)",
        bits: 24,
        write: |h, v| {
            h.write_u16(v as u16);
            h.write_u8((v >> 16) as u8);
        },
    },
    Width {
        name: "u32",
        bits: 32,
        write: |h, v| h.write_u32(v as u32),
    },
    Width {
        name: "(u32, u8)",
        bits: 40,
        write: |h, v| {
            h.write_u32(v as u32);
            h.write_u8((v >> 32) as u8);
        },
    },
    Width {
        name: "(u32, u16)",
        bits: 48,
        write: |h, v| {
            h.write_u32(v as u32);
            h.write_u16((v >> 32) as u16);
        },
    },
    Width {
        name: "(u32, u16, u8)",
        bits: 56,
        write: |h, v| {
            h.write_u32(v as u32);
            h.write_u16((v >> 32) as u16);
            h.write_u8((v >> 48) as u8);
        },
    },
    Width {
        name: "u64",
        bits: 64,
        write: |h, v| h.write_u64(v as u64),
    },
    Width {
        name: "u128 low half",
        bits: 64,
        write: |h, v| h.write_u128(v),
    },
];

fn chi_squared_per_dof(counts: &[u32], total: usize) -> f64 {
    let expected = total as f64 / counts.len() as f64;
    let chi: f64 = counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum();
    chi / (counts.len() - 1) as f64
}

/// A family of `2^KEY_BITS` keys: fields of `bits[j]` bits placed at bit
/// `shifts[j]`, every combination of their values.
struct Family {
    shifts: Vec<u32>,
    bits: Vec<u32>,
}

impl Family {
    fn key(&self, mut i: u128) -> u128 {
        let mut key = 0;
        for (&shift, &bits) in self.shifts.iter().zip(&self.bits) {
            key |= (i & ((1 << bits) - 1)) << shift;
            i >>= bits;
        }
        key
    }

    fn name(&self) -> String {
        let fields: Vec<String> = self
            .shifts
            .iter()
            .zip(&self.bits)
            .map(|(shift, bits)| format!("{bits} bits << {shift}"))
            .collect();
        fields.join(" | ")
    }
}

/// Every family that fits in `width_bits`.
fn families(width_bits: u32) -> Vec<Family> {
    let mut out = vec![];
    for shift in 0..=width_bits - KEY_BITS {
        out.push(Family {
            shifts: vec![shift],
            bits: vec![KEY_BITS],
        });
    }
    let bytes: Vec<u32> = (0..width_bits).step_by(8).collect();
    for (a, &k1) in bytes.iter().enumerate() {
        for (b, &k2) in bytes.iter().enumerate().skip(a + 1) {
            if k2 + 7 <= width_bits {
                out.push(Family {
                    shifts: vec![k1, k2],
                    bits: vec![7, 7],
                });
            }
            for &k3 in bytes.iter().skip(b + 1) {
                if k3 + 4 <= width_bits {
                    out.push(Family {
                        shifts: vec![k1, k2, k3],
                        bits: vec![5, 5, 4],
                    });
                }
            }
        }
    }
    out
}

/// The score of a candidate over `seeds`, and the family that scored it.
fn screen(candidate: u64, seeds: core::ops::Range<u64>) -> (f64, String) {
    let shared = SharedSeed::from_u64(candidate);
    let mut worst = (0.0, String::new());
    let mut low = vec![0_u32; 1 << LOW_BITS];
    let mut top = vec![0_u32; 128];
    let mut scores = Vec::with_capacity(seeds.clone().count());
    for width in &WIDTHS {
        for family in families(width.bits) {
            scores.clear();
            for seed in seeds.clone() {
                low.fill(0);
                top.fill(0);
                for i in 0..1_u128 << KEY_BITS {
                    let mut h = HiHasher::with_seed(seed, &shared);
                    (width.write)(&mut h, family.key(i));
                    let hash = h.finish();
                    low[(hash & ((1 << LOW_BITS) - 1)) as usize] += 1;
                    top[(hash >> 57) as usize] += 1;
                }
                let total = 1 << KEY_BITS;
                scores.push(chi_squared_per_dof(&low, total).max(chi_squared_per_dof(&top, total)));
            }
            scores.sort_by(f64::total_cmp);
            let median = scores[scores.len() / 2];
            if median > worst.0 {
                worst = (median, format!("{}: {}", width.name, family.name()));
            }
        }
    }
    worst
}

fn main() {
    let mut args = std::env::args().skip(1);
    let candidates: u64 = args
        .next()
        .map_or(256, |n| n.parse().expect("candidates: a count"));
    let extra: Vec<u64> = args
        .map(|c| {
            let c = c.trim_start_matches("0x").replace('_', "");
            u64::from_str_radix(&c, 16).expect("extra candidates: hexadecimal")
        })
        .collect();
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    let results: Vec<(u64, f64, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                scope.spawn(move || {
                    (t..candidates)
                        .step_by(threads as usize)
                        .map(|c| {
                            let (score, family) = screen(c, SCREEN_SEEDS);
                            (c, score, family)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    let mut sorted = results;
    sorted.sort_by(|a, b| b.1.total_cmp(&a.1));
    let median = sorted[sorted.len() / 2].1;
    println!("{} candidates; median score {median:.2}", sorted.len());
    println!(
        "best {CHECKED} and extras, re-checked with {} other seeds:",
        CHECK_SEEDS.count()
    );
    let recheck: Vec<u64> = sorted
        .iter()
        .rev()
        .take(CHECKED)
        .map(|&(c, ..)| c)
        .chain(extra)
        .collect();
    let mut checked: Vec<(u64, f64, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = recheck
            .iter()
            .map(|&c| scope.spawn(move || (c, screen(c, CHECK_SEEDS))))
            .collect();
        handles
            .into_iter()
            .map(|h| {
                let (c, (score, family)) = h.join().unwrap();
                (c, score, family)
            })
            .collect()
    });
    checked.sort_by(|a, b| b.1.total_cmp(&a.1));
    for (candidate, score, family) in &checked {
        println!("  candidate {candidate:#x}: {score:.2} at {family}");
    }
}
