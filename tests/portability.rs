//! Golden values: for fixed seeds, the hasher must produce exactly these
//! outputs on every target. Run this file on a 64-bit little-endian host, a
//! 32-bit target (where `usize` is 32 bits and the multiply is computed from
//! 32-bit halves) and a big-endian one, for example:
//!
//! ```text
//! cargo test --test portability
//! CARGO_TARGET_WASM32_WASIP1_RUNNER=wasmtime cargo test --target wasm32-wasip1 --test portability
//! cargo +nightly miri test --target s390x-unknown-linux-gnu --test portability
//! cargo +nightly miri test --target i686-unknown-linux-gnu --test portability
//! ```
//!
//! A change to these values is a breaking change to the output.

use core::hash::{BuildHasher, Hasher};

use hihash::{FixedState, HiHasher, SeedableRandomState, SharedSeed};

static SHARED: SharedSeed = SharedSeed::from_u64(0x0123_4567_89ab_cdef);

/// Makes a fresh hasher.
type Make = Box<dyn Fn() -> HiHasher<'static>>;

/// The states under test, by name.
fn states() -> [(&'static str, Make); 3] {
    [
        (
            "FixedState::default()",
            Box::new(|| FixedState::default().build_hasher()),
        ),
        (
            "FixedState::with_seed",
            Box::new(|| FixedState::with_seed(0xdead_beef_cafe_f00d).build_hasher()),
        ),
        (
            "SeedableRandomState::with_seed",
            Box::new(|| SeedableRandomState::with_seed(42, &SHARED).build_hasher()),
        ),
    ]
}

/// Folds a sequence of hashes into one value that depends on each hash and its
/// position.
#[derive(Default)]
struct Checksum(u64);

impl Checksum {
    fn add(&mut self, hash: u64) {
        self.0 = (self.0.rotate_left(17) ^ hash).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

/// Byte strings of every length from 0 to 300: every short, medium and long
/// path, and every tail length of the long one.
fn bytes(make: &dyn Fn() -> HiHasher<'static>) -> u64 {
    let data: Vec<u8> = (0..300_u32)
        .map(|i| (i.wrapping_mul(131) + 7) as u8)
        .collect();
    let mut sum = Checksum::default();
    for len in 0..=data.len() {
        let mut h = make();
        h.write(&data[..len]);
        sum.add(h.finish());
    }
    sum.0
}

/// Every integer width, and sequences of mixed widths long enough to fill and
/// flush the pending buffer at every offset.
fn integers(make: &dyn Fn() -> HiHasher<'static>) -> u64 {
    let mut sum = Checksum::default();
    let values = [
        0_u64,
        1,
        0x80,
        0xff,
        0x1234_5678,
        0xffff_ffff,
        0x8000_0000_0000_0001,
        u64::MAX,
    ];
    for &v in &values {
        let write: [&dyn Fn(&mut HiHasher<'static>); 12] = [
            &|h| h.write_u8(v as u8),
            &|h| h.write_u16(v as u16),
            &|h| h.write_u32(v as u32),
            &|h| h.write_u64(v),
            &|h| h.write_u128(((v as u128) << 64) | (!v as u128)),
            &|h| h.write_usize(v as u32 as usize),
            &|h| h.write_i8(v as i8),
            &|h| h.write_i16(v as i16),
            &|h| h.write_i32(v as i32),
            &|h| h.write_i64(v as i64),
            &|h| h.write_isize(v as i32 as isize),
            &|h| h.write_i128(-(v as i128)),
        ];
        for w in write {
            let mut h = make();
            w(&mut h);
            sum.add(h.finish());
        }
    }
    let mut h = make();
    for i in 0..64_u64 {
        match i % 6 {
            0 => h.write_u8(i as u8),
            1 => h.write_u16(i as u16 * 0x0101),
            2 => h.write_u32(i as u32 * 0x0101_0101),
            3 => h.write_u64(i * 0x0101_0101_0101_0101),
            4 => h.write_u128(i as u128 * 0x0101_0101_0101_0101_0101_0101_0101_0101),
            _ => h.write_usize(i as usize),
        }
        sum.add(h.finish());
    }
    sum.0
}

/// Byte strings between integers, so their secrets depend on what is pending.
fn mixed(make: &dyn Fn() -> HiHasher<'static>) -> u64 {
    let data: Vec<u8> = (0..200_u32).map(|i| (i ^ 0x5a) as u8).collect();
    let mut sum = Checksum::default();
    for pending in 0..16_usize {
        for len in [0, 3, 8, 16, 17, 64, 65, 129, 200] {
            let mut h = make();
            for i in 0..pending {
                h.write_u8(i as u8);
            }
            h.write(&data[..len]);
            h.write_u32(len as u32);
            sum.add(h.finish());
        }
    }
    sum.0
}

/// std's `Hash` for `str` and tuples, which feed the hasher the same calls on
/// every platform.
fn std_impls(make: &dyn Fn() -> HiHasher<'static>) -> u64 {
    use core::hash::Hash;
    let mut sum = Checksum::default();
    let keys = [
        "",
        "a",
        "hihash",
        "portable output",
        "a string that is longer than thirty-two bytes",
    ];
    for key in keys {
        let mut h = make();
        key.hash(&mut h);
        sum.add(h.finish());
    }
    let mut h = make();
    (7_u32, -3_i64, "seven", 'x', true).hash(&mut h);
    sum.add(h.finish());
    sum.0
}

type Case = (&'static str, fn(&dyn Fn() -> HiHasher<'static>) -> u64);

const CASES: [Case; 4] = [
    ("bytes", bytes),
    ("integers", integers),
    ("mixed", mixed),
    ("std_impls", std_impls),
];

/// `GOLDEN[state][case]`, in the order of [`states`] and [`CASES`].
const GOLDEN: [[u64; 4]; 3] = [
    [
        0xcfabd79404b642bc,
        0x972d8eeed7b24f82,
        0x8550c2a96c51798f,
        0xf036bbe29bcb2302,
    ], // FixedState::default()
    [
        0xfa7fb38352f1eb7c,
        0x857d8cfa12ff8573,
        0x0abff29a5a800b0f,
        0xbf6d6585c6023dbe,
    ], // FixedState::with_seed
    [
        0x8871a92eb3726437,
        0xd1c6fe61384d0e2c,
        0x263c3f1f7a202502,
        0xe881a7af5a56da1a,
    ], // SeedableRandomState::with_seed
];

#[test]
fn output_matches_golden_values() {
    let actual: Vec<[u64; 4]> = states()
        .iter()
        .map(|(_, make)| core::array::from_fn(|c| CASES[c].1(make.as_ref())))
        .collect();
    if actual != GOLDEN {
        let mut table = String::from("const GOLDEN: [[u64; 4]; 3] = [\n");
        for (row, (name, _)) in actual.iter().zip(states()) {
            let values: Vec<String> = row.iter().map(|v| format!("{v:#018x}")).collect();
            table += &format!("    [{}], // {name}\n", values.join(", "));
        }
        table += "];";
        panic!("hash output differs from the golden values; actual:\n{table}");
    }
}
