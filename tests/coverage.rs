//! Every bit of the input reaches the hash.
//!
//! The byte paths read overlapping words whose positions depend on the length,
//! so a wrong offset would silently leave some byte unread at some length.
//! Flipping each input bit in turn, at every length across all the size
//! classes, rules that out.

use std::hash::{BuildHasher, Hasher};

use hihash::{FixedState, SeedableRandomState, SharedSeed};

fn data(len: usize, salt: u64) -> Vec<u8> {
    let mut x = salt ^ 0x2545_f491_4f6c_dd1d;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

static SHARED: SharedSeed = SharedSeed::from_u64(1);

fn states() -> Vec<SeedableRandomState> {
    vec![
        SeedableRandomState::fixed(),
        SeedableRandomState::with_seed(1, &SHARED),
        SeedableRandomState::random(),
    ]
}

#[test]
fn every_byte_bit_matters() {
    // Past every size class: short, medium, long with a short and a long tail.
    // Miri, being slow, takes every short and medium boundary and a few long
    // lengths, enough to run every read of the long path.
    let lens: Vec<usize> = if cfg!(miri) {
        (0..=40)
            .chain([63, 64, 65, 127, 128, 129, 144, 145, 256, 257])
            .collect()
    } else {
        (0..=600).collect()
    };
    for state in states() {
        for &len in &lens {
            let mut bytes = data(len, len as u64);
            let base = {
                let mut h = state.build_hasher();
                h.write(&bytes);
                h.finish()
            };
            for i in 0..len {
                for bit in 0..8 {
                    bytes[i] ^= 1 << bit;
                    let mut h = state.build_hasher();
                    h.write(&bytes);
                    assert_ne!(
                        h.finish(),
                        base,
                        "len {len}: flipping bit {bit} of byte {i} changes nothing"
                    );
                    bytes[i] ^= 1 << bit;
                }
            }
        }
    }
}

#[test]
fn every_integer_bit_matters() {
    for state in states() {
        // Five writes cross a buffer flush; every bit of each must count.
        let values = [
            0x0123_4567_89ab_cdef_u64,
            0,
            u64::MAX,
            0x8000_0000_0000_0001,
            42,
        ];
        let hash = |values: &[u64; 5]| {
            let mut h = state.build_hasher();
            for &v in values {
                h.write_u64(v);
            }
            h.finish()
        };
        let base = hash(&values);
        for i in 0..values.len() {
            for bit in 0..64 {
                let mut flipped = values;
                flipped[i] ^= 1 << bit;
                assert_ne!(hash(&flipped), base, "bit {bit} of write {i}");
            }
        }

        for bit in 0..128 {
            assert_ne!(
                state.hash_one(1_u128 << bit),
                state.hash_one(0_u128),
                "u128 bit {bit}"
            );
        }
        for bit in 0..32 {
            assert_ne!(
                state.hash_one(1_u32 << bit),
                state.hash_one(0_u32),
                "u32 bit {bit}"
            );
        }
        for bit in 0..8 {
            assert_ne!(
                state.hash_one(1_u8 << bit),
                state.hash_one(0_u8),
                "u8 bit {bit}"
            );
        }
    }
}

#[test]
fn fixed_state_is_deterministic() {
    let a = FixedState::with_seed(9);
    let b = FixedState::with_seed(9);
    for len in 0..300 {
        let bytes = data(len, 3);
        assert_eq!(a.hash_one(&bytes), b.hash_one(&bytes));
    }
    assert_ne!(
        FixedState::with_seed(9).hash_one("x"),
        FixedState::with_seed(10).hash_one("x")
    );
}
