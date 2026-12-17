//! The public API in use: map aliases, extension traits, other map types, and
//! the guarantees the docs give about the states.

#![cfg(feature = "std")]

use core::hash::BuildHasher;

use hihash::{
    FixedState, HashMap, HashMapExt, HashSet, HashSetExt, HiHasher, RandomState,
    SeedableRandomState, SharedSeed,
};

#[test]
fn aliases_and_extension_traits() {
    let mut map = HashMap::new();
    for i in 0..1000_u32 {
        map.insert(i.to_string(), i);
    }
    assert!((0..1000_u32).all(|i| map[&i.to_string()] == i));

    let mut set = HashSet::with_capacity(16);
    assert!(set.insert((1_u8, "one")));
    assert!(!set.insert((1_u8, "one")));

    let mut fixed: std::collections::HashMap<u64, u64, FixedState> = HashMapExt::new();
    fixed.insert(1, 2);
    assert_eq!(fixed[&1], 2);
}

#[test]
fn works_with_hashbrown() {
    let mut map = hashbrown::HashMap::with_hasher(RandomState::default());
    for i in 0..1000_u64 {
        map.insert(i, i * 2);
    }
    assert!((0..1000_u64).all(|i| map[&i] == i * 2));

    static SEED: SharedSeed = SharedSeed::from_u64(7);
    let mut seeded = hashbrown::HashSet::with_hasher(SeedableRandomState::with_seed(1, &SEED));
    assert!(seeded.insert("key"));
}

#[test]
fn states_are_small_and_thread_safe() {
    fn send_sync<T: Send + Sync + Clone>() {}
    send_sync::<RandomState>();
    send_sync::<FixedState>();
    send_sync::<SeedableRandomState>();
    send_sync::<SharedSeed>();
    send_sync::<HiHasher<'static>>();

    assert_eq!(size_of::<RandomState>(), 8);
    assert_eq!(size_of::<FixedState>(), 8);
    assert_eq!(size_of::<SeedableRandomState>(), 16);
}

#[test]
fn equal_keys_hash_equally() {
    let state = RandomState::default();
    assert_eq!(state.hash_one("abc"), state.hash_one(String::from("abc")));
    assert_eq!(state.hash_one(5_u32), state.clone().hash_one(5_u32));
}
