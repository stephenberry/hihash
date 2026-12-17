//! Random states really are different from one another.

use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};

use hihash::{HiHasher, RandomState, SeedableRandomState, SharedSeed};

/// A random state's identity, as far as hashing can tell.
fn fingerprint(state: &impl BuildHasher) -> (u64, u64) {
    (state.hash_one(0_u64), state.hash_one("fingerprint"))
}

/// `full`, or a count Miri can interpret in reasonable time.
fn count(full: usize) -> usize {
    if cfg!(miri) { full.min(50) } else { full }
}

#[test]
fn states_in_one_thread_differ() {
    let n = count(100_000);
    let fingerprints: HashSet<_> = (0..n).map(|_| fingerprint(&RandomState::new())).collect();
    assert_eq!(fingerprints.len(), n);
}

#[test]
fn states_from_one_call_site_differ() {
    // Same stack depth and same code each time, which is all the per-hasher
    // seed of a `no_std` build has to go on besides its counter.
    fn make() -> RandomState {
        RandomState::default()
    }
    let n = count(1000);
    let fingerprints: HashSet<_> = (0..n).map(|_| fingerprint(&make())).collect();
    assert_eq!(fingerprints.len(), n);
}

/// foldhash issue #47: a thread that reuses an exited thread's stack started
/// from the same per-hasher seed, so short-lived threads, as a pool spawns
/// them, produced the same `RandomState` over and over.
#[test]
fn sequential_threads_differ() {
    let n = count(200);
    let fingerprints: HashSet<_> = (0..n)
        .map(|_| {
            std::thread::spawn(|| fingerprint(&RandomState::new()))
                .join()
                .unwrap()
        })
        .collect();
    assert_eq!(fingerprints.len(), n);
}

#[test]
fn concurrent_threads_differ() {
    let (threads, per_thread) = (if cfg!(miri) { 4 } else { 16 }, count(1000));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            std::thread::spawn(move || {
                (0..per_thread)
                    .map(|_| fingerprint(&RandomState::new()))
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut all = HashSet::new();
    for handle in handles {
        for fp in handle.join().unwrap() {
            assert!(all.insert(fp), "two threads made the same state");
        }
    }
    assert_eq!(all.len(), threads * per_thread);
}

#[test]
fn global_secrets_are_shared_and_random() {
    let a: *const SharedSeed = SharedSeed::global_random();
    let b: *const SharedSeed =
        std::thread::spawn(|| SharedSeed::global_random() as *const SharedSeed as usize)
            .join()
            .unwrap() as *const SharedSeed;
    assert_eq!(a, b, "one process-wide secret");
    assert!(!std::ptr::eq(
        SharedSeed::global_random(),
        SharedSeed::global_fixed()
    ));

    // The random secrets differ from the fixed ones in effect, not just address.
    let random = SeedableRandomState::with_seed(5, SharedSeed::global_random());
    let fixed = SeedableRandomState::with_seed(5, SharedSeed::global_fixed());
    assert_ne!(fingerprint(&random), fingerprint(&fixed));
}

#[test]
fn shared_seeds_from_different_values_differ() {
    let n = count(1000) as u64;
    let fingerprints: HashSet<_> = (0..n)
        .map(|i| {
            let shared = SharedSeed::from_u64(i);
            let hash = |write: &dyn Fn(&mut HiHasher)| {
                let mut h = HiHasher::with_seed(0, &shared);
                write(&mut h);
                h.finish()
            };
            (
                hash(&|h| h.write_u64(0)),
                hash(&|h| h.write(b"fingerprint")),
            )
        })
        .collect();
    assert_eq!(fingerprints.len() as u64, n);
}

#[test]
fn clones_hash_alike() {
    let state = RandomState::new();
    assert_eq!(fingerprint(&state), fingerprint(&state.clone()));
    let seedable = SeedableRandomState::random();
    assert_eq!(fingerprint(&seedable), fingerprint(&seedable.clone()));
}
