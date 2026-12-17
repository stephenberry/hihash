//! Seeding never allocates, so a global allocator can itself keep a hihash
//! map (a tracking or profiling allocator, say) without recursing into itself.
//!
//! This runs without the test harness, on one thread, so every allocation
//! counted between arming and disarming comes from the code under test.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use hihash::{RandomState, SeedableRandomState, SharedSeed};

struct Counting;

static ARMED: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every method forwards to `System` unchanged; counting has no effect
// on the memory handed out.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ARMED.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller upholds `GlobalAlloc::dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Counts the allocations `f` makes.
fn allocations<T>(f: impl FnOnce() -> T) -> usize {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ARMED.store(true, Ordering::Relaxed);
    let out = f();
    ARMED.store(false, Ordering::Relaxed);
    drop(out);
    ALLOCATIONS.load(Ordering::Relaxed)
}

fn main() {
    // The first calls do the one-time work: the process-wide secrets and this
    // thread's seed stream, both drawn from fresh entropy.
    type Check = (&'static str, fn() -> u64);
    let checks: [Check; 4] = [
        ("first RandomState::new", || {
            RandomState::new().hash_one(1_u64)
        }),
        ("SharedSeed::global_random", || {
            core::ptr::from_ref(SharedSeed::global_random()).addr() as u64
        }),
        ("SeedableRandomState::random", || {
            SeedableRandomState::random().hash_one(1_u64)
        }),
        ("later RandomState::new", || {
            RandomState::new().hash_one("key")
        }),
    ];
    for (name, check) in checks {
        let count = allocations(check);
        assert_eq!(count, 0, "{name} allocated {count} times");
    }
    println!("no_alloc: seeding made no allocations");
}
