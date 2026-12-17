//! Secrets: the [`SharedSeed`] tables, the process-wide random one, and
//! per-hasher seeds.

use crate::fold;

/// Digits of pi: arbitrary constants with no structure to exploit.
const PI: [u64; 4] = [
    0x243f_6a88_85a3_08d3,
    0x1319_8a2e_0370_7344,
    0xa409_3822_299f_31d0,
    0x082e_fa98_ec4e_6c89,
];

/// The odd increment of a Weyl sequence: `2^64 / φ`.
const WEYL: u64 = 0x9e37_79b9_7f4a_7c15;

/// Set in every secret, so no secret is zero and each has bits spread across
/// both 32-bit halves. Zero would turn its multiply into a constant.
const FORCED_ONES: u64 = (1 << 63) | (1 << 31) | 1;

/// One step of the splitmix64 output function: a strong 64-bit mixer that
/// works in `const` context.
const fn splitmix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The secrets shared by many hashers.
///
/// A [`HiHasher`](crate::HiHasher) combines one of these with its own 64-bit
/// per-hasher seed. Building one costs a few hundred cycles, so make it once and
/// share it, varying the per-hasher seed between maps; see
/// [`SeedableRandomState`](crate::SeedableRandomState).
///
/// The secrets are kept in tables indexed by how many bytes of integer input
/// are pending when an operation runs, which is what makes the hasher tell
/// `1u8` from `1u16`, or a byte string written before an integer from one
/// written after it, at no cost: the index is a constant wherever the hasher
/// is inlined.
#[derive(Clone)]
pub struct SharedSeed {
    /// High-side secret of a byte-string write, by pending integer bytes (0..16).
    pub(crate) write: [u64; 16],
    /// High-side secret of `finish`, by pending integer bytes minus one (1..16).
    pub(crate) finish: [u64; 16],
    /// High-side secret of an integer flush, by flushed integer bytes minus one (1..=16).
    pub(crate) flush: [u64; 16],
    /// Per-lane secrets for byte strings over 16 bytes.
    pub(crate) lanes: [u64; 8],
    /// Per-lane secrets for the 128-byte rounds of byte strings over 128
    /// bytes, apart from `lanes` so a block in a round and the same block in
    /// the tail hash differently.
    pub(crate) rounds: [u64; 8],
}

impl core::fmt::Debug for SharedSeed {
    /// Prints no secrets: there is nothing useful to read in them, and a
    /// process-wide secret has no business in logs.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedSeed").finish_non_exhaustive()
    }
}

impl SharedSeed {
    /// Derives a full set of secrets from one 64-bit seed.
    ///
    /// Distinct seeds give unrelated secrets, so unlike a per-hasher seed this
    /// changes which inputs collide, not just where they land. It is `const`,
    /// so a fixed one can live in a `static`:
    ///
    /// ```rust
    /// use hihash::{SeedableRandomState, SharedSeed};
    /// use std::hash::BuildHasher;
    ///
    /// static SECRETS: SharedSeed = SharedSeed::from_u64(0x5eed);
    /// let state = SeedableRandomState::with_seed(1, &SECRETS);
    /// assert_eq!(state.hash_one(42_u32), SeedableRandomState::with_seed(1, &SECRETS).hash_one(42_u32));
    /// ```
    pub const fn from_u64(seed: u64) -> SharedSeed {
        let mut state = splitmix(seed ^ PI[0]);
        let mut out = SharedSeed {
            write: [0; 16],
            finish: [0; 16],
            flush: [0; 16],
            lanes: [0; 8],
            rounds: [0; 8],
        };
        // `const fn` allows neither iterators nor `for`.
        let mut i = 0;
        while i < 16 + 16 + 16 + 8 + 8 {
            state = state.wrapping_add(WEYL);
            let secret = splitmix(state) | FORCED_ONES;
            if i < 16 {
                out.write[i] = secret;
            } else if i < 32 {
                out.finish[i - 16] = secret;
            } else if i < 48 {
                out.flush[i - 32] = secret;
            } else if i < 56 {
                out.lanes[i - 48] = secret;
            } else {
                out.rounds[i - 56] = secret;
            }
            i += 1;
        }
        out
    }

    /// The process-wide random secrets that [`RandomState`](crate::RandomState)
    /// uses, generated on first use.
    #[inline]
    pub fn global_random() -> &'static SharedSeed {
        global::GlobalSeed::new().get()
    }

    /// The fixed secrets that [`FixedState`](crate::FixedState) uses: the same
    /// in every run and on every platform.
    #[inline]
    pub const fn global_fixed() -> &'static SharedSeed {
        &FIXED_SHARED_SEED
    }
}

/// The secrets of [`FixedState`](crate::FixedState), and of
/// [`RandomState`](crate::RandomState) on targets without atomics.
static FIXED_SHARED_SEED: SharedSeed = SharedSeed::from_u64(PI[1]);

/// The default per-hasher seed of the fixed states.
pub(crate) const FIXED_PER_HASHER_SEED: u64 = PI[2];

/// Absorbs one more word into an entropy pool.
#[cfg_attr(not(any(feature = "std", target_has_atomic = "8")), allow(dead_code))]
#[inline(always)]
fn absorb(pool: u64, word: u64) -> u64 {
    fold(pool ^ word, PI[3] | FORCED_ONES)
}

/// Gathers whatever nondeterminism the platform offers, without failing.
///
/// `local` is a caller-specific address (a thread-local's, for a thread seed
/// stream) so two callers that race here still differ.
#[cfg_attr(not(any(feature = "std", target_has_atomic = "8")), allow(dead_code))]
#[cold]
#[inline(never)]
fn entropy(local: usize) -> u64 {
    // Address-space layout randomization: stack, code and static addresses.
    static ANCHOR: u8 = 0;
    let mut pool = PI[0];
    pool = absorb(pool, core::ptr::addr_of!(pool) as usize as u64);
    pool = absorb(pool, entropy as fn(usize) -> u64 as usize as u64);
    pool = absorb(pool, core::ptr::addr_of!(ANCHOR) as usize as u64);
    pool = absorb(pool, local as u64);

    #[cfg(feature = "getrandom")]
    {
        // A failure only means falling back to the sources below: none of
        // this is security-relevant, so it is not worth a panic.
        if let Ok(random) = getrandom::u64() {
            pool = absorb(pool, random);
        }
    }

    #[cfg(feature = "std")]
    {
        // The clock. Querying it panics on targets that have none.
        #[cfg(not(any(
            miri,
            all(target_family = "wasm", target_os = "unknown"),
            target_os = "zkvm"
        )))]
        if let Ok(since_epoch) = std::time::UNIX_EPOCH.elapsed() {
            pool = absorb(pool, since_epoch.as_secs());
            pool = absorb(pool, since_epoch.subsec_nanos() as u64);
        }
        // A heap address.
        let boxed = std::boxed::Box::new(0_u8);
        pool = absorb(pool, core::ptr::addr_of!(*boxed) as usize as u64);
    }

    // Chain every call through a global so consecutive calls differ even when
    // every source above repeats (a thread pool reusing one stack, say). The
    // load and store race, which is fine: racing callers have different
    // `local` addresses and so store different values.
    #[cfg(target_has_atomic = "ptr")]
    {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static CHAIN: AtomicUsize = AtomicUsize::new(0);
        pool = absorb(pool, CHAIN.load(Ordering::Relaxed) as u64);
        CHAIN.store(pool as usize ^ (pool >> 32) as usize, Ordering::Relaxed);
    }

    splitmix(pool)
}

/// A fresh per-hasher seed.
#[inline]
pub(crate) fn per_hasher_seed() -> u64 {
    #[cfg(feature = "std")]
    {
        use std::cell::Cell;

        // Each thread walks its own Weyl sequence, started from fresh entropy
        // the first time the thread asks. Zero means "not started yet". The
        // `const` initializer and lack of `Drop` make access a plain TLS load,
        // valid even while the thread's other thread-locals are being torn down.
        std::thread_local! {
            static STREAM: Cell<u64> = const { Cell::new(0) };
        }
        STREAM.with(|stream| {
            let mut position = stream.get();
            if position == 0 {
                position = entropy(core::ptr::addr_of!(*stream) as usize);
            }
            position = position.wrapping_add(WEYL);
            stream.set(position);
            fold(position ^ PI[1], PI[2] | FORCED_ONES)
        })
    }

    #[cfg(all(not(feature = "std"), target_has_atomic = "ptr"))]
    {
        use core::sync::atomic::{AtomicUsize, Ordering};

        // One global stream, advanced with a racy load and store instead of a
        // contended read-modify-write. Racing threads still get different
        // seeds because each mixes in its own stack address.
        static STREAM: AtomicUsize = AtomicUsize::new(0);
        let local = 0_u8;
        let stack = core::ptr::addr_of!(local) as usize as u64;
        let position = absorb(STREAM.load(Ordering::Relaxed) as u64 ^ WEYL, stack);
        STREAM.store(position as usize, Ordering::Relaxed);
        fold(position ^ PI[1], PI[2] | FORCED_ONES)
    }

    #[cfg(all(not(feature = "std"), not(target_has_atomic = "ptr")))]
    {
        // No shared state to advance: the stack address is all there is.
        let local = 0_u8;
        let stack = core::ptr::addr_of!(local) as usize as u64;
        fold(stack ^ PI[1], PI[2] | FORCED_ONES)
    }
}

#[cfg(target_has_atomic = "8")]
mod global {
    use super::{SharedSeed, entropy};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicU8, Ordering};

    const UNINIT: u8 = 0;
    const LOCKED: u8 = 1;
    const READY: u8 = 2;

    /// Write-once storage for the global secrets. `OnceLock` would do, but it
    /// is not in `core`, and it would check its state on every access; a
    /// [`GlobalSeed`] proves the check happened when it was made.
    struct Storage {
        state: AtomicU8,
        seed: UnsafeCell<SharedSeed>,
    }

    // SAFETY: `seed` is written only by the thread that moved `state` from
    // UNINIT to LOCKED, and read only after `state` reached READY, which it
    // never leaves; the Release store of READY orders the write before every
    // Acquire load that sees it.
    unsafe impl Sync for Storage {}

    static STORAGE: Storage = Storage {
        state: AtomicU8::new(UNINIT),
        seed: UnsafeCell::new(SharedSeed {
            write: [0; 16],
            finish: [0; 16],
            flush: [0; 16],
            lanes: [0; 8],
            rounds: [0; 8],
        }),
    };

    /// Proof that the global secrets are initialized. Zero-sized, so a
    /// [`RandomState`](crate::RandomState) is just its 8-byte seed.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct GlobalSeed {
        _initialized: (),
    }

    impl GlobalSeed {
        #[inline(always)]
        pub(crate) fn new() -> GlobalSeed {
            if STORAGE.state.load(Ordering::Acquire) != READY {
                initialize();
            }
            GlobalSeed { _initialized: () }
        }

        #[inline(always)]
        pub(crate) fn get(self) -> &'static SharedSeed {
            // SAFETY: a `GlobalSeed` exists only once `state` is READY, after
            // which `seed` is never written again.
            unsafe { &*STORAGE.seed.get() }
        }
    }

    #[cold]
    #[inline(never)]
    fn initialize() {
        // Generate outside the critical section so it stays a few stores long.
        let seed = SharedSeed::from_u64(entropy(core::ptr::addr_of!(STORAGE) as usize));
        loop {
            match STORAGE.state.compare_exchange_weak(
                UNINIT,
                LOCKED,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    // SAFETY: winning the UNINIT -> LOCKED exchange makes this
                    // the only thread that touches `seed` until READY is
                    // published, and no reader looks before then.
                    unsafe { *STORAGE.seed.get() = seed };
                    STORAGE.state.store(READY, Ordering::Release);
                    return;
                }
                Err(READY) => return,
                // A spin, but only while another thread does a few stores, at
                // most once per process; `no_std` has no lock to park on.
                Err(_) => core::hint::spin_loop(),
            }
        }
    }
}

#[cfg(not(target_has_atomic = "8"))]
mod global {
    use super::SharedSeed;

    /// Without atomics there is no safe one-time initialization, so random
    /// states share the fixed secrets and differ by per-hasher seed only.
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct GlobalSeed {
        _private: (),
    }

    impl GlobalSeed {
        #[inline(always)]
        pub(crate) fn new() -> GlobalSeed {
            GlobalSeed { _private: () }
        }

        #[inline(always)]
        pub(crate) fn get(self) -> &'static SharedSeed {
            SharedSeed::global_fixed()
        }
    }
}

pub(crate) use global::GlobalSeed;
