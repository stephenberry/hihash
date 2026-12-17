//! The [`BuildHasher`]s.
//!
//! None is `Copy`: copying a state silently shares its seed, and a map filled
//! from another with the same seed can degrade to quadratic time. `Clone` is
//! there for when sharing is meant.

use core::hash::BuildHasher;

use crate::hasher::{HiHasher, prepare_seed};
use crate::seed::{FIXED_PER_HASHER_SEED, GlobalSeed, SharedSeed, per_hasher_seed};

/// A [`BuildHasher`] with a fresh per-hasher seed and the process-wide random
/// [`SharedSeed`]. The default choice for hash maps and sets.
///
/// It is 8 bytes: the shared secrets live in a static.
#[derive(Clone, Debug)]
pub struct RandomState {
    per_hasher_seed: u64,
    global: GlobalSeed,
}

impl RandomState {
    /// Creates a state with a fresh per-hasher seed.
    #[inline]
    #[must_use]
    pub fn new() -> RandomState {
        RandomState {
            per_hasher_seed: prepare_seed(per_hasher_seed()),
            global: GlobalSeed::new(),
        }
    }
}

impl Default for RandomState {
    #[inline]
    fn default() -> RandomState {
        RandomState::new()
    }
}

impl BuildHasher for RandomState {
    type Hasher = HiHasher<'static>;

    #[inline(always)]
    fn build_hasher(&self) -> HiHasher<'static> {
        HiHasher::with_prepared_seed(self.per_hasher_seed, self.global.get())
    }
}

/// A deterministic [`BuildHasher`]: the same hashes in every run and on every
/// platform.
///
/// Use it when output must be reproducible, such as iteration order in a
/// replayable simulation. Prefer [`RandomState`] otherwise: maps sharing a
/// seed can degrade to quadratic time when one is filled from another's
/// iteration order. Give each such map its own seed with
/// [`with_seed`](FixedState::with_seed).
#[derive(Clone, Debug)]
pub struct FixedState {
    per_hasher_seed: u64,
}

impl FixedState {
    /// Creates a fixed state from a per-hasher seed. `with_seed(0)` equals
    /// `FixedState::default()`.
    ///
    /// This moves where keys land, not which keys collide; for that, use
    /// [`SeedableRandomState::with_seed`] with your own [`SharedSeed`]. Seeds
    /// that differ only in their top bit hash alike (see
    /// [`HiHasher::with_seed`]).
    #[inline(always)]
    #[must_use]
    pub const fn with_seed(per_hasher_seed: u64) -> FixedState {
        FixedState {
            per_hasher_seed: prepare_seed(per_hasher_seed ^ FIXED_PER_HASHER_SEED),
        }
    }
}

impl Default for FixedState {
    #[inline(always)]
    fn default() -> FixedState {
        FixedState::with_seed(0)
    }
}

impl BuildHasher for FixedState {
    type Hasher = HiHasher<'static>;

    #[inline(always)]
    fn build_hasher(&self) -> HiHasher<'static> {
        HiHasher::with_prepared_seed(self.per_hasher_seed, SharedSeed::global_fixed())
    }
}

/// A [`BuildHasher`] that is random by default but can take both seeds from
/// you, including your own [`SharedSeed`].
///
/// It is 16 bytes, since it holds a reference to its secrets.
#[derive(Clone, Debug)]
pub struct SeedableRandomState {
    per_hasher_seed: u64,
    shared_seed: &'static SharedSeed,
}

impl SeedableRandomState {
    /// A random state, like [`RandomState::new`].
    #[inline]
    #[must_use]
    pub fn random() -> SeedableRandomState {
        SeedableRandomState {
            per_hasher_seed: prepare_seed(per_hasher_seed()),
            shared_seed: SharedSeed::global_random(),
        }
    }

    /// The state that hashes like [`FixedState::default`].
    #[inline(always)]
    #[must_use]
    pub const fn fixed() -> SeedableRandomState {
        SeedableRandomState::with_seed(0, SharedSeed::global_fixed())
    }

    /// Creates a state from a per-hasher seed and shared secrets.
    /// `with_seed(s, SharedSeed::global_fixed())` hashes like
    /// [`FixedState::with_seed(s)`](FixedState::with_seed).
    #[inline(always)]
    #[must_use]
    pub const fn with_seed(
        per_hasher_seed: u64,
        shared_seed: &'static SharedSeed,
    ) -> SeedableRandomState {
        SeedableRandomState {
            per_hasher_seed: prepare_seed(per_hasher_seed ^ FIXED_PER_HASHER_SEED),
            shared_seed,
        }
    }
}

impl Default for SeedableRandomState {
    #[inline]
    fn default() -> SeedableRandomState {
        SeedableRandomState::random()
    }
}

impl BuildHasher for SeedableRandomState {
    type Hasher = HiHasher<'static>;

    #[inline(always)]
    fn build_hasher(&self) -> HiHasher<'static> {
        HiHasher::with_prepared_seed(self.per_hasher_seed, self.shared_seed)
    }
}
