//! Aliases for std's collections with hihash, and constructors for them.

use crate::{FixedState, RandomState};

/// [`std::collections::HashMap`] hashed with [`RandomState`].
pub type HashMap<K, V> = std::collections::HashMap<K, V, RandomState>;

/// [`std::collections::HashSet`] hashed with [`RandomState`].
pub type HashSet<T> = std::collections::HashSet<T, RandomState>;

/// `new` and `with_capacity` for hihash maps, which std provides only for its
/// own hasher.
pub trait HashMapExt {
    /// Creates an empty map.
    fn new() -> Self;

    /// Creates an empty map with room for at least `capacity` entries.
    fn with_capacity(capacity: usize) -> Self;
}

/// `new` and `with_capacity` for hihash sets, which std provides only for its
/// own hasher.
pub trait HashSetExt {
    /// Creates an empty set.
    fn new() -> Self;

    /// Creates an empty set with room for at least `capacity` elements.
    fn with_capacity(capacity: usize) -> Self;
}

macro_rules! impl_ext {
    ($($state:ty),*) => {$(
        impl<K, V> HashMapExt for std::collections::HashMap<K, V, $state> {
            #[inline]
            fn new() -> Self {
                Self::with_hasher(<$state>::default())
            }

            #[inline]
            fn with_capacity(capacity: usize) -> Self {
                Self::with_capacity_and_hasher(capacity, <$state>::default())
            }
        }

        impl<T> HashSetExt for std::collections::HashSet<T, $state> {
            #[inline]
            fn new() -> Self {
                Self::with_hasher(<$state>::default())
            }

            #[inline]
            fn with_capacity(capacity: usize) -> Self {
                Self::with_capacity_and_hasher(capacity, <$state>::default())
            }
        }
    )*};
}

impl_ext!(RandomState, FixedState);
