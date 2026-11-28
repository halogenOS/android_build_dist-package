// SPDX-FileCopyrightText: The halogenOS Project
// SPDX-License-Identifier: GPL-3.0-only

//! Conversions to wider unsigned integer types that const items, array lengths and const fns can
//! call. `From` cannot be called there. Each one is exact. A target type narrower than the source
//! type fails the build.

/// Defines the const fn `$name`, which copies the little-endian bytes of a `$source` into a zeroed
/// `$target`.
macro_rules! define_conversion {
    ($(#[$doc:meta])* $name:ident: $source:ty => $target:ty) => {
        $(#[$doc])*
        #[must_use]
        #[inline]
        pub const fn $name(value: $source) -> $target {
            const { assert!(size_of::<$source>() <= size_of::<$target>()) };
            let mut bytes = [0; size_of::<$target>()];
            bytes
                .split_at_mut(size_of::<$source>())
                .0
                .copy_from_slice(&value.to_le_bytes());
            <$target>::from_le_bytes(bytes)
        }
    };
}

define_conversion!(
    /// `value` as a `usize`, for an index or a length in memory.
    usize_from_u16: u16 => usize
);
define_conversion!(
    /// `value` as a `usize`, for an index or a length in memory.
    usize_from_u32: u32 => usize
);
define_conversion!(
    /// `value` as a `u32`.
    u32_from_u16: u16 => u32
);
define_conversion!(
    /// `value` as a `u64`.
    u64_from_u32: u32 => u64
);
define_conversion!(
    /// The length or count of bytes in memory, as the `u64` that a `ByteSource` uses for sizes.
    to_len: usize => u64
);
