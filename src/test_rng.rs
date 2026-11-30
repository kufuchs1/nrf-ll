//! A deterministic random generator for the tests that feed random and
//! mutated input from the air and the host into the parsers and state
//! machines.
//!
//! An xorshift64 generator (Marsaglia, "Xorshift RNGs", 2003, shifts 13, 7
//! and 17): every run takes the same values from the same seed, so a failure
//! names the seed that makes it again. Not for keys.

extern crate alloc;

use alloc::vec::Vec;
use core::iter::repeat_with;

/// The xorshift64 state, never zero.
pub struct Rng(u64);

impl Rng {
    /// The value below `bound`, 0 for a `bound` of 0.
    pub fn below(&mut self, bound: usize) -> usize {
        let modulus = u64::try_from(bound).unwrap_or(u64::MAX);
        usize::try_from(self.next().checked_rem(modulus).unwrap_or(0)).unwrap_or(0)
    }

    /// A random octet.
    pub fn byte(&mut self) -> u8 { self.next().to_le_bytes()[3] }

    /// `count` random octets.
    pub fn bytes(&mut self, count: usize) -> Vec<u8> { repeat_with(|| self.byte()).take(count).collect() }

    /// The next value.
    pub const fn next(&mut self) -> u64 {
        self.0 ^= self.0.wrapping_shl(13);
        self.0 ^= self.0.wrapping_shr(7);
        self.0 ^= self.0.wrapping_shl(17);
        self.0
    }

    /// Whether a chance of one in `count` came up; never for a `count` of 0.
    pub fn one_in(&mut self, count: u64) -> bool { self.next().checked_rem(count) == Some(0) }

    /// One of `values`, picked at random; the default for no values.
    pub fn pick<T>(&mut self, values: &[T]) -> T
    where
        T: Copy + Default,
    {
        values.get(self.below(values.len())).copied().unwrap_or_default()
    }

    /// The generator of the test run `seed`: the seed spread over the bits
    /// by the golden ratio, never zero.
    pub const fn seeded(seed: u64) -> Self { Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1) }

    /// A random 16-bit value.
    pub fn word(&mut self) -> u16 {
        let [low, high, ..] = self.next().to_le_bytes();
        u16::from_le_bytes([low, high])
    }
}
