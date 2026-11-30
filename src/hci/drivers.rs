//! The link layer's hardware random number generator as embassy-crypto's
//! global random number driver, which `TrouBLE`'s security manager draws its
//! keys, nonces and passkeys from.
//!
//! The generator is the one the link layer uses for its own nonces and
//! private addresses ([`crate::rng`]), with the bias correction on: every
//! octet comes straight from the hardware, with no software generator in
//! between whose seed could leak. AES, AES-CMAC and P-256 stay with a
//! software driver such as embassy-crypto-rustcrypto, built without its
//! random number driver: the ECB the link layer encrypts with has no
//! decryption, which embassy-crypto's AES driver requires.

use crate::rng::fill;
use embassy_crypto::driver::Rng;

/// The hardware random number generator.
struct Hardware;

impl Rng for Hardware {
    #[inline]
    fn fill_bytes(buf: &mut [u8]) { fill(buf); }
}

embassy_crypto::rng_impl!(Hardware);
