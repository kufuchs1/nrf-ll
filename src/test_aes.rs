//! Software AES-128 from the `aes` crate, which the tests run in place of
//! the ECB.

use aes::{
    Aes128,
    cipher::{BlockCipherEncrypt as _, KeyInit as _},
};

/// Encrypts `block` with `key`, both most significant octet first, as the
/// ECB takes them.
pub fn software(key: [u8; 16], block: [u8; 16]) -> [u8; 16] {
    let mut data = block.into();
    Aes128::new(&key.into()).encrypt_block(&mut data);
    data.into()
}
