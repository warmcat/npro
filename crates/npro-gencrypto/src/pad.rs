//! PKCS#7 padding for CBC: C's `LWS_GAESP_WITH_PADDING` and
//! `lws_genaes_final()`.
//!
//! CBC works in whole blocks, so a message is padded to one: with `n`
//! bytes each of value `n`, 1 to 16 of them, a whole block when the
//! message already ends on one.
//!
//! **Unpadding is an oracle.**  Whether the padding was good says
//! something about the plaintext to whoever sent the ciphertext, and
//! asked often enough it says all of it.  So a ciphertext is
//! authenticated first, and unpadded only if it was what was sent: JWE's
//! CBC-HS checks its tag before it decrypts.

use crate::alg::{AesMode, Direction};
use crate::error::Error;
use crate::traits::Aes;

/// AES's block, in bytes: C's `LWS_AES_CBC_BLOCKLEN`.
pub const BLOCK: usize = 16;

/// The length a message of `len` bytes is once padded: C's
/// `lws_gencrypto_padded_length()`.  `None` if that overflows.
///
/// ```
/// use npro_gencrypto::pad;
///
/// assert_eq!(pad::padded_len(0), Some(16));
/// assert_eq!(pad::padded_len(15), Some(16));
/// assert_eq!(pad::padded_len(16), Some(32));
/// ```
#[must_use]
pub const fn padded_len(len: usize) -> Option<usize> {
    match (len / BLOCK).checked_add(1) {
        Some(blocks) => blocks.checked_mul(BLOCK),
        None => None,
    }
}

/// Pads the `len` bytes at the front of `buf` and encrypts them in place
/// with AES-CBC: how many bytes there are then, [`padded_len`]'s.
///
/// # Errors
///
/// [`Error::BufferTooSmall`] if `buf` has no room for the padding; else
/// as [`Aes::aes`].
pub fn cbc_encrypt<A: Aes>(
    a: &A,
    key: &[u8],
    iv: &[u8],
    buf: &mut [u8],
    len: usize,
) -> Result<usize, Error> {
    let total = padded_len(len).ok_or(Error::Length)?;
    let data = buf.get_mut(..total).ok_or(Error::BufferTooSmall)?;
    let n = total.checked_sub(len).ok_or(Error::Length)?;
    let fill = u8::try_from(n).map_err(|_| Error::Length)?;
    data.get_mut(len..).ok_or(Error::Length)?.fill(fill);
    a.aes(AesMode::Cbc, Direction::Encrypt, key, iv, data)?;
    Ok(total)
}

/// Decrypts `data` in place with AES-CBC and checks its padding: how
/// many bytes at its front are the message.  The check takes the same
/// time whatever the padding is.
///
/// Only for what has been authenticated already: see this module's
/// warning.
///
/// # Errors
///
/// [`Error::Failed`] if the padding is not PKCS#7's; [`Error::Length`]
/// if `data` is empty or not whole blocks; else as [`Aes::aes`].
pub fn cbc_decrypt<A: Aes>(a: &A, key: &[u8], iv: &[u8], data: &mut [u8]) -> Result<usize, Error> {
    if data.is_empty() || data.len() % BLOCK != 0 {
        return Err(Error::Length);
    }
    a.aes(AesMode::Cbc, Direction::Decrypt, key, iv, data)?;
    let n = data.last().copied().ok_or(Error::Length)?;
    // every byte of the last block is looked at, and counted against the
    // padding only where it is within it
    let mut bad = u8::from(n == 0) | u8::from(usize::from(n) > BLOCK);
    for (i, b) in data.iter().rev().take(BLOCK).enumerate() {
        let within = u8::from(i < usize::from(n));
        bad |= (b ^ n) & 0u8.wrapping_sub(within);
    }
    if core::hint::black_box(bad) != 0 {
        return Err(Error::Failed);
    }
    data.len().checked_sub(usize::from(n)).ok_or(Error::Failed)
}
