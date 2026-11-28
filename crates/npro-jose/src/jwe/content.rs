//! Content encryption (RFC 7518 5): AES-GCM, and AES-CBC under an HMAC
//! (5.2), which is C's `lws_jwe_encrypt_cbc_hs()` and
//! `lws_jwe_auth_and_decrypt_cbc_hs()`.

use npro_gencrypto::{AeadAlg, Crypto, HashAlg, Hashed, Hmac as _, Zeroize as _, ct, pad};

use crate::Error;
use crate::jwa::Encryption;

/// The longest iv: CBC's.
pub(super) const IV_MAX: usize = 16;

/// The longest tag: half of SHA-512's HMAC.
pub(super) const TAG_MAX: usize = 32;

/// How an `enc` encrypts.
#[derive(Clone, Copy)]
enum Kind {
    Gcm,
    /// CBC, under an HMAC by this hash.
    CbcHs(HashAlg),
}

const fn kind(enc: Encryption) -> Kind {
    match enc {
        Encryption::A128CbcHs256 => Kind::CbcHs(HashAlg::Sha256),
        Encryption::A192CbcHs384 => Kind::CbcHs(HashAlg::Sha384),
        Encryption::A256CbcHs512 => Kind::CbcHs(HashAlg::Sha512),
        Encryption::A128Gcm | Encryption::A192Gcm | Encryption::A256Gcm => Kind::Gcm,
    }
}

/// The length of the iv `enc` is given.
pub(super) const fn iv_len(enc: Encryption) -> usize {
    match kind(enc) {
        Kind::Gcm => AeadAlg::NONCE_LEN,
        Kind::CbcHs(_) => pad::BLOCK,
    }
}

/// The length of the tag `enc` makes: for CBC, the HMAC cut to half.
pub(super) const fn tag_len(enc: Encryption) -> usize {
    match kind(enc) {
        Kind::Gcm => AeadAlg::TAG_LEN,
        Kind::CbcHs(_) => enc.aes().size(),
    }
}

/// How long `plain` bytes are, encrypted: CBC pads to the next block.
pub(super) const fn sealed_len(enc: Encryption, plain: usize) -> Option<usize> {
    match kind(enc) {
        Kind::Gcm => Some(plain),
        Kind::CbcHs(_) => pad::padded_len(plain),
    }
}

/// RFC 7518 5.2.2.1's HMAC: over the associated data, the iv, the
/// ciphertext, and the associated data's length in bits.
fn mac<C: Crypto>(
    c: &C,
    hash: HashAlg,
    key: &[u8],
    aad: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Hashed, Error> {
    let bits = u64::try_from(aad.len())
        .ok()
        .and_then(|n| n.checked_mul(8))
        .ok_or(Error::BufferTooSmall)?;
    let mut mac = c.hmac(hash, key)?;
    mac.update(aad);
    mac.update(iv);
    mac.update(ciphertext);
    mac.update(&bits.to_be_bytes());
    Ok(mac.finish())
}

/// Encrypts the `plain_len` bytes at the front of `buf` in place, which
/// then is all of `buf`, [`sealed_len`] long: the tag, at the front of
/// what is returned, [`tag_len`] long.
pub(super) fn seal<C: Crypto>(
    c: &C,
    enc: Encryption,
    cek: &[u8],
    iv: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    plain_len: usize,
) -> Result<[u8; TAG_MAX], Error> {
    let mut tag = [0u8; TAG_MAX];
    if cek.len() != enc.key_len()
        || iv.len() != iv_len(enc)
        || sealed_len(enc, plain_len) != Some(buf.len())
    {
        return Err(Error::BufferTooSmall);
    }
    match kind(enc) {
        Kind::Gcm => {
            let made = c.seal(AeadAlg::AesGcm, cek, iv, aad, buf)?;
            tag.get_mut(..made.len())
                .ok_or(Error::BufferTooSmall)?
                .copy_from_slice(&made);
        }
        Kind::CbcHs(hash) => {
            // the MAC's key, then the cipher's
            let (mac_key, enc_key) = cek
                .split_at_checked(enc.aes().size())
                .ok_or(Error::BufferTooSmall)?;
            pad::cbc_encrypt(c, enc_key, iv, buf, plain_len)?;
            let whole = mac(c, hash, mac_key, aad, iv, buf)?;
            let len = tag_len(enc);
            tag.get_mut(..len)
                .ok_or(Error::BufferTooSmall)?
                .copy_from_slice(whole.as_ref().get(..len).ok_or(Error::BufferTooSmall)?);
        }
    }
    Ok(tag)
}

/// What a library's refusal is, of something a sender chose: it does
/// not decrypt, unless the library has not the algorithm at all.
pub(super) const fn refused(e: npro_gencrypto::Error) -> Error {
    match e {
        npro_gencrypto::Error::Unsupported(_) => Error::Crypto(e),
        npro_gencrypto::Error::Failed
        | npro_gencrypto::Error::Length
        | npro_gencrypto::Error::BufferTooSmall
        | npro_gencrypto::Error::Key(_) => Error::Decrypt,
    }
}

/// Content decryption by itself (RFC 7518 5): `data` decrypted in
/// place by `enc` with the content key `cek`, if `tag` says that it and
/// `aad` are what the key's holder sent.  How long the plaintext at the
/// front of `data` is.  What does not decrypt is wiped.
///
/// A JWE is decrypted by [`super::Compact::decrypt`], which comes by
/// the key and does this.  It is here for what has the key and the
/// parts some other way, and for RFC 7518 B's vectors, as C's
/// `lws_jwe_auth_and_decrypt_cbc_hs()` is public for them.
///
/// Under CBC the tag is checked before anything is decrypted, in
/// constant time, so that a padding that is wrong says nothing a tag
/// that is wrong does not.
///
/// # Errors
///
/// [`Error::Decrypt`], whatever it was that did not fit;
/// [`Error::Crypto`] if the library has not the algorithm.
pub fn open<C: Crypto>(
    c: &C,
    enc: Encryption,
    cek: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<usize, Error> {
    let opened = decrypt(c, enc, cek, iv, aad, data, tag);
    if opened.is_err() {
        data.zeroize();
    }
    opened
}

fn decrypt<C: Crypto>(
    c: &C,
    enc: Encryption,
    cek: &[u8],
    iv: &[u8],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8],
) -> Result<usize, Error> {
    if cek.len() != enc.key_len() || iv.len() != iv_len(enc) || tag.len() != tag_len(enc) {
        return Err(Error::Decrypt);
    }
    match kind(enc) {
        Kind::Gcm => c
            .open(AeadAlg::AesGcm, cek, iv, aad, data, tag)
            .map(|()| data.len())
            .map_err(refused),
        Kind::CbcHs(hash) => {
            let (mac_key, enc_key) = cek
                .split_at_checked(enc.aes().size())
                .ok_or(Error::Decrypt)?;
            if data.is_empty() || data.len() % pad::BLOCK != 0 {
                return Err(Error::Decrypt);
            }
            let whole = mac(c, hash, mac_key, aad, iv, data)?;
            let ours = whole.as_ref().get(..tag.len()).ok_or(Error::Decrypt)?;
            if !ct::eq(ours, tag) {
                return Err(Error::Decrypt);
            }
            pad::cbc_decrypt(c, enc_key, iv, data).map_err(refused)
        }
    }
}
