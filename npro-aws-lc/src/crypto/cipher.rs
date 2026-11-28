//! AES with nothing authenticating it, AES key wrap, and the AEADs.

use aws_lc_rs::cipher::{
    AES_128, AES_192, AES_256, DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext,
    UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::key_wrap::{self, AesKek, KeyWrap};
use aws_lc_rs::{aead, error::Unspecified};
use npro_gencrypto::{
    Aead, AeadAlg, Aes, AesKey, AesMode, Direction, Error, KeyError, Op, Zeroize, kw, pad,
};

use super::AwsLc;

/// A mode aws-lc-rs has, with the iv it takes.
#[derive(Clone, Copy)]
enum Mode {
    Ecb,
    Cbc([u8; pad::BLOCK]),
    Cfb128([u8; pad::BLOCK]),
    Ctr([u8; pad::BLOCK]),
}

/// The key size `key` is for `mode`: XTS takes two keys, end to end.
fn key_size(mode: AesMode, key: &[u8]) -> Result<AesKey, Error> {
    let one = match mode {
        AesMode::Xts => key.get(..key.len() / 2).unwrap_or(key),
        AesMode::Cbc
        | AesMode::Cfb128
        | AesMode::Cfb8
        | AesMode::Ctr
        | AesMode::Ecb
        | AesMode::Ofb => key,
    };
    AesKey::of(one).ok_or(Error::Key(KeyError::Length))
}

impl Aes for AwsLc {
    fn aes(
        &self,
        mode: AesMode,
        direction: Direction,
        key: &[u8],
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), Error> {
        let size = key_size(mode, key)?;
        let block = || <[u8; pad::BLOCK]>::try_from(iv).map_err(|_| Error::Length);
        let mode = match mode {
            AesMode::Ecb if iv.is_empty() => Mode::Ecb,
            AesMode::Ecb => return Err(Error::Length),
            AesMode::Cbc => Mode::Cbc(block()?),
            AesMode::Cfb128 => Mode::Cfb128(block()?),
            AesMode::Ctr => Mode::Ctr(block()?),
            AesMode::Cfb8 | AesMode::Ofb | AesMode::Xts => {
                return Err(Error::Unsupported(Op::Aes(mode, size)));
            }
        };
        match mode {
            Mode::Ecb | Mode::Cbc(_) if data.len() % pad::BLOCK != 0 => return Err(Error::Length),
            Mode::Ecb | Mode::Cbc(_) | Mode::Cfb128(_) | Mode::Ctr(_) => {}
        }
        if data.is_empty() {
            return Ok(());
        }
        let alg = match size {
            AesKey::K128 => &AES_128,
            AesKey::K192 => &AES_192,
            AesKey::K256 => &AES_256,
        };
        let key = UnboundCipherKey::new(alg, key).map_err(|_| Error::Key(KeyError::Rejected))?;
        run(mode, direction, key, data).map_err(|_: Unspecified| Error::Failed)
    }

    fn aes_kw_wrap(&self, kek: &[u8], key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let Some(cipher) = kw_cipher(kek) else {
            return kw::wrap(self, kek, key, out);
        };
        let total = wrapped_len(key.len())?;
        let out = out.get_mut(..total).ok_or(Error::BufferTooSmall)?;
        let kek = AesKek::new(cipher, kek).map_err(|_| Error::Key(KeyError::Rejected))?;
        if kek.wrap(key, out).is_err() {
            out.zeroize();
            return Err(Error::Failed);
        }
        Ok(total)
    }

    fn aes_kw_unwrap(&self, kek: &[u8], wrapped: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        let Some(cipher) = kw_cipher(kek) else {
            return kw::unwrap(self, kek, wrapped, out);
        };
        let len = wrapped
            .len()
            .checked_sub(key_wrap_overhead())
            .ok_or(Error::Length)?;
        if wrapped_len(len)? != wrapped.len() {
            return Err(Error::Length);
        }
        let out = out.get_mut(..len).ok_or(Error::BufferTooSmall)?;
        let kek = AesKek::new(cipher, kek).map_err(|_| Error::Key(KeyError::Rejected))?;
        if kek.unwrap(wrapped, out).is_err() {
            // not the key: nothing of what it came to is left
            out.zeroize();
            return Err(Error::Failed);
        }
        Ok(len)
    }
}

/// `data` through `key` in `mode`.
fn run(
    mode: Mode,
    direction: Direction,
    key: UnboundCipherKey,
    data: &mut [u8],
) -> Result<(), Unspecified> {
    match direction {
        Direction::Encrypt => {
            let (key, context) = match mode {
                Mode::Ecb => (EncryptingKey::ecb(key)?, EncryptionContext::None),
                Mode::Cbc(iv) => (
                    EncryptingKey::cbc(key)?,
                    EncryptionContext::Iv128(FixedLength::from(iv)),
                ),
                Mode::Cfb128(iv) => (
                    EncryptingKey::cfb128(key)?,
                    EncryptionContext::Iv128(FixedLength::from(iv)),
                ),
                Mode::Ctr(iv) => (
                    EncryptingKey::ctr(key)?,
                    EncryptionContext::Iv128(FixedLength::from(iv)),
                ),
            };
            key.less_safe_encrypt(data, context).map(|_| ())
        }
        Direction::Decrypt => {
            let (key, context) = match mode {
                Mode::Ecb => (DecryptingKey::ecb(key)?, DecryptionContext::None),
                Mode::Cbc(iv) => (
                    DecryptingKey::cbc(key)?,
                    DecryptionContext::Iv128(FixedLength::from(iv)),
                ),
                Mode::Cfb128(iv) => (
                    DecryptingKey::cfb128(key)?,
                    DecryptionContext::Iv128(FixedLength::from(iv)),
                ),
                Mode::Ctr(iv) => (
                    DecryptingKey::ctr(key)?,
                    DecryptionContext::Iv128(FixedLength::from(iv)),
                ),
            };
            key.decrypt(data, context).map(|_| ())
        }
    }
}

/// aws-lc-rs' key wrap for a key encryption key of this length, if it
/// has one: it has no 192.
fn kw_cipher(kek: &[u8]) -> Option<&'static key_wrap::AesBlockCipher> {
    match AesKey::of(kek)? {
        AesKey::K128 => Some(&key_wrap::AES_128),
        AesKey::K192 => None,
        AesKey::K256 => Some(&key_wrap::AES_256),
    }
}

/// The 8 bytes key wrap adds: its integrity check.
const fn key_wrap_overhead() -> usize {
    8
}

/// The bytes a key of `len` wraps to, if it can be wrapped: whole 8
/// byte blocks, two at least (RFC 3394), as npro's own key wrap has it.
fn wrapped_len(len: usize) -> Result<usize, Error> {
    if len % 8 != 0 || len < 16 {
        return Err(Error::Length);
    }
    len.checked_add(key_wrap_overhead()).ok_or(Error::Length)
}

/// An AEAD's key, as aws-lc-rs holds one.
fn aead_key(alg: AeadAlg, key: &[u8]) -> Result<aead::LessSafeKey, Error> {
    let cipher = match alg {
        AeadAlg::AesGcm => match AesKey::of(key).ok_or(Error::Key(KeyError::Length))? {
            AesKey::K128 => &aead::AES_128_GCM,
            AesKey::K192 => &aead::AES_192_GCM,
            AesKey::K256 => &aead::AES_256_GCM,
        },
        AeadAlg::ChaCha20Poly1305 if key.len() == 32 => &aead::CHACHA20_POLY1305,
        AeadAlg::ChaCha20Poly1305 => return Err(Error::Key(KeyError::Length)),
    };
    aead::UnboundKey::new(cipher, key)
        .map(aead::LessSafeKey::new)
        .map_err(|_| Error::Key(KeyError::Rejected))
}

/// A nonce of the one length aws-lc-rs takes.
fn nonce(alg: AeadAlg, nonce: &[u8]) -> Result<aead::Nonce, Error> {
    aead::Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| Error::Unsupported(Op::AeadLengths(alg)))
}

impl Aead for AwsLc {
    fn seal(
        &self,
        alg: AeadAlg,
        key: &[u8],
        nonce_bytes: &[u8],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; AeadAlg::TAG_LEN], Error> {
        let key = aead_key(alg, key)?;
        let nonce = nonce(alg, nonce_bytes)?;
        let sealed = key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(aad), data)
            .ok()
            .and_then(|tag| <[u8; AeadAlg::TAG_LEN]>::try_from(tag.as_ref()).ok());
        sealed.ok_or_else(|| {
            // part encrypted, perhaps
            data.zeroize();
            Error::Failed
        })
    }

    fn open(
        &self,
        alg: AeadAlg,
        key: &[u8],
        nonce_bytes: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        let key = aead_key(alg, key)?;
        let nonce = nonce(alg, nonce_bytes)?;
        if tag.len() != AeadAlg::TAG_LEN {
            return Err(Error::Unsupported(Op::AeadLengths(alg)));
        }
        if key
            .open_in_place_separate_tag(nonce, aead::Aad::from(aad), tag, data)
            .is_err()
        {
            // aws-lc-rs leaves it "overwritten in an unspecified way":
            // nothing that was not authenticated is handed back
            data.zeroize();
            return Err(Error::Failed);
        }
        Ok(())
    }

    fn chacha20(&self, _: &[u8], _: &[u8], _: u32, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Unsupported(Op::ChaCha20))
    }
}
