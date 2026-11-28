//! The backend that is none.

use zeroize::Zeroizing;

use crate::alg::{
    AeadAlg, AesKey, AesMode, Curve, Direction, HashAlg, KemAlg, OkpCurve, RsaEnc, RsaSig,
};
use crate::error::{Error, KeyError, Op};
use crate::key::{EcPrivate, EcPublic, OkpPrivate, OkpPublic, RsaPrivate, RsaPublic};
use crate::traits::{
    Aead, Aes, Crypto, Digest, Ec, Hashed, Hasher, Hmac, Kdf, Kem, Mac, Okp, Random, Rsa,
};

/// What [`NoCrypto`] has for a hash under way, a key it holds: nothing,
/// since it never begins the one or takes the other.  There is no value
/// of this type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Never {}

impl Hasher for Never {
    fn update(&mut self, _: &[u8]) {}

    fn finish(self) -> Hashed {
        match self {}
    }
}

impl Hmac for Never {
    fn update(&mut self, _: &[u8]) {}

    fn finish(self) -> Hashed {
        match self {}
    }
}

/// No crypto library: every operation is [`Error::Unsupported`].
///
/// It is to [`Crypto`] what `NoTls` is to a driver's tls.  Code that is
/// generic over a backend is built with it where no crypto is done:
/// parsing a key or a token as far as its signature, the tests of that,
/// and its fuzzing, none of which then needs a library in its graph.
///
/// ```
/// use npro_gencrypto::{Crypto, Error, NoCrypto, Op, Random};
///
/// let mut key = [0u8; 16];
/// assert_eq!(NoCrypto.random(&mut key), Err(Error::Unsupported(Op::Random)));
/// assert!(!NoCrypto.supports(Op::Random));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoCrypto;

impl Digest for NoCrypto {
    type Hasher = Never;

    fn hasher(&self, alg: HashAlg) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::Hash(alg)))
    }
}

impl Mac for NoCrypto {
    type Hmac = Never;

    fn hmac(&self, alg: HashAlg, _: &[u8]) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::Hmac(alg)))
    }
}

impl Kdf for NoCrypto {}

impl Aes for NoCrypto {
    fn aes(
        &self,
        mode: AesMode,
        _: Direction,
        key: &[u8],
        _: &[u8],
        _: &mut [u8],
    ) -> Result<(), Error> {
        // XTS's key is two keys
        let size = match mode {
            AesMode::Xts => key.split_at_checked(key.len() / 2).map(|(half, _)| half),
            AesMode::Cbc
            | AesMode::Cfb128
            | AesMode::Cfb8
            | AesMode::Ctr
            | AesMode::Ecb
            | AesMode::Ofb => Some(key),
        }
        .and_then(AesKey::of)
        .ok_or(KeyError::Length)?;
        Err(Error::Unsupported(Op::Aes(mode, size)))
    }
}

impl Aead for NoCrypto {
    fn seal(
        &self,
        alg: AeadAlg,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &mut [u8],
    ) -> Result<[u8; AeadAlg::TAG_LEN], Error> {
        Err(Error::Unsupported(Op::Aead(alg)))
    }

    fn open(
        &self,
        alg: AeadAlg,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &mut [u8],
        _: &[u8],
    ) -> Result<(), Error> {
        Err(Error::Unsupported(Op::Aead(alg)))
    }

    fn chacha20(&self, _: &[u8], _: &[u8], _: u32, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Unsupported(Op::ChaCha20))
    }
}

impl Rsa for NoCrypto {
    type RsaPublicKey = Never;
    type RsaPrivateKey = Never;

    fn rsa_public(&self, key: &RsaPublic<'_>) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::RsaBits(key.bits())))
    }

    fn rsa_private(&self, key: &RsaPrivate<'_>) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::RsaBits(key.public().bits())))
    }

    fn rsa_verify(
        &self,
        key: &Never,
        _: RsaSig,
        _: HashAlg,
        _: &[u8],
        _: &[u8],
    ) -> Result<(), Error> {
        match *key {}
    }

    fn rsa_sign(
        &self,
        key: &Never,
        _: RsaSig,
        _: HashAlg,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<usize, Error> {
        match *key {}
    }

    fn rsa_encrypt(&self, key: &Never, _: RsaEnc, _: &[u8], _: &mut [u8]) -> Result<usize, Error> {
        match *key {}
    }

    fn rsa_decrypt(&self, key: &Never, _: RsaEnc, _: &[u8], _: &mut [u8]) -> Result<usize, Error> {
        match *key {}
    }

    fn rsa_generate(&self, bits: u32, _: &mut [u8]) -> Result<usize, Error> {
        Err(Error::Unsupported(Op::RsaGenerate(bits)))
    }
}

impl Ec for NoCrypto {
    type EcPublicKey = Never;
    type EcPrivateKey = Never;

    fn ec_public(&self, key: &EcPublic<'_>) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::EcKey(key.curve())))
    }

    fn ec_private(&self, key: &EcPrivate<'_>) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::EcKey(key.public().curve())))
    }

    fn ecdsa_verify(&self, key: &Never, _: HashAlg, _: &[u8], _: &[u8]) -> Result<(), Error> {
        match *key {}
    }

    fn ecdsa_sign(&self, key: &Never, _: HashAlg, _: &[u8], _: &mut [u8]) -> Result<usize, Error> {
        match *key {}
    }

    fn ecdh(&self, ours: &Never, _: &EcPublic<'_>, _: &mut [u8]) -> Result<usize, Error> {
        match *ours {}
    }

    fn ec_generate(
        &self,
        curve: Curve,
        _: &mut [u8],
        _: &mut [u8],
        _: &mut [u8],
    ) -> Result<(), Error> {
        Err(Error::Unsupported(Op::EcGenerate(curve)))
    }
}

impl Okp for NoCrypto {
    type EdPublicKey = Never;
    type EdPrivateKey = Never;

    fn ed_public(&self, key: &OkpPublic<'_>) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::Okp(key.curve())))
    }

    fn ed_private(&self, key: &OkpPrivate<'_>) -> Result<Never, Error> {
        Err(Error::Unsupported(Op::Okp(key.public().curve())))
    }

    fn ed_verify(&self, key: &Never, _: &[u8], _: &[u8]) -> Result<(), Error> {
        match *key {}
    }

    fn ed_sign(&self, key: &Never, _: &[u8], _: &mut [u8]) -> Result<usize, Error> {
        match *key {}
    }

    fn dh(&self, ours: &OkpPrivate<'_>, _: &OkpPublic<'_>, _: &mut [u8]) -> Result<usize, Error> {
        Err(Error::Unsupported(Op::Okp(ours.public().curve())))
    }

    fn okp_generate(&self, curve: OkpCurve, _: &mut [u8], _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Unsupported(Op::OkpGenerate(curve)))
    }
}

impl Kem for NoCrypto {
    fn kem_generate(&self, alg: KemAlg, _: &mut [u8], _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Unsupported(Op::Kem(alg)))
    }

    fn kem_encapsulate(
        &self,
        alg: KemAlg,
        _: &[u8],
        _: &mut [u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error> {
        Err(Error::Unsupported(Op::Kem(alg)))
    }

    fn kem_decapsulate(
        &self,
        alg: KemAlg,
        _: &[u8],
        _: &[u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error> {
        Err(Error::Unsupported(Op::Kem(alg)))
    }
}

impl Random for NoCrypto {
    fn random(&self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Unsupported(Op::Random))
    }
}

impl Crypto for NoCrypto {
    fn supports(&self, _: Op) -> bool {
        false
    }
}
