//! A backend with only what it must have, so that what npro-gencrypto
//! builds on it by default is what gets tested.

use npro_gencrypto::{
    Aead, AeadAlg, Aes, AesMode, Crypto, Curve, Digest, Direction, Ec, EcPrivate, EcPublic, Error,
    HashAlg, Kdf, Kem, KemAlg, Mac, Okp, OkpCurve, OkpPrivate, OkpPublic, Op, Random, Rsa, RsaEnc,
    RsaPrivate, RsaPublic, RsaSig, Zeroizing,
};

/// `C`, but for what npro-gencrypto can build from the rest: AES key
/// wrap, HKDF, PBKDF2 and the concatenation KDF are npro's, over `C`'s
/// AES-ECB, HMAC and hash, whatever `C` has of its own.
///
/// A backend that replaces any of those is run through the suite
/// twice, as itself and inside this, so that npro's own are held to the
/// same vectors over a real cipher and hash.
///
/// ```
/// use npro_gencrypto::{Aes, Error, KeyError, NoCrypto};
/// use npro_test::gencrypto::Defaults;
///
/// let mut out = [0u8; 24];
/// assert_eq!(
///     Defaults(&NoCrypto).aes_kw_wrap(&[0; 5], &[0; 16], &mut out),
///     Err(Error::Key(KeyError::Length))
/// );
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Defaults<'a, C>(pub &'a C);

impl<C: Digest> Digest for Defaults<'_, C> {
    type Hasher = C::Hasher;

    fn hasher(&self, alg: HashAlg) -> Result<C::Hasher, Error> {
        self.0.hasher(alg)
    }
}

impl<C: Mac> Mac for Defaults<'_, C> {
    type Hmac = C::Hmac;

    fn hmac(&self, alg: HashAlg, key: &[u8]) -> Result<C::Hmac, Error> {
        self.0.hmac(alg, key)
    }
}

impl<C: Digest + Mac> Kdf for Defaults<'_, C> {}

impl<C: Aes> Aes for Defaults<'_, C> {
    fn aes(
        &self,
        mode: AesMode,
        direction: Direction,
        key: &[u8],
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), Error> {
        self.0.aes(mode, direction, key, iv, data)
    }
}

impl<C: Aead> Aead for Defaults<'_, C> {
    fn seal(
        &self,
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; AeadAlg::TAG_LEN], Error> {
        self.0.seal(alg, key, nonce, aad, data)
    }

    fn open(
        &self,
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        self.0.open(alg, key, nonce, aad, data, tag)
    }

    fn chacha20(
        &self,
        key: &[u8],
        nonce: &[u8],
        counter: u32,
        data: &mut [u8],
    ) -> Result<(), Error> {
        self.0.chacha20(key, nonce, counter, data)
    }
}

impl<C: Rsa> Rsa for Defaults<'_, C> {
    type RsaPublicKey = C::RsaPublicKey;
    type RsaPrivateKey = C::RsaPrivateKey;

    fn rsa_public(&self, key: &RsaPublic<'_>) -> Result<C::RsaPublicKey, Error> {
        self.0.rsa_public(key)
    }

    fn rsa_private(&self, key: &RsaPrivate<'_>) -> Result<C::RsaPrivateKey, Error> {
        self.0.rsa_private(key)
    }

    fn rsa_verify(
        &self,
        key: &C::RsaPublicKey,
        padding: RsaSig,
        hash: HashAlg,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.0.rsa_verify(key, padding, hash, digest, signature)
    }

    fn rsa_sign(
        &self,
        key: &C::RsaPrivateKey,
        padding: RsaSig,
        hash: HashAlg,
        digest: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error> {
        self.0.rsa_sign(key, padding, hash, digest, signature)
    }

    fn rsa_encrypt(
        &self,
        key: &C::RsaPublicKey,
        padding: RsaEnc,
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.0.rsa_encrypt(key, padding, plain, out)
    }

    fn rsa_decrypt(
        &self,
        key: &C::RsaPrivateKey,
        padding: RsaEnc,
        cipher: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.0.rsa_decrypt(key, padding, cipher, out)
    }

    fn rsa_generate(&self, bits: u32, pkcs8: &mut [u8]) -> Result<usize, Error> {
        self.0.rsa_generate(bits, pkcs8)
    }
}

impl<C: Ec> Ec for Defaults<'_, C> {
    type EcPublicKey = C::EcPublicKey;
    type EcPrivateKey = C::EcPrivateKey;

    fn ec_public(&self, key: &EcPublic<'_>) -> Result<C::EcPublicKey, Error> {
        self.0.ec_public(key)
    }

    fn ec_private(&self, key: &EcPrivate<'_>) -> Result<C::EcPrivateKey, Error> {
        self.0.ec_private(key)
    }

    fn ecdsa_verify(
        &self,
        key: &C::EcPublicKey,
        hash: HashAlg,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.0.ecdsa_verify(key, hash, digest, signature)
    }

    fn ecdsa_sign(
        &self,
        key: &C::EcPrivateKey,
        hash: HashAlg,
        digest: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error> {
        self.0.ecdsa_sign(key, hash, digest, signature)
    }

    fn ecdh(
        &self,
        ours: &C::EcPrivateKey,
        theirs: &EcPublic<'_>,
        secret: &mut [u8],
    ) -> Result<usize, Error> {
        self.0.ecdh(ours, theirs, secret)
    }

    fn ec_generate(
        &self,
        curve: Curve,
        d: &mut [u8],
        x: &mut [u8],
        y: &mut [u8],
    ) -> Result<(), Error> {
        self.0.ec_generate(curve, d, x, y)
    }
}

impl<C: Okp> Okp for Defaults<'_, C> {
    type EdPublicKey = C::EdPublicKey;
    type EdPrivateKey = C::EdPrivateKey;

    fn ed_public(&self, key: &OkpPublic<'_>) -> Result<C::EdPublicKey, Error> {
        self.0.ed_public(key)
    }

    fn ed_private(&self, key: &OkpPrivate<'_>) -> Result<C::EdPrivateKey, Error> {
        self.0.ed_private(key)
    }

    fn ed_verify(
        &self,
        key: &C::EdPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        self.0.ed_verify(key, message, signature)
    }

    fn ed_sign(
        &self,
        key: &C::EdPrivateKey,
        message: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error> {
        self.0.ed_sign(key, message, signature)
    }

    fn dh(
        &self,
        ours: &OkpPrivate<'_>,
        theirs: &OkpPublic<'_>,
        secret: &mut [u8],
    ) -> Result<usize, Error> {
        self.0.dh(ours, theirs, secret)
    }

    fn okp_generate(&self, curve: OkpCurve, d: &mut [u8], x: &mut [u8]) -> Result<(), Error> {
        self.0.okp_generate(curve, d, x)
    }
}

impl<C: Kem> Kem for Defaults<'_, C> {
    fn kem_generate(&self, alg: KemAlg, ek: &mut [u8], dk: &mut [u8]) -> Result<(), Error> {
        self.0.kem_generate(alg, ek, dk)
    }

    fn kem_encapsulate(
        &self,
        alg: KemAlg,
        ek: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error> {
        self.0.kem_encapsulate(alg, ek, ciphertext)
    }

    fn kem_decapsulate(
        &self,
        alg: KemAlg,
        dk: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error> {
        self.0.kem_decapsulate(alg, dk, ciphertext)
    }
}

impl<C: Random> Random for Defaults<'_, C> {
    fn random(&self, out: &mut [u8]) -> Result<(), Error> {
        self.0.random(out)
    }
}

impl<C: Crypto> Crypto for Defaults<'_, C> {
    fn supports(&self, op: Op) -> bool {
        match op {
            // npro's key wrap is there wherever the block cipher is
            Op::AesKw(key) => self.0.supports(Op::Aes(AesMode::Ecb, key)),
            Op::Hash(_)
            | Op::Hmac(_)
            | Op::Aes(..)
            | Op::Aead(_)
            | Op::AeadLengths(_)
            | Op::ChaCha20
            | Op::RsaSign(..)
            | Op::RsaVerify(..)
            | Op::RsaCrypt(_)
            | Op::RsaGenerate(_)
            | Op::RsaBits(_)
            | Op::RsaNoCrt
            | Op::EcKey(_)
            | Op::Ecdsa(..)
            | Op::Ecdh(_)
            | Op::EcGenerate(_)
            | Op::Okp(_)
            | Op::OkpGenerate(_)
            | Op::Kem(_)
            | Op::Random => self.0.supports(op),
        }
    }
}
