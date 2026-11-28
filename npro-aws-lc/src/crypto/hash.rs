//! Hashes and HMAC, and so the key derivations npro builds on them.

use core::fmt;

use aws_lc_rs::{digest, hmac};
use npro_gencrypto::{Digest, Error, HashAlg, Hashed, Hasher, Hmac, Kdf, Mac, Op};

use super::AwsLc;

/// aws-lc-rs' name for a hash, if it has it.
pub(super) const fn digest_alg(alg: HashAlg) -> Option<&'static digest::Algorithm> {
    match alg {
        HashAlg::Md5 => None,
        HashAlg::Sha1 => Some(&digest::SHA1_FOR_LEGACY_USE_ONLY),
        HashAlg::Sha256 => Some(&digest::SHA256),
        HashAlg::Sha384 => Some(&digest::SHA384),
        HashAlg::Sha512 => Some(&digest::SHA512),
    }
}

/// A hash in progress.
pub struct Hashing(digest::Context);

impl fmt::Debug for Hashing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hashing")
    }
}

impl Hasher for Hashing {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finish(self) -> Hashed {
        // none of AWS-LC's hashes here is longer than `Hashed` holds
        Hashed::truncated(self.0.finish().as_ref())
    }
}

impl Digest for AwsLc {
    type Hasher = Hashing;

    fn hasher(&self, alg: HashAlg) -> Result<Hashing, Error> {
        digest_alg(alg)
            .map(|a| Hashing(digest::Context::new(a)))
            .ok_or(Error::Unsupported(Op::Hash(alg)))
    }
}

/// An HMAC in progress.
pub struct Hmacing(hmac::Context);

impl fmt::Debug for Hmacing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hmacing")
    }
}

impl Hmac for Hmacing {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finish(self) -> Hashed {
        Hashed::truncated(self.0.sign().as_ref())
    }
}

impl Mac for AwsLc {
    type Hmac = Hmacing;

    fn hmac(&self, alg: HashAlg, key: &[u8]) -> Result<Hmacing, Error> {
        let alg = match alg {
            HashAlg::Md5 => return Err(Error::Unsupported(Op::Hmac(alg))),
            HashAlg::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            HashAlg::Sha256 => hmac::HMAC_SHA256,
            HashAlg::Sha384 => hmac::HMAC_SHA384,
            HashAlg::Sha512 => hmac::HMAC_SHA512,
        };
        Ok(Hmacing(hmac::Context::with_key(&hmac::Key::new(alg, key))))
    }
}

/// HKDF, PBKDF2 and the concatenation KDF are npro's, over the hash and
/// the HMAC above: this module's parent says why.
impl Kdf for AwsLc {}
