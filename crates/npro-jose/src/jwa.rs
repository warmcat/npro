//! The algorithms' names (RFC 7518, RFC 8037), as enums: nothing below
//! where a name is read compares strings.
//!
//! These are the ones npro does.  C's table (`lws_gencrypto_jws_alg_map`
//! and its JWE twin) also names `RSA1_5`, which it refuses to use, and
//! the `PS` three, which it has under `#if 0`; a name that is not here
//! is not an algorithm to npro, and whatever carries it is refused or,
//! in a key, held to something nothing does.

use core::fmt;

use npro_gencrypto::{AesKey, Curve, HashAlg, RsaSig};

/// A signature or MAC algorithm: a JWS's `alg` (RFC 7518 3.1).
///
/// ```
/// use npro_jose::jwa::Signing;
///
/// assert_eq!(Signing::from_name("ES384"), Some(Signing::Es384));
/// assert_eq!(Signing::Es384.name(), "ES384");
/// // `none` is no algorithm: nothing is verified by it
/// assert_eq!(Signing::from_name("none"), None);
/// // and names are case-sensitive
/// assert_eq!(Signing::from_name("es384"), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Signing {
    /// HMAC with SHA-256.
    Hs256,
    /// HMAC with SHA-384.
    Hs384,
    /// HMAC with SHA-512.
    Hs512,
    /// RSA, PKCS#1 v1.5, with SHA-256.
    Rs256,
    /// RSA, PKCS#1 v1.5, with SHA-384.
    Rs384,
    /// RSA, PKCS#1 v1.5, with SHA-512.
    Rs512,
    /// ECDSA on P-256 with SHA-256.
    Es256,
    /// ECDSA on P-384 with SHA-384.
    Es384,
    /// ECDSA on P-521 with SHA-512.
    Es512,
    /// RSA, PSS, with SHA-256 and a salt of its length.
    Ps256,
    /// RSA, PSS, with SHA-384 and a salt of its length.
    Ps384,
    /// RSA, PSS, with SHA-512 and a salt of its length.
    Ps512,
    /// `EdDSA` (RFC 8037): the curve is the key's.
    EdDsa,
}

/// How a [`Signing`] algorithm signs: which kind of key it needs, and
/// what with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningKind {
    /// HMAC over this hash, with an `oct` key.
    Hmac(HashAlg),
    /// RSA with this padding over this hash.
    Rsa(RsaSig, HashAlg),
    /// ECDSA on this curve, over its hash.
    Ecdsa(Curve),
    /// `EdDSA`, on the `OKP` key's curve.
    EdDsa,
}

impl Signing {
    /// Every one, in RFC 7518 3.1's order, then RFC 8037's.
    pub const ALL: [Self; 13] = [
        Self::Hs256,
        Self::Hs384,
        Self::Hs512,
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Es256,
        Self::Es384,
        Self::Es512,
        Self::Ps256,
        Self::Ps384,
        Self::Ps512,
        Self::EdDsa,
    ];

    /// Its name, as `alg` has it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::EdDsa => "EdDSA",
        }
    }

    /// The algorithm of this name, exactly as written.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// How it signs.
    ///
    /// ```
    /// use npro_gencrypto::{Curve, HashAlg, RsaSig};
    /// use npro_jose::jwa::{Signing, SigningKind};
    ///
    /// assert_eq!(Signing::Es512.kind(), SigningKind::Ecdsa(Curve::P521));
    /// assert_eq!(
    ///     Signing::Ps384.kind(),
    ///     SigningKind::Rsa(RsaSig::Pss, HashAlg::Sha384)
    /// );
    /// ```
    #[must_use]
    pub const fn kind(self) -> SigningKind {
        match self {
            Self::Hs256 => SigningKind::Hmac(HashAlg::Sha256),
            Self::Hs384 => SigningKind::Hmac(HashAlg::Sha384),
            Self::Hs512 => SigningKind::Hmac(HashAlg::Sha512),
            Self::Rs256 => SigningKind::Rsa(RsaSig::Pkcs1, HashAlg::Sha256),
            Self::Rs384 => SigningKind::Rsa(RsaSig::Pkcs1, HashAlg::Sha384),
            Self::Rs512 => SigningKind::Rsa(RsaSig::Pkcs1, HashAlg::Sha512),
            Self::Es256 => SigningKind::Ecdsa(Curve::P256),
            Self::Es384 => SigningKind::Ecdsa(Curve::P384),
            Self::Es512 => SigningKind::Ecdsa(Curve::P521),
            Self::Ps256 => SigningKind::Rsa(RsaSig::Pss, HashAlg::Sha256),
            Self::Ps384 => SigningKind::Rsa(RsaSig::Pss, HashAlg::Sha384),
            Self::Ps512 => SigningKind::Rsa(RsaSig::Pss, HashAlg::Sha512),
            Self::EdDsa => SigningKind::EdDsa,
        }
    }
}

impl fmt::Display for Signing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How a JWE's content key reaches its recipient: a JWE's `alg`
/// (RFC 7518 4.1).
///
/// ```
/// use npro_jose::jwa::KeyManagement;
///
/// let alg = KeyManagement::from_name("ECDH-ES+A192KW");
/// assert_eq!(alg, Some(KeyManagement::EcdhEsA192Kw));
/// // refused by C too: its padding is an oracle
/// assert_eq!(KeyManagement::from_name("RSA1_5"), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyManagement {
    /// RSA with OAEP, over SHA-1.
    RsaOaep,
    /// RSA with OAEP, over SHA-256.
    RsaOaep256,
    /// AES key wrap with a 128 bit key.
    A128Kw,
    /// AES key wrap with a 192 bit key.
    A192Kw,
    /// AES key wrap with a 256 bit key.
    A256Kw,
    /// The shared key is the content key.
    Dir,
    /// ECDH with a key made for the message; what is agreed is the
    /// content key.
    EcdhEs,
    /// ECDH so, then AES key wrap with a 128 bit key.
    EcdhEsA128Kw,
    /// ECDH so, then AES key wrap with a 192 bit key.
    EcdhEsA192Kw,
    /// ECDH so, then AES key wrap with a 256 bit key.
    EcdhEsA256Kw,
}

impl KeyManagement {
    /// Every one, in RFC 7518 4.1's order.
    pub const ALL: [Self; 10] = [
        Self::RsaOaep,
        Self::RsaOaep256,
        Self::A128Kw,
        Self::A192Kw,
        Self::A256Kw,
        Self::Dir,
        Self::EcdhEs,
        Self::EcdhEsA128Kw,
        Self::EcdhEsA192Kw,
        Self::EcdhEsA256Kw,
    ];

    /// Its name, as `alg` has it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RsaOaep => "RSA-OAEP",
            Self::RsaOaep256 => "RSA-OAEP-256",
            Self::A128Kw => "A128KW",
            Self::A192Kw => "A192KW",
            Self::A256Kw => "A256KW",
            Self::Dir => "dir",
            Self::EcdhEs => "ECDH-ES",
            Self::EcdhEsA128Kw => "ECDH-ES+A128KW",
            Self::EcdhEsA192Kw => "ECDH-ES+A192KW",
            Self::EcdhEsA256Kw => "ECDH-ES+A256KW",
        }
    }

    /// The algorithm of this name, exactly as written.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }
}

impl fmt::Display for KeyManagement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How a JWE's content is encrypted: its `enc` (RFC 7518 5.1).
///
/// ```
/// use npro_jose::jwa::Encryption;
///
/// let enc = Encryption::from_name("A128CBC-HS256").ok_or("unknown")?;
/// // two keys in one: HMAC's, then AES'
/// assert_eq!(enc.key_len(), 32);
/// assert_eq!(Encryption::A256Gcm.key_len(), 32);
/// # Ok::<(), &str>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Encryption {
    /// AES-128-CBC, then HMAC with SHA-256 cut to 16 bytes.
    A128CbcHs256,
    /// AES-192-CBC, then HMAC with SHA-384 cut to 24 bytes.
    A192CbcHs384,
    /// AES-256-CBC, then HMAC with SHA-512 cut to 32 bytes.
    A256CbcHs512,
    /// AES-128-GCM.
    A128Gcm,
    /// AES-192-GCM.
    A192Gcm,
    /// AES-256-GCM.
    A256Gcm,
}

impl Encryption {
    /// Every one, in RFC 7518 5.1's order.
    pub const ALL: [Self; 6] = [
        Self::A128CbcHs256,
        Self::A192CbcHs384,
        Self::A256CbcHs512,
        Self::A128Gcm,
        Self::A192Gcm,
        Self::A256Gcm,
    ];

    /// Its name, as `enc` has it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::A128CbcHs256 => "A128CBC-HS256",
            Self::A192CbcHs384 => "A192CBC-HS384",
            Self::A256CbcHs512 => "A256CBC-HS512",
            Self::A128Gcm => "A128GCM",
            Self::A192Gcm => "A192GCM",
            Self::A256Gcm => "A256GCM",
        }
    }

    /// The algorithm of this name, exactly as written.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.name() == name)
    }

    /// The AES key it encrypts with.
    #[must_use]
    pub const fn aes(self) -> AesKey {
        match self {
            Self::A128CbcHs256 | Self::A128Gcm => AesKey::K128,
            Self::A192CbcHs384 | Self::A192Gcm => AesKey::K192,
            Self::A256CbcHs512 | Self::A256Gcm => AesKey::K256,
        }
    }

    /// The length of its content key: for CBC with HMAC, the two keys
    /// one after the other (RFC 7518 5.2.2.1).
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::A128CbcHs256 | Self::A192CbcHs384 | Self::A256CbcHs512 => {
                self.aes().size().saturating_mul(2)
            }
            Self::A128Gcm | Self::A192Gcm | Self::A256Gcm => self.aes().size(),
        }
    }
}

impl fmt::Display for Encryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Any algorithm a key's `alg` can hold it to (RFC 7517 4.4).
///
/// ```
/// use npro_jose::jwa::{Alg, Encryption, Signing};
///
/// assert_eq!(Alg::from_name("PS256"), Some(Alg::Signing(Signing::Ps256)));
/// let enc = Alg::from_name("A256GCM");
/// assert_eq!(enc, Some(Alg::Encryption(Encryption::A256Gcm)));
/// assert_eq!(Alg::from_name("HS1"), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Alg {
    /// A JWS's `alg`.
    Signing(Signing),
    /// A JWE's `alg`.
    KeyManagement(KeyManagement),
    /// A JWE's `enc`.
    Encryption(Encryption),
}

impl Alg {
    /// Its name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Signing(a) => a.name(),
            Self::KeyManagement(a) => a.name(),
            Self::Encryption(a) => a.name(),
        }
    }

    /// The algorithm of this name, exactly as written: no name is two of
    /// them.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Signing::from_name(name)
            .map(Self::Signing)
            .or_else(|| KeyManagement::from_name(name).map(Self::KeyManagement))
            .or_else(|| Encryption::from_name(name).map(Self::Encryption))
    }
}

impl fmt::Display for Alg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn every_name_is_one_algorithm_and_reads_back() {
        let names: Vec<&str> = Signing::ALL
            .iter()
            .map(|a| a.name())
            .chain(KeyManagement::ALL.iter().map(|a| a.name()))
            .chain(Encryption::ALL.iter().map(|a| a.name()))
            .collect();
        for (n, name) in names.iter().enumerate() {
            assert!(!names[..n].contains(name), "{name} twice");
            assert_eq!(Alg::from_name(name).map(Alg::name), Some(*name));
        }
        assert_eq!(names.len(), 29);
    }

    #[test]
    fn what_npro_does_not_do_is_no_algorithm() {
        for name in [
            "none",
            "RSA1_5",
            "A128GCMKW",
            "PBES2-HS256+A128KW",
            "ES256K",
            "",
            "HS256 ",
            "hs256",
            "Dir",
            "EdDsa",
        ] {
            assert_eq!(Alg::from_name(name), None, "{name}");
        }
    }

    #[test]
    fn ecdsa_is_each_curve_with_its_own_hash() {
        for (alg, curve, hash) in [
            (Signing::Es256, Curve::P256, HashAlg::Sha256),
            (Signing::Es384, Curve::P384, HashAlg::Sha384),
            (Signing::Es512, Curve::P521, HashAlg::Sha512),
        ] {
            assert_eq!(alg.kind(), SigningKind::Ecdsa(curve));
            assert_eq!(curve.jose_hash(), hash);
        }
    }

    #[test]
    fn a_content_key_is_as_long_as_rfc_7518_says() {
        let lens: Vec<usize> = Encryption::ALL.iter().map(|e| e.key_len()).collect();
        assert_eq!(lens, [32, 48, 64, 16, 24, 32]);
    }
}
