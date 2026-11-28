//! The algorithms, as values: no strings below JOSE.

use core::fmt;

/// A hash function.
///
/// ```
/// use npro_gencrypto::HashAlg;
///
/// assert_eq!(HashAlg::Sha256.size(), 32);
/// assert_eq!(HashAlg::Sha384.to_string(), "SHA-384");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlg {
    /// MD5: broken, and here only because C's `genhash` has it.
    Md5,
    /// SHA-1: for what still asks for it (RSA-OAEP's default).
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl HashAlg {
    /// The most bytes any of them gives: C's `LWS_GENHASH_LARGEST`.
    pub const MAX_LEN: usize = 64;

    /// The bytes of its output: C's `lws_genhash_size()`.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// The bytes of the block it works in, which HMAC pads its key to.
    #[must_use]
    pub const fn block_len(self) -> usize {
        match self {
            Self::Md5 | Self::Sha1 | Self::Sha256 => 64,
            Self::Sha384 | Self::Sha512 => 128,
        }
    }
}

impl fmt::Display for HashAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        })
    }
}

/// An elliptic curve of NIST's, the three JOSE names (RFC 7518 6.2.1.1).
///
/// ```
/// use npro_gencrypto::Curve;
///
/// assert_eq!(Curve::from_name("P-521"), Some(Curve::P521));
/// assert_eq!(Curve::P521.size(), 66);
/// assert_eq!(Curve::from_name("p-256"), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    /// P-256, secp256r1.
    P256,
    /// P-384, secp384r1.
    P384,
    /// P-521, secp521r1.
    P521,
}

impl Curve {
    /// The most bytes a coordinate or a private key of any of them is.
    pub const MAX_LEN: usize = 66;

    /// The bytes of a coordinate, and of a private key, big-endian and
    /// padded to this length: C's `lws_ec_curves.key_bytes`.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// Its name in a JWK's `crv`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
        }
    }

    /// The curve a JWK's `crv` names, exactly.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::P256, Self::P384, Self::P521]
            .into_iter()
            .find(|c| c.name() == name)
    }

    /// The hash JOSE signs with on it: ES256, ES384, ES512 (RFC 7518 3.4).
    #[must_use]
    pub const fn jose_hash(self) -> HashAlg {
        match self {
            Self::P256 => HashAlg::Sha256,
            Self::P384 => HashAlg::Sha384,
            Self::P521 => HashAlg::Sha512,
        }
    }

    /// Its object identifier's content octets.
    pub(crate) const fn oid(self) -> &'static [u8] {
        match self {
            // 1.2.840.10045.3.1.7
            Self::P256 => &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07],
            // 1.3.132.0.34
            Self::P384 => &[0x2b, 0x81, 0x04, 0x00, 0x22],
            // 1.3.132.0.35
            Self::P521 => &[0x2b, 0x81, 0x04, 0x00, 0x23],
        }
    }
}

impl fmt::Display for Curve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A curve of the octet key pair kind (RFC 8037): a key on it is one
/// string of bytes.
///
/// ```
/// use npro_gencrypto::OkpCurve;
///
/// assert_eq!(OkpCurve::from_name("Ed25519"), Some(OkpCurve::Ed25519));
/// assert_eq!(OkpCurve::X448.size(), 56);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OkpCurve {
    /// Ed25519, for signatures.
    Ed25519,
    /// Ed448, for signatures.
    Ed448,
    /// X25519, for key agreement.
    X25519,
    /// X448, for key agreement.
    X448,
}

impl OkpCurve {
    /// The most bytes a key of any of them is.
    pub const MAX_LEN: usize = 57;

    /// The bytes of a public key, and of a private one.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Ed25519 | Self::X25519 => 32,
            Self::Ed448 => 57,
            Self::X448 => 56,
        }
    }

    /// The bytes of a signature on it, for the two that sign.
    #[must_use]
    pub const fn signature_len(self) -> Option<usize> {
        match self {
            Self::Ed25519 => Some(64),
            Self::Ed448 => Some(114),
            Self::X25519 | Self::X448 => None,
        }
    }

    /// Its name in a JWK's `crv`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::X25519 => "X25519",
            Self::X448 => "X448",
        }
    }

    /// The curve a JWK's `crv` names, exactly.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Ed25519, Self::Ed448, Self::X25519, Self::X448]
            .into_iter()
            .find(|c| c.name() == name)
    }
}

impl fmt::Display for OkpCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The size of an AES key.
///
/// ```
/// use npro_gencrypto::AesKey;
///
/// assert_eq!(AesKey::of(&[0u8; 24]), Some(AesKey::K192));
/// assert_eq!(AesKey::of(&[0u8; 20]), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AesKey {
    /// 128 bits.
    K128,
    /// 192 bits.
    K192,
    /// 256 bits.
    K256,
}

impl AesKey {
    /// The size `key` is, if it is one of the three.
    #[must_use]
    pub const fn of(key: &[u8]) -> Option<Self> {
        match key.len() {
            16 => Some(Self::K128),
            24 => Some(Self::K192),
            32 => Some(Self::K256),
            _ => None,
        }
    }

    /// Its bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::K128 => 16,
            Self::K192 => 24,
            Self::K256 => 32,
        }
    }

    /// Its bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        match self {
            Self::K128 => 128,
            Self::K192 => 192,
            Self::K256 => 256,
        }
    }
}

impl fmt::Display for AesKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.bits())
    }
}

/// A mode AES is run in with nothing authenticating it: C's
/// `enum enum_aes_modes`, but for GCM, which is [`AeadAlg::AesGcm`], and
/// key wrap, which is [`crate::Aes::aes_kw_wrap`].
///
/// What `iv` is to [`crate::Aes::aes`] depends on the mode, as C's
/// `lws_genaes_crypt()` has it:
///
/// | mode | `iv` | `data` |
/// |---|---|---|
/// | `Ecb` | empty | whole blocks |
/// | `Cbc` | the 16 byte iv | whole blocks: padding is [`crate::pad`]'s |
/// | `Ctr` | the 16 byte first counter block | any length |
/// | `Cfb128`, `Cfb8`, `Ofb` | the 16 byte iv | any length |
/// | `Xts` | the 16 byte data unit number | at least a block; the key is two keys |
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AesMode {
    /// Cipher block chaining.
    Cbc,
    /// Cipher feedback, a block at a time.
    Cfb128,
    /// Cipher feedback, a byte at a time.
    Cfb8,
    /// Counter.
    Ctr,
    /// Each block alone: for building other things from, not for data.
    Ecb,
    /// Output feedback.
    Ofb,
    /// XEX with ciphertext stealing, for storage.
    Xts,
}

impl fmt::Display for AesMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cbc => "CBC",
            Self::Cfb128 => "CFB128",
            Self::Cfb8 => "CFB8",
            Self::Ctr => "CTR",
            Self::Ecb => "ECB",
            Self::Ofb => "OFB",
            Self::Xts => "XTS",
        })
    }
}

/// Which way a cipher is run: C's `enum enum_aes_operation`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Plaintext to ciphertext.
    Encrypt,
    /// Ciphertext to plaintext.
    Decrypt,
}

/// A cipher that authenticates what it encrypts, and more beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AeadAlg {
    /// AES in Galois/counter mode, the key any of AES's three sizes.
    AesGcm,
    /// `ChaCha20` with Poly1305 (RFC 8439), the key 32 bytes.
    ChaCha20Poly1305,
}

impl AeadAlg {
    /// The bytes of the tag either makes.
    pub const TAG_LEN: usize = 16;
    /// The bytes of the nonce either is meant for.
    pub const NONCE_LEN: usize = 12;
}

impl fmt::Display for AeadAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AesGcm => "AES-GCM",
            Self::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        })
    }
}

/// How an RSA signature is padded: the signing half of C's
/// `enum enum_genrsa_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RsaSig {
    /// RSASSA-PKCS1-v1_5.
    Pkcs1,
    /// RSASSA-PSS, its salt as long as the hash and its mask from the
    /// same hash, as JOSE's PS256 and the like have it.
    Pss,
}

impl fmt::Display for RsaSig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pkcs1 => "PKCS#1 v1.5",
            Self::Pss => "PSS",
        })
    }
}

/// How RSA encryption is padded: the encrypting half of C's
/// `enum enum_genrsa_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RsaEnc {
    /// RSAES-OAEP, with this hash and its mask from the same.
    Oaep(HashAlg),
    /// RSAES-PKCS1-v1_5: open to padding oracles, and here because C's
    /// `genrsa` has it.  JOSE refuses it.
    Pkcs1,
}

impl fmt::Display for RsaEnc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oaep(h) => write!(f, "OAEP with {h}"),
            Self::Pkcs1 => f.write_str("PKCS#1 v1.5"),
        }
    }
}

/// A key encapsulation mechanism: ML-KEM (FIPS 203), C's
/// `enum lws_genkem_alg`.
///
/// ```
/// use npro_gencrypto::KemAlg;
///
/// assert_eq!(KemAlg::MlKem768.encapsulation_key_len(), 1184);
/// assert_eq!(KemAlg::MlKem768.ciphertext_len(), 1088);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KemAlg {
    /// ML-KEM-512.
    MlKem512,
    /// ML-KEM-768.
    MlKem768,
    /// ML-KEM-1024.
    MlKem1024,
}

impl KemAlg {
    /// The bytes of the secret each side comes to share.
    pub const SHARED_SECRET_LEN: usize = 32;

    /// The bytes of the key that encapsulates, the public one.
    #[must_use]
    pub const fn encapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem512 => 800,
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }

    /// The bytes of the key that decapsulates, the private one.
    #[must_use]
    pub const fn decapsulation_key_len(self) -> usize {
        match self {
            Self::MlKem512 => 1632,
            Self::MlKem768 => 2400,
            Self::MlKem1024 => 3168,
        }
    }

    /// The bytes of what is sent to the holder of the private key.
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem512 => 768,
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }
}

impl fmt::Display for KemAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        })
    }
}
