//! What went wrong, and with which member.

use core::fmt;

use npro_gencrypto::KeyError;

/// A member of a JWK, of a JWK Set, of a JOSE header, of a JWS, of a
/// JWE or of a JWT's claims, that an [`Error`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Member {
    /// `kty`, the key's type.
    Kty,
    /// `kid`, its name.
    Kid,
    /// `use`.
    Use,
    /// `key_ops`.
    KeyOps,
    /// `alg`.
    Alg,
    /// `crv`, an `EC` or `OKP` key's curve.
    Crv,
    /// `x`: a coordinate, or an `OKP` public key.
    X,
    /// `y`, the other coordinate.
    Y,
    /// `d`: the private exponent, number or seed.
    D,
    /// `n`, an RSA modulus.
    N,
    /// `e`, an RSA public exponent.
    E,
    /// `p`, an RSA key's first prime.
    P,
    /// `q`, its second.
    Q,
    /// `dp`.
    Dp,
    /// `dq`.
    Dq,
    /// `qi`.
    Qi,
    /// `k`, a symmetric key.
    K,
    /// `oth`, the primes after the second.
    Oth,
    /// `keys`, a set's.
    Keys,
    /// `typ`, a header's: what the whole is.
    Typ,
    /// `cty`, a header's: what the payload is.
    Cty,
    /// `crit`, a header's: the extensions that must be understood.
    Crit,
    /// `b64`, a header's (RFC 7797): whether the payload is encoded.
    B64,
    /// `zip`, a header's: the compression.
    Zip,
    /// `protected`, a JWS's: its header, the first part of a compact
    /// one.
    Protected,
    /// `payload`, a JWS's: what is signed, the second part.
    Payload,
    /// `signature`, a JWS's: the third part.
    Signature,
    /// `signatures`, a JWS's in the general serialization: one for each signer.
    Signatures,
    /// `iss`, a JWT's claim: who issued it.
    Iss,
    /// `sub`, a JWT's claim: whom it is about.
    Sub,
    /// `aud`, a JWT's claim: whom it is for.
    Aud,
    /// `exp`, a JWT's claim: when it ends.
    Exp,
    /// `nbf`, a JWT's claim: when it begins.
    Nbf,
    /// `iat`, a JWT's claim: when it was issued.
    Iat,
    /// `jti`, a JWT's claim: its own name.
    Jti,
    /// `enc`, a JWE header's: the content encryption.
    Enc,
    /// `epk`, a JWE header's: the sender's key for the agreement.
    Epk,
    /// `apu`, a JWE header's: what the agreement knows of the sender.
    Apu,
    /// `apv`, a JWE header's: what the agreement knows of the recipient.
    Apv,
    /// `encrypted_key`, a JWE's: the content key, encrypted, the second part of a compact one.
    EncryptedKey,
    /// `iv`, a JWE's: the third part.
    Iv,
    /// `ciphertext`, a JWE's: the fourth part.
    Ciphertext,
    /// `tag`, a JWE's: the fifth part.
    Tag,
    /// `aad`, a JWE's in JSON: more that is authenticated.
    Aad,
    /// `unprotected`, a JWE's in JSON: a header nothing authenticates.
    Unprotected,
    /// `recipients`, a JWE's in the general serialization: one for each recipient.
    Recipients,
}

impl Member {
    /// Every one.
    pub const ALL: [Self; 46] = [
        Self::Kty,
        Self::Kid,
        Self::Use,
        Self::KeyOps,
        Self::Alg,
        Self::Crv,
        Self::X,
        Self::Y,
        Self::D,
        Self::N,
        Self::E,
        Self::P,
        Self::Q,
        Self::Dp,
        Self::Dq,
        Self::Qi,
        Self::K,
        Self::Oth,
        Self::Keys,
        Self::Typ,
        Self::Cty,
        Self::Crit,
        Self::B64,
        Self::Zip,
        Self::Protected,
        Self::Payload,
        Self::Signature,
        Self::Signatures,
        Self::Iss,
        Self::Sub,
        Self::Aud,
        Self::Exp,
        Self::Nbf,
        Self::Iat,
        Self::Jti,
        Self::Enc,
        Self::Epk,
        Self::Apu,
        Self::Apv,
        Self::EncryptedKey,
        Self::Iv,
        Self::Ciphertext,
        Self::Tag,
        Self::Aad,
        Self::Unprotected,
        Self::Recipients,
    ];

    /// Its name in the JSON.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kty => "kty",
            Self::Kid => "kid",
            Self::Use => "use",
            Self::KeyOps => "key_ops",
            Self::Alg => "alg",
            Self::Crv => "crv",
            Self::X => "x",
            Self::Y => "y",
            Self::D => "d",
            Self::N => "n",
            Self::E => "e",
            Self::P => "p",
            Self::Q => "q",
            Self::Dp => "dp",
            Self::Dq => "dq",
            Self::Qi => "qi",
            Self::K => "k",
            Self::Oth => "oth",
            Self::Keys => "keys",
            Self::Typ => "typ",
            Self::Cty => "cty",
            Self::Crit => "crit",
            Self::B64 => "b64",
            Self::Zip => "zip",
            Self::Protected => "protected",
            Self::Payload => "payload",
            Self::Signature => "signature",
            Self::Signatures => "signatures",
            Self::Iss => "iss",
            Self::Sub => "sub",
            Self::Aud => "aud",
            Self::Exp => "exp",
            Self::Nbf => "nbf",
            Self::Iat => "iat",
            Self::Jti => "jti",
            Self::Enc => "enc",
            Self::Epk => "epk",
            Self::Apu => "apu",
            Self::Apv => "apv",
            Self::EncryptedKey => "encrypted_key",
            Self::Iv => "iv",
            Self::Ciphertext => "ciphertext",
            Self::Tag => "tag",
            Self::Aad => "aad",
            Self::Unprotected => "unprotected",
            Self::Recipients => "recipients",
        }
    }
}

impl fmt::Display for Member {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Which of a key's own statements forbids what was asked of it
/// (RFC 7517 4.2 to 4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// Its `use` is the other one.
    Use,
    /// Its `key_ops` do not have the operation.
    KeyOps,
    /// Its `alg` is another algorithm.
    Alg,
}

/// Why npro-jose refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The text is not JSON as npro-json takes it (I-JSON: a member named
    /// twice is refused), or has a string longer than the scratch's
    /// `token`, or more names than its `names`.
    Json(npro_json::ErrorKind),
    /// The scratch storage is one the parser cannot use.
    Scratch,
    /// The document is JSON and not an object, or has something after
    /// one.
    Shape,
    /// The member's value is not the JSON type it must be.
    Type(Member),
    /// The key's type needs the member, and it is not there.
    Missing(Member),
    /// The member is not base64url as JOSE writes it: no padding, the url
    /// alphabet, one spelling.
    Encoding(Member),
    /// The member is longer than npro takes: [`crate::jwk::ELEMENT_MAX`],
    /// [`crate::jwk::KID_MAX`].
    TooLong(Member),
    /// The member says something npro does not do: a `kty`, `crv`, `use`
    /// or `alg` it has not, or an RSA key of more than two primes.
    Unsupported(Member),
    /// The member says the same thing twice.
    Repeated(Member),
    /// The parts are not a key.
    Key(KeyError),
    /// An RSA key of under [`crate::jwk::RSA_MIN_BITS`] bits.
    Weak,
    /// The output does not fit the buffer given for it, or the key the
    /// storage given for it.
    BufferTooSmall,
    /// The key says it is not for this.
    Refused(Refusal),
    /// The algorithm is not one that is accepted, or not one the key's
    /// type does.
    Algorithm,
    /// The signature is not the key's over what was signed.  No more is
    /// said of why.
    Signature,
    /// A JWE does not decrypt with the key: the content key does not
    /// unwrap, or what it authenticates is not what was sent.  No more
    /// is said of why.
    Decrypt,
    /// A JWT's claim is not what was expected of it: another issuer, or
    /// an audience that is someone else.
    Claim(Member),
    /// A JWT's time is over.
    Expired,
    /// A JWT's time has not begun.
    NotYet,
    /// A symmetric key has no public part.
    Symmetric,
    /// The crypto library refused, or is not there.
    Crypto(npro_gencrypto::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(kind) => write!(f, "not JSON: {kind}"),
            Self::Scratch => f.write_str("the scratch storage cannot be used"),
            Self::Shape => f.write_str("not one JSON object"),
            Self::Type(m) => write!(f, "\"{m}\" is not the type it must be"),
            Self::Missing(m) => write!(f, "\"{m}\" is missing"),
            Self::Encoding(m) => write!(f, "\"{m}\" is not base64url"),
            Self::TooLong(m) => write!(f, "\"{m}\" is too long"),
            Self::Unsupported(m) => write!(f, "\"{m}\" is something not done here"),
            Self::Repeated(m) => write!(f, "\"{m}\" says something twice"),
            Self::Key(e) => write!(f, "not a key: {e}"),
            Self::Weak => f.write_str("an RSA key of under 2048 bits"),
            Self::BufferTooSmall => f.write_str("buffer too small"),
            Self::Refused(Refusal::Use) => f.write_str("the key's \"use\" is for something else"),
            Self::Refused(Refusal::KeyOps) => {
                f.write_str("the key's \"key_ops\" do not have the operation")
            }
            Self::Refused(Refusal::Alg) => f.write_str("the key's \"alg\" is another algorithm"),
            Self::Algorithm => f.write_str("not an algorithm accepted, or not one for the key"),
            Self::Signature => f.write_str("the signature does not verify"),
            Self::Decrypt => f.write_str("does not decrypt"),
            Self::Claim(m) => write!(f, "\"{m}\" is not what is expected"),
            Self::Expired => f.write_str("the token has expired"),
            Self::NotYet => f.write_str("the token is not yet valid"),
            Self::Symmetric => f.write_str("a symmetric key has no public part"),
            Self::Crypto(e) => write!(f, "crypto: {e}"),
        }
    }
}

impl core::error::Error for Error {}

impl From<KeyError> for Error {
    fn from(e: KeyError) -> Self {
        Self::Key(e)
    }
}

impl From<npro_gencrypto::Error> for Error {
    fn from(e: npro_gencrypto::Error) -> Self {
        match e {
            npro_gencrypto::Error::Key(k) => Self::Key(k),
            npro_gencrypto::Error::BufferTooSmall => Self::BufferTooSmall,
            npro_gencrypto::Error::Unsupported(_)
            | npro_gencrypto::Error::Failed
            | npro_gencrypto::Error::Length => Self::Crypto(e),
        }
    }
}

impl From<npro_json::Error> for Error {
    fn from(e: npro_json::Error) -> Self {
        Self::Json(e.kind())
    }
}
