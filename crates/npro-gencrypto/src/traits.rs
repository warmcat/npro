//! What a crypto library is bound to: one trait per family, and
//! [`Crypto`], all of them.

use core::fmt;
use core::num::NonZeroU32;

use zeroize::{Zeroize, Zeroizing};

use crate::alg::{AeadAlg, AesMode, Curve, Direction, HashAlg, KemAlg, OkpCurve, RsaEnc, RsaSig};
use crate::error::{Error, Op};
use crate::key::{EcPrivate, EcPublic, OkpPrivate, OkpPublic, RsaPrivate, RsaPublic};
use crate::{ct, kw};

/// What a hash or an HMAC came to: up to [`HashAlg::MAX_LEN`] bytes.
///
/// It is wiped when dropped, since an HMAC's output is as often a key
/// (HKDF's, PBKDF2's) as a tag, and `Debug` shows its length alone.
///
/// ```
/// use npro_gencrypto::Hashed;
///
/// let h = Hashed::new(&[0xab; 32]).ok_or("too long")?;
/// assert_eq!(h.as_ref().len(), 32);
/// assert_eq!(format!("{h:?}"), "Hashed(32 bytes)");
/// assert!(Hashed::new(&[0; 65]).is_none());
/// # Ok::<(), &str>(())
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Hashed {
    bytes: [u8; HashAlg::MAX_LEN],
    len: usize,
}

impl Hashed {
    /// `bytes` as a hash's output, which is how a backend returns one;
    /// `None` if there are more than [`HashAlg::MAX_LEN`].
    #[must_use]
    pub fn new(bytes: &[u8]) -> Option<Self> {
        let mut h = Self {
            bytes: [0; HashAlg::MAX_LEN],
            len: bytes.len(),
        };
        h.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(h)
    }

    /// `bytes` as a hash's output, or its first [`HashAlg::MAX_LEN`] if
    /// there are more: for a backend whose library hands it a slice, none
    /// of which is longer, and which has no error to give from
    /// [`Hasher::finish`].
    ///
    /// ```
    /// use npro_gencrypto::Hashed;
    ///
    /// assert_eq!(Hashed::truncated(&[0xab; 20]).as_ref(), [0xab; 20]);
    /// assert_eq!(Hashed::truncated(&[0xab; 80]).as_ref().len(), 64);
    /// ```
    #[must_use]
    pub fn truncated(bytes: &[u8]) -> Self {
        let mut h = Self {
            bytes: [0; HashAlg::MAX_LEN],
            len: bytes.len().min(HashAlg::MAX_LEN),
        };
        for (to, from) in h.bytes.iter_mut().zip(bytes) {
            *to = *from;
        }
        h
    }
}

impl AsRef<[u8]> for Hashed {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&[])
    }
}

impl Drop for Hashed {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for Hashed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hashed({} bytes)", self.len)
    }
}

/// A hash under way: C's `struct lws_genhash_ctx`.
pub trait Hasher {
    /// Takes more of what is being hashed: C's `lws_genhash_update()`.
    fn update(&mut self, data: &[u8]);

    /// The hash of all that was taken: C's `lws_genhash_destroy()` with
    /// somewhere to put it.
    fn finish(self) -> Hashed;
}

/// Hashing: C's `lws_genhash_*`.
///
/// ```
/// use npro_gencrypto::{Digest, Error, HashAlg, NoCrypto, Op};
///
/// // with a backend: the hash of "ab", given in two parts
/// let hashed = NoCrypto.hash(HashAlg::Sha256, &[b"a", b"b"]);
/// assert_eq!(hashed, Err(Error::Unsupported(Op::Hash(HashAlg::Sha256))));
/// ```
pub trait Digest {
    /// A hash under way.
    type Hasher: Hasher;

    /// Begins a hash: C's `lws_genhash_init()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the backend has not this hash.
    fn hasher(&self, alg: HashAlg) -> Result<Self::Hasher, Error>;

    /// The hash of `parts`, one after another.
    ///
    /// # Errors
    ///
    /// As [`Self::hasher`].
    fn hash(&self, alg: HashAlg, parts: &[&[u8]]) -> Result<Hashed, Error> {
        let mut h = self.hasher(alg)?;
        for part in parts {
            h.update(part);
        }
        Ok(h.finish())
    }
}

/// An HMAC under way: C's `struct lws_genhmac_ctx`.
pub trait Hmac: Sized {
    /// Takes more of what is being authenticated: C's
    /// `lws_genhmac_update()`.
    fn update(&mut self, data: &[u8]);

    /// The HMAC of all that was taken: C's `lws_genhmac_destroy()`.
    fn finish(self) -> Hashed;

    /// Whether `tag` is the HMAC of all that was taken, compared in
    /// constant time and in full: a tag cut short is not one.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if it is not.
    fn verify(self, tag: &[u8]) -> Result<(), Error> {
        if ct::eq(self.finish().as_ref(), tag) {
            Ok(())
        } else {
            Err(Error::Failed)
        }
    }
}

/// HMAC: C's `lws_genhmac_*`.
pub trait Mac {
    /// An HMAC under way.
    type Hmac: Hmac;

    /// Begins an HMAC with `key`: C's `lws_genhmac_init()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the backend has not HMAC over this hash.
    fn hmac(&self, alg: HashAlg, key: &[u8]) -> Result<Self::Hmac, Error>;

    /// The HMAC with `key` of `parts`, one after another.
    ///
    /// # Errors
    ///
    /// As [`Self::hmac`].
    fn mac(&self, alg: HashAlg, key: &[u8], parts: &[&[u8]]) -> Result<Hashed, Error> {
        let mut h = self.hmac(alg, key)?;
        for part in parts {
            h.update(part);
        }
        Ok(h.finish())
    }
}

/// `a ^= b`, over as much as both have.
fn xor_into(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// Copies the front of `from` to fill `to`, which a hash's output must
/// be long enough to do.
fn take(to: &mut [u8], from: &Hashed) -> Result<(), Error> {
    to.copy_from_slice(from.as_ref().get(..to.len()).ok_or(Error::Failed)?);
    Ok(())
}

/// Key derivation: C's `lws_genhkdf_*` and `lws_jwa_concat_kdf()`, and
/// PBKDF2, which C reaches for its tls library to do.
///
/// Each is a short construction over a hash or an HMAC, written here
/// once, so a backend with [`Digest`] and [`Mac`] has them all by
/// `impl Kdf for Backend {}`.  One whose library has its own overrides
/// what it has.
pub trait Kdf: Digest + Mac {
    /// HKDF's first step (RFC 5869 2.2): the pseudorandom key from input
    /// keying material and an optional salt.  C's `lws_genhkdf_extract()`.
    ///
    /// # Errors
    ///
    /// As [`Mac::hmac`].
    fn hkdf_extract(&self, alg: HashAlg, salt: &[u8], ikm: &[u8]) -> Result<Hashed, Error> {
        let zeros = [0u8; HashAlg::MAX_LEN];
        let salt = if salt.is_empty() {
            zeros.get(..alg.size()).unwrap_or(&zeros)
        } else {
            salt
        };
        self.mac(alg, salt, &[ikm])
    }

    /// HKDF's second step (RFC 5869 2.3): `out` filled from the
    /// pseudorandom key and `info`, given in parts.  C's
    /// `lws_genhkdf_expand()`.
    ///
    /// # Errors
    ///
    /// [`Error::Length`] if `out` is more than 255 hashes long; else as
    /// [`Mac::hmac`].
    fn hkdf_expand(
        &self,
        alg: HashAlg,
        prk: &[u8],
        info: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error> {
        let mut prev: Option<Hashed> = None;
        for (i, chunk) in out.chunks_mut(alg.size()).enumerate() {
            let counter = i
                .checked_add(1)
                .and_then(|n| u8::try_from(n).ok())
                .ok_or(Error::Length)?;
            let mut h = self.hmac(alg, prk)?;
            if let Some(t) = &prev {
                h.update(t.as_ref());
            }
            for part in info {
                h.update(part);
            }
            h.update(&[counter]);
            let t = h.finish();
            take(chunk, &t)?;
            prev = Some(t);
        }
        Ok(())
    }

    /// tls 1.3's HKDF-Expand-Label (RFC 8446 7.1), which quic uses too:
    /// `out` filled from `secret`, a label (given without its `tls13 `)
    /// and a context.  C's `lws_genhkdf_expand_label()`.
    ///
    /// # Errors
    ///
    /// [`Error::Length`] if the label is over 249 bytes, the context over
    /// 255 or `out` over 65535; else as [`Self::hkdf_expand`].
    fn hkdf_expand_label(
        &self,
        alg: HashAlg,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), Error> {
        const PREFIX: &[u8] = b"tls13 ";
        let out_len = u16::try_from(out.len()).map_err(|_| Error::Length)?;
        let label_len = label
            .len()
            .checked_add(PREFIX.len())
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Error::Length)?;
        let context_len = u8::try_from(context.len()).map_err(|_| Error::Length)?;
        self.hkdf_expand(
            alg,
            secret,
            &[
                &out_len.to_be_bytes(),
                &[label_len],
                PREFIX,
                label,
                &[context_len],
                context,
            ],
            out,
        )
    }

    /// PBKDF2 with HMAC (RFC 8018 5.2): `out` filled from a password, a
    /// salt and a count of iterations.
    ///
    /// # Errors
    ///
    /// As [`Mac::hmac`].
    fn pbkdf2(
        &self,
        alg: HashAlg,
        password: &[u8],
        salt: &[u8],
        iterations: NonZeroU32,
        out: &mut [u8],
    ) -> Result<(), Error> {
        for (i, chunk) in out.chunks_mut(alg.size()).enumerate() {
            let index = u32::try_from(i)
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::Length)?;
            let mut u = self.mac(alg, password, &[salt, &index.to_be_bytes()])?;
            let mut t = Zeroizing::new([0u8; HashAlg::MAX_LEN]);
            xor_into(t.as_mut_slice(), u.as_ref());
            for _ in 1..iterations.get() {
                u = self.mac(alg, password, &[u.as_ref()])?;
                xor_into(t.as_mut_slice(), u.as_ref());
            }
            if u.as_ref().len() < chunk.len() {
                return Err(Error::Failed);
            }
            chunk.copy_from_slice(t.get(..chunk.len()).ok_or(Error::Failed)?);
        }
        Ok(())
    }

    /// The concatenation KDF (NIST SP 800-56A 5.8.1, as RFC 7518 4.6.2
    /// uses it for ECDH-ES): `out` filled from a shared secret `z` and
    /// what both sides know of the exchange, given in parts.  C's
    /// `lws_jwa_concat_kdf()`.
    ///
    /// # Errors
    ///
    /// As [`Digest::hasher`].
    fn concat_kdf(
        &self,
        alg: HashAlg,
        z: &[u8],
        other_info: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), Error> {
        for (i, chunk) in out.chunks_mut(alg.size()).enumerate() {
            let counter = u32::try_from(i)
                .ok()
                .and_then(|n| n.checked_add(1))
                .ok_or(Error::Length)?;
            let mut h = self.hasher(alg)?;
            h.update(&counter.to_be_bytes());
            h.update(z);
            for part in other_info {
                h.update(part);
            }
            take(chunk, &h.finish())?;
        }
        Ok(())
    }
}

/// AES with nothing authenticating it, and AES key wrap: C's
/// `lws_genaes_*` but for GCM, which is [`Aead`]'s.
pub trait Aes: Sized {
    /// Runs AES over `data` in place, in `mode`, with `key` (16, 24 or 32
    /// bytes; twice that for [`AesMode::Xts`]) and what `mode` takes as
    /// its `iv` ([`AesMode`] says which).  The whole message at once:
    /// C's create, crypt and destroy.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the backend has not the mode at this key
    /// size; [`Error::Key`] for a key of no AES size; [`Error::Length`]
    /// for an `iv` of the wrong length, or `data` not in whole blocks
    /// where the mode needs them.
    fn aes(
        &self,
        mode: AesMode,
        direction: Direction,
        key: &[u8],
        iv: &[u8],
        data: &mut [u8],
    ) -> Result<(), Error>;

    /// Wraps `key` with the key encryption key `kek` (RFC 3394) into the
    /// front of `out`: how many bytes that was, 8 more than `key`.
    ///
    /// As given here it is built from [`Self::aes`] in ECB, so a backend
    /// with that has key wrap at every key size; one whose library has
    /// its own may give that.
    ///
    /// # Errors
    ///
    /// [`Error::Length`] if `key` is not whole 8 byte blocks, two at
    /// least; [`Error::BufferTooSmall`]; else as [`Self::aes`].
    fn aes_kw_wrap(&self, kek: &[u8], key: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        kw::wrap(self, kek, key, out)
    }

    /// Unwraps `wrapped` with `kek` into the front of `out`: how many
    /// bytes that was, 8 fewer than `wrapped`.  `out` holds nothing of
    /// the key unless this succeeds.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if `wrapped` was not made with `kek`, or was
    /// changed; else as [`Self::aes_kw_wrap`].
    fn aes_kw_unwrap(&self, kek: &[u8], wrapped: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        kw::unwrap(self, kek, wrapped, out)
    }
}

/// Authenticated encryption: C's `lws_genaes_*` in GCM, and
/// `lws_genchacha_*`.
pub trait Aead {
    /// Encrypts `data` in place and authenticates it with `aad`: the
    /// tag.  The nonce must never be used twice with a key.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the backend has not the cipher, or not
    /// with a nonce of this length; [`Error::Key`] for a key of the wrong
    /// size.
    fn seal(
        &self,
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; AeadAlg::TAG_LEN], Error>;

    /// Decrypts `data` in place, if `tag` says it and `aad` are what was
    /// sealed.  If not, `data` is not plaintext and must not be used.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if the tag does not verify; else as
    /// [`Self::seal`].
    fn open(
        &self,
        alg: AeadAlg,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error>;

    /// Runs `ChaCha20`'s bare keystream (RFC 8439 2.4) over `data` in
    /// place, from block `counter`: C's `lws_genchacha_stream()`.
    /// Nothing is authenticated.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] if the backend has it only inside its
    /// AEAD; [`Error::Key`], [`Error::Length`] for a key not of 32 bytes
    /// or a nonce not of 12.
    fn chacha20(
        &self,
        key: &[u8],
        nonce: &[u8],
        counter: u32,
        data: &mut [u8],
    ) -> Result<(), Error>;
}

/// RSA: C's `lws_genrsa_*`.
///
/// A key is made the backend's own once and used many times, since
/// taking one in is not cheap and a server verifies with the same key
/// on every request.
pub trait Rsa {
    /// A public key, as the backend holds it.
    type RsaPublicKey;
    /// A private key, as the backend holds it.
    type RsaPrivateKey;

    /// Takes a public key in: C's `lws_genrsa_create()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a size the backend does not take;
    /// [`Error::Key`] if the library refuses it.
    fn rsa_public(&self, key: &RsaPublic<'_>) -> Result<Self::RsaPublicKey, Error>;

    /// Takes a private key in.
    ///
    /// # Errors
    ///
    /// As [`Self::rsa_public`], and [`Error::Unsupported`] with
    /// [`Op::RsaNoCrt`] where the backend needs the CRT terms and the
    /// key has none.
    fn rsa_private(&self, key: &RsaPrivate<'_>) -> Result<Self::RsaPrivateKey, Error>;

    /// Whether `signature` is the key's over a message whose `hash` is
    /// `digest`: C's `lws_genrsa_hash_sig_verify()`.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if it is not; [`Error::Unsupported`] for a
    /// padding and hash the backend has not; [`Error::Length`] if
    /// `digest` is not the hash's length.
    fn rsa_verify(
        &self,
        key: &Self::RsaPublicKey,
        padding: RsaSig,
        hash: HashAlg,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;

    /// Signs a message whose `hash` is `digest`, into the front of
    /// `signature`: how many bytes that was, the modulus's.  C's
    /// `lws_genrsa_hash_sign()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`], [`Error::Length`] as [`Self::rsa_verify`];
    /// [`Error::BufferTooSmall`].
    fn rsa_sign(
        &self,
        key: &Self::RsaPrivateKey,
        padding: RsaSig,
        hash: HashAlg,
        digest: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error>;

    /// Encrypts `plain` to the key, into the front of `out`: how many
    /// bytes that was, the modulus's.  C's `lws_genrsa_public_encrypt()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a padding the backend has not;
    /// [`Error::Length`] if `plain` is more than the key and padding
    /// leave room for; [`Error::BufferTooSmall`].
    fn rsa_encrypt(
        &self,
        key: &Self::RsaPublicKey,
        padding: RsaEnc,
        plain: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error>;

    /// Decrypts `cipher` with the key, into the front of `out`: how many
    /// bytes that was.  C's `lws_genrsa_private_decrypt()`.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if it does not decrypt, with no more said;
    /// [`Error::Unsupported`]; [`Error::BufferTooSmall`].
    fn rsa_decrypt(
        &self,
        key: &Self::RsaPrivateKey,
        padding: RsaEnc,
        cipher: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error>;

    /// Makes a new key of `bits`, as PKCS#8 DER in the front of `pkcs8`:
    /// how many bytes that was.  [`crate::der::rsa_from_pkcs8`] reads its
    /// parts; [`crate::der::rsa_pkcs8_max`] says how much room it may
    /// need.  C's `lws_genrsa_new_keypair()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] with [`Op::RsaGenerate`] for a size the
    /// backend does not make; [`Error::BufferTooSmall`].
    fn rsa_generate(&self, bits: u32, pkcs8: &mut [u8]) -> Result<usize, Error>;
}

/// The NIST curves, ECDSA and ECDH on them: C's `lws_genecdsa_*` and
/// `lws_genecdh_*`.
pub trait Ec {
    /// A public key, as the backend holds it.
    type EcPublicKey;
    /// A private key, as the backend holds it.
    type EcPrivateKey;

    /// Takes a public key in, checking its point is on its curve: C's
    /// `lws_genecdsa_set_key()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a curve the backend has not;
    /// [`Error::Key`] if the point is not on it.
    fn ec_public(&self, key: &EcPublic<'_>) -> Result<Self::EcPublicKey, Error>;

    /// Takes a private key in.
    ///
    /// # Errors
    ///
    /// As [`Self::ec_public`], and [`Error::Key`] if the secret is not
    /// the point's.
    fn ec_private(&self, key: &EcPrivate<'_>) -> Result<Self::EcPrivateKey, Error>;

    /// Whether `signature`, R then S, each the curve's length (the form
    /// JWS carries), is the key's over a message whose `hash` is
    /// `digest`: C's `lws_genecdsa_hash_sig_verify_jws()`.
    /// [`crate::der::ecdsa_from_der`] makes that form of the other.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if it is not, a signature of another length
    /// included; [`Error::Unsupported`] for a curve and hash the backend
    /// does not pair; [`Error::Length`] if `digest` is not the hash's
    /// length.
    fn ecdsa_verify(
        &self,
        key: &Self::EcPublicKey,
        hash: HashAlg,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;

    /// Signs a message whose `hash` is `digest`, into the front of
    /// `signature` as R then S: how many bytes that was, twice the
    /// curve's length.  C's `lws_genecdsa_hash_sign_jws()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`], [`Error::Length`] as
    /// [`Self::ecdsa_verify`]; [`Error::BufferTooSmall`].
    fn ecdsa_sign(
        &self,
        key: &Self::EcPrivateKey,
        hash: HashAlg,
        digest: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error>;

    /// The secret `ours` and `theirs` share (the x coordinate of the
    /// product), into the front of `secret`: how many bytes that was,
    /// the curve's length.  C's `lws_genecdh_compute_shared_secret()`.
    /// It is not a key until a KDF has made one of it.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] if `theirs` is on another curve or not on its own;
    /// [`Error::Unsupported`]; [`Error::BufferTooSmall`].
    fn ecdh(
        &self,
        ours: &Self::EcPrivateKey,
        theirs: &EcPublic<'_>,
        secret: &mut [u8],
    ) -> Result<usize, Error>;

    /// Makes a new key on `curve`: the secret number into the front of
    /// `d` and the point's coordinates into the fronts of `x` and `y`,
    /// each the curve's length.  C's `lws_genecdsa_new_keypair()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] with [`Op::EcGenerate`];
    /// [`Error::BufferTooSmall`] if any of the three is shorter than the
    /// curve's length.
    fn ec_generate(
        &self,
        curve: Curve,
        d: &mut [u8],
        x: &mut [u8],
        y: &mut [u8],
    ) -> Result<(), Error>;
}

/// The curves of the octet kind: `EdDSA`, C's `lws_geneddsa_*`, and the
/// key agreement on their Montgomery forms.
pub trait Okp {
    /// A public key for verifying, as the backend holds it.
    type EdPublicKey;
    /// A private key for signing, as the backend holds it.
    type EdPrivateKey;

    /// Takes a public key in, for verifying: C's
    /// `lws_geneddsa_set_key()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a signing curve the backend has not;
    /// [`Error::Key`] if the library refuses the key, or it is on one of
    /// the two curves that only agree keys.
    fn ed_public(&self, key: &OkpPublic<'_>) -> Result<Self::EdPublicKey, Error>;

    /// Takes a private key in, for signing.
    ///
    /// # Errors
    ///
    /// As [`Self::ed_public`], and [`Error::Key`] if the secret is not
    /// the public key's.
    fn ed_private(&self, key: &OkpPrivate<'_>) -> Result<Self::EdPrivateKey, Error>;

    /// Whether `signature` is the key's over `message`, which `EdDSA`
    /// takes whole and not as a hash: C's
    /// `lws_geneddsa_hash_sig_verify_jws()`.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if it is not.
    fn ed_verify(
        &self,
        key: &Self::EdPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;

    /// Signs `message` into the front of `signature`: how many bytes
    /// that was ([`OkpCurve::signature_len`]).  C's
    /// `lws_geneddsa_hash_sign_jws()`.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`]; [`Error::Failed`] if the library fails.
    fn ed_sign(
        &self,
        key: &Self::EdPrivateKey,
        message: &[u8],
        signature: &mut [u8],
    ) -> Result<usize, Error>;

    /// The secret `ours` and `theirs` share, on X25519 or X448 (RFC
    /// 7748), into the front of `secret`: how many bytes that was.  It
    /// is not a key until a KDF has made one of it.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for one of the two curves the backend has
    /// not; [`Error::Key`] if the keys are on different curves or on one
    /// that only signs, or the secret comes to all zeros;
    /// [`Error::BufferTooSmall`].
    fn dh(
        &self,
        ours: &OkpPrivate<'_>,
        theirs: &OkpPublic<'_>,
        secret: &mut [u8],
    ) -> Result<usize, Error>;

    /// Makes a new key on `curve`: the secret into the front of `d` and
    /// the public key into the front of `x`, each the curve's length.
    /// C's `lws_geneddsa_new_keypair()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] with [`Op::OkpGenerate`];
    /// [`Error::BufferTooSmall`].
    fn okp_generate(&self, curve: OkpCurve, d: &mut [u8], x: &mut [u8]) -> Result<(), Error>;
}

/// Key encapsulation, ML-KEM (FIPS 203): C's `lws_genkem_*`.  The keys
/// and the ciphertext are the standard's byte strings, of the lengths
/// [`KemAlg`] gives.
pub trait Kem {
    /// Makes a new key pair: the encapsulation (public) key into the
    /// front of `ek`, the decapsulation (private) key into the front of
    /// `dk`.  C's `lws_genkem_new_keypair()`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`]; [`Error::BufferTooSmall`].
    fn kem_generate(&self, alg: KemAlg, ek: &mut [u8], dk: &mut [u8]) -> Result<(), Error>;

    /// Makes a secret and the ciphertext that carries it to the holder
    /// of the key `ek` is the public half of: the ciphertext into the
    /// front of `ciphertext`, and the secret.  C's
    /// `lws_genkem_encapsulate()`.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] if `ek` is not such a key; [`Error::Unsupported`];
    /// [`Error::BufferTooSmall`].
    fn kem_encapsulate(
        &self,
        alg: KemAlg,
        ek: &[u8],
        ciphertext: &mut [u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error>;

    /// The secret `ciphertext` carries, for the key `dk`.  A ciphertext
    /// that was changed gives a secret all the same, a different one
    /// (the standard's implicit rejection), so that it is not an oracle.
    /// C's `lws_genkem_decapsulate()`.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] if `dk` is not such a key; [`Error::Length`] if
    /// `ciphertext` is not of the algorithm's length;
    /// [`Error::Unsupported`].
    fn kem_decapsulate(
        &self,
        alg: KemAlg,
        dk: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; KemAlg::SHARED_SECRET_LEN]>, Error>;
}

/// Random bytes fit for keys: C's `lws_get_random()`.
pub trait Random {
    /// Fills `out` with random bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Failed`] if the source cannot give them now: whatever
    /// wanted them fails, and does not go on with predictable ones.
    fn random(&self, out: &mut [u8]) -> Result<(), Error>;
}

/// A crypto library, bound: every family, which is what code that does
/// crypto is generic over, as the driver is over its tls.
///
/// ```
/// use npro_gencrypto::{Crypto, Error, HashAlg, Op};
///
/// /// The SHA-256 of `data`, or why not.
/// fn fingerprint<C: Crypto>(c: &C, data: &[u8]) -> Result<[u8; 32], Error> {
///     let hashed = c.hash(HashAlg::Sha256, &[data])?;
///     <[u8; 32]>::try_from(hashed.as_ref()).map_err(|_| Error::Failed)
/// }
///
/// let none = npro_gencrypto::NoCrypto;
/// assert!(!none.supports(Op::Hash(HashAlg::Sha256)));
/// assert_eq!(
///     fingerprint(&none, b"x"),
///     Err(Error::Unsupported(Op::Hash(HashAlg::Sha256)))
/// );
/// ```
pub trait Crypto: Kdf + Aes + Aead + Rsa + Ec + Okp + Kem + Random {
    /// Whether the backend does `op`, without trying it: what a tool
    /// lists, and what a test of the backend is held to.
    fn supports(&self, op: Op) -> bool;
}
