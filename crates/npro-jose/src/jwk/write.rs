//! A key written as JSON, its thumbprint, and keys made.

use npro_gencrypto::{
    Crypto, Digest, EcPrivate, EcPublic, HashAlg, Hashed, Hasher, OkpPrivate, OkpPublic, Zeroize,
    der,
};

use super::{ELEMENT_MAX, Jwk, Key, Kind, Oct, Part, RSA_MIN_BITS};
use crate::out::{Hashing, Out, Sink, b64, string};
use crate::{Error, Member};

/// One member of a key, as it is written.
enum Value<'v> {
    /// Text.
    Text(&'v str),
    /// Bytes, in base64url.
    Bytes(&'v [u8]),
    /// `key_ops`.
    Ops(super::KeyOps),
}

/// Which members are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum What {
    /// RFC 7638 3.2's: those that say which key it is.
    Thumbprint,
    /// The public key, and what it is for.
    Public,
    /// Everything.
    Private,
}

/// A JSON object being written, a member at a time.
struct Object<'s, S> {
    to: &'s mut S,
    any: bool,
}

impl<S: Sink> Object<'_, S> {
    fn member(&mut self, name: &str, value: &Value<'_>) -> Result<(), Error> {
        self.to.put(if self.any { b"," } else { b"{" })?;
        self.any = true;
        string(self.to, name)?;
        self.to.put(b":")?;
        match value {
            Value::Text(text) => string(self.to, text),
            Value::Bytes(bytes) => b64(self.to, bytes),
            Value::Ops(ops) => {
                self.to.put(b"[")?;
                for (n, op) in ops.iter().enumerate() {
                    if n > 0 {
                        self.to.put(b",")?;
                    }
                    string(self.to, op.name())?;
                }
                self.to.put(b"]")
            }
        }
    }

    fn end(self) -> Result<(), Error> {
        self.to.put(if self.any { b"}" } else { b"{}" })
    }
}

impl Jwk<'_> {
    /// The members `what` asks for, in the order of their names: the
    /// order C writes them in, and the one RFC 7638 hashes them in.
    fn compose<'k, S: Sink>(&'k self, what: What, to: &mut S) -> Result<(), Error> {
        let private = what == What::Private;
        let meta = what != What::Thumbprint;
        let mut members: [Option<(Member, Value<'k>)>; 13] = [const { None }; 13];
        let mut slots = members.iter_mut();
        let mut add = |m: Member, v: Value<'k>| {
            if let Some(slot) = slots.next() {
                *slot = Some((m, v));
            }
        };

        add(Member::Kty, Value::Text(self.key.kty().name()));
        if meta {
            if let Some(alg) = self.alg {
                add(Member::Alg, Value::Text(alg.name()));
            }
            if let Some(kid) = self.kid {
                add(Member::Kid, Value::Text(kid));
            }
            if let Some(usage) = self.usage {
                add(Member::Use, Value::Text(usage.name()));
            }
            if let Some(ops) = self.ops {
                let ops = if private { ops } else { ops.public() };
                add(Member::KeyOps, Value::Ops(ops));
            }
        }
        match &self.key {
            Key::Oct(k) => {
                // all an `oct` key is, is secret: C-633
                if what == What::Public {
                    return Err(Error::Symmetric);
                }
                add(Member::K, Value::Bytes(k.bytes()));
            }
            Key::RsaPublic(k) => {
                add(Member::N, Value::Bytes(k.n()));
                add(Member::E, Value::Bytes(k.e()));
            }
            Key::RsaPrivate(k) => {
                add(Member::N, Value::Bytes(k.public().n()));
                add(Member::E, Value::Bytes(k.public().e()));
                if private {
                    add(Member::D, Value::Bytes(k.d()));
                    if let Some(crt) = k.crt() {
                        add(Member::P, Value::Bytes(crt.p()));
                        add(Member::Q, Value::Bytes(crt.q()));
                        add(Member::Dp, Value::Bytes(crt.dp()));
                        add(Member::Dq, Value::Bytes(crt.dq()));
                        add(Member::Qi, Value::Bytes(crt.qi()));
                    }
                }
            }
            Key::EcPublic(k) => {
                add(Member::Crv, Value::Text(k.curve().name()));
                add(Member::X, Value::Bytes(k.x()));
                add(Member::Y, Value::Bytes(k.y()));
            }
            Key::EcPrivate(k) => {
                add(Member::Crv, Value::Text(k.public().curve().name()));
                add(Member::X, Value::Bytes(k.public().x()));
                add(Member::Y, Value::Bytes(k.public().y()));
                if private {
                    add(Member::D, Value::Bytes(k.d()));
                }
            }
            Key::OkpPublic(k) => {
                add(Member::Crv, Value::Text(k.curve().name()));
                add(Member::X, Value::Bytes(k.x()));
            }
            Key::OkpPrivate(k) => {
                add(Member::Crv, Value::Text(k.public().curve().name()));
                add(Member::X, Value::Bytes(k.public().x()));
                if private {
                    add(Member::D, Value::Bytes(k.d()));
                }
            }
        }

        members.sort_unstable_by_key(|slot| slot.as_ref().map(|(m, _)| m.name()));
        let mut object = Object { to, any: false };
        for (m, value) in members.iter().flatten() {
            object.member(m.name(), value)?;
        }
        object.end()
    }

    /// Writes the key as JSON into the front of `out`: how many bytes
    /// that was.  C's `lws_jwk_export()` with `LWSJWKF_EXPORT_NOCRLF`:
    /// no white space, the members in the order of their names.
    ///
    /// [`Part::Public`] of a private key is its public key; a `use` is
    /// kept, where C drops it; and of `key_ops`, those a public key does
    /// ([`super::KeyOps::public`]).  [`Part::Private`] of a public key is
    /// all it has.
    ///
    /// ```
    /// use npro_gencrypto::{Curve, EcPrivate, EcPublic};
    /// use npro_jose::jwk::{Jwk, Key, KeyOp, KeyOps, Part};
    ///
    /// let (x, y, d) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    /// let key = EcPrivate::new(EcPublic::new(Curve::P256, &x, &y)?, &d)?;
    /// let jwk = Jwk::new(Key::EcPrivate(key))?
    ///     .with_ops(KeyOps::NONE.with(KeyOp::Sign).with(KeyOp::Verify));
    ///
    /// let mut out = [0u8; 256];
    /// let n = jwk.write(Part::Public, &mut out)?;
    /// let text = core::str::from_utf8(&out[..n]).map_err(|_| "not text")?;
    /// assert!(text.starts_with(r#"{"crv":"P-256","key_ops":["verify"],"kty":"EC","x":"AQEB"#));
    /// assert!(!text.contains(r#""d":"#));
    /// # Ok::<(), Box<dyn core::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Symmetric`] for [`Part::Public`] of an `oct` key, with
    /// nothing written; [`Error::BufferTooSmall`], with what was written
    /// wiped.
    pub fn write(&self, part: Part, out: &mut [u8]) -> Result<usize, Error> {
        let what = match part {
            Part::Public => What::Public,
            Part::Private => What::Private,
        };
        let mut to = Out::new(out);
        match self.compose(what, &mut to) {
            Ok(()) => Ok(to.len()),
            Err(e) => {
                to.wipe();
                Err(e)
            }
        }
    }

    /// The key's thumbprint (RFC 7638) by `hash`: the hash of the
    /// members that say which key it is, written as [`Self::write`]
    /// writes them.  C's `lws_jwk_rfc7638_fingerprint()`, which is by
    /// SHA-256.
    ///
    /// A private key's is its public key's.  A symmetric key's is over
    /// the key itself, as RFC 7638 3.2.1 has it and warns of.
    ///
    /// ```
    /// use npro_gencrypto::{Error as Crypto, HashAlg, NoCrypto, Op};
    /// use npro_jose::jwk::{Jwk, Key, Oct};
    /// use npro_jose::Error;
    ///
    /// let key = Jwk::new(Key::Oct(Oct::new(b"secret")?))?;
    /// // with a crypto library in `NoCrypto`'s place, 32 bytes
    /// assert_eq!(
    ///     key.thumbprint(&NoCrypto, HashAlg::Sha256),
    ///     Err(Error::Crypto(Crypto::Unsupported(Op::Hash(HashAlg::Sha256))))
    /// );
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] if the library has not the hash.
    pub fn thumbprint<D: Digest>(&self, c: &D, hash: HashAlg) -> Result<Hashed, Error> {
        let mut to = Hashing(c.hasher(hash)?);
        self.compose(What::Thumbprint, &mut to)?;
        Ok(to.0.finish())
    }
}

/// [`Jwk::generate`].
pub(super) fn generate<'a, C: Crypto>(
    c: &C,
    kind: Kind,
    store: &'a mut [u8],
) -> Result<Jwk<'a>, Error> {
    let len = kind.store_len();
    let made = make(c, kind, store.get_mut(..len).ok_or(Error::BufferTooSmall)?);
    match made {
        Ok(used) => key_in(kind, store.get(..used).unwrap_or_default()),
        Err(e) => {
            store.zeroize();
            Err(e)
        }
    }
}

/// Fills `store` with a new key's bytes: how many.
fn make<C: Crypto>(c: &C, kind: Kind, store: &mut [u8]) -> Result<usize, Error> {
    match kind {
        Kind::Oct(len) => {
            Oct::new(store)?;
            c.random(store)?;
            Ok(len)
        }
        Kind::Rsa(bits) => {
            if bits < RSA_MIN_BITS {
                return Err(Error::Weak);
            }
            if bits.div_ceil(8) > u32::try_from(ELEMENT_MAX).unwrap_or(u32::MAX) {
                return Err(Error::TooLong(Member::N));
            }
            Ok(c.rsa_generate(bits, store)?)
        }
        Kind::Ec(curve) => {
            let (d, rest) = store
                .split_at_mut_checked(curve.size())
                .ok_or(Error::BufferTooSmall)?;
            let (x, y) = rest
                .split_at_mut_checked(curve.size())
                .ok_or(Error::BufferTooSmall)?;
            c.ec_generate(curve, d, x, y)?;
            Ok(curve.size().saturating_mul(3))
        }
        Kind::Okp(curve) => {
            let (d, x) = store
                .split_at_mut_checked(curve.size())
                .ok_or(Error::BufferTooSmall)?;
            c.okp_generate(curve, d, x)?;
            Ok(curve.size().saturating_mul(2))
        }
    }
}

/// The key whose bytes [`make`] put in `store`.
fn key_in(kind: Kind, store: &[u8]) -> Result<Jwk<'_>, Error> {
    let short = Error::BufferTooSmall;
    let key = match kind {
        Kind::Oct(_) => Key::Oct(Oct::new(store)?),
        Kind::Rsa(_) => Key::RsaPrivate(der::rsa_from_pkcs8(store)?),
        Kind::Ec(curve) => {
            let (d, rest) = store.split_at_checked(curve.size()).ok_or(short)?;
            let (x, y) = rest.split_at_checked(curve.size()).ok_or(short)?;
            Key::EcPrivate(EcPrivate::new(EcPublic::new(curve, x, y)?, d)?)
        }
        Kind::Okp(curve) => {
            let (d, x) = store.split_at_checked(curve.size()).ok_or(short)?;
            Key::OkpPrivate(OkpPrivate::new(OkpPublic::new(curve, x)?, d)?)
        }
    };
    Jwk::new(key)
}
