//! Keys and signatures as DER, the little of it crypto libraries speak.
//!
//! JOSE carries a key as its numbers and an ECDSA signature as R then
//! S.  Libraries often want the same things wrapped in ASN.1: a private
//! key as PKCS#8, a public one as a `SubjectPublicKeyInfo`, a signature
//! as a `SEQUENCE` of two `INTEGER`s.  This is the conversion each way,
//! which needs no library, so a backend is not left to write it: C's
//! `lws_genrsa_render_pkey_asn1()`, and what its ECDSA code does to a
//! signature for each tls library.
//!
//! Only DER is read: definite lengths in their shortest form, integers
//! in theirs.  Anything else is refused, as a second way to write a key
//! or a signature is a second thing to get wrong.
//!
//! Each writer fills the front of `out` and says how many bytes it
//! wrote; it uses the rest of `out` as it works and leaves it zeroed.

use zeroize::Zeroize;

use crate::alg::Curve;
use crate::error::{Error, KeyError, Op};
use crate::key::{EcPrivate, EcPublic, RsaCrt, RsaPrivate, RsaPublic};

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
/// `[0]`, constructed.
const CONTEXT_0: u8 = 0xa0;
/// `[1]`, constructed.
const CONTEXT_1: u8 = 0xa1;

/// rsaEncryption, 1.2.840.113549.1.1.1.
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// id-ecPublicKey, 1.2.840.10045.2.1.
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

/// Writes DER from the back of a buffer to its front: a value's length
/// goes before it and is known only once the value is written, so the
/// value is written first, and what holds it after.  Things are
/// therefore written last first.
struct Writer<'a> {
    buf: &'a mut [u8],
    /// Where what has been written begins.
    at: usize,
}

impl<'a> Writer<'a> {
    const fn new(buf: &'a mut [u8]) -> Self {
        let at = buf.len();
        Self { buf, at }
    }

    /// Where the next thing written will end: kept, to wrap what is
    /// written from here in a header.
    const fn mark(&self) -> usize {
        self.at
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let start = self
            .at
            .checked_sub(bytes.len())
            .ok_or(Error::BufferTooSmall)?;
        self.buf
            .get_mut(start..self.at)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(bytes);
        self.at = start;
        Ok(())
    }

    /// The tag and length of what was written since `end` was marked.
    fn wrap(&mut self, tag: u8, end: usize) -> Result<(), Error> {
        let len = end.checked_sub(self.at).ok_or(Error::Failed)?;
        if let Ok(short @ 0..0x80) = u8::try_from(len) {
            self.put(&[short])?;
        } else {
            let be = len.to_be_bytes();
            let digits = trimmed(&be);
            let count = u8::try_from(digits.len()).map_err(|_| Error::Length)?;
            self.put(digits)?;
            self.put(&[0x80 | count])?;
        }
        self.put(&[tag])
    }

    fn primitive(&mut self, tag: u8, content: &[u8]) -> Result<(), Error> {
        let end = self.mark();
        self.put(content)?;
        self.wrap(tag, end)
    }

    /// A number that is not negative, big-endian, in the fewest bytes.
    fn integer(&mut self, be: &[u8]) -> Result<(), Error> {
        let end = self.mark();
        let digits = trimmed(be);
        match digits.first() {
            None => self.put(&[0])?,
            Some(top) => {
                self.put(digits)?;
                // a set top bit would read as a negative number
                if top & 0x80 != 0 {
                    self.put(&[0])?;
                }
            }
        }
        self.wrap(INTEGER, end)
    }

    /// Moves what was written to the buffer's front and zeroes the rest:
    /// how long it is.
    fn finish(self) -> usize {
        let len = self.buf.len().saturating_sub(self.at);
        self.buf.copy_within(self.at.., 0);
        if let Some(rest) = self.buf.get_mut(len..) {
            rest.zeroize();
        }
        len
    }
}

/// `be` without the zero bytes at its front.
const fn trimmed(mut be: &[u8]) -> &[u8] {
    while let [0, rest @ ..] = be {
        be = rest;
    }
    be
}

/// Runs `write` on a writer over `out`; if it fails, nothing of what it
/// wrote is left.
fn render(
    out: &mut [u8],
    write: impl FnOnce(&mut Writer<'_>) -> Result<(), Error>,
) -> Result<usize, Error> {
    let mut w = Writer::new(out);
    match write(&mut w) {
        Ok(()) => Ok(w.finish()),
        Err(e) => {
            w.buf.zeroize();
            Err(e)
        }
    }
}

/// Reads DER from the front of what is left.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// The content of the next thing, which must have `tag`.
    fn tlv(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (&t, rest) = self.0.split_first()?;
        if t != tag {
            return None;
        }
        let (&first, rest) = rest.split_first()?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            let (digits, rest) = rest.split_at_checked(count)?;
            // one to four bytes of length, with no zero at their front,
            // and none where the short form would have done
            if !(1..=4).contains(&count) || digits.first() == Some(&0) {
                return None;
            }
            let len = digits.iter().try_fold(0usize, |n, d| {
                n.checked_mul(256)?.checked_add(usize::from(*d))
            })?;
            if len < 0x80 {
                return None;
            }
            (len, rest)
        };
        let (content, rest) = rest.split_at_checked(len)?;
        self.0 = rest;
        Some(content)
    }

    /// Whether the next thing has `tag`.
    fn next_is(&self, tag: u8) -> bool {
        self.0.first() == Some(&tag)
    }

    /// The next thing, an integer that is not negative, as its
    /// big-endian bytes with no zero at their front (zero itself is one
    /// zero byte).
    fn integer(&mut self) -> Option<&'a [u8]> {
        match self.tlv(INTEGER)? {
            // no bytes at all is not a number; a set top bit is a
            // negative one
            // a zero before a clear top bit was not needed
            [] | [0x80..=0xff, ..] | [0, 0..=0x7f, ..] => None,
            [0, rest @ ..] if !rest.is_empty() => Some(rest),
            digits => Some(digits),
        }
    }

    /// A reader of the inside of the next thing, which must have `tag`.
    fn inside(&mut self, tag: u8) -> Option<Self> {
        self.tlv(tag).map(Self)
    }

    /// Nothing is left.
    const fn done(&self) -> Option<()> {
        if self.0.is_empty() { Some(()) } else { None }
    }
}

/// An ECDSA signature given as R then S, each the same length (JWS's
/// form, RFC 7518 3.4), as the DER `SEQUENCE` of two `INTEGER`s most
/// libraries and X.509 use: how many bytes were written to the front of
/// `out`.
///
/// ```
/// use npro_gencrypto::der;
///
/// let mut out = [0u8; 16];
/// let n = der::ecdsa_to_der(&[0x00, 0x01, 0x80, 0x02], &mut out)?;
/// // R is 1; S is 0x8002, which needs a zero before it to stay positive
/// assert_eq!(out[..n], [0x30, 8, 0x02, 1, 0x01, 0x02, 3, 0x00, 0x80, 0x02]);
/// # Ok::<(), npro_gencrypto::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Length`] if `rs` is empty or of odd length;
/// [`Error::BufferTooSmall`], for which [`ecdsa_der_max`] is enough.
pub fn ecdsa_to_der(rs: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if rs.is_empty() || rs.len() % 2 != 0 {
        return Err(Error::Length);
    }
    let (r, s) = rs.split_at_checked(rs.len() / 2).ok_or(Error::Length)?;
    render(out, |w| {
        let end = w.mark();
        w.integer(s)?;
        w.integer(r)?;
        w.wrap(SEQUENCE, end)
    })
}

/// The most bytes [`ecdsa_to_der`] writes for a signature on `curve`.
#[must_use]
pub const fn ecdsa_der_max(curve: Curve) -> usize {
    // two integers, each a coordinate with a zero before it, a tag and
    // a length; and the sequence's tag and its length, which is two
    // bytes once what it holds is 128 or more
    let content = curve.size().saturating_add(3).saturating_mul(2);
    content.saturating_add(if content < 0x80 { 2 } else { 3 })
}

/// An ECDSA signature given as DER, as R then S each of `curve`'s
/// length, into the front of `out`: how many bytes that was.
///
/// ```
/// use npro_gencrypto::{Curve, der};
///
/// let mut rs = [0xffu8; 64];
/// let n = der::ecdsa_from_der(
///     &[0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07],
///     Curve::P256,
///     &mut rs,
/// )?;
/// assert_eq!((n, rs[31], rs[63]), (64, 5, 7));
/// assert!(rs[..31].iter().all(|b| *b == 0));
/// # Ok::<(), npro_gencrypto::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Failed`] if `der` is not such a signature in DER, or a
/// number in it is too long for the curve: it is a signature that does
/// not verify.  [`Error::BufferTooSmall`].
pub fn ecdsa_from_der(der: &[u8], curve: Curve, out: &mut [u8]) -> Result<usize, Error> {
    let n = curve.size();
    let total = n.checked_mul(2).ok_or(Error::Length)?;
    let out = out.get_mut(..total).ok_or(Error::BufferTooSmall)?;
    let (r, s) = (|| {
        let mut outer = Reader(der);
        let mut seq = outer.inside(SEQUENCE)?;
        outer.done()?;
        let pair = (seq.integer()?, seq.integer()?);
        seq.done()?;
        Some(pair)
    })()
    .ok_or(Error::Failed)?;
    out.fill(0);
    let (r_out, s_out) = out.split_at_mut_checked(n).ok_or(Error::Failed)?;
    for (number, to) in [(r, r_out), (s, s_out)] {
        let pad = n.checked_sub(number.len()).ok_or(Error::Failed)?;
        to.get_mut(pad..)
            .ok_or(Error::Failed)?
            .copy_from_slice(number);
    }
    Ok(total)
}

/// `RSAPublicKey` (RFC 8017 A.1.1): the modulus and the exponent.
fn write_rsa_public(w: &mut Writer<'_>, key: &RsaPublic<'_>) -> Result<(), Error> {
    let end = w.mark();
    w.integer(key.e())?;
    w.integer(key.n())?;
    w.wrap(SEQUENCE, end)
}

/// `RSAPrivateKey` (RFC 8017 A.1.2), two primes.
fn write_rsa_private(w: &mut Writer<'_>, key: &RsaPrivate<'_>) -> Result<(), Error> {
    let crt = key.crt().ok_or(Error::Unsupported(Op::RsaNoCrt))?;
    let end = w.mark();
    w.integer(crt.qi())?;
    w.integer(crt.dq())?;
    w.integer(crt.dp())?;
    w.integer(crt.q())?;
    w.integer(crt.p())?;
    w.integer(key.d())?;
    w.integer(key.public().e())?;
    w.integer(key.public().n())?;
    w.integer(&[0])?;
    w.wrap(SEQUENCE, end)
}

/// An `AlgorithmIdentifier`: `algorithm`, and its parameters, an object
/// identifier if given and `NULL` if not.
fn write_algorithm(
    w: &mut Writer<'_>,
    algorithm: &[u8],
    parameters: Option<&[u8]>,
) -> Result<(), Error> {
    let end = w.mark();
    match parameters {
        Some(oid) => w.primitive(OID, oid)?,
        None => w.primitive(NULL, &[])?,
    }
    w.primitive(OID, algorithm)?;
    w.wrap(SEQUENCE, end)
}

/// An RSA public key as `RSAPublicKey` (RFC 8017 A.1.1), PEM's
/// `RSA PUBLIC KEY`.
///
/// # Errors
///
/// [`Error::BufferTooSmall`].
pub fn rsa_public_key(key: &RsaPublic<'_>, out: &mut [u8]) -> Result<usize, Error> {
    render(out, |w| write_rsa_public(w, key))
}

/// An RSA public key as a `SubjectPublicKeyInfo` (RFC 5280 4.1.2.7),
/// PEM's `PUBLIC KEY`.
///
/// # Errors
///
/// [`Error::BufferTooSmall`].
pub fn rsa_spki(key: &RsaPublic<'_>, out: &mut [u8]) -> Result<usize, Error> {
    render(out, |w| {
        let end = w.mark();
        write_rsa_public(w, key)?;
        // a bit string says first how many bits of its last byte are
        // unused
        w.put(&[0])?;
        w.wrap(BIT_STRING, end)?;
        write_algorithm(w, OID_RSA, None)?;
        w.wrap(SEQUENCE, end)
    })
}

/// An RSA private key as `RSAPrivateKey` (RFC 8017 A.1.2), PEM's
/// `RSA PRIVATE KEY`: C's `lws_genrsa_render_pkey_asn1()`.
///
/// # Errors
///
/// [`Error::Unsupported`] with [`Op::RsaNoCrt`] for a key without its CRT
/// terms, which the form has no way to leave out;
/// [`Error::BufferTooSmall`], for which [`rsa_pkcs8_max`] is enough.
pub fn rsa_private_key(key: &RsaPrivate<'_>, out: &mut [u8]) -> Result<usize, Error> {
    render(out, |w| write_rsa_private(w, key))
}

/// An RSA private key as PKCS#8 (RFC 5208 5), PEM's `PRIVATE KEY`.
///
/// # Errors
///
/// As [`rsa_private_key`].
pub fn rsa_pkcs8(key: &RsaPrivate<'_>, out: &mut [u8]) -> Result<usize, Error> {
    render(out, |w| {
        let end = w.mark();
        write_rsa_private(w, key)?;
        w.wrap(OCTET_STRING, end)?;
        write_algorithm(w, OID_RSA, None)?;
        w.integer(&[0])?;
        w.wrap(SEQUENCE, end)
    })
}

/// Room enough for any private or public encoding here of an RSA key
/// whose modulus is `modulus_len` bytes.
///
/// ```
/// use npro_gencrypto::der;
///
/// // a 2048 bit key
/// assert_eq!(der::rsa_pkcs8_max(256), 1632);
/// ```
#[must_use]
pub const fn rsa_pkcs8_max(modulus_len: usize) -> usize {
    // n, e and d at most the modulus's length, the five CRT terms about
    // half of it, each with a tag, a length and perhaps a zero; and the
    // headers around them
    modulus_len.saturating_mul(6).saturating_add(96)
}

fn read_rsa_private(der: &[u8]) -> Option<(RsaParts<'_>, CrtParts<'_>)> {
    let mut outer = Reader(der);
    let mut seq = outer.inside(SEQUENCE)?;
    outer.done()?;
    // version 0: two primes, and no more
    if seq.integer()? != [0] {
        return None;
    }
    let parts = (seq.integer()?, seq.integer()?, seq.integer()?);
    let crt = (
        seq.integer()?,
        seq.integer()?,
        seq.integer()?,
        seq.integer()?,
        seq.integer()?,
    );
    seq.done()?;
    Some((parts, crt))
}

/// A modulus, a public exponent and a private one.
type RsaParts<'a> = (&'a [u8], &'a [u8], &'a [u8]);
/// The five CRT terms.
type CrtParts<'a> = (&'a [u8], &'a [u8], &'a [u8], &'a [u8], &'a [u8]);

fn rsa_from_parts<'a>(
    (modulus, public, private): RsaParts<'a>,
    (p, q, dp, dq, qi): CrtParts<'a>,
) -> Result<RsaPrivate<'a>, Error> {
    let crt = RsaCrt::new(p, q, dp, dq, qi)?;
    Ok(RsaPrivate::new(
        RsaPublic::new(modulus, public)?,
        private,
        Some(crt),
    )?)
}

/// The RSA private key that an `RSAPrivateKey` (RFC 8017 A.1.2) holds,
/// its numbers borrowed from `der`.
///
/// # Errors
///
/// [`Error::Key`] with [`KeyError::Encoding`] if it is not one in DER,
/// or has more than two primes; with what [`RsaPrivate::new`] refuses
/// otherwise.
pub fn rsa_from_private_key(der: &[u8]) -> Result<RsaPrivate<'_>, Error> {
    let (parts, crt) = read_rsa_private(der).ok_or(KeyError::Encoding)?;
    rsa_from_parts(parts, crt)
}

/// The RSA private key that a PKCS#8 `PrivateKeyInfo` (RFC 5208 5)
/// holds, its numbers borrowed from `der`: how a key a backend
/// generated ([`crate::Rsa::rsa_generate`]) is read.
///
/// # Errors
///
/// [`Error::Key`] with [`KeyError::Encoding`] if it is not one in DER,
/// or holds a key that is not RSA's; else as [`rsa_from_private_key`].
pub fn rsa_from_pkcs8(der: &[u8]) -> Result<RsaPrivate<'_>, Error> {
    let inner = (|| {
        let mut outer = Reader(der);
        let mut seq = outer.inside(SEQUENCE)?;
        outer.done()?;
        if seq.integer()? != [0] {
            return None;
        }
        let mut algorithm = seq.inside(SEQUENCE)?;
        if algorithm.tlv(OID)? != OID_RSA {
            return None;
        }
        // its parameters are NULL, which some leave out
        if algorithm.next_is(NULL) && !algorithm.tlv(NULL)?.is_empty() {
            return None;
        }
        algorithm.done()?;
        // attributes may follow the key, and are not looked at
        seq.tlv(OCTET_STRING)
    })()
    .ok_or(KeyError::Encoding)?;
    rsa_from_private_key(inner)
}

/// The point, uncompressed, in a bit string.
fn write_ec_point(w: &mut Writer<'_>, key: &EcPublic<'_>) -> Result<(), Error> {
    let end = w.mark();
    w.put(key.y())?;
    w.put(key.x())?;
    w.put(&[0, 4])?;
    w.wrap(BIT_STRING, end)
}

/// `ECPrivateKey` (RFC 5915 3), with its public key, and its curve if
/// `named`: inside PKCS#8 the curve is said beside it, and is left out
/// here, as OpenSSL writes it.
fn write_ec_private(w: &mut Writer<'_>, key: &EcPrivate<'_>, named: bool) -> Result<(), Error> {
    let end = w.mark();
    write_ec_point(w, &key.public())?;
    w.wrap(CONTEXT_1, end)?;
    if named {
        let before_curve = w.mark();
        w.primitive(OID, key.public().curve().oid())?;
        w.wrap(CONTEXT_0, before_curve)?;
    }
    w.primitive(OCTET_STRING, key.d())?;
    w.integer(&[1])?;
    w.wrap(SEQUENCE, end)
}

/// An EC public key as a `SubjectPublicKeyInfo` (RFC 5480 2), PEM's
/// `PUBLIC KEY`.
///
/// # Errors
///
/// [`Error::BufferTooSmall`], for which [`EC_DER_MAX`] is enough.
pub fn ec_spki(key: &EcPublic<'_>, out: &mut [u8]) -> Result<usize, Error> {
    render(out, |w| {
        let end = w.mark();
        write_ec_point(w, key)?;
        write_algorithm(w, OID_EC, Some(key.curve().oid()))?;
        w.wrap(SEQUENCE, end)
    })
}

/// An EC private key as `ECPrivateKey` (RFC 5915 3), PEM's
/// `EC PRIVATE KEY`, naming its curve and carrying its public key.
///
/// # Errors
///
/// [`Error::BufferTooSmall`], for which [`EC_DER_MAX`] is enough.
pub fn ec_private_key(key: &EcPrivate<'_>, out: &mut [u8]) -> Result<usize, Error> {
    render(out, |w| write_ec_private(w, key, true))
}

/// An EC private key as PKCS#8 (RFC 5958 2, RFC 5915), PEM's
/// `PRIVATE KEY`.
///
/// # Errors
///
/// [`Error::BufferTooSmall`], for which [`EC_DER_MAX`] is enough.
pub fn ec_pkcs8(key: &EcPrivate<'_>, out: &mut [u8]) -> Result<usize, Error> {
    render(out, |w| {
        let end = w.mark();
        write_ec_private(w, key, false)?;
        w.wrap(OCTET_STRING, end)?;
        write_algorithm(w, OID_EC, Some(key.public().curve().oid()))?;
        w.integer(&[0])?;
        w.wrap(SEQUENCE, end)
    })
}

/// Room enough for any encoding here of an EC key on any of the curves.
pub const EC_DER_MAX: usize = 288;
