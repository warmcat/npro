//! The NIST curves: keys in, ECDSA, ECDH, and keys made.

use npro_gencrypto::{Crypto, Curve, EcPrivate, EcPublic, Error, HashAlg, Op};

use super::{Checked, Why, changed, front, hex, is, same, vectors, wrong};

/// A vector's key, as bytes.
struct Key {
    curve: Curve,
    d: Vec<u8>,
    x: Vec<u8>,
    y: Vec<u8>,
}

impl Key {
    fn of(curve: Curve, v: &vectors::EcKey) -> Self {
        Self {
            curve,
            d: hex(v.d),
            x: hex(v.x),
            y: hex(v.y),
        }
    }

    fn public(&self) -> Result<EcPublic<'_>, Why> {
        Ok(EcPublic::new(self.curve, &self.x, &self.y)?)
    }

    fn private(&self) -> Result<EcPrivate<'_>, Why> {
        Ok(EcPrivate::new(self.public()?, &self.d)?)
    }
}

/// The vectors' pair of keys on `curve`.
fn pair(curve: Curve) -> Result<(&'static vectors::EcPair, Key, Key), Why> {
    let v = vectors::EC
        .iter()
        .find(|v| v.curve == curve)
        .ok_or_else(|| wrong("EC: the suite has no keys on this curve"))?;
    Ok((v, Key::of(curve, &v.a), Key::of(curve, &v.b)))
}

/// [`vectors::MESSAGE`]'s hash.
fn digest(alg: HashAlg) -> Result<Vec<u8>, Why> {
    vectors::DIGESTS
        .iter()
        .find(|v| v.alg == alg)
        .map(|v| hex(v.digest))
        .ok_or_else(|| wrong("the suite has no digest by this hash"))
}

/// That `result` is a key refused.
fn refused<T>(result: &Result<T, Error>, what: &str) -> Checked {
    match result {
        Err(Error::Key(_)) => Ok(()),
        Ok(_) | Err(_) => Err(Why::Wrong(format!("{what}: not refused as a key"))),
    }
}

/// Keys on a curve taken in, and what is not a key on it refused.
pub(super) fn key<C: Crypto>(c: &C, curve: Curve) -> Checked {
    let (v, a, b) = pair(curve)?;
    c.ec_public(&a.public()?)?;
    c.ec_private(&a.private()?)?;
    c.ec_private(&b.private()?)?;

    let off = hex(v.off_curve_y);
    let not_on_it = EcPublic::new(curve, &a.x, &off)?;
    refused(&c.ec_public(&not_on_it), "a point not on its curve")?;
    refused(
        &c.ec_private(&EcPrivate::new(not_on_it, &a.d)?),
        "a private key whose point is not on its curve",
    )?;
    refused(
        &c.ec_private(&EcPrivate::new(a.public()?, &b.d)?),
        "a secret that is not its point's",
    )?;
    let zeros = vec![0u8; curve.size()];
    refused(
        &c.ec_private(&EcPrivate::new(a.public()?, &zeros)?),
        "a secret of zero",
    )
}

/// ECDSA with a hash: a signature verified, what must not verify, and
/// one made.
pub(super) fn ecdsa<C: Crypto>(c: &C, curve: Curve, alg: HashAlg) -> Checked {
    let (_, ours, theirs) = pair(curve)?;
    let public = c.ec_public(&ours.public()?)?;
    let digest = digest(alg)?;
    let signature = vectors::EC_SIGNED
        .iter()
        .find(|v| v.curve == curve && v.alg == alg)
        .map(|v| hex(v.signature))
        .ok_or_else(|| wrong("EC: the suite has no such signature"))?;
    c.ecdsa_verify(&public, alg, &digest, &signature)?;

    let failed = Err(Error::Failed);
    for at in [0, curve.size(), signature.len().saturating_sub(1)] {
        is(
            &c.ecdsa_verify(&public, alg, &digest, &changed(&signature, at)),
            &failed,
            "a signature that was changed, verifying",
        )?;
    }
    is(
        &c.ecdsa_verify(&public, alg, &changed(&digest, 0), &signature),
        &failed,
        "a signature verifying over another message",
    )?;
    is(
        &c.ecdsa_verify(&public, alg, &digest, signature.get(1..).unwrap_or(&[])),
        &failed,
        "a signature cut short, verifying",
    )?;
    is(
        &c.ecdsa_verify(&public, alg, &digest, &vec![0u8; signature.len()]),
        &failed,
        "a signature of zeros, verifying",
    )?;
    let other = c.ec_public(&theirs.public()?)?;
    is(
        &c.ecdsa_verify(&other, alg, &digest, &signature),
        &failed,
        "a signature verifying with another key",
    )?;
    is(
        &c.ecdsa_verify(&public, alg, digest.get(1..).unwrap_or(&[]), &signature),
        &Err(Error::Length),
        "verifying over a digest not of the hash's length",
    )?;

    let private = c.ec_private(&ours.private()?)?;
    let mut out = vec![0xffu8; signature.len().saturating_add(4)];
    let len = c.ecdsa_sign(&private, alg, &digest, &mut out)?;
    is(&len, &signature.len(), "a signature's length")?;
    if out.get(len..) != Some(&[0xff; 4]) {
        return Err(wrong("signing wrote past what it said it wrote"));
    }
    c.ecdsa_verify(&public, alg, &digest, front(&out, len, "signing")?)?;
    let mut small = vec![0u8; signature.len().saturating_sub(1)];
    is(
        &c.ecdsa_sign(&private, alg, &digest, &mut small),
        &Err(Error::BufferTooSmall),
        "signing into too little room",
    )
}

/// ECDH: the secret each of a pair makes with the other's public key.
pub(super) fn ecdh<C: Crypto>(c: &C, curve: Curve) -> Checked {
    let (v, a, b) = pair(curve)?;
    let shared = hex(v.shared);
    let (ours, theirs) = (c.ec_private(&a.private()?)?, c.ec_private(&b.private()?)?);
    let mut out = vec![0xffu8; curve.size().saturating_add(4)];
    let len = c.ecdh(&ours, &b.public()?, &mut out)?;
    same(front(&out, len, "agreeing")?, &shared, "a shared secret")?;
    if out.get(len..) != Some(&[0xff; 4]) {
        return Err(wrong("agreeing wrote past what it said it wrote"));
    }
    let back = c.ecdh(&theirs, &a.public()?, &mut out)?;
    same(
        front(&out, back, "agreeing")?,
        &shared,
        "the other's secret",
    )?;

    let mut small = vec![0u8; curve.size().saturating_sub(1)];
    is(
        &c.ecdh(&ours, &b.public()?, &mut small),
        &Err(Error::BufferTooSmall),
        "agreeing into too little room",
    )?;
    let off = hex(v.off_curve_y);
    refused(
        &c.ecdh(&ours, &EcPublic::new(curve, &a.x, &off)?, &mut out),
        "agreeing with a point not on the curve",
    )?;
    let elsewhere = match curve {
        Curve::P256 => Curve::P384,
        Curve::P384 | Curve::P521 => Curve::P256,
    };
    let (_, other, _) = pair(elsewhere)?;
    refused(
        &c.ecdh(&ours, &other.public()?, &mut out),
        "agreeing with a key on another curve",
    )
}

/// A key made on `curve`, as bytes.
fn made<C: Crypto>(c: &C, curve: Curve) -> Result<Key, Why> {
    let size = curve.size();
    let mut key = Key {
        curve,
        d: vec![0; size],
        x: vec![0; size],
        y: vec![0; size],
    };
    c.ec_generate(curve, &mut key.d, &mut key.x, &mut key.y)?;
    Ok(key)
}

/// Keys made, which must be keys, each its own.
pub(super) fn generate<C: Crypto>(c: &C, curve: Curve) -> Checked {
    let (a, b) = (made(c, curve)?, made(c, curve)?);
    if a.d == b.d || a.x == b.x {
        return Err(wrong("two keys made are the same key"));
    }
    let (ours, theirs) = (c.ec_private(&a.private()?)?, c.ec_private(&b.private()?)?);
    if c.supports(Op::Ecdh(curve)) {
        let (mut one, mut other) = (vec![0u8; curve.size()], vec![0u8; curve.size()]);
        c.ecdh(&ours, &b.public()?, &mut one)?;
        c.ecdh(&theirs, &a.public()?, &mut other)?;
        same(&one, &other, "what two made keys share")?;
    }
    let size = curve.size();
    let (mut secret, mut px, mut py) = (vec![0u8; size], vec![0u8; size], vec![0u8; size]);
    let short = size.saturating_sub(1);
    is(
        &c.ec_generate(
            curve,
            secret.get_mut(..short).unwrap_or(&mut []),
            &mut px,
            &mut py,
        ),
        &Err(Error::BufferTooSmall),
        "making a key with too little room for its secret",
    )?;
    is(
        &c.ec_generate(
            curve,
            &mut secret,
            &mut px,
            py.get_mut(..short).unwrap_or(&mut []),
        ),
        &Err(Error::BufferTooSmall),
        "making a key with too little room for its point",
    )
}
