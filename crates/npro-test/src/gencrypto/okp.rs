//! The curves of the octet kind: `EdDSA`, and X25519's and X448's key
//! agreement.

use npro_gencrypto::{Crypto, Error, OkpCurve, OkpPrivate, OkpPublic, Op};

use super::{Checked, Why, changed, front, hex, is, same, some, vectors, wrong};

/// That `result` is a key refused.
fn refused<T>(result: &Result<T, Error>, what: &str) -> Checked {
    match result {
        Err(Error::Key(_)) => Ok(()),
        Ok(_) | Err(_) => Err(Why::Wrong(format!("{what}: not refused as a key"))),
    }
}

/// The curve of the other kind and the same strength: a key on it is
/// no key for what `curve` does.
const fn other_kind(curve: OkpCurve) -> OkpCurve {
    match curve {
        OkpCurve::Ed25519 => OkpCurve::X25519,
        OkpCurve::Ed448 => OkpCurve::X448,
        OkpCurve::X25519 => OkpCurve::Ed25519,
        OkpCurve::X448 => OkpCurve::Ed448,
    }
}

/// Whichever of the two a curve is for.
pub(super) fn okp<C: Crypto>(c: &C, curve: OkpCurve) -> Checked {
    match curve {
        OkpCurve::Ed25519 | OkpCurve::Ed448 => eddsa(c, curve),
        OkpCurve::X25519 | OkpCurve::X448 => agreement(c, curve),
    }
}

/// `EdDSA`: a key makes one signature of a message, the vector's.
fn eddsa<C: Crypto>(c: &C, curve: OkpCurve) -> Checked {
    let mine = || vectors::ED_SIGNED.iter().filter(|v| v.curve == curve);
    some(mine().count(), "EdDSA")?;
    let len = curve
        .signature_len()
        .ok_or_else(|| wrong("a signing curve with no signature length"))?;
    for v in mine() {
        let (d, x, message, signature) = (hex(v.d), hex(v.x), hex(v.message), hex(v.signature));
        is(&signature.len(), &len, "a signature's length")?;
        let public = OkpPublic::new(curve, &x)?;
        let verifying = c.ed_public(&public)?;
        c.ed_verify(&verifying, &message, &signature)?;

        let failed = Err(Error::Failed);
        for at in [0, len / 2, len.saturating_sub(1)] {
            is(
                &c.ed_verify(&verifying, &message, &changed(&signature, at)),
                &failed,
                "a signature that was changed, verifying",
            )?;
        }
        let mut other = message.clone();
        other.push(0);
        is(
            &c.ed_verify(&verifying, &other, &signature),
            &failed,
            "a signature verifying over another message",
        )?;
        is(
            &c.ed_verify(&verifying, &message, signature.get(1..).unwrap_or(&[])),
            &failed,
            "a signature cut short, verifying",
        )?;

        let signing = c.ed_private(&OkpPrivate::new(public, &d)?)?;
        let mut out = vec![0xffu8; len.saturating_add(4)];
        let n = c.ed_sign(&signing, &message, &mut out)?;
        same(front(&out, n, "signing")?, &signature, "a signature")?;
        if out.get(n..) != Some(&[0xff; 4]) {
            return Err(wrong("signing wrote past what it said it wrote"));
        }
        let mut small = vec![0u8; len.saturating_sub(1)];
        is(
            &c.ed_sign(&signing, &message, &mut small),
            &Err(Error::BufferTooSmall),
            "signing into too little room",
        )?;
        refused(
            &c.ed_private(&OkpPrivate::new(public, &changed(&d, 0))?),
            "a secret that is not its public key's",
        )?;
    }
    let agreeing = vec![9u8; other_kind(curve).size()];
    let not_for_signing = OkpPublic::new(other_kind(curve), &agreeing)?;
    refused(
        &c.ed_public(&not_for_signing),
        "a key agreement key, to verify with",
    )?;
    refused(
        &c.ed_private(&OkpPrivate::new(not_for_signing, &agreeing)?),
        "a key agreement key, to sign with",
    )
}

/// Key agreement: the secret each of a pair makes with the other's
/// public key.
fn agreement<C: Crypto>(c: &C, curve: OkpCurve) -> Checked {
    let mine = || vectors::AGREED.iter().filter(|v| v.curve == curve);
    some(mine().count(), "key agreement")?;
    for v in mine() {
        let (a_d, a_x, b_d, b_x) = (hex(v.a_d), hex(v.a_x), hex(v.b_d), hex(v.b_x));
        let shared = hex(v.shared);
        let (a, b) = (OkpPublic::new(curve, &a_x)?, OkpPublic::new(curve, &b_x)?);
        let (ours, theirs) = (OkpPrivate::new(a, &a_d)?, OkpPrivate::new(b, &b_d)?);
        let mut out = vec![0xffu8; curve.size().saturating_add(4)];
        let len = c.dh(&ours, &b, &mut out)?;
        same(front(&out, len, "agreeing")?, &shared, "a shared secret")?;
        if out.get(len..) != Some(&[0xff; 4]) {
            return Err(wrong("agreeing wrote past what it said it wrote"));
        }
        let back = c.dh(&theirs, &a, &mut out)?;
        same(
            front(&out, back, "agreeing")?,
            &shared,
            "the other's secret",
        )?;

        let mut small = vec![0u8; curve.size().saturating_sub(1)];
        is(
            &c.dh(&ours, &b, &mut small),
            &Err(Error::BufferTooSmall),
            "agreeing into too little room",
        )?;
        // the point of order one: what it shares is no secret
        let zeros = vec![0u8; curve.size()];
        refused(
            &c.dh(&ours, &OkpPublic::new(curve, &zeros)?, &mut out),
            "agreeing with a point that makes the secret zero",
        )?;
        let signing = vec![9u8; other_kind(curve).size()];
        let not_for_agreeing = OkpPublic::new(other_kind(curve), &signing)?;
        refused(
            &c.dh(&ours, &not_for_agreeing, &mut out),
            "agreeing with a signing key",
        )?;
        refused(
            &c.dh(&OkpPrivate::new(not_for_agreeing, &signing)?, &b, &mut out),
            "agreeing by a signing key",
        )?;
    }
    Ok(())
}

/// A key made on `curve`: its secret and its public key.
fn made<C: Crypto>(c: &C, curve: OkpCurve) -> Result<(Vec<u8>, Vec<u8>), Why> {
    let (mut d, mut x) = (vec![0u8; curve.size()], vec![0u8; curve.size()]);
    c.okp_generate(curve, &mut d, &mut x)?;
    Ok((d, x))
}

/// Keys made, which must be keys, each its own.
pub(super) fn generate<C: Crypto>(c: &C, curve: OkpCurve) -> Checked {
    let ((a_d, a_x), (b_d, b_x)) = (made(c, curve)?, made(c, curve)?);
    if a_d == b_d || a_x == b_x {
        return Err(wrong("two keys made are the same key"));
    }
    let (a, b) = (OkpPublic::new(curve, &a_x)?, OkpPublic::new(curve, &b_x)?);
    let (ours, theirs) = (OkpPrivate::new(a, &a_d)?, OkpPrivate::new(b, &b_d)?);
    if c.supports(Op::Okp(curve)) {
        match curve {
            OkpCurve::Ed25519 | OkpCurve::Ed448 => {
                let len = curve.signature_len().unwrap_or(0);
                let mut signature = vec![0u8; len];
                let signing = c.ed_private(&ours)?;
                c.ed_sign(&signing, b"made", &mut signature)?;
                c.ed_verify(&c.ed_public(&a)?, b"made", &signature)?;
                is(
                    &c.ed_verify(&c.ed_public(&b)?, b"made", &signature),
                    &Err(Error::Failed),
                    "a made key's signature verifying with another's",
                )?;
            }
            OkpCurve::X25519 | OkpCurve::X448 => {
                let (mut one, mut other) = (vec![0u8; curve.size()], vec![0u8; curve.size()]);
                c.dh(&ours, &b, &mut one)?;
                c.dh(&theirs, &a, &mut other)?;
                same(&one, &other, "what two made keys share")?;
            }
        }
    }
    let (mut secret, mut public) = (vec![0u8; curve.size()], vec![0u8; curve.size()]);
    let short = curve.size().saturating_sub(1);
    is(
        &c.okp_generate(
            curve,
            secret.get_mut(..short).unwrap_or(&mut []),
            &mut public,
        ),
        &Err(Error::BufferTooSmall),
        "making a key with too little room for its secret",
    )?;
    is(
        &c.okp_generate(
            curve,
            &mut secret,
            public.get_mut(..short).unwrap_or(&mut []),
        ),
        &Err(Error::BufferTooSmall),
        "making a key with too little room for its public key",
    )
}
