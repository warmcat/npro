//! Hashes, HMAC, and the key derivations that rest on each.

use core::num::NonZeroU32;

use npro_gencrypto::{Crypto, Error, HashAlg, Hasher, Hmac};

use super::{Checked, changed, hex, is, same, some, vectors, wrong};

/// A hash, whole and in pieces, and the concatenation KDF over it.
pub(super) fn hash<C: Crypto>(c: &C, alg: HashAlg) -> Checked {
    let mine = || vectors::HASH.iter().filter(|v| v.alg == alg);
    some(mine().count(), "hash")?;
    for v in mine() {
        let (message, digest) = (hex(v.message), hex(v.digest));
        same(c.hash(alg, &[&message])?.as_ref(), &digest, "a hash")?;
        is(&digest.len(), &alg.size(), "a hash's length")?;

        let mut h = c.hasher(alg)?;
        for piece in message.chunks(7) {
            h.update(piece);
        }
        same(h.finish().as_ref(), &digest, "a hash, 7 bytes at a time")?;

        let (a, b) = message.split_at(message.len() / 2);
        same(
            c.hash(alg, &[a, &[], b])?.as_ref(),
            &digest,
            "a hash in parts",
        )?;
    }

    // the message the signatures' tests are over, whose digests they
    // take as given
    for v in vectors::DIGESTS.iter().filter(|v| v.alg == alg) {
        same(
            c.hash(alg, &[&hex(vectors::MESSAGE)])?.as_ref(),
            &hex(v.digest),
            "the signed message's hash",
        )?;
    }

    let derived = || vectors::CONCAT.iter().filter(|v| v.alg == alg);
    some(derived().count(), "concat KDF")?;
    for v in derived() {
        let (z, info, want) = (hex(v.z), hex(v.other_info), hex(v.out));
        let mut out = vec![0u8; want.len()];
        let (a, b) = info.split_at(info.len() / 2);
        c.concat_kdf(alg, &z, &[a, b], &mut out)?;
        same(&out, &want, "the concatenation KDF")?;
    }
    Ok(())
}

/// An HMAC in progress over `message`.
fn begun<C: Crypto>(c: &C, alg: HashAlg, key: &[u8], message: &[u8]) -> Result<C::Hmac, Error> {
    let mut h = c.hmac(alg, key)?;
    for piece in message.chunks(5) {
        h.update(piece);
    }
    Ok(h)
}

/// An HMAC, and HKDF, its tls 1.3 label and PBKDF2 over it.
pub(super) fn hmac<C: Crypto>(c: &C, alg: HashAlg) -> Checked {
    let mine = || vectors::HMAC.iter().filter(|v| v.alg == alg);
    some(mine().count(), "HMAC")?;
    for v in mine() {
        let (key, message, tag) = (hex(v.key), hex(v.message), hex(v.tag));
        same(c.mac(alg, &key, &[&message])?.as_ref(), &tag, "an HMAC")?;
        same(
            begun(c, alg, &key, &message)?.finish().as_ref(),
            &tag,
            "an HMAC, 5 bytes at a time",
        )?;
        is(
            &begun(c, alg, &key, &message)?.verify(&tag),
            &Ok(()),
            "an HMAC verifying its tag",
        )?;
        is(
            &begun(c, alg, &key, &message)?.verify(&changed(&tag, 3)),
            &Err(Error::Failed),
            "an HMAC verifying a tag that is not its",
        )?;
        // or a forger would need only the first byte right
        let short = tag.get(..tag.len().saturating_sub(1)).unwrap_or(&[]);
        is(
            &begun(c, alg, &key, &message)?.verify(short),
            &Err(Error::Failed),
            "an HMAC verifying its tag cut short",
        )?;
        is(
            &begun(c, alg, &key, &message)?.verify(&[]),
            &Err(Error::Failed),
            "an HMAC verifying no tag at all",
        )?;
    }

    for v in vectors::HKDF.iter().filter(|v| v.alg == alg) {
        let (ikm, salt, info) = (hex(v.ikm), hex(v.salt), hex(v.info));
        let prk = c.hkdf_extract(alg, &salt, &ikm)?;
        same(prk.as_ref(), &hex(v.prk), "HKDF's extract")?;
        let want = hex(v.okm);
        let mut okm = vec![0u8; want.len()];
        let (a, b) = info.split_at(info.len() / 2);
        c.hkdf_expand(alg, prk.as_ref(), &[a, b], &mut okm)?;
        same(&okm, &want, "HKDF's expand")?;
    }
    let most = alg.size().saturating_mul(255);
    let mut out = vec![0u8; most.saturating_add(1)];
    is(
        &c.hkdf_expand(alg, &[1; 16], &[], &mut out),
        &Err(Error::Length),
        "HKDF asked for more than 255 hashes",
    )?;
    is(
        &c.hkdf_expand(alg, &[1; 16], &[], out.get_mut(..most).unwrap_or(&mut [])),
        &Ok(()),
        "HKDF asked for 255 hashes",
    )?;

    for v in vectors::TLS13_LABEL.iter().filter(|v| v.alg == alg) {
        let want = hex(v.out);
        let mut got = vec![0u8; want.len()];
        c.hkdf_expand_label(alg, &hex(v.secret), &hex(v.name), &hex(v.context), &mut got)?;
        same(&got, &want, "tls 1.3's label")?;
    }

    for v in vectors::PBKDF2.iter().filter(|v| v.alg == alg) {
        let want = hex(v.out);
        let mut got = vec![0u8; want.len()];
        let iterations = NonZeroU32::new(v.iterations).ok_or_else(|| wrong("no iterations"))?;
        c.pbkdf2(alg, &hex(v.password), &hex(v.salt), iterations, &mut got)?;
        same(&got, &want, "PBKDF2")?;
    }
    Ok(())
}
