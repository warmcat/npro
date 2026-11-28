//! RSA: keys in, signatures, encryption, and keys made.

use npro_gencrypto::{
    Crypto, Error, HashAlg, Op, RsaCrt, RsaEnc, RsaPrivate, RsaPublic, RsaSig, der,
};

use super::{Checked, Why, changed, front, hex, is, same, vectors, wrong};

/// The size every signature and encryption vector's key is.
const BITS: u32 = 2048;

/// A vector's key, as bytes.
struct Key {
    n: Vec<u8>,
    e: Vec<u8>,
    d: Vec<u8>,
    p: Vec<u8>,
    q: Vec<u8>,
    dp: Vec<u8>,
    dq: Vec<u8>,
    qi: Vec<u8>,
}

impl Key {
    /// The vectors' key of `bits`.
    fn of(bits: u32) -> Result<Self, Why> {
        let v = vectors::RSA
            .iter()
            .find(|v| v.bits == bits)
            .ok_or_else(|| wrong("RSA: the suite has no key of this size"))?;
        Ok(Self {
            n: hex(v.n),
            e: hex(v.e),
            d: hex(v.d),
            p: hex(v.p),
            q: hex(v.q),
            dp: hex(v.dp),
            dq: hex(v.dq),
            qi: hex(v.qi),
        })
    }

    fn public(&self) -> Result<RsaPublic<'_>, Why> {
        Ok(RsaPublic::new(&self.n, &self.e)?)
    }

    fn private(&self) -> Result<RsaPrivate<'_>, Why> {
        let crt = RsaCrt::new(&self.p, &self.q, &self.dp, &self.dq, &self.qi)?;
        Ok(RsaPrivate::new(self.public()?, &self.d, Some(crt))?)
    }

    fn size(&self) -> usize {
        self.n.len()
    }
}

/// [`vectors::MESSAGE`]'s hash.
fn digest(alg: HashAlg) -> Result<Vec<u8>, Why> {
    vectors::DIGESTS
        .iter()
        .find(|v| v.alg == alg)
        .map(|v| hex(v.digest))
        .ok_or_else(|| wrong("the suite has no digest by this hash"))
}

/// The vectors' signature by the key of `bits`.
fn signed(bits: u32, padding: RsaSig, alg: HashAlg) -> Result<Vec<u8>, Why> {
    vectors::RSA_SIGNED
        .iter()
        .find(|v| v.bits == bits && v.padding == padding && v.alg == alg)
        .map(|v| hex(v.signature))
        .ok_or_else(|| wrong("RSA: the suite has no such signature"))
}

/// A key of a size, taken in both halves, and used if it can be.
pub(super) fn bits<C: Crypto>(c: &C, bits: u32) -> Checked {
    let key = Key::of(bits)?;
    is(&key.public()?.bits(), &bits, "an RSA key's size")?;
    let public = c.rsa_public(&key.public()?)?;
    c.rsa_private(&key.private()?)?;
    if c.supports(Op::RsaVerify(RsaSig::Pkcs1, HashAlg::Sha256)) {
        c.rsa_verify(
            &public,
            RsaSig::Pkcs1,
            HashAlg::Sha256,
            &digest(HashAlg::Sha256)?,
            &signed(bits, RsaSig::Pkcs1, HashAlg::Sha256)?,
        )?;
    }
    Ok(())
}

/// A private key that is `d` alone.
pub(super) fn no_crt<C: Crypto>(c: &C) -> Checked {
    let key = Key::of(BITS)?;
    let private = c.rsa_private(&RsaPrivate::new(key.public()?, &key.d, None)?)?;
    if c.supports(Op::RsaSign(RsaSig::Pkcs1, HashAlg::Sha256)) {
        let mut out = vec![0u8; key.size()];
        let n = c.rsa_sign(
            &private,
            RsaSig::Pkcs1,
            HashAlg::Sha256,
            &digest(HashAlg::Sha256)?,
            &mut out,
        )?;
        same(
            front(&out, n, "signing")?,
            &signed(BITS, RsaSig::Pkcs1, HashAlg::Sha256)?,
            "a signature by a key without its CRT terms",
        )?;
    }
    Ok(())
}

/// A signature verified, and what must not verify.
pub(super) fn verify<C: Crypto>(c: &C, padding: RsaSig, alg: HashAlg) -> Checked {
    let key = Key::of(BITS)?;
    let public = c.rsa_public(&key.public()?)?;
    let (digest, signature) = (digest(alg)?, signed(BITS, padding, alg)?);
    c.rsa_verify(&public, padding, alg, &digest, &signature)?;

    let failed = Err(Error::Failed);
    for at in [0, signature.len() / 2, signature.len().saturating_sub(1)] {
        is(
            &c.rsa_verify(&public, padding, alg, &digest, &changed(&signature, at)),
            &failed,
            "a signature that was changed, verifying",
        )?;
    }
    is(
        &c.rsa_verify(&public, padding, alg, &changed(&digest, 0), &signature),
        &failed,
        "a signature verifying over another message",
    )?;
    let short = signature.get(1..).unwrap_or(&[]);
    is(
        &c.rsa_verify(&public, padding, alg, &digest, short),
        &failed,
        "a signature cut short, verifying",
    )?;
    is(
        &c.rsa_verify(&public, padding, alg, &digest, &[]),
        &failed,
        "no signature at all, verifying",
    )?;
    is(
        &c.rsa_verify(
            &public,
            padding,
            alg,
            digest.get(1..).unwrap_or(&[]),
            &signature,
        ),
        &Err(Error::Length),
        "verifying over a digest not of the hash's length",
    )?;
    // the other padding's signature is not this one's
    let other = match padding {
        RsaSig::Pkcs1 => RsaSig::Pss,
        RsaSig::Pss => RsaSig::Pkcs1,
    };
    is(
        &c.rsa_verify(&public, padding, alg, &digest, &signed(BITS, other, alg)?),
        &failed,
        "a signature with the other padding, verifying",
    )
}

/// A signature made.
pub(super) fn sign<C: Crypto>(c: &C, padding: RsaSig, alg: HashAlg) -> Checked {
    let key = Key::of(BITS)?;
    let private = c.rsa_private(&key.private()?)?;
    let digest = digest(alg)?;
    let mut out = vec![0xffu8; key.size().saturating_add(4)];
    let n = c.rsa_sign(&private, padding, alg, &digest, &mut out)?;
    is(&n, &key.size(), "a signature's length")?;
    if out.get(n..) != Some(&[0xff; 4]) {
        return Err(wrong("signing wrote past what it said it wrote"));
    }
    let signature = front(&out, n, "signing")?;
    match padding {
        RsaSig::Pkcs1 => same(signature, &signed(BITS, padding, alg)?, "a signature")?,
        // salted: no two are the same, so it is verified, where the
        // backend verifies
        RsaSig::Pss => {
            if signature == signed(BITS, padding, alg)? {
                return Err(wrong("a PSS signature with the salt of another"));
            }
        }
    }
    if c.supports(Op::RsaVerify(padding, alg)) {
        let public = c.rsa_public(&key.public()?)?;
        c.rsa_verify(&public, padding, alg, &digest, signature)?;
    }

    let mut small = vec![0u8; key.size().saturating_sub(1)];
    is(
        &c.rsa_sign(&private, padding, alg, &digest, &mut small),
        &Err(Error::BufferTooSmall),
        "signing into too little room",
    )?;
    is(
        &c.rsa_sign(
            &private,
            padding,
            alg,
            digest.get(1..).unwrap_or(&[]),
            &mut out,
        ),
        &Err(Error::Length),
        "signing a digest not of the hash's length",
    )
}

/// Encryption to a key, and decryption with it.
pub(super) fn crypt<C: Crypto>(c: &C, padding: RsaEnc) -> Checked {
    let key = Key::of(BITS)?;
    let v = vectors::RSA_SEALED
        .iter()
        .find(|v| v.padding == padding)
        .ok_or_else(|| wrong("RSA: the suite has nothing encrypted so"))?;
    let (plain, cipher) = (hex(v.plain), hex(v.cipher));
    let private = c.rsa_private(&key.private()?)?;
    let public = c.rsa_public(&key.public()?)?;

    // what another library encrypted, into exactly the room it needs
    let mut out = vec![0u8; plain.len()];
    let len = c.rsa_decrypt(&private, padding, &cipher, &mut out)?;
    same(front(&out, len, "decrypting")?, &plain, "an RSA plaintext")?;

    let mut room = vec![0xffu8; key.size().saturating_add(4)];
    let sealed_len = c.rsa_encrypt(&public, padding, &plain, &mut room)?;
    is(&sealed_len, &key.size(), "an RSA ciphertext's length")?;
    if room.get(sealed_len..) != Some(&[0xff; 4]) {
        return Err(wrong("encrypting wrote past what it said it wrote"));
    }
    let sealed = front(&room, sealed_len, "encrypting")?;
    if sealed == cipher {
        return Err(wrong("two RSA encryptions came out the same"));
    }
    let mut back = vec![0u8; key.size()];
    let back_len = c.rsa_decrypt(&private, padding, sealed, &mut back)?;
    same(
        front(&back, back_len, "decrypting")?,
        &plain,
        "an RSA round trip",
    )?;

    is(
        &c.rsa_decrypt(&private, padding, &cipher, &mut [0u8; 4]),
        &Err(Error::BufferTooSmall),
        "decrypting into too little room",
    )?;
    is(
        &c.rsa_encrypt(&public, padding, &plain, &mut [0u8; 16]),
        &Err(Error::BufferTooSmall),
        "encrypting into too little room",
    )?;
    is(
        &c.rsa_encrypt(&public, padding, &vec![1u8; key.size()], &mut back),
        &Err(Error::Length),
        "encrypting more than the key has room for",
    )?;
    match padding {
        RsaEnc::Oaep(_) => is(
            &c.rsa_decrypt(&private, padding, &changed(&cipher, 9), &mut back),
            &Err(Error::Failed),
            "decrypting a ciphertext that was changed",
        ),
        // PKCS#1 v1.5's padding can be right by chance, and a library
        // may answer with random bytes rather than say which it was
        RsaEnc::Pkcs1 => Ok(()),
    }
}

/// A key made, read back, and used.
pub(super) fn generate<C: Crypto>(c: &C, bits: u32) -> Checked {
    let len = usize::try_from(bits / 8).map_err(|_| wrong("a key too big to hold"))?;
    let mut pkcs8 = vec![0u8; der::rsa_pkcs8_max(len)];
    let n = c.rsa_generate(bits, &mut pkcs8)?;
    let key = der::rsa_from_pkcs8(front(&pkcs8, n, "generating")?)?;
    is(&key.public().bits(), &bits, "a made key's size")?;
    if key.crt().is_none() {
        return Err(wrong("a made key has no CRT terms"));
    }
    let private = c.rsa_private(&key)?;
    let public = c.rsa_public(&key.public())?;
    let (padding, alg) = (RsaSig::Pkcs1, HashAlg::Sha256);
    if c.supports(Op::RsaSign(padding, alg)) && c.supports(Op::RsaVerify(padding, alg)) {
        let digest = digest(alg)?;
        let mut out = vec![0u8; len];
        let signed_len = c.rsa_sign(&private, padding, alg, &digest, &mut out)?;
        c.rsa_verify(
            &public,
            padding,
            alg,
            &digest,
            front(&out, signed_len, "signing")?,
        )?;
    }
    Ok(())
}
