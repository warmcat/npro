//! AES in its modes, key wrap, CBC's padding, and the AEADs.

use npro_gencrypto::{AeadAlg, AesKey, AesMode, Crypto, Direction, Error, KeyError, pad};

use super::{Checked, changed, front, hex, is, same, some, vectors, wrong};

/// The key size a vector's key is, for its mode: XTS has two.
fn size_of(mode: AesMode, key: &[u8]) -> Option<AesKey> {
    match mode {
        AesMode::Xts => AesKey::of(key.get(..key.len() / 2)?),
        AesMode::Cbc
        | AesMode::Cfb128
        | AesMode::Cfb8
        | AesMode::Ctr
        | AesMode::Ecb
        | AesMode::Ofb => AesKey::of(key),
    }
}

/// Whether a mode takes whole blocks only.
const fn in_blocks(mode: AesMode) -> bool {
    match mode {
        AesMode::Cbc | AesMode::Ecb => true,
        AesMode::Cfb128 | AesMode::Cfb8 | AesMode::Ctr | AesMode::Ofb | AesMode::Xts => false,
    }
}

/// AES in a mode at a key size, both ways, and what it refuses.
pub(super) fn aes<C: Crypto>(c: &C, mode: AesMode, size: AesKey) -> Checked {
    let mine = || {
        vectors::AES
            .iter()
            .filter(|v| v.mode == mode && size_of(mode, &hex(v.key)) == Some(size))
    };
    some(mine().count(), "AES")?;
    for v in mine() {
        let (key, iv, plain, cipher) = (hex(v.key), hex(v.iv), hex(v.plain), hex(v.cipher));
        let mut data = plain.clone();
        c.aes(mode, Direction::Encrypt, &key, &iv, &mut data)?;
        same(&data, &cipher, "AES encrypting")?;
        c.aes(mode, Direction::Decrypt, &key, &iv, &mut data)?;
        same(&data, &plain, "AES decrypting")?;

        let mut longer = iv.clone();
        longer.push(0);
        is(
            &c.aes(mode, Direction::Encrypt, &key, &longer, &mut data),
            &Err(Error::Length),
            "AES with an iv a byte too long",
        )?;
        if in_blocks(mode) {
            is(
                &c.aes(mode, Direction::Encrypt, &key, &iv, &mut [0u8; 15]),
                &Err(Error::Length),
                "AES in blocks, given less than one",
            )?;
        }
        let mut odd = key.clone();
        odd.push(0);
        is(
            &c.aes(mode, Direction::Encrypt, &odd, &iv, &mut data),
            &Err(Error::Key(KeyError::Length)),
            "AES with a key a byte too long",
        )?;
        c.aes(mode, Direction::Encrypt, &key, &iv, &mut [])?;
    }
    match mode {
        AesMode::Cbc => padded(c, size),
        AesMode::Cfb128
        | AesMode::Cfb8
        | AesMode::Ctr
        | AesMode::Ecb
        | AesMode::Ofb
        | AesMode::Xts => Ok(()),
    }
}

/// CBC with PKCS#7 padding, which npro-gencrypto does over the
/// backend's CBC.
fn padded<C: Crypto>(c: &C, size: AesKey) -> Checked {
    let mine = || {
        vectors::CBC_PADDED
            .iter()
            .filter(|v| AesKey::of(&hex(v.key)) == Some(size))
    };
    some(mine().count(), "padded CBC")?;
    for v in mine() {
        let (key, iv, plain, cipher) = (hex(v.key), hex(v.iv), hex(v.plain), hex(v.cipher));
        let mut buf = plain.clone();
        buf.resize(cipher.len(), 0xee);
        let total = pad::cbc_encrypt(c, &key, &iv, &mut buf, plain.len())?;
        same(front(&buf, total, "padding")?, &cipher, "CBC, padded")?;
        let len = pad::cbc_decrypt(c, &key, &iv, &mut buf)?;
        same(front(&buf, len, "unpadding")?, &plain, "CBC, unpadded")?;

        // a last block that ends in no padding at all
        let mut bad = [0u8; pad::BLOCK];
        c.aes(AesMode::Cbc, Direction::Encrypt, &key, &iv, &mut bad)?;
        is(
            &pad::cbc_decrypt(c, &key, &iv, &mut bad),
            &Err(Error::Failed),
            "CBC unpadding what was not padded",
        )?;
    }
    Ok(())
}

/// AES key wrap with a key encryption key of a size.
pub(super) fn key_wrap<C: Crypto>(c: &C, size: AesKey) -> Checked {
    let mine = || {
        vectors::KW
            .iter()
            .filter(|v| AesKey::of(&hex(v.kek)) == Some(size))
    };
    some(mine().count(), "key wrap")?;
    for v in mine() {
        let (kek, key, wrapped) = (hex(v.kek), hex(v.key), hex(v.wrapped));
        let mut out = vec![0xffu8; wrapped.len().saturating_add(4)];
        let n = c.aes_kw_wrap(&kek, &key, &mut out)?;
        same(front(&out, n, "wrapping")?, &wrapped, "a wrapped key")?;
        if out.get(n..) != Some(&[0xff; 4]) {
            return Err(wrong("wrapping wrote past what it said it wrote"));
        }

        let mut back = vec![0xffu8; key.len()];
        let len = c.aes_kw_unwrap(&kek, &wrapped, &mut back)?;
        same(front(&back, len, "unwrapping")?, &key, "an unwrapped key")?;

        for at in [0, 7, 8, wrapped.len().saturating_sub(1)] {
            back.fill(0xff);
            is(
                &c.aes_kw_unwrap(&kek, &changed(&wrapped, at), &mut back),
                &Err(Error::Failed),
                "unwrapping a wrapped key that was changed",
            )?;
            if back.iter().any(|b| *b != 0) {
                return Err(wrong("a key that failed to unwrap left something behind"));
            }
        }
        is(
            &c.aes_kw_unwrap(&changed(&kek, 0), &wrapped, &mut back),
            &Err(Error::Failed),
            "unwrapping with another key",
        )?;
        is(
            &c.aes_kw_wrap(&kek, &key, out.get_mut(..key.len()).unwrap_or(&mut [])),
            &Err(Error::BufferTooSmall),
            "wrapping into too little room",
        )?;
        is(
            &c.aes_kw_unwrap(&kek, &wrapped, &mut [0u8; 15]),
            &Err(Error::BufferTooSmall),
            "unwrapping into too little room",
        )?;
        for odd in [0usize, 8, 15, 17] {
            is(
                &c.aes_kw_wrap(&kek, &vec![1u8; odd], &mut out),
                &Err(Error::Length),
                "wrapping what is not two blocks or more",
            )?;
            is(
                &c.aes_kw_unwrap(&kek, &vec![1u8; odd], &mut out),
                &Err(Error::Length),
                "unwrapping what no key wraps to",
            )?;
        }
    }
    Ok(())
}

/// A vector, sealed and opened, and what must not open.
fn sealing<C: Crypto>(c: &C, v: &vectors::Sealed) -> Checked {
    let (key, nonce, aad) = (hex(v.key), hex(v.nonce), hex(v.aad));
    let (plain, cipher, tag) = (hex(v.plain), hex(v.cipher), hex(v.tag));
    let mut data = plain.clone();
    let got = c.seal(v.alg, &key, &nonce, &aad, &mut data)?;
    same(&data, &cipher, "an AEAD's ciphertext")?;
    same(&got, &tag, "an AEAD's tag")?;
    c.open(v.alg, &key, &nonce, &aad, &mut data, &tag)?;
    same(&data, &plain, "an AEAD's plaintext")?;

    let failed = Err(Error::Failed);
    let mut under_tag = cipher.clone();
    is(
        &c.open(
            v.alg,
            &key,
            &nonce,
            &aad,
            &mut under_tag,
            &changed(&tag, 15),
        ),
        &failed,
        "an AEAD opening with a tag that was changed",
    )?;
    let mut more = aad.clone();
    more.push(0);
    let mut under_aad = cipher.clone();
    is(
        &c.open(v.alg, &key, &nonce, &more, &mut under_aad, &tag),
        &failed,
        "an AEAD opening with other associated data",
    )?;
    if !cipher.is_empty() {
        let mut not_sealed = changed(&cipher, 0);
        is(
            &c.open(v.alg, &key, &nonce, &aad, &mut not_sealed, &tag),
            &failed,
            "an AEAD opening a ciphertext that was changed",
        )?;
    }
    Ok(())
}

/// An AEAD with the nonce and tag it usually has.
pub(super) fn aead<C: Crypto>(c: &C, alg: AeadAlg) -> Checked {
    let mine = || vectors::AEAD.iter().filter(|v| v.alg == alg);
    some(mine().count(), "AEAD")?;
    for v in mine() {
        sealing(c, v)?;
        let mut odd = hex(v.key);
        odd.push(0);
        match c.seal(alg, &odd, &hex(v.nonce), &[], &mut []) {
            Err(Error::Key(_)) => {}
            Ok(_) | Err(_) => return Err(wrong("an AEAD took a key a byte too long")),
        }
    }
    Ok(())
}

/// An AEAD with a nonce or a tag of another length.
pub(super) fn aead_lengths<C: Crypto>(c: &C, alg: AeadAlg) -> Checked {
    for v in vectors::AEAD_ODD_NONCE.iter().filter(|v| v.alg == alg) {
        sealing(c, v)?;
    }
    // the first 12 bytes of a tag, as a tag: `ChaCha20-Poly1305` has no
    // vectors of its own here, so this is all that is asked of it
    let Some(v) = vectors::AEAD
        .iter()
        .find(|v| v.alg == alg && !v.plain.is_empty())
    else {
        return Err(wrong("AEAD: the suite has no vector"));
    };
    let (key, nonce, aad) = (hex(v.key), hex(v.nonce), hex(v.aad));
    let (mut data, tag) = (hex(v.cipher), hex(v.tag));
    let short = tag.get(..12).ok_or_else(|| wrong("a tag under 12 bytes"))?;
    c.open(alg, &key, &nonce, &aad, &mut data, short)?;
    same(&data, &hex(v.plain), "an AEAD opened with a 12 byte tag")?;
    let mut again = hex(v.cipher);
    is(
        &c.open(alg, &key, &nonce, &aad, &mut again, &changed(short, 0)),
        &Err(Error::Failed),
        "an AEAD opening with a 12 byte tag that was changed",
    )?;
    Ok(())
}

/// `ChaCha20` as a keystream.
pub(super) fn chacha20<C: Crypto>(c: &C) -> Checked {
    some(vectors::CHACHA20.len(), "ChaCha20")?;
    for v in vectors::CHACHA20 {
        let (key, nonce, plain) = (hex(v.key), hex(v.nonce), hex(v.plain));
        let mut data = plain.clone();
        c.chacha20(&key, &nonce, v.counter, &mut data)?;
        same(&data, &hex(v.cipher), "ChaCha20")?;
        c.chacha20(&key, &nonce, v.counter, &mut data)?;
        same(&data, &plain, "ChaCha20, back again")?;
        is(
            &c.chacha20(&key, &[0; 8], 0, &mut data),
            &Err(Error::Length),
            "ChaCha20 with an 8 byte nonce",
        )?;
    }
    Ok(())
}
