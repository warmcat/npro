//! ML-KEM (FIPS 203).

use npro_gencrypto::{Crypto, Error, KemAlg};

use super::{Checked, Why, changed, hex, is, same, vectors, wrong};

/// A secret decapsulated as another library encapsulated it, and a
/// key pair made and used.
pub(super) fn kem<C: Crypto>(c: &C, alg: KemAlg) -> Checked {
    let v = vectors::KEM
        .iter()
        .find(|v| v.alg == alg)
        .ok_or_else(|| wrong("KEM: the suite has no vector"))?;
    let (ek, dk, sent, shared) = (hex(v.ek), hex(v.dk), hex(v.ciphertext), hex(v.shared));
    is(&ek.len(), &alg.encapsulation_key_len(), "a key's length")?;
    is(&dk.len(), &alg.decapsulation_key_len(), "a key's length")?;
    is(&sent.len(), &alg.ciphertext_len(), "a ciphertext's length")?;

    same(
        c.kem_decapsulate(alg, &dk, &sent)?.as_slice(),
        &shared,
        "a decapsulated secret",
    )?;
    // a ciphertext that was changed decapsulates, to something else:
    // FIPS 203's implicit rejection
    let rejected = c.kem_decapsulate(alg, &dk, &changed(&sent, 5))?;
    if rejected.as_slice() == shared {
        return Err(wrong("a changed ciphertext carried the same secret"));
    }

    let mut room = vec![0xffu8; alg.ciphertext_len().saturating_add(4)];
    let secret = c.kem_encapsulate(alg, &ek, &mut room)?;
    if room.get(alg.ciphertext_len()..) != Some(&[0xff; 4]) {
        return Err(wrong("encapsulating wrote past its ciphertext"));
    }
    let fresh = room.get(..alg.ciphertext_len()).unwrap_or(&[]);
    if fresh == sent || secret.as_slice() == shared {
        return Err(wrong("two encapsulations came out the same"));
    }
    same(
        c.kem_decapsulate(alg, &dk, fresh)?.as_slice(),
        secret.as_slice(),
        "an encapsulated secret",
    )?;

    let (mut new_public, mut new_private) = (vec![0u8; ek.len()], vec![0u8; dk.len()]);
    c.kem_generate(alg, &mut new_public, &mut new_private)?;
    if new_public == ek || new_public.iter().all(|b| *b == 0) {
        return Err(wrong("a made key is not a new key"));
    }
    let mut ciphertext = vec![0u8; alg.ciphertext_len()];
    let through = c.kem_encapsulate(alg, &new_public, &mut ciphertext)?;
    same(
        c.kem_decapsulate(alg, &new_private, &ciphertext)?
            .as_slice(),
        through.as_slice(),
        "a secret through a made key",
    )?;

    let short = |bytes: &[u8]| bytes.get(1..).unwrap_or(&[]).to_vec();
    is(
        &c.kem_generate(alg, &mut short(&ek), &mut new_private),
        &Err(Error::BufferTooSmall),
        "making a key pair with too little room",
    )?;
    is(
        &c.kem_generate(alg, &mut new_public, &mut short(&dk)),
        &Err(Error::BufferTooSmall),
        "making a key pair with too little room",
    )?;
    is(
        &c.kem_encapsulate(alg, &ek, &mut short(&sent)).map(|_| ()),
        &Err(Error::BufferTooSmall),
        "encapsulating into too little room",
    )?;
    is(
        &c.kem_decapsulate(alg, &dk, &short(&sent)).map(|_| ()),
        &Err(Error::Length),
        "decapsulating a ciphertext not of its length",
    )?;
    for (what, result) in [
        (
            "an encapsulation key not of its length",
            c.kem_encapsulate(alg, &short(&ek), &mut ciphertext),
        ),
        (
            "a decapsulation key not of its length",
            c.kem_decapsulate(alg, &short(&dk), &sent),
        ),
    ] {
        match result {
            Err(Error::Key(_)) => {}
            Ok(_) | Err(_) => return Err(Why::Wrong(format!("{what}: not refused as a key"))),
        }
    }
    Ok(())
}
