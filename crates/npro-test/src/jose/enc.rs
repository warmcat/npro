//! Encryption: RFC 7516's worked examples, RFC 7518's and RFC 7520's,
//! node-jose's as C's test has them, what C's `lws-crypto-jwe`
//! encrypted, and what must not decrypt.

use npro_core::base64::url;
use npro_gencrypto::{AeadAlg, Crypto, Curve, HashAlg};
use npro_jose::jwa::{Encryption, KeyManagement};
use npro_jose::jwe::{self, Compact, Decrypter, Encrypter, Encs, Header, KeyAlgs};
use npro_jose::jwk::{Jwk, Key, Kind, Oct};
use npro_jose::{Error, Member};

use super::sig::{changed, is};
use super::{Checked, MESSAGE, Scratch, Why, read, wrong};

/// JWEs the tests are over, and their keys
/// (`crates/npro-jose/tests/jwe/`, whose README says where each is
/// from).
pub mod sealed {
    use npro_jose::jwa::{Encryption, KeyManagement};

    /// A JWE, the key that decrypts it, and what it decrypts to.
    #[derive(Clone, Copy, Debug)]
    pub struct Example {
        /// Its `alg`.
        pub alg: KeyManagement,
        /// Its `enc`.
        pub enc: Encryption,
        /// It: compact, or flattened JSON.
        pub jwe: &'static [u8],
        /// The private key, a JWK.
        pub key: &'static [u8],
        /// The plaintext.
        pub plain: &'static [u8],
    }

    /// RFC 7516 A.1's key: RSA, 2048 bits.
    pub const RFC_7516_A1_KEY: &[u8] =
        include_bytes!("../../../npro-jose/tests/jwe/rfc7516-a1.key.json");
    /// The RSA key C's `lws-crypto-jwk` made, 4096 bits, which says
    /// nothing of what it is for.
    pub const C_RSA_KEY: &[u8] =
        include_bytes!("../../../npro-jose/tests/keys/c/rsa-4096.private.json");
    /// RFC 7518 C's recipient, Bob.
    pub const RFC_7518_C_KEY: &[u8] =
        include_bytes!("../../../npro-jose/tests/jwe/rfc7518-c.key.json");
    /// The keys of C's `test_ecdhes_t1`, on P-256, P-384 and P-521.
    pub const C_TEST_EC: [&[u8]; 3] = [
        include_bytes!("../../../npro-jose/tests/jwe/c-test-p256.private.json"),
        include_bytes!("../../../npro-jose/tests/jwe/c-test-p384.private.json"),
        include_bytes!("../../../npro-jose/tests/jwe/c-test-p521.private.json"),
    ];

    /// RFC 7520 5's plaintext.
    pub const RFC_7520_PLAIN: &[u8] =
        include_bytes!("../../../npro-jose/tests/jwe/rfc7520-plaintext.txt");
    /// What node-jose encrypted, in C's `test_akw_decrypt`.
    pub const NODE_JOSE_PLAIN: &[u8] = b"plaintext0123456";
    /// What C's tool was given to encrypt.
    pub const C_PLAIN: &[u8] = b"encrypted by lws-crypto-jwe, for npro to decrypt";

    macro_rules! example {
        ($alg:ident, $enc:ident, $jwe:literal, $key:literal, $plain:expr) => {
            Example {
                alg: KeyManagement::$alg,
                enc: Encryption::$enc,
                jwe: include_bytes!(concat!("../../../npro-jose/tests/", $jwe)),
                key: include_bytes!(concat!("../../../npro-jose/tests/", $key)),
                plain: $plain,
            }
        };
    }

    /// The worked examples, compact: RFC 7516 A.1 and A.3 as C's test
    /// has them, RFC 7520 5.2, 5.4, 5.5, 5.6 and 5.8, and node-jose's
    /// nine as C's test has them.
    pub const COMPACT: [Example; 16] = [
        example!(
            RsaOaep,
            A256Gcm,
            "jwe/rfc7516-a1.jwe",
            "jwe/rfc7516-a1.key.json",
            b"The true sign of intelligence is not knowledge but imagination."
        ),
        example!(
            A128Kw,
            A128CbcHs256,
            "jwe/rfc7516-a3.jwe",
            "jwe/rfc7516-a3.key.json",
            b"Live long and prosper."
        ),
        example!(
            RsaOaep,
            A256Gcm,
            "jwe/rfc7520-5.2.jwe",
            "jwe/rfc7520-5.2.key.json",
            RFC_7520_PLAIN
        ),
        example!(
            EcdhEsA128Kw,
            A128Gcm,
            "jwe/rfc7520-5.4.jwe",
            "jwe/rfc7520-5.4.key.json",
            RFC_7520_PLAIN
        ),
        example!(
            EcdhEs,
            A128CbcHs256,
            "jwe/rfc7520-5.5.jwe",
            "jwe/rfc7520-5.5.key.json",
            RFC_7520_PLAIN
        ),
        example!(
            Dir,
            A128Gcm,
            "jwe/rfc7520-5.6.jwe",
            "jwe/rfc7520-5.6.key.json",
            RFC_7520_PLAIN
        ),
        example!(
            A128Kw,
            A128Gcm,
            "jwe/rfc7520-5.8.jwe",
            "jwe/rfc7520-5.8.key.json",
            RFC_7520_PLAIN
        ),
        example!(
            A128Kw,
            A128CbcHs256,
            "jwe/node-jose-a128kw.a128cbc-hs256.jwe",
            "jwe/node-jose-a128kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A128Kw,
            A192CbcHs384,
            "jwe/node-jose-a128kw.a192cbc-hs384.jwe",
            "jwe/node-jose-a128kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A128Kw,
            A256CbcHs512,
            "jwe/node-jose-a128kw.a256cbc-hs512.jwe",
            "jwe/node-jose-a128kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A192Kw,
            A128CbcHs256,
            "jwe/node-jose-a192kw.a128cbc-hs256.jwe",
            "jwe/node-jose-a192kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A192Kw,
            A192CbcHs384,
            "jwe/node-jose-a192kw.a192cbc-hs384.jwe",
            "jwe/node-jose-a192kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A192Kw,
            A256CbcHs512,
            "jwe/node-jose-a192kw.a256cbc-hs512.jwe",
            "jwe/node-jose-a192kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A256Kw,
            A128CbcHs256,
            "jwe/node-jose-a256kw.a128cbc-hs256.jwe",
            "jwe/node-jose-a256kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A256Kw,
            A192CbcHs384,
            "jwe/node-jose-a256kw.a192cbc-hs384.jwe",
            "jwe/node-jose-a256kw.key.json",
            NODE_JOSE_PLAIN
        ),
        example!(
            A256Kw,
            A256CbcHs512,
            "jwe/node-jose-a256kw.a256cbc-hs512.jwe",
            "jwe/node-jose-a256kw.key.json",
            NODE_JOSE_PLAIN
        ),
    ];

    /// RFC 7520's, where it has them as flattened JSON that is all
    /// protected.
    pub const FLATTENED: [Example; 3] = [
        example!(
            RsaOaep,
            A256Gcm,
            "jwe/rfc7520-5.2.flattened.json",
            "jwe/rfc7520-5.2.key.json",
            RFC_7520_PLAIN
        ),
        example!(
            EcdhEsA128Kw,
            A128Gcm,
            "jwe/rfc7520-5.4.flattened.json",
            "jwe/rfc7520-5.4.key.json",
            RFC_7520_PLAIN
        ),
        example!(
            A128Kw,
            A128Gcm,
            "jwe/rfc7520-5.8.flattened.json",
            "jwe/rfc7520-5.8.key.json",
            RFC_7520_PLAIN
        ),
    ];

    /// What C's `lws-crypto-jwe` encrypted, over OpenSSL, to the keys
    /// C's `lws-crypto-jwk` made: compact.
    pub const C_COMPACT: [Example; 9] = [
        example!(
            RsaOaep,
            A128CbcHs256,
            "jwe/c/rsa-oaep.a128cbc-hs256.jwe",
            "keys/c/rsa-4096.private.json",
            C_PLAIN
        ),
        example!(
            RsaOaep,
            A256CbcHs512,
            "jwe/c/rsa-oaep.a256cbc-hs512.jwe",
            "keys/c/rsa-4096.private.json",
            C_PLAIN
        ),
        example!(
            RsaOaep,
            A128Gcm,
            "jwe/c/rsa-oaep.a128gcm.jwe",
            "keys/c/rsa-4096.private.json",
            C_PLAIN
        ),
        example!(
            RsaOaep256,
            A192CbcHs384,
            "jwe/c/rsa-oaep-256.a192cbc-hs384.jwe",
            "keys/c/rsa-4096.private.json",
            C_PLAIN
        ),
        example!(
            RsaOaep256,
            A192Gcm,
            "jwe/c/rsa-oaep-256.a192gcm.jwe",
            "keys/c/rsa-4096.private.json",
            C_PLAIN
        ),
        example!(
            A128Kw,
            A128CbcHs256,
            "jwe/c/a128kw.a128cbc-hs256.jwe",
            "jwe/c/oct-128.key.json",
            C_PLAIN
        ),
        example!(
            A192Kw,
            A256CbcHs512,
            "jwe/c/a192kw.a256cbc-hs512.jwe",
            "jwe/c/oct-192.key.json",
            C_PLAIN
        ),
        example!(
            A256Kw,
            A192CbcHs384,
            "jwe/c/a256kw.a192cbc-hs384.jwe",
            "jwe/c/oct-256.key.json",
            C_PLAIN
        ),
        example!(
            EcdhEsA128Kw,
            A128CbcHs256,
            "jwe/c/ecdh-es-a128kw.p256.a128cbc-hs256.jwe",
            "jwe/c/ec-p256.private.json",
            C_PLAIN
        ),
    ];

    /// One more of C's, on P-521.
    pub const C_P521: Example = example!(
        EcdhEsA256Kw,
        A256CbcHs512,
        "jwe/c/ecdh-es-a256kw.p521.a256cbc-hs512.jwe",
        "jwe/c/ec-p521.private.json",
        C_PLAIN
    );

    /// C's as flattened JSON.
    pub const C_FLATTENED: [Example; 2] = [
        example!(
            RsaOaep,
            A256Gcm,
            "jwe/c/rsa-oaep.a256gcm.flattened.json",
            "keys/c/rsa-4096.private.json",
            C_PLAIN
        ),
        example!(
            EcdhEsA192Kw,
            A192CbcHs384,
            "jwe/c/ecdh-es-a192kw.p384.a192cbc-hs384.flattened.json",
            "keys/c/ec-p384.private.json",
            C_PLAIN
        ),
    ];

    /// C's by `ECDH-ES` alone, where the key agreed is the content
    /// key.  C's tool sends an encrypted key with these all the same,
    /// of random bytes, and RFC 7516 5.2 has a recipient check that
    /// there is none.
    pub const C_DIRECT: [Example; 2] = [
        example!(
            EcdhEs,
            A128CbcHs256,
            "jwe/c/ecdh-es.p256.a128cbc-hs256.jwe",
            "jwe/c/ec-p256.private.json",
            C_PLAIN
        ),
        example!(
            EcdhEs,
            A256CbcHs512,
            "jwe/c/ecdh-es.p521.a256cbc-hs512.jwe",
            "jwe/c/ec-p521.private.json",
            C_PLAIN
        ),
    ];

    /// What C's tool encrypted to a key that says it is for signing
    /// (`alg` `ES256`, `key_ops` `sign` and `verify`), and that key.
    pub const C_TO_SIGNING_KEY: (&[u8], &[u8]) = (
        include_bytes!("../../../npro-jose/tests/jwe/c/ecdh-es.signing-key.jwe"),
        include_bytes!("../../../npro-jose/tests/keys/c/ec-p256.private.json"),
    );
}

use sealed::Example;

fn b64(bytes: &[u8]) -> Result<Vec<u8>, Why> {
    let mut text = vec![0u8; url::encoded_len(bytes.len()).ok_or_else(|| wrong("too long"))?];
    url::encode(bytes, &mut text).map_err(|_| wrong("base64url"))?;
    Ok(text)
}

fn unb64(text: &[u8]) -> Result<Vec<u8>, Why> {
    let mut bytes = vec![0u8; url::decoded_len(text.len()).ok_or_else(|| wrong("base64url"))?];
    let n = url::decode(text, &mut bytes).map_err(|_| wrong("base64url"))?;
    bytes.truncate(n);
    Ok(bytes)
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .filter_map(|pair| u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// What `token` decrypts to by `key`, accepting `algs` and `encs`.
/// When it does not decrypt and anything is left where it would have
/// been, that is [`Error::Shape`], which no decryption fails with.
fn decrypted<C: Crypto>(
    c: &C,
    key: &Jwk<'_>,
    algs: KeyAlgs,
    encs: Encs,
    token: &[u8],
) -> Result<Vec<u8>, Error> {
    let decrypter = Decrypter::new(c, key, algs, encs)?;
    let jwe = Compact::parse(token)?;
    let mut store = [0u8; 512];
    let said = jwe.header(&mut store, Scratch::new().storage())?;
    let mut out = vec![0xffu8; jwe.decrypt_len().ok_or(Error::Shape)?];
    let opened = jwe
        .decrypt(c, &decrypter, &said, &mut out)
        .map(<[u8]>::to_vec);
    match opened {
        Err(_) if out.iter().any(|b| *b != 0) => Err(Error::Shape),
        Ok(_) | Err(_) => opened,
    }
}

/// The compact form of flattened JSON.
fn unflattened(json: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; json.len()];
    let mut scratch = Scratch::of(json.len());
    Ok(Compact::from_flattened(json, &mut out, scratch.storage())?
        .as_bytes()
        .to_vec())
}

/// `plain` encrypted to `key` by `alg` and `enc`, as a compact JWE.
fn encrypted<C: Crypto>(
    c: &C,
    encrypter: &Encrypter<'_, C>,
    header: &Header<'_>,
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    let len = jwe::compact_len(encrypter, header, plain.len()).ok_or(Error::BufferTooSmall)?;
    let mut out = vec![0u8; len];
    if jwe::encrypt(c, encrypter, header, plain, &mut out)? != len {
        return Err(Error::Shape);
    }
    // exactly as long as it says, and not a byte less
    let mut short = vec![0u8; len.saturating_sub(1)];
    if jwe::encrypt(c, encrypter, header, plain, &mut short) != Err(Error::BufferTooSmall) {
        return Err(Error::Shape);
    }
    Ok(out)
}

/// The curve the suite agrees on for `enc`: each is used.
const fn curve_for(enc: Encryption) -> (Curve, usize) {
    match enc {
        Encryption::A128CbcHs256 | Encryption::A128Gcm => (Curve::P256, 0),
        Encryption::A192CbcHs384 | Encryption::A192Gcm => (Curve::P384, 1),
        Encryption::A256CbcHs512 | Encryption::A256Gcm => (Curve::P521, 2),
    }
}

/// What a key for `alg` is.
#[derive(Clone, Copy)]
enum Keyed {
    Rsa,
    /// A symmetric key of this many bytes.
    Oct(usize),
    Ec(Curve, usize),
}

const fn keyed(alg: KeyManagement, enc: Encryption) -> Keyed {
    let (curve, which) = curve_for(enc);
    match alg {
        KeyManagement::RsaOaep | KeyManagement::RsaOaep256 => Keyed::Rsa,
        KeyManagement::A128Kw => Keyed::Oct(16),
        KeyManagement::A192Kw => Keyed::Oct(24),
        KeyManagement::A256Kw => Keyed::Oct(32),
        KeyManagement::Dir => Keyed::Oct(enc.key_len()),
        KeyManagement::EcdhEs
        | KeyManagement::EcdhEsA128Kw
        | KeyManagement::EcdhEsA192Kw
        | KeyManagement::EcdhEsA256Kw => Keyed::Ec(curve, which),
    }
}

/// A key for `alg` with `enc`.
fn key_for(alg: KeyManagement, enc: Encryption, store: &mut Vec<u8>) -> Result<Jwk<'_>, Why> {
    match keyed(alg, enc) {
        Keyed::Rsa => read(sealed::RFC_7516_A1_KEY, store),
        Keyed::Oct(len) => {
            store.clear();
            store.resize(len, 0x5a);
            Ok(Jwk::new(Key::Oct(Oct::new(store)?))?)
        }
        Keyed::Ec(_, which) => read(
            sealed::C_TEST_EC
                .get(which)
                .ok_or_else(|| wrong("no key"))?,
            store,
        ),
    }
}

/// Another key of the kind, which is not the one.
fn another_key<'a, C: Crypto>(
    c: &C,
    alg: KeyManagement,
    enc: Encryption,
    store: &'a mut Vec<u8>,
) -> Result<Jwk<'a>, Why> {
    match keyed(alg, enc) {
        Keyed::Rsa => read(sealed::C_RSA_KEY, store),
        Keyed::Oct(len) => {
            store.clear();
            store.resize(len, 0xa5);
            Ok(Jwk::new(Key::Oct(Oct::new(store)?))?)
        }
        Keyed::Ec(curve, _) => {
            store.clear();
            store.resize(Kind::Ec(curve).store_len(), 0);
            Ok(Jwk::generate(c, Kind::Ec(curve), store)?)
        }
    }
}

/// The half of `key` that is encrypted to: itself, where it is shared.
fn public<'a>(key: &Jwk<'a>) -> Result<Jwk<'a>, Why> {
    match key.public() {
        Ok(public) => Ok(public),
        Err(Error::Symmetric) => Ok(*key),
        Err(e) => Err(e.into()),
    }
}

/// An example decrypts to what it says.
fn example<C: Crypto>(c: &C, e: &Example, token: &[u8]) -> Checked {
    let mut store = Vec::new();
    let key = read(e.key, &mut store)?;
    // by a recipient that takes that one way and no other
    let (algs, encs) = (KeyAlgs::NONE.with(e.alg), Encs::NONE.with(e.enc));
    let plain = decrypted(c, &key, algs, encs, token)?;
    if plain == e.plain {
        Ok(())
    } else {
        Err(Why::Wrong(format!(
            "{} with {}: an example decrypted to something else",
            e.alg, e.enc
        )))
    }
}

/// The five parts of a compact JWE.
fn parts(token: &[u8]) -> Result<[&[u8]; 5], Why> {
    let mut split = token.split(|b| *b == b'.');
    let mut next = || split.next().ok_or_else(|| wrong("not five parts"));
    Ok([next()?, next()?, next()?, next()?, next()?])
}

/// One `alg` with one `enc`: the worked examples there are of them, a
/// JWE made and decrypted, compact and as flattened JSON, and what must
/// not decrypt refused.
pub(super) fn pair<C: Crypto>(c: &C, alg: KeyManagement, enc: Encryption) -> Checked {
    for e in sealed::COMPACT
        .iter()
        .filter(|e| e.alg == alg && e.enc == enc)
    {
        example(c, e, e.jwe)?;
    }
    for e in sealed::FLATTENED
        .iter()
        .filter(|e| e.alg == alg && e.enc == enc)
    {
        example(c, e, &unflattened(e.jwe)?)?;
    }

    let mut store = Vec::new();
    let key = key_for(alg, enc, &mut store)?;
    let to = public(&key)?;
    let encrypter = Encrypter::new(c, &to, alg, enc)?;
    let (algs, encs) = (KeyAlgs::NONE.with(alg), Encs::NONE.with(enc));
    let header = Header::new().with_kid("k1").with_typ("JWE");

    // nothing, less than a block, a block, more, and many
    for len in [0usize, 1, 15, 16, 17, 1024] {
        let plain: Vec<u8> = (0..len)
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        let token = encrypted(c, &encrypter, &header, &plain)?;
        is(
            &decrypted(c, &key, algs, encs, &token)?,
            &plain,
            "what was encrypted, decrypted",
        )?;
    }

    let token = encrypted(c, &encrypter, &header, MESSAGE)?;
    let again = encrypted(c, &encrypter, &header, MESSAGE)?;
    let ([_, _, iv, text, _], [_, _, iv2, text2, _]) = (parts(&token)?, parts(&again)?);
    if iv == iv2 || text == text2 {
        return Err(wrong("two encryptions of the same came out the same"));
    }

    // it says what it was told to
    let mut said_store = [0u8; 512];
    let jwe = Compact::parse(&token)?;
    let said = jwe.header(&mut said_store, Scratch::new().storage())?;
    is(&(said.alg(), said.enc()), &(alg, enc), "the algorithms")?;
    is(&said.header(), &header, "the header")?;

    // and through JSON it is the same JWE
    let mut json = vec![0u8; token.len().saturating_add(128)];
    let n = jwe.write_flattened(&mut json)?;
    let through = unflattened(json.get(..n).unwrap_or_default())?;
    is(&through, &token, "a JWE through flattened JSON")?;
    is(
        &decrypted(c, &key, KeyAlgs::ALL, Encs::ALL, &through)?,
        &MESSAGE.to_vec(),
        "a JWE through flattened JSON, decrypted",
    )?;

    refusals(c, &key, alg, enc, &token)
}

/// What must not decrypt, of a `token` that does.
fn refusals<C: Crypto>(
    c: &C,
    key: &Jwk<'_>,
    alg: KeyManagement,
    enc: Encryption,
    token: &[u8],
) -> Checked {
    let refused = |what: &str, bad: &[u8], want: Error| -> Checked {
        match decrypted(c, key, KeyAlgs::ALL, Encs::ALL, bad) {
            Err(e) if e == want => Ok(()),
            got => Err(Why::Wrong(format!(
                "{alg} with {enc}, {what}: {:?}, not {want:?}",
                got.map(|plain| plain.len())
            ))),
        }
    };
    let whole = parts(token)?;
    let joined = |parts: &[&[u8]; 5]| parts.join(&b'.');

    // each part changed: the header is authenticated with the content,
    // the key is not the key, and the rest is not what was encrypted
    let names = ["the encrypted key", "the iv", "the ciphertext", "the tag"];
    for (at, name) in (1..5).zip(names) {
        let part = whole.get(at).copied().unwrap_or_default();
        if part.is_empty() {
            continue;
        }
        let other = changed(part, 1);
        let mut with = whole;
        if let Some(slot) = with.get_mut(at) {
            *slot = &other;
        }
        refused(&format!("{name} changed"), &joined(&with), Error::Decrypt)?;
    }
    let header = String::from_utf8(unb64(whole[0])?).map_err(|_| wrong("a header not text"))?;
    let renamed = b64(header.replace(r#""kid":"k1""#, r#""kid":"k2""#).as_bytes())?;
    if renamed == whole[0] {
        return Err(wrong("the header has not the kid it was given"));
    }
    let [_, key_text, iv, text, tag] = whole;
    refused(
        "the header changed",
        &joined(&[&renamed, key_text, iv, text, tag]),
        Error::Decrypt,
    )?;
    let whole_tag = unb64(tag)?;
    let cut = b64(whole_tag
        .get(..whole_tag.len().saturating_sub(3))
        .unwrap_or_default())?;
    refused(
        "the tag cut short",
        &joined(&[whole[0], key_text, iv, text, &cut]),
        Error::Decrypt,
    )?;
    // a key sent where there is none to send, and none where there is
    let other_key: &[u8] = if key_text.is_empty() { b"AAAA" } else { b"" };
    refused(
        "the encrypted key there or not",
        &joined(&[whole[0], other_key, iv, text, tag]),
        Error::Decrypt,
    )?;

    let mut store = Vec::new();
    let other = another_key(c, alg, enc, &mut store)?;
    is(
        &decrypted(c, &other, KeyAlgs::ALL, Encs::ALL, token),
        &Err(Error::Decrypt),
        "by another key",
    )?;

    // a recipient that takes every way but this one
    let but = |not: KeyManagement| {
        KeyManagement::ALL
            .into_iter()
            .filter(|a| *a != not)
            .fold(KeyAlgs::NONE, KeyAlgs::with)
    };
    is(
        &decrypted(c, key, but(alg), Encs::ALL, token),
        &Err(Error::Algorithm),
        "by a key that accepts every `alg` but its own",
    )?;
    let encs = Encryption::ALL
        .into_iter()
        .filter(|e| *e != enc)
        .fold(Encs::NONE, Encs::with);
    is(
        &decrypted(c, key, KeyAlgs::ALL, encs, token),
        &Err(Error::Algorithm),
        "by a key that accepts every `enc` but its own",
    )?;

    // and into less room than it needs
    let decrypter = Decrypter::new(c, key, KeyAlgs::ALL, Encs::ALL)?;
    let jwe = Compact::parse(token)?;
    let mut said_store = [0u8; 512];
    let said = jwe.header(&mut said_store, Scratch::new().storage())?;
    let room = jwe.decrypt_len().ok_or_else(|| wrong("no length"))?;
    let mut short = vec![0xffu8; room.saturating_sub(1)];
    is(
        &jwe.decrypt(c, &decrypter, &said, &mut short)
            .map(<[u8]>::len),
        &Err(Error::BufferTooSmall),
        "into too little room",
    )
}

/// What content decryption is given.
#[derive(Clone, Copy)]
struct Sealed<'a> {
    key: &'a [u8],
    iv: &'a [u8],
    aad: &'a [u8],
    data: &'a [u8],
    tag: &'a [u8],
}

/// One of the things content decryption is given.
#[derive(Clone, Copy)]
enum Field {
    Key,
    Iv,
    Aad,
    Data,
    Tag,
}

impl<'a> Sealed<'a> {
    /// It, with `field` of it `other`.
    const fn with(self, field: Field, other: &'a [u8]) -> Self {
        match field {
            Field::Key => Self { key: other, ..self },
            Field::Iv => Self { iv: other, ..self },
            Field::Aad => Self { aad: other, ..self },
            Field::Data => Self {
                data: other,
                ..self
            },
            Field::Tag => Self { tag: other, ..self },
        }
    }
}

/// `bad` does not decrypt, and nothing of it is left.
fn not_opened<C: Crypto>(c: &C, enc: Encryption, what: &str, bad: Sealed<'_>) -> Checked {
    let mut data = bad.data.to_vec();
    match jwe::open(c, enc, bad.key, bad.iv, bad.aad, &mut data, bad.tag) {
        Err(Error::Decrypt) if data.iter().all(|b| *b == 0) => Ok(()),
        got => Err(Why::Wrong(format!("{enc}, {what}: {got:?}"))),
    }
}

/// `bytes` with the last of them changed.
fn one_off(bytes: &[u8]) -> Vec<u8> {
    let mut other = bytes.to_vec();
    if let Some(b) = other.last_mut() {
        *b ^= 1;
    }
    other
}

/// RFC 7518 B.2 and B.3, as C's `test_jwa_b2` and `test_jwa_b3` have
/// them: AES-CBC under an HMAC, by itself.
pub(super) fn content<C: Crypto>(c: &C) -> Checked {
    for (enc, hash, e, t) in [
        (
            Encryption::A192CbcHs384,
            HashAlg::Sha384,
            "ea65da6b59e61edb419be62d19712ae5d303eeb50052d0dfd6697f77224c8edb\
             000d279bdc14c1072654bd30944230c657bed4ca0c9f4a8466f22b226d174621\
             4bf8cfc2400add9f5126e479663fc90b3bed787a2f0ffcbf3904be2a641d5c21\
             05bfe591bae23b1d7449e532eef60a9ac8bb6c6b01d35d49787bcd57ef484927\
             f280adc91ac0c4e79c7b11efc60054e3",
            "8490ac0e58949bfe51875d733f93ac2075168039ccc733d7",
        ),
        (
            Encryption::A256CbcHs512,
            HashAlg::Sha512,
            "4affaaadb78c31c5da4b1b590d10ffbd3dd8d5d302423526912da037ecbcc7bd\
             822c301dd67c373bccb584ad3e9279c2e6d12a1374b77f077553df829410446b\
             36ebd97066296ae6427ea75c2e0846a11a09ccf5370dc80bfecbad28c73f09b3\
             a3b75e662a2594410ae496b2e2e6609e31e6e02cc837f053d21f37ff4f51950b\
             be2638d09dd7a4930930806d0703b1f6",
            "4dd3b4c088a7f45c216839645b2012bf2e6269a8c56a816dbc1b267761955bc5",
        ),
    ] {
        vector(c, enc, hash, &unhex(e), &unhex(t))?;
    }
    Ok(())
}

/// One of RFC 7518 B's vectors, by `enc`, whose HMAC is by `hash`: it
/// decrypts, and nothing else does.
fn vector<C: Crypto>(c: &C, enc: Encryption, hash: HashAlg, sealed: &[u8], tag: &[u8]) -> Checked {
    const PLAIN: &[u8] = b"A cipher system must not be required to be secret, and it must be \
        able to fall into the hands of the enemy without inconvenience";
    const AAD: &[u8] = b"The second principle of Auguste Kerckhoffs";
    const IV: &str = "1af38c2dc2b96ffdd86694092341bc04";
    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
        202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
    let (iv, all) = (unhex(IV), unhex(KEY));
    let key = all.get(..enc.key_len()).unwrap_or_default();
    let good = Sealed {
        key,
        iv: &iv,
        aad: AAD,
        data: sealed,
        tag,
    };
    let mut data = sealed.to_vec();
    let n = jwe::open(c, enc, key, &iv, AAD, &mut data, tag)?;
    is(&data.get(..n), &Some(PLAIN), "RFC 7518 B's plaintext")?;
    tampered(c, enc, hash, good)
}

/// What `good` is not, by one thing each, does not decrypt.
fn tampered<C: Crypto>(c: &C, enc: Encryption, hash: HashAlg, good: Sealed<'_>) -> Checked {
    let cut = |bytes: &[u8], by: usize| {
        bytes
            .get(..bytes.len().saturating_sub(by))
            .unwrap_or_default()
            .to_vec()
    };
    let changes = [
        ("the tag changed", Field::Tag, one_off(good.tag)),
        (
            "what is authenticated changed",
            Field::Aad,
            one_off(good.aad),
        ),
        ("the ciphertext changed", Field::Data, one_off(good.data)),
        ("the iv changed", Field::Iv, one_off(good.iv)),
        ("the key changed", Field::Key, one_off(good.key)),
        ("a tag cut short", Field::Tag, cut(good.tag, 8)),
        ("an iv of GCM's length", Field::Iv, cut(good.iv, 4)),
        (
            "a ciphertext that is not blocks",
            Field::Data,
            cut(good.data, 1),
        ),
        ("a key of another length", Field::Key, cut(good.key, 1)),
        ("no ciphertext", Field::Data, Vec::new()),
    ];
    for (what, field, other) in &changes {
        not_opened(c, enc, what, good.with(*field, other))?;
    }

    // a padding that is wrong under a tag that is right, which only the
    // key's holder can make: the last block gone, and the tag made
    // again.  It is refused as anything else is
    let blocks = cut(good.data, 16);
    let mac_key = cut(good.key, enc.key_len() / 2);
    let bits = u64::try_from(good.aad.len()).unwrap_or(0).saturating_mul(8);
    let input = [good.aad, good.iv, &blocks, &bits.to_be_bytes()];
    let whole = c.mac(hash, &mac_key, &input)?;
    let forged = cut(
        whole.as_ref(),
        whole.as_ref().len().saturating_sub(good.tag.len()),
    );
    let bad = Sealed {
        data: &blocks,
        tag: &forged,
        ..good
    };
    not_opened(c, enc, "a padding that is wrong", bad)
}

/// The key agreement: RFC 7518 C's derivation, as C's `test_jwa_c`
/// has it; who the two parties are; and a sender's key that is no key
/// (C's `test_ecdhes_malformed_epk` and `test_ecdhes_ekey_oversize`).
pub(super) fn agreement<C: Crypto>(c: &C) -> Checked {
    // Alice's key, and who she says the two are
    const HEADER: &[u8] = br#"{"alg":"ECDH-ES","enc":"A128GCM","apu":"QWxpY2U","apv":"Qm9i","epk":{"kty":"EC","crv":"P-256","x":"gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0","y":"SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps"}}"#;
    // the key the RFC derives.  The RFC encrypts nothing with it: this
    // does, with the library, and Bob decrypts it if he derives the same
    let derived = unhex("56aa8deaf8236d205c2228cd71a7101a");
    let mut store = Vec::new();
    let bob = read(sealed::RFC_7518_C_KEY, &mut store)?;
    let protected = b64(HEADER)?;
    let iv = [7u8; AeadAlg::NONCE_LEN];
    let mut data = MESSAGE.to_vec();
    let tag = c.seal(AeadAlg::AesGcm, &derived, &iv, &protected, &mut data)?;
    let token = [&protected[..], b"", &b64(&iv)?, &b64(&data)?, &b64(&tag)?].join(&b'.');
    is(
        &decrypted(c, &bob, KeyAlgs::ALL, Encs::ALL, &token)?,
        &MESSAGE.to_vec(),
        "what RFC 7518 C's key encrypted",
    )?;
    parties(c, &bob)
}

/// Who the two are is said by the sender, and is in the key; and a
/// sender's key that is no key agrees on nothing.
fn parties<C: Crypto>(c: &C, bob: &Jwk<'_>) -> Checked {
    let to = bob.public()?;
    let alg = KeyManagement::EcdhEsA128Kw;
    let enc = Encryption::A128CbcHs256;
    let encrypter = Encrypter::new(c, &to, alg, enc)?.with_parties(b"Alice", b"Bob")?;
    let token = encrypted(c, &encrypter, &Header::new(), MESSAGE)?;
    let mut said_store = [0u8; 512];
    let said = Compact::parse(&token)?.header(&mut said_store, Scratch::new().storage())?;
    is(
        &(said.apu(), said.apv()),
        &(&b"Alice"[..], &b"Bob"[..]),
        "the parties",
    )?;
    let ours = said
        .epk()
        .ok_or_else(|| wrong("no sender's key in the header"))?;
    is(&ours.curve(), &Curve::P256, "the sender's key's curve")?;
    is(
        &decrypted(c, bob, KeyAlgs::ALL, Encs::ALL, &token)?,
        &MESSAGE.to_vec(),
        "an agreement between two that are named",
    )?;
    // each has a sender's key of its own
    let again = encrypted(c, &encrypter, &Header::new(), MESSAGE)?;
    let [protected, key_text, iv_text, text, tag_text] = parts(&token)?;
    if protected == parts(&again)?[0] {
        return Err(wrong("two agreements by one sender's key"));
    }

    // the rest of a JWE that decrypts, under headers that are not its
    // own
    let under = |header: &str| -> Result<Vec<u8>, Why> {
        Ok([
            &b64(header.as_bytes())?[..],
            key_text,
            iv_text,
            text,
            tag_text,
        ]
        .join(&b'.'))
    };
    let point = |len: usize| -> Result<String, Why> {
        String::from_utf8(b64(&vec![0xa5; len])?).map_err(|_| wrong("base64url"))
    };
    let (bad, on_p384) = (point(32)?, point(48)?);
    let algs = r#""alg":"ECDH-ES+A128KW","enc":"A128CBC-HS256""#;
    for (what, header, want) in [
        // C's F-040, variant 1: a point that is not on the curve
        (
            "a sender's key that is not on the curve",
            format!(r#"{{{algs},"epk":{{"kty":"EC","crv":"P-256","x":"{bad}","y":"{bad}"}}}}"#),
            Error::Decrypt,
        ),
        (
            "a sender's key on another curve",
            format!(
                r#"{{{algs},"epk":{{"kty":"EC","crv":"P-384","x":"{on_p384}","y":"{on_p384}"}}}}"#
            ),
            Error::Decrypt,
        ),
        (
            "no sender's key",
            format!("{{{algs}}}"),
            Error::Missing(Member::Epk),
        ),
    ] {
        // as C's test does, more than once: nothing is left over
        for _ in 0..3 {
            is(
                &decrypted(c, bob, KeyAlgs::ALL, Encs::ALL, &under(&header)?),
                &Err(want),
                what,
            )?;
        }
    }
    // C's F-029: an encrypted key that is no wrapped key's length
    let oversize = b64(&[0xa5; 576])?;
    is(
        &decrypted(
            c,
            bob,
            KeyAlgs::ALL,
            Encs::ALL,
            &[protected, &oversize, iv_text, text, tag_text].join(&b'.'),
        ),
        &Err(Error::Decrypt),
        "an encrypted key far too long",
    )
}

/// What C's `lws-crypto-jwe` encrypted, decrypted; and what it makes
/// that is not taken.
pub(super) fn c_encrypted<C: Crypto>(c: &C) -> Checked {
    for e in sealed::C_COMPACT.iter().chain([&sealed::C_P521]) {
        example(c, e, e.jwe)?;
    }
    for e in &sealed::C_FLATTENED {
        example(c, e, &unflattened(e.jwe)?)?;
    }
    for e in &sealed::C_DIRECT {
        let mut store = Vec::new();
        let key = read(e.key, &mut store)?;
        // as C's tool sends it, with a key where there is none
        is(
            &decrypted(c, &key, KeyAlgs::ALL, Encs::ALL, e.jwe),
            &Err(Error::Decrypt),
            "C's ECDH-ES with an encrypted key",
        )?;
        // which is all that is wrong with it
        let [protected, _, iv, text, tag] = parts(e.jwe)?;
        example(c, e, &[protected, b"", iv, text, tag].join(&b'.'))?;
    }
    let (token, signing) = sealed::C_TO_SIGNING_KEY;
    let mut store = Vec::new();
    let key = read(signing, &mut store)?;
    match decrypted(c, &key, KeyAlgs::ALL, Encs::ALL, token) {
        Err(Error::Refused(_)) => Ok(()),
        got => Err(Why::Wrong(format!(
            "what C encrypted to a signing key: {got:?}"
        ))),
    }
}
