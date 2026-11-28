//! Signatures and tokens: RFC 7515's worked examples, RFC 8037's, what
//! C's `lws-crypto-jws` signed, and what must not verify.

use npro_gencrypto::{Crypto, Curve, RsaSig};
use npro_jose::jwa::{Signing, SigningKind};
use npro_jose::jwk::{Jwk, Key, Kind, Oct};
use npro_jose::jws::{self, Algs, Compact, Header, Signer, Verifier};
use npro_jose::jwt::{self, Claims, Expect, NumericDate};
use npro_jose::{Error, Member, Refusal};

use super::{Checked, Scratch, Why, keys, read, wrong};

/// Tokens the tests are over: the worked examples as C's
/// `api-test-jose/jws.c` has them, and what C's tool signed
/// (`crates/npro-jose/tests/jws/`).
pub mod tokens {
    /// RFC 7515 A.1: HS256.
    pub const RFC_7515_A1: &[u8] = include_bytes!("../../../npro-jose/tests/jws/rfc7515-a1.jws");
    /// A.1's key.
    pub const RFC_7515_A1_KEY: &[u8] =
        include_bytes!("../../../npro-jose/tests/jws/rfc7515-a1.key.json");
    /// RFC 7515 A.2: RS256.
    pub const RFC_7515_A2: &[u8] = include_bytes!("../../../npro-jose/tests/jws/rfc7515-a2.jws");
    /// A.2's key.
    pub const RFC_7515_A2_KEY: &[u8] =
        include_bytes!("../../../npro-jose/tests/jws/rfc7515-a2.key.json");
    /// A.2's key as its private exponent alone.  C's test's key of the
    /// name has the two primes too, which npro takes with all of the
    /// CRT terms or with none (docs/crypto.md): this is that key
    /// without them.
    pub const RFC_7515_A2_KEY_D_ALONE: &[u8] =
        include_bytes!("../../../npro-jose/tests/jws/rfc7515-a2.key-d-alone.json");
    /// RFC 7515 A.3: ES256.
    pub const RFC_7515_A3: &[u8] = include_bytes!("../../../npro-jose/tests/jws/rfc7515-a3.jws");
    /// A.3's key.
    pub const RFC_7515_A3_KEY: &[u8] =
        include_bytes!("../../../npro-jose/tests/jws/rfc7515-a3.key.json");
    /// RFC 7515 A.4: ES512.
    pub const RFC_7515_A4: &[u8] = include_bytes!("../../../npro-jose/tests/jws/rfc7515-a4.jws");
    /// A.4's key.
    pub const RFC_7515_A4_KEY: &[u8] =
        include_bytes!("../../../npro-jose/tests/jws/rfc7515-a4.key.json");
    /// RFC 8037 A.4: `EdDSA`, by A.1's key.
    pub const RFC_8037_A4: &[u8] = include_bytes!("../../../npro-jose/tests/jws/rfc8037-a4.jws");

    /// What C's `lws-crypto-jws` signed, and the public key that
    /// `lws-crypto-jwk` wrote for it; the symmetric key is the one key.
    pub const C_SIGNED: [(&str, &[u8], &[u8]); 5] = [
        (
            "HS256",
            include_bytes!("../../../npro-jose/tests/jws/c/hs256.jws"),
            include_bytes!("../../../npro-jose/tests/keys/c/oct-256.private.json"),
        ),
        (
            "RS256",
            include_bytes!("../../../npro-jose/tests/jws/c/rs256.jws"),
            include_bytes!("../../../npro-jose/tests/keys/c/rsa-2048.public.json"),
        ),
        (
            "RS512",
            include_bytes!("../../../npro-jose/tests/jws/c/rs512.jws"),
            include_bytes!("../../../npro-jose/tests/keys/c/rsa-4096.public.json"),
        ),
        (
            "ES256",
            include_bytes!("../../../npro-jose/tests/jws/c/es256.jws"),
            include_bytes!("../../../npro-jose/tests/keys/c/ec-p256.public.json"),
        ),
        (
            "ES512",
            include_bytes!("../../../npro-jose/tests/jws/c/es512.jws"),
            include_bytes!("../../../npro-jose/tests/keys/c/ec-p521.public.json"),
        ),
    ];
    /// C's flattened JSON, signed with its P-256 key.
    pub const C_FLATTENED: &[u8] =
        include_bytes!("../../../npro-jose/tests/jws/c/es256.flattened.json");
    /// What C signed with a key that says it is for encryption, and that
    /// key.
    pub const C_SIGNED_BY_ENC: (&[u8], &[u8]) = (
        include_bytes!("../../../npro-jose/tests/jws/c/es384.jws"),
        include_bytes!("../../../npro-jose/tests/keys/c/ec-p384.private.json"),
    );
    /// The payload of each of C's.
    pub const C_PAYLOAD: &[u8] =
        br#"{"iss":"c","exp":4102444800,"sub":"signed by lws-crypto-jws"}"#;
}

/// RFC 7515 A.1's payload, A.2's and A.3's.
const JOE: &[u8] =
    b"{\"iss\":\"joe\",\r\n \"exp\":1300819380,\r\n \"http://example.com/is_root\":true}";

pub(super) fn is<T: PartialEq + core::fmt::Debug>(got: &T, want: &T, what: &str) -> Checked {
    if got == want {
        Ok(())
    } else {
        Err(Why::Wrong(format!("{what}: {got:?}, not {want:?}")))
    }
}

/// `token`'s payload, verified by `key` accepting `accept`.
fn verified<C: Crypto>(
    c: &C,
    key: &Jwk<'_>,
    accept: Algs,
    token: &[u8],
) -> Result<(Signing, Vec<u8>), Error> {
    let verifier = Verifier::new(c, key, accept)?;
    let jws = Compact::parse(token)?;
    let mut store = [0u8; 512];
    let (alg, _) = jws.header(&mut store, Scratch::new().storage())?;
    let mut out = vec![0u8; token.len()];
    let payload = jws.verify(c, &verifier, alg, &mut out)?;
    Ok((alg, payload.to_vec()))
}

/// `payload` signed by `key` with `alg`, as a compact JWS.
fn signed<C: Crypto>(
    c: &C,
    key: &Jwk<'_>,
    alg: Signing,
    header: &Header<'_>,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let signer = Signer::new(c, key, alg)?;
    let len = jws::compact_len(&signer, header, payload.len()).ok_or(Error::BufferTooSmall)?;
    // exactly as long as it says, and not a byte less
    let mut short = vec![0u8; len.saturating_sub(1)];
    if jws::sign(c, &signer, header, payload, &mut short) != Err(Error::BufferTooSmall) {
        return Err(Error::Shape);
    }
    let mut out = vec![0u8; len];
    let n = jws::sign(c, &signer, header, payload, &mut out)?;
    out.truncate(n);
    Ok(out)
}

/// `text` with the byte at `at` changed to another of base64url's.
pub(super) fn changed(text: &[u8], at: usize) -> Vec<u8> {
    let mut other = text.to_vec();
    if let Some(b) = other.get_mut(at) {
        *b = if *b == b'A' { b'B' } else { b'A' };
    }
    other
}

/// A key for `alg`, and the worked example it signed, if there is one.
fn key_for<'a, C: Crypto>(
    c: &C,
    alg: Signing,
    store: &'a mut Vec<u8>,
) -> Result<(Jwk<'a>, Option<&'static [u8]>), Why> {
    Ok(match alg.kind() {
        // A.1's key is 64 bytes: long enough for each
        SigningKind::Hmac(_) => (
            read(tokens::RFC_7515_A1_KEY, store)?,
            (alg == Signing::Hs256).then_some(tokens::RFC_7515_A1),
        ),
        SigningKind::Rsa(..) => (
            read(tokens::RFC_7515_A2_KEY, store)?,
            (alg == Signing::Rs256).then_some(tokens::RFC_7515_A2),
        ),
        SigningKind::Ecdsa(Curve::P256) => (
            read(tokens::RFC_7515_A3_KEY, store)?,
            Some(tokens::RFC_7515_A3),
        ),
        SigningKind::Ecdsa(Curve::P521) => (
            read(tokens::RFC_7515_A4_KEY, store)?,
            Some(tokens::RFC_7515_A4),
        ),
        // no RFC has one on P-384
        SigningKind::Ecdsa(Curve::P384) => {
            store.clear();
            store.resize(Kind::Ec(Curve::P384).store_len(), 0);
            (Jwk::generate(c, Kind::Ec(Curve::P384), store)?, None)
        }
        SigningKind::EdDsa => (read(keys::RFC_8037_A1, store)?, Some(tokens::RFC_8037_A4)),
    })
}

/// The payload of the worked example by `alg`.
const fn example_payload(alg: Signing) -> &'static [u8] {
    match alg {
        Signing::Es512 => b"Payload",
        Signing::EdDsa => b"Example of Ed25519 signing",
        Signing::Hs256
        | Signing::Hs384
        | Signing::Hs512
        | Signing::Rs256
        | Signing::Rs384
        | Signing::Rs512
        | Signing::Es256
        | Signing::Es384
        | Signing::Ps256
        | Signing::Ps384
        | Signing::Ps512 => JOE,
    }
}

/// An algorithm: its worked example verified, a token signed and
/// verified, and what must not verify refused.
pub(super) fn alg<C: Crypto>(c: &C, alg: Signing) -> Checked {
    let mut store = Vec::new();
    let (key, example) = key_for(c, alg, &mut store)?;
    let only = Algs::NONE.with(alg);

    if let Some(token) = example {
        let (said, payload) = verified(c, &key, only, token)?;
        is(&said, &alg, "the example's algorithm")?;
        is(
            &payload.as_slice(),
            &example_payload(alg),
            "the example's payload",
        )?;
    }

    let header = Header::new();
    let token = signed(c, &key, alg, &header, JOE)?;
    let (said, payload) = verified(c, &key, only, &token)?;
    is(&said, &alg, "a signed token's algorithm")?;
    is(&payload.as_slice(), &JOE, "a signed token's payload")?;
    // a private key verifies by its public half, and the public key
    // alone does: but a symmetric key has none
    if let Ok(public) = key.public() {
        verified(c, &public, only, &token)?;
        is(
            &Signer::new(c, &public, alg).map(|_| ()),
            &Err(Error::Algorithm),
            "signing with a public key",
        )?;
    }

    // what is deterministic is the RFC's own token, where the RFC's
    // header is the one written: `{"alg":"…"}` and no more
    if let (Signing::Rs256 | Signing::EdDsa, Some(theirs)) = (alg, example) {
        let ours = signed(c, &key, alg, &header, example_payload(alg))?;
        is(&ours.as_slice(), &theirs, "the RFC's token, signed again")?;
    }
    // and what is salted is never the same twice
    match alg.kind() {
        SigningKind::Rsa(RsaSig::Pss, _) | SigningKind::Ecdsa(_) => {
            if signed(c, &key, alg, &header, JOE)? == token {
                return Err(wrong("two salted signatures came out the same"));
            }
        }
        SigningKind::Rsa(RsaSig::Pkcs1, _) | SigningKind::Hmac(_) | SigningKind::EdDsa => {}
    }

    refusals(c, &key, alg, &token)?;

    // the same through the flattened JSON, and back
    let jws = Compact::parse(&token)?;
    let mut json = vec![0u8; token.len().saturating_add(64)];
    let n = jws.write_flattened(&mut json)?;
    let mut compact = vec![0u8; n];
    let mut scratch = Scratch::of(token.len());
    let back = Compact::from_flattened(
        json.get(..n).unwrap_or_default(),
        &mut compact,
        scratch.storage(),
    )?;
    is(&back.as_bytes(), &token.as_slice(), "a token through JSON")
}

/// What must not verify, of a good `token` by `alg`.
fn refusals<C: Crypto>(c: &C, key: &Jwk<'_>, alg: Signing, token: &[u8]) -> Checked {
    let only = Algs::NONE.with(alg);
    let failed = Err(Error::Signature);
    let dots: Vec<usize> = token
        .iter()
        .enumerate()
        .filter_map(|(at, b)| (*b == b'.').then_some(at))
        .collect();
    let (Some(&first), Some(&second)) = (dots.first(), dots.get(1)) else {
        return Err(wrong("a signed token has not two dots"));
    };
    for (what, at) in [
        ("a changed payload", first.saturating_add(2)),
        ("a changed signature", second.saturating_add(2)),
        (
            "a signature changed at its end",
            token.len().saturating_sub(2),
        ),
    ] {
        is(
            &verified(c, key, only, &changed(token, at)).map(|_| ()),
            &failed,
            what,
        )?;
    }
    // cut short, and with more after it
    let short = token
        .get(..token.len().saturating_sub(4))
        .unwrap_or_default();
    is(
        &verified(c, key, only, short).map(|_| ()),
        &failed,
        "a signature cut short",
    )?;
    let mut longer = token.to_vec();
    longer.extend_from_slice(b"AAAA");
    is(
        &verified(c, key, only, &longer).map(|_| ()),
        &failed,
        "a signature with more after it",
    )?;
    // by a verifier that accepts every algorithm but this one
    let others = Signing::ALL
        .into_iter()
        .filter(|other| *other != alg)
        .fold(Algs::NONE, Algs::with);
    match verified(c, key, others, token) {
        // the key does one of the others, and this is not it; or none
        Err(Error::Algorithm) => Ok(()),
        other => Err(Why::Wrong(format!(
            "an algorithm not accepted: {:?}",
            other.map(|_| ())
        ))),
    }
}

/// RS256 by a key that is `d` alone: A.2's signature, as C's
/// `test_jws_RS256_no_crt` has it.
pub(super) fn no_crt<C: Crypto>(c: &C) -> Checked {
    let mut store = Vec::new();
    let key = read(tokens::RFC_7515_A2_KEY_D_ALONE, &mut store)?;
    let token = signed(c, &key, Signing::Rs256, &Header::new(), JOE)?;
    is(
        &token.as_slice(),
        &tokens::RFC_7515_A2,
        "A.2's token by the key without its CRT terms",
    )
}

/// The algorithm is the key's and never the token's: a public key's own
/// text, used as an HMAC secret, forges nothing.
pub(super) fn confusion<C: Crypto>(c: &C) -> Checked {
    // the forger has the public key, as anyone has: `n`, as the secret
    let mut store = Vec::new();
    let public = read(tokens::RFC_7515_A2_KEY, &mut store)?.public()?;
    let Key::RsaPublic(rsa) = public.key() else {
        return Err(wrong("A.2's key is RSA"));
    };
    let secret = Jwk::new(Key::Oct(Oct::new(rsa.n())?))?;
    let forged = signed(
        c,
        &secret,
        Signing::Hs256,
        &Header::new(),
        br#"{"sub":"admin"}"#,
    )?;
    // which is a good HMAC, by that secret
    verified(c, &secret, Algs::NONE.with(Signing::Hs256), &forged)?;

    // even accepting everything, the key accepts RSA's alone
    let verifier = Verifier::new(c, &public, Algs::ALL)?;
    if verifier.accepts().has(Signing::Hs256) {
        return Err(wrong("an RSA key accepts HMAC"));
    }
    is(
        &verified(c, &public, Algs::ALL, &forged).map(|_| ()),
        &Err(Error::Algorithm),
        "an HMAC by an RSA public key's bytes",
    )?;
    is(
        &Verifier::new(c, &public, Algs::of(&[Signing::Hs256, Signing::Es256])).map(|_| ()),
        &Err(Error::Algorithm),
        "a verifier of an RSA key for what RSA does not do",
    )
}

/// What C signed, verified: the differential test against
/// `lws-crypto-jws`.
pub(super) fn c_signed<C: Crypto>(c: &C) -> Checked {
    for (name, token, key) in tokens::C_SIGNED {
        let alg = Signing::from_name(name).ok_or_else(|| wrong("an algorithm's name"))?;
        let mut store = Vec::new();
        let key = read(key, &mut store)?;
        let (said, payload) = verified(c, &key, Algs::NONE.with(alg), token)?;
        is(&said, &alg, "C's token's algorithm")?;
        is(
            &payload.as_slice(),
            &tokens::C_PAYLOAD,
            "C's token's payload",
        )?;
    }
    // C's flattened JSON, which has white space npro's has not
    let mut p256 = Vec::new();
    let verifying = read(
        include_bytes!("../../../npro-jose/tests/keys/c/ec-p256.public.json"),
        &mut p256,
    )?;
    let mut compact = vec![0u8; tokens::C_FLATTENED.len()];
    let mut scratch = Scratch::of(tokens::C_FLATTENED.len());
    let jws = Compact::from_flattened(tokens::C_FLATTENED, &mut compact, scratch.storage())?;
    let (_, payload) = verified(
        c,
        &verifying,
        Algs::NONE.with(Signing::Es256),
        jws.as_bytes(),
    )?;
    is(
        &payload.as_slice(),
        &tokens::C_PAYLOAD,
        "C's JSON's payload",
    )?;

    // C signs with a key that says it is for encryption, and verifies
    // with it; npro holds the key to what it says
    let (token, text) = tokens::C_SIGNED_BY_ENC;
    let mut p384 = Vec::new();
    let for_enc = read(text, &mut p384)?;
    is(
        &verified(c, &for_enc, Algs::ALL, token).map(|_| ()),
        &Err(Error::Refused(Refusal::Use)),
        "verifying by a key that is for encryption",
    )?;
    is(
        &Signer::new(c, &for_enc, Signing::Es384).map(|_| ()),
        &Err(Error::Refused(Refusal::Use)),
        "signing by a key that is for encryption",
    )
}

/// A JWT signed and validated: C's `test_jws_ES512`'s second half, and
/// the claims held to.
pub(super) fn token<C: Crypto>(c: &C) -> Checked {
    let mut store = Vec::new();
    let key = read(tokens::RFC_7515_A4_KEY, &mut store)?;
    let signer = Signer::new(c, &key, Signing::Es512)?;
    let verifier = Verifier::new(c, &key, Algs::NONE.with(Signing::Es512))?;
    let now = NumericDate::new(1_800_000_000);
    // C's test's claims
    let claims = Claims::new()
        .with_iss("warmcat.com")
        .with_aud("https://libwebsockets.org/sai")
        .with_iat(now)
        .with_nbf(now)
        .with_exp(now.after(600))
        .with_sub("manage");
    let header = Header::new().with_typ("JWT").with_kid("a.4");
    let mut text = vec![0u8; 1024];
    let n = jwt::sign(c, &signer, &header, &claims, &mut text)?;
    let text = text.get(..n).unwrap_or_default();

    let expect = Expect::at(now.after(30))
        .with_iss("warmcat.com")
        .with_aud("https://libwebsockets.org/sai");
    let mut out = vec![0u8; text.len()];
    let mut scratch = Scratch::new();
    let got = jwt::validate(c, &verifier, text, &expect, &mut out, scratch.storage())?;
    is(&got.header, &header, "a token's header")?;
    is(&got.claims.sub(), &Some("manage"), "a token's subject")?;
    is(&got.claims.exp(), &Some(now.after(600)), "a token's end")?;
    is(
        &got.claims.aud().collect::<Vec<_>>(),
        &vec!["https://libwebsockets.org/sai"],
        "a token's audience",
    )?;
    is(
        &got.payload,
        &&br#"{"aud":"https://libwebsockets.org/sai","exp":1800000600,"iat":1800000000,"iss":"warmcat.com","nbf":1800000000,"sub":"manage"}"#[..],
        "a token's payload",
    )?;

    let validate = |expected: Expect<'_>, token: &[u8]| {
        let mut room = vec![0u8; token.len()];
        let mut parsing = Scratch::new();
        jwt::validate(c, &verifier, token, &expected, &mut room, parsing.storage()).map(|_| ())
    };
    for (what, expected, want) in [
        (
            "a token at its end",
            Expect::at(now.after(600)),
            Error::Expired,
        ),
        (
            "a token before its time",
            Expect::at(NumericDate::new(now.secs().saturating_sub(1))),
            Error::NotYet,
        ),
        (
            "a token from another issuer",
            expect.with_iss("warmcat.co"),
            Error::Claim(Member::Iss),
        ),
        (
            "a token for another audience",
            expect.with_aud("https://libwebsockets.org/"),
            Error::Claim(Member::Aud),
        ),
    ] {
        is(&validate(expected, text), &Err(want), what)?;
    }
    is(
        &validate(Expect::at(now.after(629)).with_leeway(30), text),
        &Ok(()),
        "a token within the leeway of its end",
    )?;
    // changed, it is not read at all
    is(
        &validate(expect, &changed(text, text.len().saturating_sub(3))),
        &Err(Error::Signature),
        "a token that was changed",
    )?;
    // and one that never ends is not taken
    let endless = signed(
        c,
        &key,
        Signing::Es512,
        &header,
        br#"{"iss":"warmcat.com"}"#,
    )?;
    is(
        &validate(Expect::at(now), &endless),
        &Err(Error::Missing(Member::Exp)),
        "a token with no end",
    )
}
