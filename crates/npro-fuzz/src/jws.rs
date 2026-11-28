//! The jws target: npro-jose's reading of a JWS, compact and as JSON,
//! of its header, and of a JWT's claims.

use npro_core::base64::url;
use npro_gencrypto::NoCrypto;
use npro_jose::jwk::{self, Jwk, Key, Oct};
use npro_jose::jws::{self, Algs, Compact, Verifier};
use npro_jose::jwt::{self, Claims, Expect, NumericDate};
use npro_jose::{Error, Member};
use npro_json::Storage;

use crate::targets::{control, finding};

const TARGET: &str = "jws";

/// The sizes the control byte chooses.
#[derive(Clone, Copy)]
struct Sizes {
    token: usize,
    store: usize,
}

/// What a header was read as must be within what a header may be.
fn header(jws: &Compact<'_>, sizes: Sizes) {
    let (mut token, mut names) = (vec![0u8; sizes.token], vec![0u8; jwk::NAMES_LEN]);
    let mut store = vec![0u8; sizes.store];
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let Ok((_, said)) = jws.header(&mut store, scratch) else {
        return;
    };
    let within = |text: Option<&str>, max: usize| text.is_none_or(|t| t.len() <= max);
    if !within(said.kid(), jwk::KID_MAX)
        || !within(said.typ(), jws::TYPE_MAX)
        || !within(said.cty(), jws::TYPE_MAX)
    {
        finding(TARGET, format_args!("a header past its limits: {said:?}"));
    }
    let kept = [said.kid(), said.typ(), said.cty()]
        .into_iter()
        .flatten()
        .fold(0usize, |n, t| n.saturating_add(t.len()));
    if kept > sizes.store {
        finding(TARGET, format_args!("a header kept more than its store"));
    }
}

/// With no library nothing verifies, and nothing is given.
fn unverified(jws: &Compact<'_>, text: &[u8]) {
    const SECRET: [u8; 64] = [7; 64];
    let Ok(key) = Oct::new(&SECRET).and_then(|k| Jwk::new(Key::Oct(k))) else {
        finding(TARGET, format_args!("64 bytes are not a key"));
    };
    let Ok(verifier) = Verifier::new(&NoCrypto, &key, Algs::ALL) else {
        finding(TARGET, format_args!("a symmetric key verifies nothing"));
    };
    let mut out = vec![0u8; text.len()];
    for alg in verifier.accepts().iter() {
        match jws.verify(&NoCrypto, &verifier, alg, &mut out) {
            Err(Error::Signature | Error::Crypto(_)) => {}
            other => finding(TARGET, format_args!("with no library: {other:?}")),
        }
    }
    let (mut token, mut names) = (vec![0u8; jws::PROTECTED_MAX], vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let expect = Expect::at(NumericDate::new(0));
    if let Ok(got) = jwt::validate(&NoCrypto, &verifier, text, &expect, &mut out, scratch) {
        finding(TARGET, format_args!("validated with no library: {got:?}"));
    }
}

/// A compact JWS: it is its own bytes, and through JSON it is itself.
fn compact(text: &[u8], sizes: Sizes) {
    let Ok(jws) = Compact::parse(text) else {
        return;
    };
    if jws.as_bytes() != text || text.split(|b| *b == b'.').count() != 3 {
        finding(TARGET, format_args!("not the three parts it was given"));
    }
    header(&jws, sizes);
    unverified(&jws, text);

    let in_alphabet = text
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    let mut json = vec![0u8; text.len().saturating_add(64)];
    let n = match jws.write_flattened(&mut json) {
        Ok(n) if in_alphabet => n,
        Ok(_) => finding(TARGET, format_args!("written, and not base64url")),
        // a part that is not base64url is not written
        Err(Error::Encoding(_)) if !in_alphabet => return,
        Err(e) => finding(TARGET, format_args!("a JWS is not written as JSON: {e}")),
    };
    let written = json.get(..n).unwrap_or_default();
    // room for the longest part, and for a member's name
    let (mut token, mut names) = (vec![0u8; text.len().max(16)], vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let mut back = vec![0u8; n];
    match Compact::from_flattened(written, &mut back, scratch) {
        Ok(again) if again.as_bytes() == text => {}
        other => finding(
            TARGET,
            format_args!(
                "written as {}, read as {other:?}",
                String::from_utf8_lossy(written)
            ),
        ),
    }
}

/// Flattened JSON: what it is made into is a compact JWS no longer than
/// it, of its own three strings.
fn flattened(json: &[u8], sizes: Sizes) {
    let (mut token, mut names) = (vec![0u8; sizes.token], vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let mut out = vec![0u8; json.len()];
    let Ok(jws) = Compact::from_flattened(json, &mut out, scratch) else {
        return;
    };
    let text = jws.as_bytes().to_vec();
    if text.len() >= json.len() {
        finding(TARGET, format_args!("a JWS longer than the JSON it was in"));
    }
    compact(&text, sizes);
}

/// A header's JSON, made the header of a token: the parser is reached
/// without the fuzzer having to find base64.
fn header_json(json: &[u8], sizes: Sizes) {
    // no header at all is no JWS, and there is nothing to parse
    let Some(len) = url::encoded_len(json.len()).filter(|len| *len > 0) else {
        return;
    };
    let mut text = vec![0u8; len];
    if url::encode(json, &mut text).is_err() {
        finding(
            TARGET,
            format_args!("base64url does not fit its own length"),
        );
    }
    text.extend_from_slice(b".e30.AQ");
    let Ok(jws) = Compact::parse(&text) else {
        finding(TARGET, format_args!("three parts of base64url are no JWS"));
    };
    header(&jws, sizes);
    // and in a store that holds anything, it is read or refused the same
    // whatever else there is room for
    let read = |token: usize| {
        let (mut token, mut names) = (vec![0u8; token], vec![0u8; jwk::NAMES_LEN]);
        let mut store = vec![0u8; jwk::KID_MAX.saturating_add(jws::TYPE_MAX.saturating_mul(2))];
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        jws.header(&mut store, scratch).map(|(alg, said)| {
            (
                alg,
                said.kid().map(String::from),
                said.typ().map(String::from),
                said.cty().map(String::from),
            )
        })
    };
    let (once, more) = (
        read(jws::PROTECTED_MAX),
        read(jws::PROTECTED_MAX.saturating_mul(2)),
    );
    if once != more {
        finding(
            TARGET,
            format_args!("a header read two ways: {once:?}, {more:?}"),
        );
    }
}

/// A JWT's claims: what is read is written, and reads back the same.
fn claims(json: &[u8], sizes: Sizes) {
    let (mut token, mut names) = (vec![0u8; sizes.token], vec![0u8; jwk::NAMES_LEN]);
    let mut store = vec![0u8; sizes.store.saturating_mul(64)];
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let Ok(read) = Claims::read(json, &mut store, scratch) else {
        return;
    };
    if read.aud().count() > jwt::AUD_MAX
        || read.aud().any(|a| a.len() > jwt::CLAIM_MAX)
        || [read.iss(), read.sub(), read.jti()]
            .into_iter()
            .flatten()
            .any(|t| t.len() > jwt::CLAIM_MAX)
    {
        finding(TARGET, format_args!("claims past their limits: {read:?}"));
    }
    // whether it is good is answered, whatever it says
    for now in [0, 1_300_819_380, u64::MAX] {
        let expect = Expect::at(NumericDate::new(now)).with_leeway(u32::MAX);
        match read.check(&expect.with_iss("joe").with_aud("")) {
            Ok(())
            | Err(
                Error::Missing(Member::Iss | Member::Aud | Member::Exp)
                | Error::Claim(Member::Iss | Member::Aud)
                | Error::Expired
                | Error::NotYet,
            ) => {}
            Err(e) => finding(TARGET, format_args!("claims checked: {e}")),
        }
    }

    // every claim at its longest, each byte escaped
    let mut text = vec![0u8; 32768];
    let n = match read.write(&mut text) {
        Ok(n) => n,
        Err(e) => finding(TARGET, format_args!("claims read are not written: {e}")),
    };
    let written = text.get(..n).unwrap_or_default();
    let (mut token2, mut names2) = (vec![0u8; 4096], vec![0u8; jwk::NAMES_LEN]);
    let mut store2 = vec![0u8; 8192];
    let scratch2 = Storage {
        token: &mut token2[..],
        names: &mut names2[..],
    };
    match Claims::read(written, &mut store2, scratch2) {
        Ok(again) if again == read => {}
        other => finding(
            TARGET,
            format_args!(
                "read {read:?}, wrote {}, read {other:?}",
                String::from_utf8_lossy(written)
            ),
        ),
    }
}

/// A JWS, its header, or a JWT's claims.
///
/// The first byte's low two bits say what the rest is: a compact JWS,
/// flattened JSON, a header's JSON (which is made a token's header, so
/// that the fuzzer need not find base64), or a payload's claims.  Its
/// top bit gives the parser 40 bytes for a string, and the next a store
/// of 16 bytes for what is kept.
///
/// A compact JWS is its own bytes, and written as JSON reads back as
/// itself; what is read of a header or of claims is within its limits;
/// claims read are written, and read back the same; a header is read
/// the same whatever room there is; and with no crypto library nothing
/// verifies.
pub fn jws(data: &[u8]) {
    let (c, rest) = control(data);
    let sizes = Sizes {
        token: if c & 0x80 == 0 {
            jws::PROTECTED_MAX
        } else {
            40
        },
        store: if c & 0x40 == 0 { 640 } else { 16 },
    };
    match c & 3 {
        0 => compact(rest, sizes),
        1 => flattened(rest, sizes),
        2 => header_json(rest, sizes),
        _ => claims(rest, sizes),
    }
}
