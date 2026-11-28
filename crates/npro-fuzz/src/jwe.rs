//! The jwe target: npro-jose's reading of a JWE, compact and as JSON,
//! and of its header.

use npro_core::base64::url;
use npro_gencrypto::NoCrypto;
use npro_jose::Error;
use npro_jose::jwe::{self, Compact, Decrypter, Encs, KeyAlgs};
use npro_jose::jwk::{self, Jwk, Key, Oct};
use npro_jose::jws::{PROTECTED_MAX, TYPE_MAX};
use npro_json::Storage;

use crate::targets::{control, finding};

const TARGET: &str = "jwe";

/// The sizes the control byte chooses.
#[derive(Clone, Copy)]
struct Sizes {
    token: usize,
    store: usize,
}

/// What a header was read as must be within what a header may be.
fn header(jwe: &Compact<'_>, sizes: Sizes) {
    let (mut token, mut names) = (vec![0u8; sizes.token], vec![0u8; jwk::NAMES_LEN]);
    let mut store = vec![0u8; sizes.store];
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let Ok(said) = jwe.header(&mut store, scratch) else {
        return;
    };
    let within = |text: Option<&str>, max: usize| text.is_none_or(|t| t.len() <= max);
    let h = said.header();
    if !within(h.kid(), jwk::KID_MAX)
        || !within(h.typ(), TYPE_MAX)
        || !within(h.cty(), TYPE_MAX)
        || said.apu().len() > jwe::PARTY_MAX
        || said.apv().len() > jwe::PARTY_MAX
    {
        finding(TARGET, format_args!("a header past its limits: {said:?}"));
    }
    let kept = [h.kid(), h.typ(), h.cty()]
        .into_iter()
        .flatten()
        .fold(0usize, |n, t| n.saturating_add(t.len()))
        .saturating_add(said.apu().len())
        .saturating_add(said.apv().len());
    if kept > sizes.store {
        finding(TARGET, format_args!("a header kept more than its store"));
    }
    // a sender's key that was read is a whole point of its curve
    let whole = |epk: &npro_gencrypto::EcPublic<'_>| {
        epk.x().len() == epk.curve().size() && epk.y().len() == epk.curve().size()
    };
    if said.epk().is_some_and(|epk| !whole(&epk)) {
        finding(TARGET, format_args!("a sender's key not of its curve"));
    }
    undecrypted(jwe, &said);
}

/// With no library nothing decrypts, and nothing is left where it would
/// have been.
fn undecrypted(jwe: &Compact<'_>, said: &jwe::Protected<'_>) {
    const SECRETS: [&[u8]; 3] = [&[7; 16], &[7; 32], &[7; 64]];
    for secret in SECRETS {
        let Ok(key) = Oct::new(secret).and_then(|k| Jwk::new(Key::Oct(k))) else {
            finding(TARGET, format_args!("bytes are not a key"));
        };
        let Ok(decrypter) = Decrypter::new(&NoCrypto, &key, KeyAlgs::ALL, Encs::ALL) else {
            finding(TARGET, format_args!("a symmetric key decrypts nothing"));
        };
        let room = jwe.decrypt_len().unwrap_or(jwe.as_bytes().len());
        let mut out = vec![0xffu8; room];
        let opened = jwe
            .decrypt(&NoCrypto, &decrypter, said, &mut out)
            .map(<[u8]>::len);
        match opened {
            Ok(n) => finding(TARGET, format_args!("decrypted with no library: {n} bytes")),
            Err(_) if out.iter().any(|b| *b != 0) => {
                finding(TARGET, format_args!("what did not decrypt is left"));
            }
            Err(_) => {}
        }
    }
}

/// A compact JWE: it is its own bytes, and through JSON it is itself.
fn compact(text: &[u8], sizes: Sizes) {
    let Ok(jwe) = Compact::parse(text) else {
        return;
    };
    if jwe.as_bytes() != text || text.split(|b| *b == b'.').count() != 5 {
        finding(TARGET, format_args!("not the five parts it was given"));
    }
    header(&jwe, sizes);

    let in_alphabet = text
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    let mut json = vec![0u8; text.len().saturating_add(96)];
    let n = match jwe.write_flattened(&mut json) {
        Ok(n) if in_alphabet => n,
        Ok(_) => finding(TARGET, format_args!("written, and not base64url")),
        // a part that is not base64url is not written
        Err(Error::Encoding(_)) if !in_alphabet => return,
        Err(e) => finding(TARGET, format_args!("a JWE is not written as JSON: {e}")),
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

/// Flattened JSON: what it is made into is a compact JWE no longer than
/// it, of its own strings.
fn flattened(json: &[u8], sizes: Sizes) {
    let (mut token, mut names) = (vec![0u8; sizes.token], vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let mut out = vec![0u8; json.len()];
    let Ok(jwe) = Compact::from_flattened(json, &mut out, scratch) else {
        return;
    };
    let text = jwe.as_bytes().to_vec();
    if text.len() >= json.len() {
        finding(TARGET, format_args!("a JWE longer than the JSON it was in"));
    }
    compact(&text, sizes);
}

/// A header's JSON, made the header of a JWE: the parser is reached
/// without the fuzzer having to find base64.
fn header_json(json: &[u8], sizes: Sizes) {
    // no header at all is no JWE, and there is nothing to parse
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
    // a key that might be wrapped, an iv and a tag of GCM's lengths
    text.extend_from_slice(
        b".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA",
    );
    let Ok(jwe) = Compact::parse(&text) else {
        finding(TARGET, format_args!("five parts of base64url are no JWE"));
    };
    header(&jwe, sizes);
    // and in a store that holds anything, it is read or refused the same
    // whatever else there is room for
    let read = |token: usize| {
        let (mut token, mut names) = (vec![0u8; token], vec![0u8; jwk::NAMES_LEN]);
        let mut store = vec![
            0u8;
            jwk::KID_MAX
                .saturating_add(TYPE_MAX.saturating_mul(2))
                .saturating_add(jwe::PARTY_MAX.saturating_mul(2))
        ];
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        jwe.header(&mut store, scratch)
            .map(|said| format!("{said:?}"))
    };
    let (once, more) = (read(PROTECTED_MAX), read(PROTECTED_MAX.saturating_mul(2)));
    if once != more {
        finding(
            TARGET,
            format_args!("a header read two ways: {once:?}, {more:?}"),
        );
    }
}

/// A JWE, or its header.
///
/// The first byte's low two bits say what the rest is: a compact JWE,
/// flattened JSON, or (either of the other two) a header's JSON, which
/// is made a JWE's header, so that the fuzzer need not find base64.
/// Its top bit gives the parser 40 bytes for a string, and the next a
/// store of 16 bytes for what is kept.
///
/// A compact JWE is its own bytes, and written as JSON reads back as
/// itself; what is read of a header is within its limits, and a
/// sender's key in it is a whole point of its curve; a header is read
/// the same whatever room there is; and with no crypto library nothing
/// decrypts, and nothing is left where the plaintext would have been.
pub fn jwe(data: &[u8]) {
    let (c, rest) = control(data);
    let sizes = Sizes {
        token: if c & 0x80 == 0 { PROTECTED_MAX } else { 40 },
        store: if c & 0x40 == 0 { 640 } else { 16 },
    };
    match c & 3 {
        0 => compact(rest, sizes),
        1 => flattened(rest, sizes),
        _ => header_json(rest, sizes),
    }
}
