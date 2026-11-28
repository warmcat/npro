//! The jwk target: npro-jose's reading of a key, and of a set of them.

use npro_jose::jwa::{Alg, Signing};
use npro_jose::jwk::{self, Jwk, KeyOp, Keys, Part};
use npro_json::Storage;

use crate::targets::{control, finding};

const TARGET: &str = "jwk";

/// What a store is filled with before a key is read into it.
const UNTOUCHED: u8 = 0xa5;

/// Room for any key written: 4096 bits of RSA with every part, and a
/// `kid` of nothing but characters that are escaped.
const WRITTEN_MAX: usize = 8192;

/// A key that was read, written and read again, which must be the same
/// key; and its public half, which must be what the whole writes as
/// public.
fn round_trip(key: &Jwk<'_>) {
    let mut text = vec![0u8; WRITTEN_MAX];
    let n = match key.write(Part::Private, &mut text) {
        Ok(n) => n,
        Err(e) => finding(
            TARGET,
            format_args!("a key that was read is not written: {e}"),
        ),
    };
    let written = text.get(..n).unwrap_or_default();
    let (mut token, mut names) = (vec![0u8; jwk::TOKEN_LEN], vec![0u8; jwk::NAMES_LEN]);
    let mut store = vec![0u8; jwk::STORE_MAX];
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    match Jwk::from_json(written, &mut store, scratch) {
        Ok(again) if again == *key => {}
        Ok(again) => finding(
            TARGET,
            format_args!("read {key:?}, wrote it, and read {again:?}"),
        ),
        Err(e) => finding(
            TARGET,
            format_args!(
                "what was written is refused, {e}: {}",
                String::from_utf8_lossy(written)
            ),
        ),
    }

    let mut public = vec![0u8; WRITTEN_MAX];
    let mut by_half = vec![0u8; WRITTEN_MAX];
    let whole = key.write(Part::Public, &mut public);
    let half = key
        .public()
        .and_then(|p| p.write(Part::Private, &mut by_half));
    if whole != half || public != by_half {
        finding(
            TARGET,
            format_args!("the public part written is not the public key written: {key:?}"),
        );
    }
    if key.key().is_secret() == (key.key().public() == Ok(*key.key())) {
        finding(
            TARGET,
            format_args!("secret, and its own public half: {key:?}"),
        );
    }
    // asking is all a key's metadata is for: it answers, whatever it holds
    for op in KeyOp::ALL {
        let _ = key.permits(op, Alg::Signing(Signing::Hs256));
    }
}

/// One key read from `json`, with scratch and a store of these sizes.
fn one(json: &[u8], token_len: usize, store_len: usize) {
    let (mut token, mut names) = (vec![UNTOUCHED; token_len], vec![0u8; jwk::NAMES_LEN]);
    let mut store = vec![UNTOUCHED; store_len];
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let read = Jwk::from_json(json, &mut store, scratch).map(|key| round_trip(&key));
    if read.is_err() && store.iter().any(|b| *b != 0 && *b != UNTOUCHED) {
        finding(TARGET, format_args!("refused, and left in the store"));
    }
    if token.iter().any(|b| *b != 0) {
        finding(TARGET, format_args!("the scratch was not wiped"));
    }
}

/// A key, and a set of keys.
///
/// The first byte's top bit gives the parser 40 bytes for a string, and
/// the next a store of 48 bytes, so that both limits are within reach.
/// What is read as a key is written and must read back the same; what
/// is refused must leave nothing in the store; either way the scratch is
/// wiped.  As a set, each key given must be an object's text from the
/// input, and is read as one.
pub fn jwk(data: &[u8]) {
    let (c, json) = control(data);
    let token_len = if c & 0x80 == 0 { jwk::TOKEN_LEN } else { 40 };
    let store_len = if c & 0x40 == 0 { jwk::STORE_MAX } else { 48 };
    one(json, token_len, store_len);

    let (mut token, mut names) = (vec![UNTOUCHED; token_len], vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: &mut token[..],
        names: &mut names[..],
    };
    let Ok(keys) = Keys::new(json, scratch) else {
        return;
    };
    let mut total = 0usize;
    for key in keys {
        let Ok(text) = key else {
            break;
        };
        total = total.saturating_add(text.len());
        if !matches!(text, [b'{', .., b'}']) || total > json.len() {
            finding(
                TARGET,
                format_args!("a set gave what is not one of its objects: {text:?}"),
            );
        }
        one(text, token_len, store_len);
    }
    if token.iter().any(|b| *b != 0) {
        finding(TARGET, format_args!("a set's scratch was not wiped"));
    }
}
