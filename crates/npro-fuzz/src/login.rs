//! The login target: npro-login's reading of a request's cookies and of
//! a session's claims, and its guard with nothing to verify by.

use npro_gencrypto::NoCrypto;
use npro_jose::jwk::{Jwk, Key, Oct};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::{
    Anonymous, Config, Guard, Level, Rule, Session, State, TOKEN_MAX, Verdict, Why, Work, cookie,
};

use crate::targets::{control, finding};

const TARGET: &str = "login";
const COOKIE: &str = "auth_session";
const SERVICE: &str = "sai";
const SECRET: [u8; 32] = [7; 32];

/// A `Cookie` header: each value found is a part of it with no `;` in
/// it, and with no library none of them is a session.
fn cookies(header: &[u8], small: bool) {
    let within = header.as_ptr_range();
    let mut found = 0usize;
    for value in cookie::named(header, COOKIE) {
        let at = value.as_ptr_range();
        if !value.is_empty() && (at.start < within.start || at.end > within.end) {
            finding(TARGET, format_args!("a value from outside its header"));
        }
        if value.contains(&b';') {
            finding(TARGET, format_args!("a value that is more than one"));
        }
        found = found.saturating_add(1);
    }
    if found > header.split(|b| *b == b';').count() {
        finding(TARGET, format_args!("more cookies than there are"));
    }

    let Ok(key) = Oct::new(&SECRET).and_then(|k| Jwk::new(Key::Oct(k))) else {
        finding(TARGET, format_args!("32 bytes are not a key"));
    };
    let Ok(guard) = Guard::new(&NoCrypto, &key, Config::new(COOKIE)) else {
        finding(TARGET, format_args!("a symmetric key guards nothing"));
    };
    let room = if small { 48 } else { TOKEN_MAX };
    let (mut out, mut token, mut names) = (vec![0u8; room], vec![0u8; 64], vec![0u8; 256]);
    let mut work = Work {
        out: &mut out,
        json: Storage {
            token: &mut token,
            names: &mut names,
        },
    };
    let now = NumericDate::new(1_800_000_000);
    for (anonymous, want) in [
        (Anonymous::Refused, None),
        (Anonymous::Allowed, Some(State::Anonymous)),
    ] {
        let Ok(rule) = Rule::new(SERVICE, Level::new(1), anonymous) else {
            finding(TARGET, format_args!("a service is not one"));
        };
        // the header as one, and as two
        let halves = header.split_at(header.len() / 2);
        for jar in [&[header][..], &[halves.0, halves.1]] {
            let got = match guard.check(&NoCrypto, jar.iter().copied(), &rule, now, &mut work) {
                Verdict::Pass(who) if who.user().is_none() => Some(who.state()),
                Verdict::Pass(who) => {
                    finding(TARGET, format_args!("somebody, with no library: {who:?}"))
                }
                Verdict::Refuse(Why::NoSession) => None,
                Verdict::Refuse(Why::NoGrant) => {
                    finding(TARGET, format_args!("a session, with no library"))
                }
            };
            if got != want {
                finding(TARGET, format_args!("{anonymous:?}: {got:?}"));
            }
        }
    }
}

/// A session's claims: read the same whatever room the parser has, and
/// a level that is one of the two grants read.
fn claims(payload: &[u8], small: bool) {
    let read = |token: usize, names: usize| {
        let (mut token, mut names) = (vec![0u8; token], vec![0u8; names]);
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        Session::read(payload, SERVICE, scratch)
    };
    let roomy = read(
        payload.len().max(16),
        payload.len().saturating_mul(4).max(64),
    );
    if let Ok(session) = roomy {
        let granted = session.granted();
        if granted.level() != granted.named().or(granted.any()) {
            finding(
                TARGET,
                format_args!("a level of neither grant: {session:?}"),
            );
        }
    }
    if small {
        // with less room it is the same session, or refused
        if let (Ok(tight), Ok(session)) = (read(16, 64), roomy) {
            if tight != session {
                finding(TARGET, format_args!("{tight:?} and {session:?}"));
            }
        }
    } else if read(payload.len().max(16).saturating_mul(2), 4096) != roomy && payload.len() < 512 {
        finding(TARGET, format_args!("read two ways with room for both"));
    }
}

/// A request's cookies, or a session's claims.
///
/// The first byte's low bit says which the rest is: a `Cookie` header,
/// or the JSON of a token's payload.  Its top bit gives the work less
/// room.
///
/// Each cookie found is a part of its header; with no crypto library
/// no cookie is a session, so a route that asks for one refuses and one
/// that lets anyone look passes them as nobody, the header whole or in
/// two; and claims are read the same whatever room the parser has, or
/// refused.
pub fn login(data: &[u8]) {
    let (c, rest) = control(data);
    let small = c & 0x80 != 0;
    if c & 1 == 0 {
        cookies(rest, small);
    } else {
        claims(rest, small);
    }
}
