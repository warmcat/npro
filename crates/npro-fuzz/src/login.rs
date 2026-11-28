//! The login target: npro-login's reading of a request's cookies, of a
//! session's claims, of a token request's answer and of a login come
//! back, and its guard with nothing to verify by.

use npro_gencrypto::NoCrypto;
use npro_jose::jwk::{Jwk, Key, Oct};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::flow::{self, Callback, Client, Sealing};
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

/// The auth server's answer to a token request: the same token
/// whatever room there is for it, or refused, and never an empty one.
fn answer(json: &[u8], small: bool) {
    let read = |room: usize, token: usize, names: usize| {
        let (mut out, mut token, mut names) = (vec![0u8; room], vec![0u8; token], vec![0u8; names]);
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        flow::access_token(json, &mut out, scratch).map(str::to_owned)
    };
    let all = json.len().max(16);
    let roomy = read(all, all, all.saturating_mul(4).max(64));
    if let Ok(token) = &roomy {
        if token.is_empty() || token.len() > json.len() {
            finding(TARGET, format_args!("a token of {} bytes", token.len()));
        }
    }
    let tight = if small {
        read(24, 24, 64)
    } else {
        read(all.saturating_mul(2), all.saturating_mul(2), 4096)
    };
    match (&tight, &roomy) {
        (Ok(a), Ok(b)) if a != b => finding(TARGET, format_args!("{a:?} and {b:?}")),
        (Ok(a), Err(e)) => finding(TARGET, format_args!("{a:?}, that was refused: {e}")),
        (Err(e), Ok(_)) if !small && json.len() < 512 => {
            finding(TARGET, format_args!("refused with room for it: {e}"))
        }
        (Ok(_) | Err(_), Ok(_) | Err(_)) => {}
    }
}

/// A login come back: the first line is its cookie, and the rest the
/// callback's arguments, `&` between them.  With no library nothing
/// was sealed, so none is a login begun here, and nothing is left of
/// one in the room it had; nor is one begun, wherever it was going.
fn returned(data: &[u8], small: bool) {
    let key = Sealing::from_key(SECRET);
    let now = NumericDate::new(1_800_000_000);
    let at = data.iter().position(|b| *b == b'\n').unwrap_or(data.len());
    let (jar, args) = data.split_at(at);
    let args = args.get(1..).unwrap_or_default();
    let mut out = vec![0xffu8; if small { 64 } else { 2048 }];
    if let Ok(callback) = Callback::of(args.split(|b| *b == b'&')) {
        for issuer in [Issuer::Any, Issuer::Held] {
            out.fill(0xff);
            let client = client(issuer);
            if let Ok(got) = flow::finish(
                &NoCrypto,
                &key,
                &client,
                &callback,
                Some(jar),
                now,
                &mut out,
            ) {
                finding(TARGET, format_args!("came back, with no library: {got:?}"));
            }
            if out.iter().any(|b| *b != 0) {
                finding(TARGET, format_args!("something left of a login refused"));
            }
        }
    }
    out.fill(0xff);
    if let Ok(got) = flow::begin(&NoCrypto, &key, &client(Issuer::Any), data, now, &mut out) {
        finding(TARGET, format_args!("begun, with no library: {got:?}"));
    }
}

/// Whose callbacks a client takes.
#[derive(Clone, Copy)]
enum Issuer {
    /// Anyone's.
    Any,
    /// Those that say they are the auth server's.
    Held,
}

/// The site, as a client of the auth server.
fn client(issuer: Issuer) -> Client<'static> {
    let client = Client::new(
        "https://auth.example/api/authorize",
        "npro-rs",
        "https://npro.rs/oauth/callback",
    );
    let client = match issuer {
        Issuer::Any => client,
        Issuer::Held => client.and_then(|c| c.with_issuer("https://auth.example")),
    };
    let Ok(client) = client else {
        finding(TARGET, format_args!("a client is not one"));
    };
    client
}

/// A request's cookies, a session's claims, a token request's answer,
/// or a login come back.
///
/// The first byte's low two bits say which the rest is: a `Cookie`
/// header, the JSON of a token's payload, the JSON a token request is
/// answered with, or a login's cookie on a line and then its
/// callback's arguments.  Its top bit gives the work less room.
///
/// Each cookie found is a part of its header; with no crypto library
/// no cookie is a session, so a route that asks for one refuses and one
/// that lets anyone look passes them as nobody, the header whole or in
/// two; claims are read the same whatever room the parser has, or
/// refused, and so is an answer's access token; and no callback is a
/// login come back, nothing having been sealed, with nothing left of it
/// where it was worked on.
pub fn login(data: &[u8]) {
    let (c, rest) = control(data);
    let small = c & 0x80 != 0;
    match c & 3 {
        0 => cookies(rest, small),
        1 => claims(rest, small),
        2 => answer(rest, small),
        _ => returned(rest, small),
    }
}
