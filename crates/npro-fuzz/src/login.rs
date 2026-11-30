//! The login target: npro-login's reading of a request's cookies, of a
//! session's claims, of a token request's answer, of a login come
//! back, of what a page asks and of a provider's ID token, and its
//! guard with nothing to verify by.

use npro_gencrypto::NoCrypto;
use npro_jose::jwk::{Jwk, Key, Oct};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::flow::{self, Callback, Client, Sealing};
use npro_login::openid::{self, Said};
use npro_login::page::{self, Asks, LogsIn};
use npro_login::{
    Anonymous, Config, Guard, Level, Rule, SUB_MAX, Session, State, TOKEN_MAX, Verdict, Who, Why,
    Work, cookie,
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

/// One of the tokens of a token request's answer, read from it.
type Reads =
    for<'o> fn(&[u8], &'o mut [u8], Storage<&mut [u8]>) -> Result<&'o str, npro_login::Error>;

/// The auth server's answer to a token request: of its access token,
/// and of the ID token a provider's has, each the same token whatever
/// room there is for it, or refused, and never an empty one.
fn answer(json: &[u8], small: bool) {
    let readers: [Reads; 2] = [flow::access_token, flow::id_token];
    for reads in readers {
        answered(json, small, reads);
    }
}

/// [`answer`], for one of the answer's tokens.
fn answered(json: &[u8], small: bool, reads: Reads) {
    let read = |room: usize, token: usize, names: usize| {
        let (mut out, mut token, mut names) = (vec![0u8; room], vec![0u8; token], vec![0u8; names]);
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        reads(json, &mut out, scratch).map(str::to_owned)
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

/// A provider's ID token: the first line is the login's nonce, and the
/// rest the token, or the JSON of its payload.  As a token, the key it
/// names is one of its header's own, no longer than the token; with no
/// library nothing verifies, so what its claims say is read of the
/// payload as it is: the same whatever room the parser has, or
/// refused, and an address is one a header can carry, in lower case.
fn provided(data: &[u8], small: bool) {
    let (nonce, rest) = match data.iter().position(|b| *b == b'\n') {
        Some(at) => (
            data.get(..at).unwrap_or_default(),
            data.get(at.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (&b""[..], data),
    };
    let nonce = core::str::from_utf8(nonce).unwrap_or("n");

    let room = if small { 32 } else { rest.len().max(64) };
    let (mut store, mut text, mut open) = (vec![0u8; room], vec![0u8; room], vec![0u8; 256]);
    let for_header = Storage {
        token: &mut text[..],
        names: &mut open[..],
    };
    if let Ok(Some(kid)) = openid::kid(rest, &mut store, for_header) {
        if kid.len() > rest.len() {
            finding(TARGET, format_args!("a key's name of {} bytes", kid.len()));
        }
    }

    let read = |token: usize, names: usize| {
        let (mut token, mut names) = (vec![0u8; token], vec![0u8; names]);
        let scratch = Storage {
            token: &mut token[..],
            names: &mut names[..],
        };
        Said::read(rest, nonce, "an-id", scratch)
    };
    let roomy = read(rest.len().max(16), rest.len().saturating_mul(4).max(64));
    if let Ok(said) = &roomy {
        if let Some(email) = said.email() {
            let carried = email
                .bytes()
                .all(|b| matches!(b, 0x20..=0x7e) && !b.is_ascii_uppercase());
            if email.is_empty() || email.len() > SUB_MAX || !carried {
                finding(TARGET, format_args!("an address {email:?}"));
            }
        }
    }
    if small {
        // with less room it says the same, or is refused
        if let (Ok(tight), Ok(said)) = (read(16, 64), roomy) {
            if tight != said {
                finding(TARGET, format_args!("{tight:?} and {said:?}"));
            }
        }
    } else if read(rest.len().max(16).saturating_mul(2), 4096) != roomy && rest.len() < 512 {
        finding(TARGET, format_args!("read two ways with room for both"));
    }
}

/// What a request asks of its guard, a line each: its path, and its
/// `Sec-Fetch-Site`, `Origin` and `Host`, an empty line for one it has
/// not.  A name of the guard's is the path's last segment whole; a
/// request is the site's own only as the browser said, by the site or,
/// with nothing said of that, by an origin that is the host; and
/// nobody's status is written, or does not fit.
fn asks(data: &[u8], small: bool) {
    let mut lines = data.splitn(4, |b| *b == b'\n');
    let path = lines.next().unwrap_or_default();
    let mut said = || lines.next().filter(|l| !l.is_empty());
    let (site, origin, host) = (said(), said(), said());

    if let Some(asked) = Asks::of(path) {
        let name = match asked {
            Asks::Status => page::STATUS,
            Asks::Start => page::START,
            Asks::Logout => page::LOGOUT,
            Asks::Script => page::SCRIPT,
            Asks::Style => page::STYLE,
        };
        let before = path.strip_suffix(name.as_bytes());
        if !before.is_some_and(|b| b.is_empty() || b.ends_with(b"/")) {
            finding(TARGET, format_args!("{asked:?} is not what was asked"));
        }
    }

    if page::own(site, origin, host) {
        let by_site = site.is_some_and(|s| s.eq_ignore_ascii_case(b"same-origin"));
        let by_origin = site.is_none()
            && host.zip(origin).is_some_and(|(h, o)| {
                o.len() > h.len()
                    && o.get(o.len().saturating_sub(h.len())..)
                        .is_some_and(|end| end.eq_ignore_ascii_case(h))
            });
        if !by_site && !by_origin {
            finding(TARGET, format_args!("another site's request, taken"));
        }
    }

    let mut when = [0u8; 8];
    for (to, from) in when.iter_mut().zip(path) {
        *to = *from;
    }
    let now = NumericDate::new(u64::from_be_bytes(when));
    let mut out = vec![0u8; if small { 64 } else { page::STATUS_MAX }];
    for (anonymous, logs_in) in [
        (Anonymous::Refused, LogsIn::Here),
        (Anonymous::Allowed, LogsIn::Elsewhere),
    ] {
        let Ok(rule) = Rule::new(SERVICE, Level::new(1), anonymous) else {
            finding(TARGET, format_args!("a service is not one"));
        };
        match page::status(&Who::nobody(&rule), &rule, logs_in, now, &mut out) {
            Ok(json) if !small && json.starts_with("{\"logged_in\":0,") && json.ends_with('}') => {}
            Ok(json) => finding(TARGET, format_args!("nobody's status: {json}")),
            Err(npro_login::Error::TooLong) if small => {}
            Err(e) => finding(TARGET, format_args!("nobody's status: {e}")),
        }
    }
}

/// A request's cookies, a session's claims, a token request's answer,
/// or a login come back.
///
/// The first byte's low three bits say which the rest is: a `Cookie`
/// header, the JSON of a token's payload, the JSON a token request is
/// answered with, a login's cookie on a line and then its callback's
/// arguments, or, for 4 and up, what a request asks of its guard: its
/// path, and what its browser says of whose page sent it.  Its top bit
/// gives the work less room.
///
/// Each cookie found is a part of its header; with no crypto library
/// no cookie is a session, so a route that asks for one refuses and one
/// that lets anyone look passes them as nobody, the header whole or in
/// two; claims are read the same whatever room the parser has, or
/// refused, and so is an answer's access token; and no callback is a
/// login come back, nothing having been sealed, with nothing left of it
/// where it was worked on; and a path asks the guard only by a name of
/// its own as the last segment, and only what the browser called the
/// site's own is taken for it.
pub fn login(data: &[u8]) {
    let (c, rest) = control(data);
    let small = c & 0x80 != 0;
    match c & 7 {
        0 => cookies(rest, small),
        1 => claims(rest, small),
        2 => answer(rest, small),
        3 => returned(rest, small),
        4 => asks(rest, small),
        _ => provided(rest, small),
    }
}
