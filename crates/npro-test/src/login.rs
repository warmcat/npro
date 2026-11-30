//! The login suite: [`npro_login`]'s guard held, over a crypto backend,
//! to what it is for.  A backend's tests run it as they run
//! [`crate::jose`], since whether a session verifies needs a library.
//!
//! The sessions are signed here as the lws auth server signs them: its
//! claims, by ES256 with a key made for the run, and by HS256 with a
//! shared secret.  A login by someone else's provider, whose word for
//! who logged in is an ID token, is the suite's `openid` part.

use npro_core::base64::url;
use npro_gencrypto::{Crypto, Curve, HashAlg};
use npro_jose::jwa::Signing;
use npro_jose::jwk::{Jwk, Kind};
use npro_jose::jws::{self, Header, Signer};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::flow::{self, Callback, Client, PENDING_SECS, SEALED_MAX, Sealing};
use npro_login::page::{self, LogsIn};
use npro_login::{
    Anonymous, Config, Guard, Level, ONWARD, Rule, SUB_MAX, State, TOKEN_MAX, TRIED_MAX, Verdict,
    Why, Work,
};

mod openid;

/// When the suite's sessions are checked.
const NOW: u64 = 1_800_000_000;

/// A backend whose guard did not do what it is held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// What was being tried.
    pub check: &'static str,
    /// What went wrong.
    pub why: String,
}

impl core::fmt::Display for Failure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.check, self.why)
    }
}

impl core::error::Error for Failure {}

type Checked = Result<(), String>;

fn is<T: PartialEq + core::fmt::Debug>(got: &T, want: &T, what: &str) -> Checked {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: {got:?}, not {want:?}"))
    }
}

/// The claims the lws auth server signs, with `grants` as given and the
/// session ending `life` seconds after [`NOW`].
fn claims(sub: &str, grants: &str, life: u64) -> String {
    format!(
        r#"{{"iss":"auth.example","pur":"sso","sub":"{sub}","uid":7,"sec":3,"iat":{NOW},"auth_time":{NOW},"exp":{},"grants":{grants}}}"#,
        NOW.saturating_add(life)
    )
}

/// `payload` signed by `key`, as `alg`.
fn signed<C: Crypto>(c: &C, key: &Jwk<'_>, alg: Signing, payload: &str) -> Result<Vec<u8>, String> {
    let signer = Signer::new(c, key, alg).map_err(|e| format!("a signer: {e}"))?;
    let header = Header::new();
    let len = jws::compact_len(&signer, &header, payload.len()).ok_or("a token's length")?;
    let mut token = vec![0u8; len];
    let n = jws::sign(c, &signer, &header, payload.as_bytes(), &mut token)
        .map_err(|e| format!("signing: {e}"))?;
    token.truncate(n);
    Ok(token)
}

/// What a guard said of `cookies`, each a `Cookie` header.
fn asked<'r, C: Crypto>(
    c: &C,
    guard: &Guard<'_, C>,
    cookies: &[&[u8]],
    rule: &Rule<'r>,
    now: u64,
) -> Verdict<'r> {
    let (mut out, mut token, mut names) = (vec![0u8; TOKEN_MAX], vec![0u8; 256], vec![0u8; 1024]);
    let mut work = Work {
        out: &mut out,
        json: Storage {
            token: &mut token,
            names: &mut names,
        },
    };
    guard.check(
        c,
        cookies.iter().copied(),
        rule,
        NumericDate::new(now),
        &mut work,
    )
}

/// A `Cookie` header with `token` as the session.
fn cookie(token: &[u8]) -> Vec<u8> {
    [b"theme=dark; auth_session=", token, b"; other=1"].concat()
}

/// The onward headers of a verdict that passed.
fn onward(verdict: &Verdict<'_>) -> Result<Vec<(&'static str, String)>, String> {
    let Verdict::Pass(who) = verdict else {
        return Err(format!("did not pass: {verdict:?}"));
    };
    let mut all = Vec::new();
    who.headers(|name, value| all.push((name, String::from_utf8_lossy(value).into_owned())));
    Ok(all)
}

fn rule(min: u32, anonymous: Anonymous) -> Result<Rule<'static>, String> {
    Rule::new("sai", Level::new(min), anonymous).map_err(|e| e.to_string())
}

/// The keys of a run: the auth server's, and someone else's.
struct Keys<'a> {
    auth: Jwk<'a>,
    other: Jwk<'a>,
}

/// What each kind of session is told onward as.
fn who_they_are<C: Crypto>(c: &C, keys: &Keys<'_>, guard: &Guard<'_, C>) -> Checked {
    let users = rule(1, Anonymous::Refused)?;
    let anyone = rule(1, Anonymous::Allowed)?;
    let admins = rule(2, Anonymous::Refused)?;
    let headers = |state: &str, admin: &str, level: &str, sub: &str| {
        vec![
            (ONWARD[0], state.to_owned()),
            (ONWARD[1], admin.to_owned()),
            (ONWARD[2], level.to_owned()),
            (ONWARD[3], sub.to_owned()),
            (ONWARD[4], "sai".to_owned()),
        ]
    };
    for (grants, state, told) in [
        (r#"{"sai":1}"#, State::User, headers("2", "0", "1", "andy")),
        (
            r#"{"sai":2}"#,
            State::AppAdmin,
            headers("3", "0", "2", "andy"),
        ),
        (
            r#"{"sai":40}"#,
            State::AppAdmin,
            headers("3", "0", "40", "andy"),
        ),
        (
            r#"{"*":2}"#,
            State::GlobalAdmin,
            headers("4", "1", "2", "andy"),
        ),
        // the service's own grant is its level, and `*` still says admin
        (
            r#"{"sai":1,"*":2,"x":9}"#,
            State::GlobalAdmin,
            headers("4", "1", "1", "andy"),
        ),
    ] {
        let token = signed(c, &keys.auth, Signing::Es256, &claims("andy", grants, 600))?;
        let verdict = asked(c, guard, &[&cookie(&token)], &users, NOW);
        let Verdict::Pass(who) = &verdict else {
            return Err(format!("{grants}: {verdict:?}"));
        };
        is(&who.state(), &state, grants)?;
        is(
            &who.user().map(npro_login::User::uid),
            &Some(Some(7)),
            "a uid",
        )?;
        is(&onward(&verdict)?, &told, grants)?;
    }
    // not enough of a grant: refused as that, and passed as that where
    // anyone may look
    for grants in [r"{}", r#"{"other":2}"#, r#"{"sai":0}"#] {
        let token = signed(c, &keys.auth, Signing::Es256, &claims("andy", grants, 600))?;
        let jar = cookie(&token);
        is(
            &asked(c, guard, &[&jar], &users, NOW),
            &Verdict::Refuse(Why::NoGrant),
            grants,
        )?;
        let level = if grants.contains("sai") { "0" } else { "-1" };
        is(
            &onward(&asked(c, guard, &[&jar], &anyone, NOW))?,
            &headers("1", "0", level, "andy"),
            grants,
        )?;
    }
    let user = signed(
        c,
        &keys.auth,
        Signing::Es256,
        &claims("andy", r#"{"sai":1}"#, 600),
    )?;
    is(
        &asked(c, guard, &[&cookie(&user)], &admins, NOW),
        &Verdict::Refuse(Why::NoGrant),
        "a user, where admins are asked for",
    )?;
    // nobody
    is(
        &asked(c, guard, &[b"theme=dark"], &users, NOW),
        &Verdict::Refuse(Why::NoSession),
        "nobody",
    )?;
    is(
        &onward(&asked(c, guard, &[], &anyone, NOW))?,
        &headers("0", "0", "-1", ""),
        "nobody, where anyone may look",
    )
}

/// What is no session, each refused as none.
fn what_is_no_session<C: Crypto>(c: &C, keys: &Keys<'_>, guard: &Guard<'_, C>) -> Checked {
    let users = rule(1, Anonymous::Refused)?;
    let none = Verdict::Refuse(Why::NoSession);
    let good = claims("andy", r#"{"sai":1}"#, 600);
    let long = "a".repeat(128);
    let big = format!(r#"{{"pad":"{}","#, "x".repeat(TOKEN_MAX));
    let without = |member: &str| -> String {
        // the member, to the comma after it
        let at = good.find(member).unwrap_or(0);
        let end = good
            .get(at..)
            .and_then(|rest| rest.find(','))
            .map_or(at, |n| at.saturating_add(n).saturating_add(1));
        [good.get(..at).unwrap_or(""), good.get(end..).unwrap_or("")].concat()
    };
    for (what, payload) in [
        (
            "for something else",
            good.replace("sso", "lws-interceptor-pass"),
        ),
        ("for nothing said", without(r#""pur""#)),
        ("of nobody", without(r#""sub""#)),
        ("with no end", good.replace(r#""exp""#, r#""ext""#)),
        (
            "of a name with a new line",
            claims("an\\ndy", r#"{"sai":1}"#, 600),
        ),
        (
            "of a name with a NUL",
            claims("an\\u0000dy", r#"{"sai":1}"#, 600),
        ),
        ("of a name too long", claims(&long, r#"{"sai":1}"#, 600)),
        ("of an empty name", claims("", r#"{"sai":1}"#, 600)),
        (
            "with grants that are a list",
            claims("andy", r#"["sai"]"#, 600),
        ),
        (
            "with a grant that is a word",
            claims("andy", r#"{"sai":"1"}"#, 600),
        ),
        (
            "with another's grant that is no level",
            claims("andy", r#"{"sai":1,"x":-1}"#, 600),
        ),
        (
            "with a uid that is no number",
            good.replace(r#""uid":7"#, r#""uid":"7""#),
        ),
        (
            "with a member twice",
            good.replace(r#""uid":7"#, r#""uid":7,"uid":8"#),
        ),
        ("that is not an object", "[1]".to_owned()),
        ("longer than a cookie", good.replacen('{', &big, 1)),
    ] {
        let token = signed(c, &keys.auth, Signing::Es256, &payload)?;
        is(
            &asked(c, guard, &[&cookie(&token)], &users, NOW),
            &none,
            what,
        )?;
    }
    Ok(())
}

/// A session's time, and its signature.
fn its_time_and_whose<C: Crypto>(c: &C, keys: &Keys<'_>, guard: &Guard<'_, C>) -> Checked {
    let users = rule(1, Anonymous::Refused)?;
    let none = Verdict::Refuse(Why::NoSession);
    let good = claims("andy", r#"{"sai":1}"#, 600);
    let token = signed(c, &keys.auth, Signing::Es256, &good)?;
    let jar = cookie(&token);
    is(
        &onward(&asked(c, guard, &[&jar], &users, NOW))?.len(),
        &5,
        "a session",
    )?;
    // its time: good until just before its end, and not from it
    is(
        &onward(&asked(c, guard, &[&jar], &users, NOW + 599))?.len(),
        &5,
        "at its last second",
    )?;
    is(
        &asked(c, guard, &[&jar], &users, NOW + 600),
        &none,
        "at its end",
    )?;
    let early = good.replace(r#""iat""#, r#""nbf":1800000100,"iat""#);
    let token_early = signed(c, &keys.auth, Signing::Es256, &early)?;
    is(
        &asked(c, guard, &[&cookie(&token_early)], &users, NOW),
        &none,
        "before its time",
    )?;
    // someone else's signature, and one changed
    let forged = signed(c, &keys.other, Signing::Es256, &good)?;
    is(
        &asked(c, guard, &[&cookie(&forged)], &users, NOW),
        &none,
        "another's signature",
    )?;
    let mut changed = token.clone();
    if let Some(b) = changed.last_mut() {
        *b = if *b == b'A' { b'B' } else { b'A' };
    }
    is(
        &asked(c, guard, &[&cookie(&changed)], &users, NOW),
        &none,
        "a signature changed",
    )?;
    let dot = token.iter().position(|b| *b == b'.').unwrap_or(0);
    let mut reclaimed = token.clone();
    if let Some(b) = reclaimed.get_mut(dot.saturating_add(5)) {
        *b = if *b == b'A' { b'B' } else { b'A' };
    }
    is(
        &asked(c, guard, &[&cookie(&reclaimed)], &users, NOW),
        &none,
        "claims changed",
    )?;
    for junk in [
        &b"auth_session="[..],
        b"auth_session=a.b.c",
        b"auth_session=\"\"",
        b"auth_session",
    ] {
        is(
            &asked(c, guard, &[junk], &users, NOW),
            &none,
            "what is no token",
        )?;
    }
    Ok(())
}

/// Which of several cookies is the session.
fn several<C: Crypto>(c: &C, keys: &Keys<'_>, guard: &Guard<'_, C>) -> Checked {
    let users = rule(1, Anonymous::Refused)?;
    let token = |sub: &str, life: u64| {
        signed(
            c,
            &keys.auth,
            Signing::Es256,
            &claims(sub, r#"{"sai":1}"#, life),
        )
    };
    let sub = |verdict: Verdict<'_>| match verdict {
        Verdict::Pass(who) => who.user().map(|u| u.sub().to_owned()),
        Verdict::Refuse(_) => None,
    };
    let (short, long) = (token("short", 100)?, token("long", 900)?);
    let jar = |tokens: &[&[u8]]| -> Vec<u8> {
        let mut all = Vec::new();
        for t in tokens {
            all.extend_from_slice(b"auth_session=");
            all.extend_from_slice(t);
            all.extend_from_slice(b"; ");
        }
        all
    };
    // the one that ends last, whichever comes first, in one header or two
    for (first, second) in [(&short, &long), (&long, &short)] {
        let one = jar(&[first, second]);
        is(
            &sub(asked(c, guard, &[&one], &users, NOW)),
            &Some("long".into()),
            "of two",
        )?;
        let (a, b) = (jar(&[first]), jar(&[second]));
        is(
            &sub(asked(c, guard, &[&a, &b], &users, NOW)),
            &Some("long".into()),
            "of two headers",
        )?;
    }
    // one that has ended does not stand in the way, nor junk
    is(
        &sub(asked(
            c,
            guard,
            &[&jar(&[&short, &long])],
            &users,
            NOW + 500,
        )),
        &Some("long".into()),
        "one ended",
    )?;
    is(
        &sub(asked(c, guard, &[&jar(&[b"junk", &short])], &users, NOW)),
        &Some("short".into()),
        "after junk",
    )?;
    // quoted, as a cookie's value may be
    let quoted = [b"auth_session=\"", &short[..], b"\""].concat();
    is(
        &sub(asked(c, guard, &[&quoted], &users, NOW)),
        &Some("short".into()),
        "quoted",
    )?;
    // another cookie's name that ends the same is not it
    let near = [b"x_auth_session=", &short[..]].concat();
    is(
        &sub(asked(c, guard, &[&near], &users, NOW)),
        &None,
        "another cookie",
    )?;
    // and no more are tried than are
    let mut many: Vec<&[u8]> = vec![b"junk"; TRIED_MAX];
    many.push(&short);
    is(
        &sub(asked(c, guard, &[&jar(&many)], &users, NOW)),
        &None,
        "past those tried",
    )?;
    is(
        &sub(asked(
            c,
            guard,
            &[&jar(many.get(1..).unwrap_or_default())],
            &users,
            NOW,
        )),
        &Some("short".into()),
        "the last tried",
    )
}

/// What a guard is set up to ask besides: an issuer, a leeway, a shared
/// secret.
fn as_set_up<C: Crypto>(c: &C, keys: &Keys<'_>) -> Checked {
    let users = rule(1, Anonymous::Refused)?;
    let none = Verdict::Refuse(Why::NoSession);
    let public = keys.auth.public().map_err(|e| e.to_string())?;
    let good = claims("andy", r#"{"sai":1}"#, 600);
    let token = signed(c, &keys.auth, Signing::Es256, &good)?;
    let jar = cookie(&token);
    let guard = |config: Config<'static>| Guard::new(c, &public, config).map_err(|e| e.to_string());
    let ours = guard(Config::new("auth_session").with_issuer("auth.example"))?;
    is(
        &onward(&asked(c, &ours, &[&jar], &users, NOW))?.len(),
        &5,
        "its issuer's",
    )?;
    let theirs = guard(Config::new("auth_session").with_issuer("https://auth.example"))?;
    is(
        &asked(c, &theirs, &[&jar], &users, NOW),
        &none,
        "another issuer's",
    )?;
    let unsaid = signed(
        c,
        &keys.auth,
        Signing::Es256,
        &good.replace(r#""iss""#, r#""isx""#),
    )?;
    is(
        &asked(c, &ours, &[&cookie(&unsaid)], &users, NOW),
        &none,
        "no issuer's",
    )?;
    let lenient = guard(Config::new("auth_session").with_leeway(30))?;
    is(
        &onward(&asked(c, &lenient, &[&jar], &users, NOW + 629))?.len(),
        &5,
        "within the leeway",
    )?;
    is(
        &asked(c, &lenient, &[&jar], &users, NOW + 630),
        &none,
        "past the leeway",
    )?;
    let named = guard(Config::new("session"))?;
    is(
        &asked(c, &named, &[&jar], &users, NOW),
        &none,
        "in another cookie",
    )?;
    let renamed = [b"session=", &token[..]].concat();
    is(
        &onward(&asked(c, &named, &[&renamed], &users, NOW))?.len(),
        &5,
        "in its cookie",
    )?;

    // a secret shared with the auth server: HS256, and with it no token
    // by the public key's algorithm
    let mut store = vec![0u8; 32];
    let secret = Jwk::generate(c, Kind::Oct(32), &mut store).map_err(|e| e.to_string())?;
    let shared = Guard::new(c, &secret, Config::new("auth_session")).map_err(|e| e.to_string())?;
    let hmac = signed(c, &secret, Signing::Hs256, &good)?;
    is(
        &onward(&asked(c, &shared, &[&cookie(&hmac)], &users, NOW))?.len(),
        &5,
        "by HS256",
    )?;
    is(
        &asked(c, &shared, &[&jar], &users, NOW),
        &none,
        "by ES256, to a secret",
    )?;
    let ec = guard(Config::new("auth_session"))?;
    is(
        &asked(c, &ec, &[&cookie(&hmac)], &users, NOW),
        &none,
        "by HS256, to a public key",
    )
}

/// A login begun for someone going to `/sai/?x=1`: its `state`, its PKCE
/// challenge, and the cookie's value.
fn begun<C: Crypto>(
    c: &C,
    key: &Sealing,
    client: &Client<'_>,
) -> Result<(String, String, String), String> {
    let mut out = vec![0u8; 2048];
    let began = flow::begin(
        c,
        key,
        client,
        b"/sai/?x=1",
        NumericDate::new(NOW),
        &mut out,
    )
    .map_err(|e| format!("beginning: {e}"))?;
    let rest = began
        .location
        .strip_prefix(
            "https://auth.example/api/authorize?client_id=npro%2Brs\
             &redirect_uri=https%3A%2F%2Fnpro.rs%2Foauth%2Fcallback%3Fa%3D1&state=",
        )
        .ok_or_else(|| format!("sent to {}", began.location))?;
    let (state, rest) = rest.split_once("&code_challenge=").ok_or("no challenge")?;
    let challenge = rest
        .strip_suffix("&code_challenge_method=S256&response_type=code&service_name=sai")
        .ok_or_else(|| format!("sent to {}", began.location))?;
    let word = |text: &str| {
        text.len() == 43
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if !word(state) || !word(challenge) {
        return Err(format!("a state {state:?}, a challenge {challenge:?}"));
    }
    // as the browser will send it back: its value
    let cookie = began
        .set_cookie
        .strip_prefix("__Host-auth_oauth_state=")
        .and_then(|kept| kept.strip_suffix("; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax"))
        .ok_or_else(|| format!("a cookie {:?}", began.set_cookie))?;
    if cookie.len() > SEALED_MAX || cookie.contains(['=', ';', ' ', '"']) {
        return Err(format!("a cookie {cookie:?}"));
    }
    Ok((state.to_owned(), challenge.to_owned(), cookie.to_owned()))
}

/// What a login that came back is taken as: its form and where it
/// goes back to, or why not.
fn came_back<C: Crypto>(
    c: &C,
    key: &Sealing,
    client: &Client<'_>,
    args: &[&str],
    cookie: Option<&str>,
    after: u64,
) -> Result<(String, String), npro_login::Error> {
    let callback = Callback::of(args.iter().map(|a| a.as_bytes()))?;
    let mut out = vec![0u8; 2048];
    let returned = flow::finish(
        c,
        key,
        client,
        &callback,
        cookie.map(str::as_bytes),
        NumericDate::new(NOW.saturating_add(after)),
        &mut out,
    )?;
    Ok((
        String::from_utf8_lossy(returned.form).into_owned(),
        returned.back.to_owned(),
    ))
}

/// The auth server's `iss` argument, as the suite's client expects it.
const ISS: &str = "iss=https://auth.example";

/// A callback's `code` argument.
const CODE: &str = "code=c";

/// What `token` is planted as, at `now`, or why it is not.
fn planted<C: Crypto>(
    c: &C,
    guard: &Guard<'_, C>,
    token: &[u8],
    domain: Option<&str>,
    room: usize,
) -> Result<String, npro_login::Error> {
    let (mut out, mut text, mut names) = (vec![0u8; TOKEN_MAX], vec![0u8; 256], vec![0u8; 1024]);
    let mut work = Work {
        out: &mut out,
        json: Storage {
            token: &mut text,
            names: &mut names,
        },
    };
    let mut set = vec![0u8; room];
    guard
        .plant(
            c,
            &String::from_utf8_lossy(token),
            domain,
            NumericDate::new(NOW),
            &mut work,
            &mut set,
        )
        .map(str::to_owned)
}

/// A token is planted as a browser's session only if it is one: what
/// an auth server answered with is read before it is believed.
fn a_session_planted<C: Crypto>(c: &C, keys: &Keys<'_>, guard: &Guard<'_, C>) -> Checked {
    use npro_login::Error;
    let good = claims("andy", r#"{"sai":1}"#, 600);
    let token = signed(c, &keys.auth, Signing::Es256, &good)?;
    let text = String::from_utf8_lossy(&token).into_owned();
    let kept = "Max-Age=600; HttpOnly; Secure; SameSite=Lax";
    is(
        &planted(c, guard, &token, None, 8192),
        &Ok(format!("auth_session={text}; Path=/; {kept}")),
        "the host's own",
    )?;
    let shared = format!("auth_session={text}; Path=/; Domain=example.com; {kept}");
    is(
        &planted(c, guard, &token, Some("example.com"), 8192),
        &Ok(shared.clone()),
        "a domain's",
    )?;
    // and what was planted is the session the guard then finds
    let users = rule(1, Anonymous::Refused)?;
    is(
        &onward(&asked(c, guard, &[shared.as_bytes()], &users, NOW))?.len(),
        &5,
        "found again",
    )?;
    is(
        // a byte short of the host's own, which is the shorter
        &planted(
            c,
            guard,
            &token,
            None,
            shared
                .len()
                .saturating_sub("; Domain=example.com".len())
                .saturating_sub(1),
        ),
        &Err(Error::TooLong),
        "no room",
    )?;
    for not in ["", "a b", "a;b", "example.com\r\nx: y", "ex/ample"] {
        is(
            &planted(c, guard, &token, Some(not), 8192),
            &Err(Error::Cookie),
            not,
        )?;
    }
    let forged = signed(c, &keys.other, Signing::Es256, &good)?;
    let ended = signed(c, &keys.auth, Signing::Es256, &claims("andy", "{}", 0))?;
    let device = signed(
        c,
        &keys.auth,
        Signing::Es256,
        &good.replace(r#""sso""#, r#""device""#),
    )?;
    for (what, bad) in [
        ("forged", &forged),
        ("ended", &ended),
        ("not a session", &device),
    ] {
        if planted(c, guard, bad, None, 8192).is_ok() {
            return Err(format!("planted, {what}"));
        }
    }
    for not in [
        "a.b.c; Domain=evil.example",
        "a.b c",
        "a.b.c\r\n",
        "caf\u{e9}",
    ] {
        is(
            &planted(c, guard, not.as_bytes(), None, 8192),
            &Err(Error::Token),
            not,
        )?;
    }
    let long = "a".repeat(TOKEN_MAX.saturating_add(1));
    is(
        &planted(c, guard, long.as_bytes(), None, 8192),
        &Err(Error::Token),
        "too long",
    )?;
    let mut set = [0u8; 128];
    is(
        &guard.forget(Some("example.com"), &mut set),
        &Ok("auth_session=; Path=/; Domain=example.com; Max-Age=0; HttpOnly; Secure; SameSite=Lax"),
        "forgotten",
    )?;
    is(
        &guard.forget(Some("a b"), &mut set),
        &Err(Error::Cookie),
        "forgotten where",
    )?;
    is(
        &guard.forget(None, &mut set[..10]),
        &Err(Error::TooLong),
        "forgotten, no room",
    )
}

/// What the flow's checks work with: the key logins are sealed under,
/// and the client they are for.
struct Flow<'a, C> {
    c: &'a C,
    key: Sealing,
    client: Client<'static>,
}

/// A login come back as it went: the form asks with the code it was
/// given and the verifier whose hash was the challenge.
fn comes_back<C: Crypto>(f: &Flow<'_, C>, state: &str, challenge: &str, cookie: &str) -> Checked {
    let ours = format!("state={state}");
    let args = ["code=c0de/+&=", &ours, ISS, "session_state=x"];
    let (form, back) = came_back(f.c, &f.key, &f.client, &args, Some(cookie), 299)
        .map_err(|e| format!("coming back: {e}"))?;
    is(&back.as_str(), &"/sai/?x=1", "where it goes back to")?;
    let verifier = form
        .strip_prefix(
            "grant_type=authorization_code&client_id=npro%2Brs\
             &redirect_uri=https%3A%2F%2Fnpro.rs%2Foauth%2Fcallback%3Fa%3D1\
             &code=c0de%2F%2B%26%3D&code_verifier=",
        )
        .ok_or_else(|| format!("the form {form}"))?;
    // PKCE: the challenge sent was the hash of the verifier kept
    let hashed =
        f.c.hash(HashAlg::Sha256, &[verifier.as_bytes()])
            .map_err(|e| e.to_string())?;
    let mut encoded = [0u8; 43];
    url::encode(hashed.as_ref(), &mut encoded).map_err(|_| "a hash's length")?;
    is(&&encoded[..], &challenge.as_bytes(), "the challenge")
}

/// What is not the login's own cookie, in time, under this key: each
/// is no login begun here.  `other` is another login's state and
/// cookie.
fn not_its_cookie<C: Crypto>(
    f: &Flow<'_, C>,
    state: &str,
    cookie: &str,
    other: (&str, &str),
) -> Checked {
    let another = Sealing::new(f.c).map_err(|e| e.to_string())?;
    let (ours, theirs) = (format!("state={state}"), format!("state={}", other.0));
    let mut bytes = cookie.as_bytes().to_vec();
    if let Some(b) = bytes.get_mut(40) {
        *b = if *b == b'A' { b'B' } else { b'A' };
    }
    let changed = String::from_utf8_lossy(&bytes).into_owned();
    let long = "A".repeat(SEALED_MAX.saturating_add(1));
    let good = Some(cookie);
    for (what, key, said, jar, after) in [
        ("too late", &f.key, &ours, good, PENDING_SECS),
        ("another process' key", &another, &ours, good, 0),
        ("another login's state", &f.key, &theirs, good, 0),
        ("another login's cookie", &f.key, &ours, Some(other.1), 0),
        ("a cookie changed", &f.key, &ours, Some(changed.as_str()), 0),
        ("no cookie", &f.key, &ours, None, 0),
        ("a cookie that is none", &f.key, &ours, Some("!"), 0),
        ("a cookie cut short", &f.key, &ours, Some("AAAA"), 0),
        ("a cookie too long", &f.key, &ours, Some(long.as_str()), 0),
    ] {
        is(
            &came_back(f.c, key, &f.client, &[CODE, said, ISS], jar, after),
            &Err(npro_login::Error::State),
            what,
        )?;
    }
    Ok(())
}

/// What is not the auth server's callback with a code, each refused as
/// what it is, its cookie as good as it may be.
fn not_its_callback<C: Crypto>(f: &Flow<'_, C>, state: &str, cookie: &str) -> Checked {
    use npro_login::Error;
    let ours = format!("state={state}");
    let cases: [(&str, &[&str], Error); 8] = [
        (
            "another issuer",
            &[CODE, &ours, "iss=https://evil.example"],
            Error::Issuer,
        ),
        ("no issuer", &[CODE, &ours], Error::Issuer),
        (
            "refused there",
            &["error=access_denied", &ours, ISS],
            Error::Denied,
        ),
        ("no code", &[&ours, ISS], Error::Callback),
        ("an empty code", &["code=", &ours, ISS], Error::Callback),
        (
            "a code with a new line",
            &["code=a\nb", &ours, ISS],
            Error::Callback,
        ),
        ("no state", &[CODE, ISS], Error::Callback),
        (
            "a state that is none",
            &[CODE, "state=short", ISS],
            Error::Callback,
        ),
    ];
    for (what, args, why) in cases {
        is(
            &came_back(f.c, &f.key, &f.client, args, Some(cookie), 0),
            &Err(why),
            what,
        )?;
    }
    Ok(())
}

/// Where a login goes back to is a path on this site, and nothing
/// else.
fn back_is_on_this_site<C: Crypto>(f: &Flow<'_, C>) -> Checked {
    let long = format!("/{}", "p".repeat(flow::BACK_MAX));
    for not in [
        "",
        "sai",
        "//evil.example/",
        "/\\evil.example",
        "https://evil.example/",
        "/a b",
        "/a\r\nb",
        &long,
    ] {
        let mut out = vec![0u8; 2048];
        let began = flow::begin(
            f.c,
            &f.key,
            &f.client,
            not.as_bytes(),
            NumericDate::new(NOW),
            &mut out,
        );
        is(&began.map(|_| ()), &Err(npro_login::Error::Back), not)?;
    }
    Ok(())
}

/// What does not fit where it is to go leaves nothing of itself there:
/// neither the login begun, nor the verifier of one come back.
fn too_long_is_wiped<C: Crypto>(f: &Flow<'_, C>, state: &str, cookie: &str) -> Checked {
    let now = NumericDate::new(NOW);
    let mut small = vec![0xffu8; 200];
    let began = flow::begin(f.c, &f.key, &f.client, b"/sai/", now, &mut small);
    is(
        &began.map(|_| ()),
        &Err(npro_login::Error::TooLong),
        "room too small to begin in",
    )?;
    is(
        &small.iter().all(|b| *b == 0),
        &true,
        "what was begun, wiped",
    )?;
    let ours = format!("state={state}");
    let callback =
        Callback::of([CODE, &ours, ISS].map(str::as_bytes)).map_err(|e| e.to_string())?;
    let mut tight = vec![0xffu8; 100];
    let returned = flow::finish(
        f.c,
        &f.key,
        &f.client,
        &callback,
        Some(cookie.as_bytes()),
        now,
        &mut tight,
    );
    is(
        &returned.map(|_| ()),
        &Err(npro_login::Error::TooLong),
        "room too small to come back in",
    )?;
    is(&tight.iter().all(|b| *b == 0), &true, "the verifier, wiped")
}

/// A login begun, sent to the auth server, and come back.
fn the_flow<C: Crypto>(c: &C) -> Checked {
    let client = Client::new(
        "https://auth.example/api/authorize",
        "npro+rs",
        "https://npro.rs/oauth/callback?a=1",
    )
    .and_then(|client| client.with_service("sai"))
    .and_then(|client| client.with_issuer("https://auth.example"))
    .map_err(|e| e.to_string())?;
    let f = Flow {
        c,
        key: Sealing::new(c).map_err(|e| e.to_string())?,
        client,
    };
    let (state, challenge, cookie) = begun(c, &f.key, &f.client)?;
    let other = begun(c, &f.key, &f.client)?;
    if state == other.0 || challenge == other.1 || cookie == other.2 {
        return Err("two logins begun alike".into());
    }
    comes_back(&f, &state, &challenge, &cookie)?;
    not_its_cookie(&f, &state, &cookie, (&other.0, &other.2))?;
    not_its_callback(&f, &state, &cookie)?;
    // and it is still good after all that: nothing was used up
    let ours = format!("state={state}");
    came_back(c, &f.key, &f.client, &[CODE, &ours, ISS], Some(&cookie), 0)
        .map_err(|e| format!("coming back again: {e}"))?;
    back_is_on_this_site(&f)?;
    too_long_is_wiped(&f, &state, &cookie)
}

/// What a page is told of who is there.
fn a_pages_status<C: Crypto>(c: &C, keys: &Keys<'_>, guard: &Guard<'_, C>) -> Checked {
    let told = |grants: &str, sub: &str, rule: &Rule<'_>, logs_in| -> Result<String, String> {
        let token = signed(c, &keys.auth, Signing::Es256, &claims(sub, grants, 600))?;
        let (mut out, mut text, mut names) =
            (vec![0u8; TOKEN_MAX], vec![0u8; 256], vec![0u8; 1024]);
        let mut work = Work {
            out: &mut out,
            json: Storage {
                token: &mut text,
                names: &mut names,
            },
        };
        let header = cookie(&token);
        let now = NumericDate::new(NOW);
        let who = guard.who(c, [header.as_slice()], rule, now, &mut work);
        let mut json = [0u8; page::STATUS_MAX];
        page::status(&who, rule, logs_in, now, &mut json)
            .map(str::to_owned)
            .map_err(|e| e.to_string())
    };
    let end = NOW.saturating_add(600);
    let admins = rule(2, Anonymous::Refused)?;
    let anyone = rule(1, Anonymous::Allowed)?;
    // a user, where the route wants an admin: who they are, though
    // the route refuses them
    is(
        &told(r#"{"sai":1}"#, "andy", &admins, LogsIn::Here)?,
        &format!(
            r#"{{"logged_in":1,"login_state":2,"server_now":{NOW},"unauth_allow":0,"login_url":".lws-login-start","exp":{end},"identity":"andy","grant_level":1,"has_grant":0,"is_admin":0}}"#
        ),
        "a user, of a route for admins",
    )?;
    is(
        &told(r#"{"sai":2}"#, "andy", &admins, LogsIn::Elsewhere)?,
        &format!(
            r#"{{"logged_in":1,"login_state":3,"server_now":{NOW},"unauth_allow":0,"login_url":"","exp":{end},"identity":"andy","grant_level":2,"has_grant":1,"is_admin":0}}"#
        ),
        "an admin of it",
    )?;
    is(
        &told(r#"{"*":1}"#, "root", &admins, LogsIn::Here)?,
        &format!(
            r#"{{"logged_in":1,"login_state":4,"server_now":{NOW},"unauth_allow":0,"login_url":".lws-login-start","exp":{end},"identity":"root","grant_level":1,"has_grant":0,"is_admin":1}}"#
        ),
        "an admin of everything",
    )?;
    is(
        &told(r#"{"other":3}"#, "andy", &anyone, LogsIn::Here)?,
        &format!(
            r#"{{"logged_in":1,"login_state":1,"server_now":{NOW},"unauth_allow":1,"login_url":".lws-login-start","exp":{end},"identity":"andy","grant_level":-1,"has_grant":0,"is_admin":0}}"#
        ),
        "someone with no grant of it",
    )?;
    // the longest name a session has still fits
    let long = "n".repeat(SUB_MAX);
    let json = told(r#"{"sai":4294967295}"#, &long, &anyone, LogsIn::Here)?;
    is(&json.contains(&long), &true, "the longest name")?;
    is(
        &json.contains(r#""grant_level":4294967295,"#),
        &true,
        "the highest grant",
    )
}

/// Runs the suite on `c`, which must sign and verify by ES256, HS256
/// and RS256 and make keys for them, and for the flow have random,
/// SHA-256 and AES-256-GCM.
///
/// # Errors
///
/// The first thing that was not as it must be.
pub fn run<C: Crypto>(c: &C) -> Result<(), Failure> {
    let made = |why: npro_jose::Error| Failure {
        check: "keys",
        why: format!("the backend makes no P-256 key: {why}"),
    };
    let kind = Kind::Ec(Curve::P256);
    let (mut auth, mut other) = (vec![0u8; kind.store_len()], vec![0u8; kind.store_len()]);
    let keys = Keys {
        auth: Jwk::generate(c, kind, &mut auth).map_err(made)?,
        other: Jwk::generate(c, kind, &mut other).map_err(made)?,
    };
    let public = keys.auth.public().map_err(made)?;
    let guard = Guard::new(c, &public, Config::new("auth_session")).map_err(|e| Failure {
        check: "keys",
        why: e.to_string(),
    })?;
    let checks: [(&'static str, &dyn Fn() -> Checked); 8] = [
        ("who they are", &|| who_they_are(c, &keys, &guard)),
        ("what is no session", &|| {
            what_is_no_session(c, &keys, &guard)
        }),
        ("its time, and whose", &|| {
            its_time_and_whose(c, &keys, &guard)
        }),
        ("several cookies", &|| several(c, &keys, &guard)),
        ("as set up", &|| as_set_up(c, &keys)),
        ("the flow", &|| the_flow(c)),
        ("a session planted", &|| a_session_planted(c, &keys, &guard)),
        ("a page's status", &|| a_pages_status(c, &keys, &guard)),
    ];
    for (check, tried) in checks {
        tried().map_err(|why| Failure { check, why })?;
    }
    openid::run(c).map_err(|(check, why)| Failure { check, why })
}
