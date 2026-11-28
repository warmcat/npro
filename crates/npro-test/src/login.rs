//! The login suite: [`npro_login`]'s guard held, over a crypto backend,
//! to what it is for.  A backend's tests run it as they run
//! [`crate::jose`], since whether a session verifies needs a library.
//!
//! The sessions are signed here as the lws auth server signs them: its
//! claims, by ES256 with a key made for the run, and by HS256 with a
//! shared secret.

use npro_gencrypto::{Crypto, Curve};
use npro_jose::jwa::Signing;
use npro_jose::jwk::{Jwk, Kind};
use npro_jose::jws::{self, Header, Signer};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::{
    Anonymous, Config, Guard, Level, ONWARD, Rule, State, TOKEN_MAX, TRIED_MAX, Verdict, Why, Work,
};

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

/// Runs the suite on `c`, which must sign and verify by ES256 and
/// HS256 and make keys for them.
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
    let checks: [(&'static str, &dyn Fn() -> Checked); 5] = [
        ("who they are", &|| who_they_are(c, &keys, &guard)),
        ("what is no session", &|| {
            what_is_no_session(c, &keys, &guard)
        }),
        ("its time, and whose", &|| {
            its_time_and_whose(c, &keys, &guard)
        }),
        ("several cookies", &|| several(c, &keys, &guard)),
        ("as set up", &|| as_set_up(c, &keys)),
    ];
    for (check, tried) in checks {
        tried().map_err(|why| Failure { check, why })?;
    }
    Ok(())
}
