//! The login suite's part for someone else's provider: an `OpenID`
//! Connect login begun and come back, an ID token held to what one is
//! (`OpenID` Connect Core 3.1.3.7), and the session made here for whom
//! it names.
//!
//! The ID tokens are signed here as a provider signs them, Google's
//! claims among them, by RS256 and ES256 with keys made for the run.

use npro_gencrypto::{Crypto, Curve};
use npro_jose::jwa::Signing;
use npro_jose::jwk::{Jwk, Key, Kind, Oct};
use npro_jose::jws::{self, Algs, Header, Signer, Verifier};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::flow::{self, BEGUN_MAX, Callback, Client, Sealing};
use npro_login::openid::{self, Names, Provider};
use npro_login::{
    Anonymous, Claim, Config, Error, GRANTS_MAX, Guard, Level, MINTED_ROOM, Minter, Rule, State,
    TOKEN_MAX, Verdict, Why, Work,
};

use super::{Checked, NOW, asked, is, onward, planted};

/// The provider's name for itself.
const ISSUER: &str = "https://accounts.example";

/// This site's id there, as long as one of Google's.
const CLIENT: &str = "407408718192-abcdefghijklmnopqrstuvwxyz012345.apps.googleusercontent.com";

/// The nonce of the login the suite's tokens are of.
const NONCE: &str = "n-0S6_WzA2Mj";

/// An ID token's claims: the registered ones a provider always sends,
/// and `more`, members that follow them.
fn claims(aud: &str, more: &str) -> String {
    format!(
        r#"{{"iss":"{ISSUER}","aud":{aud},"sub":"110169484474386276334","iat":{NOW},"exp":{}{more}}}"#,
        NOW.saturating_add(3600)
    )
}

/// One of this client's own audience, as Google sends it, with `more`.
fn ours(more: &str) -> String {
    claims(
        &format!(r#""{CLIENT}""#),
        &format!(r#","azp":"{CLIENT}","at_hash":"HK6E_P6Dh8Y93mRNtsDB1Q","nonce":"{NONCE}"{more}"#),
    )
}

/// `payload` signed by `key`, as `alg`, its header naming the key `kid`.
fn signed<C: Crypto>(
    c: &C,
    key: &Jwk<'_>,
    alg: Signing,
    kid: Option<&str>,
    payload: &str,
) -> Result<Vec<u8>, String> {
    let signer = Signer::new(c, key, alg).map_err(|e| format!("a signer: {e}"))?;
    let header = match kid {
        Some(kid) => Header::new().with_typ("JWT").with_kid(kid),
        None => Header::new().with_typ("JWT"),
    };
    let len = jws::compact_len(&signer, &header, payload.len()).ok_or("a token's length")?;
    let mut token = vec![0u8; len];
    let n = jws::sign(c, &signer, &header, payload.as_bytes(), &mut token)
        .map_err(|e| format!("signing: {e}"))?;
    token.truncate(n);
    Ok(token)
}

/// What `token` is checked as, by `verifier`, for `provider`.
fn checked<C: Crypto>(
    c: &C,
    verifier: &Verifier<'_, C>,
    provider: &Provider<'_>,
    token: &[u8],
    after: u64,
) -> Result<String, Error> {
    let (mut out, mut text, mut names) =
        (vec![0u8; TOKEN_MAX], vec![0u8; TOKEN_MAX], vec![0u8; 1024]);
    let mut work = Work {
        out: &mut out,
        json: Storage {
            token: &mut text,
            names: &mut names,
        },
    };
    let now = NumericDate::new(NOW.saturating_add(after));
    openid::check(c, verifier, provider, token, NONCE, now, &mut work).map(|who| {
        // an ID token's end is the token's own
        debug_assert_eq!(who.exp(), NumericDate::new(NOW.saturating_add(3600)));
        who.name().to_owned()
    })
}

/// The provider's keys of a run, and someone else's.
struct Keys<'a> {
    rsa: Jwk<'a>,
    ec: Jwk<'a>,
    other: Jwk<'a>,
}

/// A login begun for a provider asks as `OpenID` Connect has it, and
/// gives back the nonce it sent; a client with a secret says so.
fn the_flow<C: Crypto>(c: &C) -> Checked {
    let plain = Client::new(
        "https://accounts.example/o/oauth2/v2/auth",
        CLIENT,
        "https://npro.rs/oauth/callback",
    )
    .map_err(|e| e.to_string())?;
    let client = plain
        .with_scope("openid email")
        .map_err(|e| e.to_string())?
        .with_nonce();
    let key = Sealing::new(c).map_err(|e| e.to_string())?;
    let mut out = vec![0u8; BEGUN_MAX];
    let now = NumericDate::new(NOW);
    let began =
        flow::begin(c, &key, &client, b"/rtr/", now, &mut out).map_err(|e| e.to_string())?;
    let asks = began
        .location
        .strip_prefix("https://accounts.example/o/oauth2/v2/auth?client_id=")
        .ok_or_else(|| format!("sent to {}", began.location))?;
    let (_, state) = asks.split_once("&state=").ok_or("no state")?;
    let state = state.get(..43).ok_or("a short state")?.to_owned();
    let (before, nonce) = asks
        .split_once("&response_type=code&scope=openid%20email&nonce=")
        .ok_or_else(|| format!("sent to {}", began.location))?;
    let nonce = nonce.to_owned();
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    if nonce.len() != 43 || !nonce.bytes().all(word) || before.contains(&nonce) || nonce == state {
        return Err(format!("a nonce {nonce:?}"));
    }
    let cookie = began
        .set_cookie
        .strip_prefix("__Host-auth_oauth_state=")
        .and_then(|kept| kept.split_once(';'))
        .map(|(value, _)| value.to_owned())
        .ok_or("no cookie")?;
    // a provider's callback: Google's has what it granted, and no `iss`
    let ours = format!("state={state}");
    let args = [
        "code=4/0AfJohXn",
        &ours,
        "scope=email openid",
        "authuser=0",
        "prompt=none",
    ];
    let callback = Callback::of(args.iter().map(|a| a.as_bytes())).map_err(|e| e.to_string())?;
    let mut back = vec![0u8; BEGUN_MAX];
    let came = flow::finish(
        c,
        &key,
        &client,
        &callback,
        Some(cookie.as_bytes()),
        now,
        &mut back,
    )
    .map_err(|e| format!("coming back: {e}"))?;
    is(&came.nonce, &Some(nonce.as_str()), "the nonce given back")?;
    is(&came.back, &"/rtr/", "where it goes back to")?;
    if !came
        .form
        .ends_with(b"&code=4%2F0AfJohXn&code_verifier=".as_slice())
        && !came.form.windows(15).any(|w| w == b"&code_verifier=")
    {
        return Err("no verifier in the form".into());
    }
    // the same login, for a client that sends none, has none to give
    let mut again = vec![0u8; BEGUN_MAX];
    let quiet = plain.with_scope("openid").map_err(|e| e.to_string())?;
    let unsent = flow::finish(
        c,
        &key,
        &quiet,
        &callback,
        Some(cookie.as_bytes()),
        now,
        &mut again,
    )
    .map_err(|e| format!("coming back with no nonce: {e}"))?;
    is(&unsent.nonce, &None, "no nonce, where none was sent")?;

    a_secret_goes_as_basic(&client)
}

/// A client's secret goes as HTTP Basic, form-encoded first, and is
/// wiped where it would not fit.
fn a_secret_goes_as_basic(client: &Client<'_>) -> Checked {
    // a secret goes as HTTP Basic, form-encoded first
    let mut said = [0u8; 256];
    let basic = flow::basic(client, b"GOCSPX-a+b/c=", &mut said).map_err(|e| e.to_string())?;
    let mut plain_text = [0u8; 256];
    let encoded = basic.strip_prefix("Basic ").ok_or("not Basic")?;
    let n = npro_core::base64::decode(
        encoded.as_bytes(),
        &mut plain_text,
        npro_core::base64::Alphabet::Standard,
    )
    .map_err(|e| format!("not base64: {e:?}"))?;
    is(
        &String::from_utf8_lossy(plain_text.get(..n).unwrap_or_default()).into_owned(),
        &format!("{CLIENT}:GOCSPX-a%2Bb%2Fc%3D"),
        "what Basic carries",
    )?;
    for not in [&b""[..], b"a b", b"a\n", &[b'x'; 256]] {
        let mut room = [0xffu8; 1024];
        is(
            &flow::basic(client, not, &mut room),
            &Err(Error::Client),
            "a secret that is none",
        )?;
    }
    let mut tight = [0xffu8; 16];
    is(
        &flow::basic(client, b"secret", &mut tight),
        &Err(Error::TooLong),
        "no room",
    )?;
    is(&tight.iter().all(|b| *b == 0), &true, "the secret, wiped")
}

/// An ID token is the provider's word for who logged in, whichever of
/// its keys signed it, by whichever claim names people.
fn who_logged_in<C: Crypto>(c: &C, keys: &Keys<'_>) -> Checked {
    let by_sub = Provider::new(ISSUER, CLIENT).map_err(|e| e.to_string())?;
    let by_email = by_sub.with_names(Names::Email);
    let google = ours(
        r#","email":"Andy@Example.COM","email_verified":true,"name":"Andy \"G\" é","picture":"https://lh3.example/a/x=s96-c","hd":"example.com""#,
    );
    for (key, alg) in [(&keys.rsa, Signing::Rs256), (&keys.ec, Signing::Es256)] {
        let token = signed(c, key, alg, Some("k1"), &google)?;
        let public = key.public().map_err(|e| e.to_string())?;
        let verifier = openid::verifier(c, &public).map_err(|e| e.to_string())?;
        is(
            &checked(c, &verifier, &by_sub, &token, 0),
            &Ok("110169484474386276334".to_owned()),
            "named by sub",
        )?;
        is(
            &checked(c, &verifier, &by_email, &token, 0),
            &Ok("andy@example.com".to_owned()),
            "named by email, in lower case",
        )?;
        // which key: the header says, and is not believed for more
        let (mut store, mut text, mut names) = ([0u8; 512], [0u8; 512], [0u8; 256]);
        let scratch = Storage {
            token: &mut text[..],
            names: &mut names[..],
        };
        is(
            &openid::kid(&token, &mut store, scratch),
            &Ok(Some("k1")),
            "the key's name",
        )?;
        let unnamed = signed(c, key, alg, None, &google)?;
        let again = Storage {
            token: &mut text[..],
            names: &mut names[..],
        };
        is(
            &openid::kid(&unnamed, &mut store, again),
            &Ok(None),
            "no key named",
        )?;
    }
    // one for more than this client says which it was made for
    let public = keys.ec.public().map_err(|e| e.to_string())?;
    let verifier = openid::verifier(c, &public).map_err(|e| e.to_string())?;
    let shared = claims(
        &format!(r#"["other-client","{CLIENT}"]"#),
        &format!(r#","azp":"{CLIENT}","nonce":"{NONCE}""#),
    );
    let token = signed(c, &keys.ec, Signing::Es256, None, &shared)?;
    is(
        &checked(c, &verifier, &by_sub, &token, 0).is_ok(),
        &true,
        "several audiences, made for this one",
    )?;
    // and one with no `azp`, which a single audience may leave out
    let bare = claims(&format!(r#""{CLIENT}""#), &format!(r#","nonce":"{NONCE}""#));
    let alone = signed(c, &keys.ec, Signing::Es256, None, &bare)?;
    is(
        &checked(c, &verifier, &by_sub, &alone, 3599).is_ok(),
        &true,
        "no azp, one audience, in its last second",
    )
}

/// The address the suite's tokens name, verified.
const NAMED: &str = r#","email":"andy@example.com","email_verified":true"#;

/// What [`openid::check`] says of a token that is not a provider's
/// word.
const fn jose(e: npro_jose::Error) -> Error {
    Error::Key(e)
}

/// Claims that are no provider's word for who logged in here, and why
/// each is not.
fn no_word() -> [(&'static str, String, Error); 17] {
    let named = NAMED;
    let one = format!(r#""{CLIENT}""#);
    let with = |aud: &str, more: &str| claims(aud, &format!(r#","nonce":"{NONCE}"{named}{more}"#));
    [
        (
            "another issuer's",
            with(&one, "").replace(ISSUER, "https://accounts.example.evil"),
            jose(npro_jose::Error::Claim(npro_jose::Member::Iss)),
        ),
        (
            "the issuer, nearly",
            with(&one, "").replace(ISSUER, "https://accounts.example/"),
            jose(npro_jose::Error::Claim(npro_jose::Member::Iss)),
        ),
        (
            "another client's",
            with(r#""other-client""#, ""),
            jose(npro_jose::Error::Claim(npro_jose::Member::Aud)),
        ),
        (
            "for nobody",
            claims("null", "").replace(r#""aud":null,"#, ""),
            jose(npro_jose::Error::Missing(npro_jose::Member::Aud)),
        ),
        (
            "several audiences, made for none",
            with(&format!(r#"["{CLIENT}","other-client"]"#), ""),
            Error::Missing(Claim::Azp),
        ),
        (
            "made for another client",
            with(&one, r#","azp":"other-client""#),
            Error::Unusable(Claim::Azp),
        ),
        (
            "another login's",
            ours(named).replace(NONCE, "n-0S6_WzA2Mk"),
            Error::Nonce,
        ),
        ("no login's", claims(&one, named), Error::Nonce),
        (
            "a nonce that is no text",
            claims(&one, &format!(r#","nonce":7{named}"#)),
            Error::Type(Claim::Nonce),
        ),
        (
            "made at no time",
            with(&one, "").replace(&format!(r#""iat":{NOW},"#), ""),
            Error::Missing(Claim::Iat),
        ),
        (
            "naming nobody",
            with(&one, "").replace(r#""sub":"110169484474386276334","#, ""),
            Error::Missing(Claim::Sub),
        ),
        (
            "an address not verified",
            ours(r#","email":"andy@example.com","email_verified":false"#),
            Error::Unusable(Claim::EmailVerified),
        ),
        (
            "an address nobody vouched for",
            ours(r#","email":"andy@example.com""#),
            Error::Missing(Claim::EmailVerified),
        ),
        (
            "verified, as a string",
            ours(r#","email":"andy@example.com","email_verified":"true""#),
            Error::Type(Claim::EmailVerified),
        ),
        (
            "no address",
            ours(r#","email_verified":true"#),
            Error::Missing(Claim::Email),
        ),
        (
            "an address no header carries",
            ours(r#","email":"andy@exämple.com","email_verified":true"#),
            Error::Unusable(Claim::Email),
        ),
        (
            "an address that is no text",
            ours(r#","email":["andy@example.com"],"email_verified":true"#),
            Error::Type(Claim::Email),
        ),
    ]
}

/// Everything an ID token's claims are held to, each refused as what
/// it is.
fn what_is_no_word<C: Crypto>(c: &C, keys: &Keys<'_>) -> Checked {
    let provider = Provider::new(ISSUER, CLIENT)
        .map_err(|e| e.to_string())?
        .with_names(Names::Email);
    let public = keys.ec.public().map_err(|e| e.to_string())?;
    let verifier = openid::verifier(c, &public).map_err(|e| e.to_string())?;
    let named = NAMED;
    for (what, payload, why) in no_word() {
        let token = signed(c, &keys.ec, Signing::Es256, None, &payload)?;
        is(
            &checked(c, &verifier, &provider, &token, 0),
            &Err(why),
            what,
        )?;
    }
    let good = signed(c, &keys.ec, Signing::Es256, None, &ours(named))?;
    is(
        &checked(c, &verifier, &provider, &good, 0).is_ok(),
        &true,
        "the good one",
    )?;
    is(
        &checked(c, &verifier, &provider, &good, 3600),
        &Err(jose(npro_jose::Error::Expired)),
        "ended",
    )?;
    is(
        &checked(c, &verifier, &provider.with_leeway(5), &good, 3604).is_ok(),
        &true,
        "ended, within the leeway",
    )?;
    Ok(())
}

/// Whose signature an ID token's is: the key's that was asked for, by
/// an algorithm that has a public key, or nobody's.
fn whose_it_is<C: Crypto>(c: &C, keys: &Keys<'_>) -> Checked {
    let provider = Provider::new(ISSUER, CLIENT)
        .map_err(|e| e.to_string())?
        .with_names(Names::Email);
    let public = keys.ec.public().map_err(|e| e.to_string())?;
    let verifier = openid::verifier(c, &public).map_err(|e| e.to_string())?;
    let named = NAMED;
    let good = signed(c, &keys.ec, Signing::Es256, None, &ours(named))?;
    // signed by someone else, or changed since
    let forged = signed(c, &keys.other, Signing::Es256, None, &ours(named))?;
    is(
        &checked(c, &verifier, &provider, &forged, 0),
        &Err(jose(npro_jose::Error::Signature)),
        "another key's",
    )?;
    let mut changed = good.clone();
    if let Some(b) = changed.iter_mut().rev().nth(4) {
        *b = if *b == b'A' { b'B' } else { b'A' };
    }
    is(
        &checked(c, &verifier, &provider, &changed, 0),
        &Err(jose(npro_jose::Error::Signature)),
        "a signature changed",
    )?;
    // by RSA where the key is on a curve
    let rsa = signed(c, &keys.rsa, Signing::Rs256, None, &ours(named))?;
    is(
        &checked(c, &verifier, &provider, &rsa, 0),
        &Err(jose(npro_jose::Error::Algorithm)),
        "another kind of key's",
    )?;

    // no secret verifies an ID token: not the client's own, which the
    // provider knows, nor any other
    let secret = Jwk::new(Key::Oct(
        Oct::new(b"GOCSPX-0123456789abcdefghijklmnopqr").map_err(|e| e.to_string())?,
    ))
    .map_err(|e| e.to_string())?;
    is(
        &openid::verifier(c, &secret).map(|_| ()),
        &Err(jose(npro_jose::Error::Algorithm)),
        "a verifier from a secret",
    )?;
    let hmac = Verifier::new(c, &secret, Algs::ALL).map_err(|e| e.to_string())?;
    let by_secret = signed(c, &secret, Signing::Hs256, None, &ours(named))?;
    is(
        &checked(c, &hmac, &provider, &by_secret, 0),
        &Err(jose(npro_jose::Error::Algorithm)),
        "signed with a secret",
    )?;
    for (issuer, client) in [("", CLIENT), (ISSUER, ""), ("a b", CLIENT), (ISSUER, "a\n")] {
        is(
            &Provider::new(issuer, client),
            &Err(Error::Client),
            "a provider that is none",
        )?;
    }
    Ok(())
}

/// A session made here for whom a provider named is one to the guard
/// that has its secret, with what it was granted, and to no other.
fn a_session_made<C: Crypto>(c: &C) -> Checked {
    let secret = Jwk::new(Key::Oct(Oct::new(&[0x5a; 32]).map_err(|e| e.to_string())?))
        .map_err(|e| e.to_string())?;
    let minter = Minter::new(c, &secret, "npro.rs").map_err(|e| e.to_string())?;
    let config = Config::new("auth_session").with_issuer("npro.rs");
    let guard = Guard::new(c, &secret, config).map_err(|e| e.to_string())?;
    let rule = Rule::new("rtr", Level::new(1), Anonymous::Refused).map_err(|e| e.to_string())?;
    let (now, exp) = (
        NumericDate::new(NOW),
        NumericDate::new(NOW.saturating_add(900)),
    );
    let made = |name: &str, grants: &[(&str, Level)]| -> Result<String, Error> {
        let mut out = vec![0u8; MINTED_ROOM];
        minter
            .session(c, name, grants, now, exp, &mut out)
            .map(str::to_owned)
    };
    let said = |token: &str| -> Verdict<'_> {
        let header = [b"auth_session=", token.as_bytes()].concat();
        asked(c, &guard, &[&header], &rule, NOW)
    };
    let state = |token: &str| match said(token) {
        Verdict::Pass(who) => Ok(who.state()),
        Verdict::Refuse(why) => Err(why),
    };
    let user = made("andy@example.com", &[("rtr", Level::new(1))]).map_err(|e| e.to_string())?;
    is(&state(&user), &Ok(State::User), "a user")?;
    let headers = onward(&said(&user))?;
    is(
        &headers.get(3).map(|(_, v)| v.as_str()),
        &Some("andy@example.com"),
        "who goes onward",
    )?;
    let admin =
        made("a", &[("sai", Level::new(1)), ("rtr", Level::new(2))]).map_err(|e| e.to_string())?;
    is(&state(&admin), &Ok(State::AppAdmin), "an admin of it")?;
    let all = made("a", &[("*", Level::new(1))]).map_err(|e| e.to_string())?;
    is(&state(&all), &Ok(State::GlobalAdmin), "an admin of all")?;
    let none = made("a", &[]).map_err(|e| e.to_string())?;
    is(&state(&none), &Err(Why::NoGrant), "granted nothing")?;
    let others = made("a", &[("sai", Level::new(2))]).map_err(|e| e.to_string())?;
    is(&state(&others), &Err(Why::NoGrant), "granted another's")?;
    // a name is what it is, whatever JSON makes of its characters
    let odd = made(
        r#"a "b" \c/"#,
        &[(r#"r"\"#, Level::new(1)), ("rtr", Level::new(1))],
    )
    .map_err(|e| e.to_string())?;
    is(
        &onward(&said(&odd))?.get(3).map(|(_, v)| v.as_str()),
        &Some(r#"a "b" \c/"#),
        "an odd name",
    )?;
    // it is planted for as long as it lasts
    let set = planted(c, &guard, user.as_bytes(), None, 4096).map_err(|e| e.to_string())?;
    if !set.ends_with("; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax") {
        return Err(format!("planted as {set}"));
    }
    // and is nothing to a guard held to another issuer, or with
    // another secret
    let elsewhere = Guard::new(c, &secret, Config::new("auth_session").with_issuer("other"))
        .map_err(|e| e.to_string())?;
    let header = [b"auth_session=", user.as_bytes()].concat();
    is(
        &asked(c, &elsewhere, &[&header], &rule, NOW),
        &Verdict::Refuse(Why::NoSession),
        "another issuer's guard",
    )?;
    let other = Jwk::new(Key::Oct(Oct::new(&[0xa5; 32]).map_err(|e| e.to_string())?))
        .map_err(|e| e.to_string())?;
    let stranger = Guard::new(c, &other, config).map_err(|e| e.to_string())?;
    is(
        &asked(c, &stranger, &[&header], &rule, NOW),
        &Verdict::Refuse(Why::NoSession),
        "another secret's guard",
    )?;

    Ok(())
}

/// What no session is made of, and that the longest made fits.
fn what_is_not_made<C: Crypto>(c: &C) -> Checked {
    let secret = Jwk::new(Key::Oct(Oct::new(&[0x5a; 32]).map_err(|e| e.to_string())?))
        .map_err(|e| e.to_string())?;
    let minter = Minter::new(c, &secret, "npro.rs").map_err(|e| e.to_string())?;
    let (now, exp) = (
        NumericDate::new(NOW),
        NumericDate::new(NOW.saturating_add(900)),
    );
    let made = |name: &str, grants: &[(&str, Level)]| -> Result<String, Error> {
        let mut out = vec![0u8; MINTED_ROOM];
        minter
            .session(c, name, grants, now, exp, &mut out)
            .map(str::to_owned)
    };
    let many: Vec<(&str, Level)> = (0..=GRANTS_MAX).map(|_| ("s", Level::new(1))).collect();
    let full = many.get(..GRANTS_MAX).unwrap_or_default();
    is(&made("a", full).is_ok(), &true, "as many grants as fit")?;
    for (what, name, grants, why) in [
        ("too many grants", "a", &many[..], Error::Grants),
        ("nobody", "", &[][..], Error::Unusable(Claim::Sub)),
        (
            "a name with a newline",
            "a\nb",
            &[][..],
            Error::Unusable(Claim::Sub),
        ),
        (
            "a name too long",
            &"n".repeat(128)[..],
            &[][..],
            Error::Unusable(Claim::Sub),
        ),
        (
            "a service that is none",
            "a",
            &[("", Level::new(1))][..],
            Error::Service,
        ),
        (
            "a service with a space",
            "a",
            &[("a b", Level::new(1))][..],
            Error::Service,
        ),
    ] {
        is(&made(name, grants), &Err(why), what)?;
    }
    let mut tight = [0u8; 64];
    is(
        &minter
            .session(c, "a", &[], now, exp, &mut tight)
            .map(str::to_owned),
        &Err(Error::TooLong),
        "no room",
    )?;
    // the longest there can be fits the room said to be enough
    let long_service = "s".repeat(63);
    let longest: Vec<(&str, Level)> = (0..GRANTS_MAX)
        .map(|_| (long_service.as_str(), Level::new(u32::MAX)))
        .collect();
    let quotes = "\"".repeat(127);
    let wide = Minter::new(c, &secret, &quotes).map_err(|e| e.to_string())?;
    let mut out = vec![0u8; MINTED_ROOM];
    let far = NumericDate::new(u64::MAX);
    is(
        &wide
            .session(c, &"\\".repeat(127), &longest, far, far, &mut out)
            .is_ok(),
        &true,
        "the longest session",
    )?;
    // a key that is no secret, or a short one, mints nothing
    let short = Jwk::new(Key::Oct(Oct::new(&[7; 31]).map_err(|e| e.to_string())?))
        .map_err(|e| e.to_string())?;
    is(
        &Minter::new(c, &short, "npro.rs").map(|_| ()),
        &Err(Error::Key(npro_jose::Error::Algorithm)),
        "a short secret",
    )?;
    is(
        &Minter::new(c, &secret, "").map(|_| ()),
        &Err(Error::Client),
        "no issuer",
    )
}

/// The checks of a login by someone else's provider, over `c`, which
/// must besides sign and verify by RS256 and make a key for it.
pub(super) fn run<C: Crypto>(c: &C) -> Result<(), (&'static str, String)> {
    let made = |why: npro_jose::Error| ("keys", format!("the backend makes no key: {why}"));
    let (rsa, ec) = (Kind::Rsa(2048), Kind::Ec(Curve::P256));
    let (mut a, mut b, mut o) = (
        vec![0u8; rsa.store_len()],
        vec![0u8; ec.store_len()],
        vec![0u8; ec.store_len()],
    );
    let keys = Keys {
        rsa: Jwk::generate(c, rsa, &mut a).map_err(made)?,
        ec: Jwk::generate(c, ec, &mut b).map_err(made)?,
        other: Jwk::generate(c, ec, &mut o).map_err(made)?,
    };
    let checks: [(&'static str, &dyn Fn() -> Checked); 6] = [
        ("a provider's flow", &|| the_flow(c)),
        ("who a provider says logged in", &|| who_logged_in(c, &keys)),
        ("what is no provider's word", &|| what_is_no_word(c, &keys)),
        ("whose an ID token is", &|| whose_it_is(c, &keys)),
        ("a session made here", &|| a_session_made(c)),
        ("what no session is made of", &|| what_is_not_made(c)),
    ];
    for (check, tried) in checks {
        tried().map_err(|why| (check, why))?;
    }
    Ok(())
}
