//! The guard: whether a request passes a route, and as whom.

use core::fmt;

use npro_gencrypto::Crypto;
use npro_jose::jwk::Jwk;
use npro_jose::jws::{Algs, Verifier};
use npro_jose::jwt::{self, Expect, NumericDate};
use npro_json::Storage;

use crate::cookie;
use crate::flow::Out;
use crate::session::{Granted, Level, SUB_MAX, Session};
use crate::{Claim, Error};

/// The longest session token read: a cookie's value is under 4096
/// bytes, by what browsers keep.
pub const TOKEN_MAX: usize = 4096;

/// How many cookies of the session's name are tried in one request.  A
/// browser sends one, or a few where the cookie was set for more than
/// one path or domain.
pub const TRIED_MAX: usize = 8;

/// The longest service name.
pub const SERVICE_MAX: usize = 63;

/// The headers a request that passed goes on with, saying who it is:
/// C's `lws-login`'s, which what is behind a guard reads.
///
/// **Whoever carries a request past the guard must first take out every
/// header of these names the client sent**, whatever the verdict was:
/// that they are the guard's alone is all that makes them worth
/// believing.
pub const ONWARD: [&str; 5] = [
    "x-lws-login-state",
    "x-lws-login-admin",
    "x-lws-login-grant-level",
    "x-lws-login-sub",
    "x-lws-login-service",
];

/// Who is asking, as the first of the onward headers says it: C's
/// `enum lws_login_state`.
///
/// ```
/// use npro_login::State;
///
/// assert_eq!(State::Anonymous.code(), 0);
/// assert_eq!(State::GlobalAdmin.code(), 4);
/// assert!(State::User < State::AppAdmin);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Nobody: there is no session.
    Anonymous,
    /// Someone, with no grant for the service.
    NoGrant,
    /// A user of the service: a grant of level 1.
    User,
    /// An admin of the service: a grant of level 2 or more.
    AppAdmin,
    /// An admin of everything: a grant for `*`.
    GlobalAdmin,
}

impl State {
    /// Its number in the header.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Anonymous => 0,
            Self::NoGrant => 1,
            Self::User => 2,
            Self::AppAdmin => 3,
            Self::GlobalAdmin => 4,
        }
    }
}

/// A user's name, kept.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Sub {
    bytes: [u8; SUB_MAX],
    len: usize,
}

impl Sub {
    /// `text`, if it is a name that can go in a header: printable
    /// ASCII, and no more of it than [`SUB_MAX`].
    pub(crate) fn new(text: &str) -> Option<Self> {
        let mut bytes = [0u8; SUB_MAX];
        if text.is_empty() || !text.bytes().all(|b| matches!(b, 0x20..=0x7e)) {
            return None;
        }
        bytes
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        Some(Self {
            bytes,
            len: text.len(),
        })
    }

    /// `text` as [`Sub::new`] keeps it, with its letters in lower
    /// case.
    pub(crate) fn lowered(text: &str) -> Option<Self> {
        let mut sub = Self::new(text)?;
        sub.bytes.make_ascii_lowercase();
        Some(sub)
    }

    pub(crate) fn as_str(&self) -> &str {
        // it was printable ASCII when it was kept
        self.bytes
            .get(..self.len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or_default()
    }
}

impl fmt::Debug for Sub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

/// Someone logged in: what their session says of them, for the service
/// of the route asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct User {
    sub: Sub,
    session: Session,
    exp: NumericDate,
}

impl User {
    /// Their name: the token's `sub`.
    #[must_use]
    pub fn sub(&self) -> &str {
        self.sub.as_str()
    }

    /// Their number at the auth server, if the token has it.
    #[must_use]
    pub const fn uid(&self) -> Option<u32> {
        self.session.uid()
    }

    /// What they are granted of the service.
    #[must_use]
    pub const fn granted(&self) -> Granted {
        self.session.granted()
    }

    /// When their session ends.
    #[must_use]
    pub const fn exp(&self) -> NumericDate {
        self.exp
    }
}

/// Who a request that passed is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Who<'r> {
    service: &'r str,
    user: Option<User>,
}

/// A number, written in decimal.
pub(crate) fn decimal(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut at = buf.len();
    loop {
        at = at.saturating_sub(1);
        if let Some(digit) = buf.get_mut(at) {
            *digit = b'0'.saturating_add(u8::try_from(n % 10).unwrap_or(0));
        }
        n /= 10;
        if n == 0 || at == 0 {
            break;
        }
    }
    buf.get(at..).unwrap_or_default()
}

impl<'r> Who<'r> {
    /// Nobody, asking of a route with this `rule`: what a request with
    /// no session is from.
    #[must_use]
    pub const fn nobody(rule: &Rule<'r>) -> Self {
        Self {
            service: rule.service,
            user: None,
        }
    }

    /// The service of the route asked for.
    #[must_use]
    pub const fn service(&self) -> &'r str {
        self.service
    }

    /// The user, if someone is logged in.
    #[must_use]
    pub const fn user(&self) -> Option<&User> {
        self.user.as_ref()
    }

    /// What they are to the service, as C's `lws-login` reduces a
    /// session to it: a grant for `*` is an admin of everything, then
    /// the level for the service says which of the rest.
    #[must_use]
    pub fn state(&self) -> State {
        let Some(user) = &self.user else {
            return State::Anonymous;
        };
        let granted = user.granted();
        if granted.any().is_some_and(|l| l >= Level::new(1)) {
            State::GlobalAdmin
        } else {
            match granted.level() {
                Some(l) if l >= Level::new(2) => State::AppAdmin,
                Some(l) if l >= Level::new(1) => State::User,
                Some(_) | None => State::NoGrant,
            }
        }
    }

    /// The headers the request goes on with, each given to `each` by
    /// name, in [`ONWARD`]'s order, and all five always: the state's
    /// number; `1` for an admin of everything, else `0`; the level for
    /// the service, `-1` if there is none; the user's name, empty for
    /// nobody; and the service.
    ///
    /// The client's own headers of these names are to have been taken
    /// out ([`ONWARD`]).
    pub fn headers(&self, mut each: impl FnMut(&'static str, &[u8])) {
        let [state, admin, grant, sub, service] = ONWARD;
        let mut number = [0u8; 20];
        let who = self.state();
        each(state, &[b'0'.saturating_add(who.code())]);
        each(
            admin,
            if who == State::GlobalAdmin {
                b"1"
            } else {
                b"0"
            },
        );
        let level = self.user.and_then(|u| u.granted().level());
        match level {
            Some(l) => each(grant, decimal(u64::from(l.get()), &mut number)),
            None => each(grant, b"-1"),
        }
        each(sub, self.user.as_ref().map_or("", User::sub).as_bytes());
        each(service, self.service.as_bytes());
    }
}

/// Whether a route lets through a request nobody is logged in for:
/// C's `unauth-allow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Anonymous {
    /// It does not.
    Refused,
    /// It does, and what serves it is told nobody is there.
    Allowed,
}

/// What a route asks of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rule<'r> {
    service: &'r str,
    min_grant: Level,
    anonymous: Anonymous,
}

impl<'r> Rule<'r> {
    /// A route of `service`, the name the auth server's grants know it
    /// by, for those granted `min_grant` of it or more, and for nobody
    /// too if `anonymous` says so.
    ///
    /// ```
    /// use npro_login::{Anonymous, Error, Level, Rule};
    ///
    /// let admins = Rule::new("sai", Level::new(2), Anonymous::Refused)?;
    /// assert_eq!(admins.service(), "sai");
    /// // every service is not a service
    /// assert_eq!(Rule::new("*", Level::new(1), Anonymous::Refused), Err(Error::Service));
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Service`] if the name is not one.
    pub fn new(service: &'r str, min_grant: Level, anonymous: Anonymous) -> Result<Self, Error> {
        let printable = service.bytes().all(|b| matches!(b, 0x21..=0x7e));
        if service.is_empty() || service.len() > SERVICE_MAX || !printable || service == "*" {
            return Err(Error::Service);
        }
        Ok(Self {
            service,
            min_grant,
            anonymous,
        })
    }

    /// The service.
    #[must_use]
    pub const fn service(&self) -> &'r str {
        self.service
    }

    /// The least grant of the service that passes.
    #[must_use]
    pub const fn min_grant(&self) -> Level {
        self.min_grant
    }

    /// Whether a request nobody is logged in for passes.
    #[must_use]
    pub const fn anonymous(&self) -> Anonymous {
        self.anonymous
    }
}

/// Why a request does not pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Why {
    /// Nobody is logged in: there is no cookie that is a session the
    /// auth server signed and that has not ended.  Logging in would
    /// help.
    NoSession,
    /// Someone is logged in, and is not granted enough of the service.
    /// Logging in again would not help.
    NoGrant,
}

/// What the guard says of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict<'r> {
    /// It passes, from whom it says, to go on with [`Who::headers`].
    Pass(Who<'r>),
    /// It does not.
    Refuse(Why),
}

/// How a guard is set up.
///
/// ```
/// use npro_login::Config;
///
/// // the lws auth server's cookie; its tokens' `iss` is its domain
/// let config = Config::new("auth_session").with_issuer("warmcat.com").with_leeway(5);
/// # let _ = config;
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Config<'k> {
    cookie: &'k str,
    issuer: Option<&'k str>,
    leeway: u32,
}

impl<'k> Config<'k> {
    /// Sessions are in the cookie `cookie`: the lws auth server's is
    /// `auth_session`.
    #[must_use]
    pub const fn new(cookie: &'k str) -> Self {
        Self {
            cookie,
            issuer: None,
            leeway: 0,
        }
    }

    /// A session's `iss` must be `issuer`.  With none, as C, whoever
    /// has the key is the issuer.
    #[must_use]
    pub const fn with_issuer(mut self, issuer: &'k str) -> Self {
        self.issuer = Some(issuer);
        self
    }

    /// A session is taken this many seconds past its end, for the auth
    /// server's clock.  None, as C, if not given.
    #[must_use]
    pub const fn with_leeway(mut self, secs: u32) -> Self {
        self.leeway = secs;
        self
    }
}

/// The storage a check works in.
#[derive(Debug)]
pub struct Work<'w> {
    /// Where a token is decoded: as long as the longest session cookie
    /// expected, and [`TOKEN_MAX`] is always enough.
    pub out: &'w mut [u8],
    /// The JSON parser's: its `token` as long as the longest string in
    /// a session (a name, a service), its `names` for all the names of
    /// one, the services granted among them.
    pub json: Storage<&'w mut [u8]>,
}

/// What guards routes: the auth server's key, made ready once, and how
/// sessions are carried.
pub struct Guard<'k, C: Crypto> {
    verifier: Verifier<'k, C>,
    config: Config<'k>,
}

impl<C: Crypto> fmt::Debug for Guard<'_, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guard")
            .field("verifier", &self.verifier)
            .field("config", &self.config)
            .finish()
    }
}

impl<'k, C: Crypto> Guard<'k, C> {
    /// A guard that takes sessions `key` signed: the auth server's
    /// public key (or, for the HMACs, the secret shared with it).  The
    /// algorithm is the key's: a token naming one its type does not do
    /// is no session.
    ///
    /// # Errors
    ///
    /// [`Error::Cookie`] if the cookie's name is not one;
    /// [`Error::Key`] if the key is not one to verify with, or the
    /// library will not have it.
    pub fn new(c: &C, key: &Jwk<'k>, config: Config<'k>) -> Result<Self, Error> {
        let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.');
        let name = config.cookie;
        if name.is_empty() || name.len() > 63 || !name.bytes().all(token) {
            return Err(Error::Cookie);
        }
        let verifier = Verifier::new(c, key, Algs::ALL).map_err(Error::Key)?;
        Ok(Self { verifier, config })
    }

    /// The cookie sessions are in.
    #[must_use]
    pub const fn cookie(&self) -> &'k str {
        self.config.cookie
    }

    /// The `Set-Cookie` that makes `token` a browser's session, written
    /// to `out`: only if `token` is a session now, signed by the key
    /// and not ended, so nothing an auth server's answer held is
    /// planted unread (C's lws-oauth2-client plants what `/api/token`
    /// gave it as it came).  The browser keeps it until the session
    /// ends, out of scripts' reach, over tls only, and sends it with
    /// navigations from other sites, which `Lax` allows: a link to a
    /// guarded page finds its reader logged in.
    ///
    /// With `domain` the cookie is every host's under that name, as
    /// the lws auth server's own is for the sites that share it; with
    /// none it is the host's that answers.
    ///
    /// # Errors
    ///
    /// [`Error::Token`] if `token` is longer than [`TOKEN_MAX`] or is
    /// not a compact JWT's characters; what [`Guard::check`] would not
    /// say of a cookie, why it is no session, [`Error::Key`] and the
    /// claims' errors; [`Error::Cookie`] if `domain` is not a host's
    /// name; [`Error::TooLong`] if `out` is too short.
    pub fn plant<'o>(
        &self,
        c: &C,
        token: &str,
        domain: Option<&str>,
        now: NumericDate,
        work: &mut Work<'_>,
        out: &'o mut [u8],
    ) -> Result<&'o str, Error> {
        let compact = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
        if token.len() > TOKEN_MAX || !token.bytes().all(compact) {
            return Err(Error::Token);
        }
        let host = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.');
        if domain.is_some_and(|d| d.is_empty() || d.len() > 253 || !d.bytes().all(host)) {
            return Err(Error::Cookie);
        }
        // whose service it is does not matter to whether it is one
        let user = self.user(c, token.as_bytes(), "", now, work)?;
        let left = user.exp.secs().saturating_sub(now.secs());
        let mut digits = [0u8; 20];
        let mut w = Out { buf: out, len: 0 };
        w.put(self.config.cookie.as_bytes())?;
        w.put(b"=")?;
        w.put(token.as_bytes())?;
        w.put(b"; Path=/")?;
        if let Some(d) = domain {
            w.put(b"; Domain=")?;
            w.put(d.as_bytes())?;
        }
        w.put(b"; Max-Age=")?;
        w.put(decimal(left.min(u64::from(u32::MAX)), &mut digits))?;
        w.put(b"; HttpOnly; Secure; SameSite=Lax")?;
        let len = w.len;
        let out: &'o [u8] = out;
        out.get(..len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .ok_or(Error::TooLong)
    }

    /// The `Set-Cookie` that has a browser forget its session: the
    /// same cookie as [`Guard::plant`] made, `domain` and all, ended.
    ///
    /// # Errors
    ///
    /// [`Error::Cookie`] if `domain` is not a host's name;
    /// [`Error::TooLong`] if `out` is too short.
    pub fn forget<'o>(&self, domain: Option<&str>, out: &'o mut [u8]) -> Result<&'o str, Error> {
        let host = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.');
        if domain.is_some_and(|d| d.is_empty() || d.len() > 253 || !d.bytes().all(host)) {
            return Err(Error::Cookie);
        }
        let mut w = Out { buf: out, len: 0 };
        w.put(self.config.cookie.as_bytes())?;
        w.put(b"=; Path=/")?;
        if let Some(d) = domain {
            w.put(b"; Domain=")?;
            w.put(d.as_bytes())?;
        }
        w.put(b"; Max-Age=0; HttpOnly; Secure; SameSite=Lax")?;
        let len = w.len;
        let out: &'o [u8] = out;
        out.get(..len)
            .and_then(|b| core::str::from_utf8(b).ok())
            .ok_or(Error::TooLong)
    }

    /// The user `token` is a live session of, for `service`.
    fn user(
        &self,
        c: &C,
        token: &[u8],
        service: &str,
        now: NumericDate,
        work: &mut Work<'_>,
    ) -> Result<User, Error> {
        let mut expect = Expect::at(now).with_leeway(self.config.leeway);
        if let Some(issuer) = self.config.issuer {
            expect = expect.with_iss(issuer);
        }
        let scratch = Storage {
            token: &mut *work.json.token,
            names: &mut *work.json.names,
        };
        let verified = jwt::validate(c, &self.verifier, token, &expect, &mut *work.out, scratch)
            .map_err(Error::Key)?;
        let sub = verified.claims.sub().ok_or(Error::Missing(Claim::Sub))?;
        let sub = Sub::new(sub).ok_or(Error::Unusable(Claim::Sub))?;
        // validated, so it has one
        let exp = verified.claims.exp().ok_or(Error::Shape)?;
        let payload = verified.payload;
        // the payload is in `out`; the parser's scratch is free again
        let session = Session::read(
            payload,
            service,
            Storage {
                token: &mut *work.json.token,
                names: &mut *work.json.names,
            },
        )?;
        Ok(User { sub, session, exp })
    }

    /// Whether a request passes a route that asks `rule` of it, at
    /// `now`, and as whom.
    ///
    /// `cookies` is the value of each `Cookie` header the request has.
    /// Every cookie of the session's name is tried, to [`TRIED_MAX`],
    /// and of those that are sessions, signed by the key and not ended,
    /// the one that ends last is the session.
    ///
    /// Why a cookie was not a session is not said: to the request, a
    /// forged, ended or mangled one is no session at all.
    pub fn check<'r, 'h>(
        &self,
        c: &C,
        cookies: impl IntoIterator<Item = &'h [u8]>,
        rule: &Rule<'r>,
        now: NumericDate,
        work: &mut Work<'_>,
    ) -> Verdict<'r> {
        let who = self.who(c, cookies, rule, now, work);
        let enough = who
            .user
            .and_then(|u| u.granted().level())
            .is_some_and(|l| l >= rule.min_grant);
        // where nobody may pass, so may somebody with no grant, as that
        match (rule.anonymous, who.user) {
            (_, Some(_)) if enough => Verdict::Pass(who),
            (Anonymous::Allowed, _) => Verdict::Pass(who),
            (Anonymous::Refused, None) => Verdict::Refuse(Why::NoSession),
            (Anonymous::Refused, Some(_)) => Verdict::Refuse(Why::NoGrant),
        }
    }

    /// Who a request is from, at `now`, on a route that asks `rule`,
    /// whether or not it passes: what a page's status is told from
    /// ([`crate::page::status`]), which someone the route refuses asks
    /// for too.  The session is found as [`Guard::check`] finds it.
    pub fn who<'r, 'h>(
        &self,
        c: &C,
        cookies: impl IntoIterator<Item = &'h [u8]>,
        rule: &Rule<'r>,
        now: NumericDate,
        work: &mut Work<'_>,
    ) -> Who<'r> {
        let mut best: Option<User> = None;
        let tokens = cookies
            .into_iter()
            .flat_map(|header| cookie::named(header, self.config.cookie))
            .take(TRIED_MAX);
        for token in tokens {
            if token.len() > TOKEN_MAX {
                continue;
            }
            let Ok(user) = self.user(c, token, rule.service, now, work) else {
                continue;
            };
            if best.is_none_or(|b| user.exp > b.exp) {
                best = Some(user);
            }
        }
        Who {
            service: rule.service,
            user: best,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_written_in_decimal() {
        let mut buf = [0u8; 20];
        for (n, text) in [
            (0, "0"),
            (7, "7"),
            (10, "10"),
            (4_294_967_295, "4294967295"),
            (u64::MAX, "18446744073709551615"),
        ] {
            assert_eq!(decimal(n, &mut buf), text.as_bytes());
        }
    }

    #[test]
    fn a_name_is_kept_if_a_header_can_carry_it() {
        assert_eq!(Sub::new("andy").map(|s| s.as_str().len()), Some(4));
        assert_eq!(Sub::new("a b@c.example").unwrap().as_str(), "a b@c.example");
        let longest = "n".repeat(SUB_MAX);
        assert_eq!(Sub::new(&longest).unwrap().as_str(), longest);
        for not in [
            "",
            "a\nb",
            "a\rb",
            "a\0",
            "caf\u{e9}",
            "a\x7f",
            &"n".repeat(SUB_MAX + 1),
        ] {
            assert!(Sub::new(not).is_none(), "{not:?}");
        }
        assert_eq!(Sub::new("andy"), Sub::new("andy"));
        assert_ne!(Sub::new("andy"), Sub::new("andi"));
    }
}
