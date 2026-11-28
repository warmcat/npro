//! What a guarded page asks of its guard.
//!
//! A page behind a guard shows who is logged in.  It loads a script
//! beside itself and calls `renderLwsLoginStatus('some-div')`, as a page
//! behind C's `lws-login` does, and the script asks who is there.  The
//! names are C's, each the last segment of a url on a guarded route
//! ([`Asks::of`]), and the guard answers them, not what the route
//! serves:
//!
//! | | |
//! |---|---|
//! | [`STATUS`] | who is logged in, as JSON ([`status`]) |
//! | [`SCRIPT`], [`STYLE`] | the script and its stylesheet ([`SCRIPT_TEXT`], [`STYLE_TEXT`]) |
//! | [`START`] | begins a login, and comes back to `back`, a path here |
//! | [`LOGOUT`] | a POST from one of the site's own pages ([`own`]) ends the session here |
//!
//! Logout is C's GET made a POST, which another site's page cannot
//! cause: a GET that logs out is one any page's `<img>` can make.

use npro_jose::jwt::NumericDate;

use crate::flow::Out;
use crate::guard::decimal;
use crate::{Anonymous, Error, Rule, State, Who};

/// The status: who is logged in.
pub const STATUS: &str = ".lws-login-status";

/// Begins a login.
pub const START: &str = ".lws-login-start";

/// Ends the session here.
pub const LOGOUT: &str = ".lws-login-logout";

/// The script a page loads.
pub const SCRIPT: &str = "lws-login.js";

/// The script's stylesheet.
pub const STYLE: &str = "lws-login.css";

/// The script: `renderLwsLoginStatus(id)` shows who is logged in, in
/// the element of that id, with a way out or a way in.
pub const SCRIPT_TEXT: &str = include_str!("lws-login.js");

/// The stylesheet the script loads.
pub const STYLE_TEXT: &str = include_str!("lws-login.css");

/// Room for any status [`status`] writes.
pub const STATUS_MAX: usize = 512;

/// What a request on a guarded route asks of the guard itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Asks {
    /// Who is logged in: [`STATUS`].
    Status,
    /// To log in: [`START`].
    Start,
    /// To log out: [`LOGOUT`].
    Logout,
    /// The script: [`SCRIPT`].
    Script,
    /// Its stylesheet: [`STYLE`].
    Style,
}

impl Asks {
    /// What a request for `path` asks of its guard, if anything: its
    /// last segment is one of the names, exactly.
    ///
    /// ```
    /// use npro_login::page::Asks;
    ///
    /// assert_eq!(Asks::of(b"/sai/.lws-login-status"), Some(Asks::Status));
    /// assert_eq!(Asks::of(b"/sai/lws-login.js"), Some(Asks::Script));
    /// // the page itself, and what only looks like a name
    /// assert_eq!(Asks::of(b"/sai/"), None);
    /// assert_eq!(Asks::of(b"/sai/.lws-login-status/x"), None);
    /// assert_eq!(Asks::of(b"/sai/my.lws-login-status"), None);
    /// ```
    #[must_use]
    pub fn of(path: &[u8]) -> Option<Self> {
        let last = path.rsplit(|b| *b == b'/').next()?;
        [
            (STATUS, Self::Status),
            (START, Self::Start),
            (LOGOUT, Self::Logout),
            (SCRIPT, Self::Script),
            (STYLE, Self::Style),
        ]
        .into_iter()
        .find_map(|(name, asks)| (last == name.as_bytes()).then_some(asks))
    }
}

/// Whether the guard can get someone a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LogsIn {
    /// It can: it has an auth server to send them to ([`START`]).
    Here,
    /// It cannot: sessions are got somewhere else.
    Elsewhere,
}

/// The status of a request from `who`, at `now`, on a route that asks
/// `rule`: what the page's script shows.  Written to `out`, of
/// [`STATUS_MAX`].
///
/// The members are those of C's status that mean the same here:
/// `logged_in`; `server_now`; `login_state`, the number
/// [`State::code`] gives; `unauth_allow`, whether the route lets
/// nobody through; `login_url`, where a login begins, beside the page,
/// and empty if the guard begins none; and of someone logged in, `exp`,
/// `identity`, `grant_level` (`-1` for none), `has_grant`, whether
/// that is what the route asks, and `is_admin`, of everything.
///
/// ```
/// use npro_jose::jwt::NumericDate;
/// use npro_login::page::{self, LogsIn};
/// use npro_login::{Anonymous, Level, Rule, Who};
///
/// let rule = Rule::new("sai", Level::new(1), Anonymous::Allowed)?;
/// let mut out = [0u8; page::STATUS_MAX];
/// let now = NumericDate::new(1_800_000_000);
/// let json = page::status(&Who::nobody(&rule), &rule, LogsIn::Here, now, &mut out)?;
/// assert_eq!(
///     json,
///     r#"{"logged_in":0,"login_state":0,"server_now":1800000000,"unauth_allow":1,"login_url":".lws-login-start"}"#,
/// );
/// # Ok::<(), npro_login::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::TooLong`] if `out` has not the room.
pub fn status<'o>(
    who: &Who<'_>,
    rule: &Rule<'_>,
    logs_in: LogsIn,
    now: NumericDate,
    out: &'o mut [u8],
) -> Result<&'o str, Error> {
    let mut digits = [0u8; 20];
    let mut w = Out { buf: out, len: 0 };
    let flag = |yes: bool| if yes { &b"1"[..] } else { &b"0"[..] };
    let state = who.state();
    w.put(b"{\"logged_in\":")?;
    w.put(flag(who.user().is_some()))?;
    w.put(b",\"login_state\":")?;
    w.put(&[b'0'.saturating_add(state.code())])?;
    w.put(b",\"server_now\":")?;
    w.put(decimal(now.secs(), &mut digits))?;
    w.put(b",\"unauth_allow\":")?;
    w.put(flag(rule.anonymous() == Anonymous::Allowed))?;
    w.put(b",\"login_url\":\"")?;
    match logs_in {
        LogsIn::Here => w.put(START.as_bytes())?,
        LogsIn::Elsewhere => {}
    }
    w.put(b"\"")?;
    if let Some(user) = who.user() {
        let level = user.granted().level();
        w.put(b",\"exp\":")?;
        w.put(decimal(user.exp().secs(), &mut digits))?;
        w.put(b",\"identity\":\"")?;
        // printable ASCII, when it was kept: these two are all of it
        // that a JSON string cannot hold as it is
        for b in user.sub().bytes() {
            if matches!(b, b'"' | b'\\') {
                w.put(b"\\")?;
            }
            w.put(&[b])?;
        }
        w.put(b"\",\"grant_level\":")?;
        match level {
            Some(l) => w.put(decimal(u64::from(l.get()), &mut digits))?,
            None => w.put(b"-1")?,
        }
        w.put(b",\"has_grant\":")?;
        w.put(flag(level.is_some_and(|l| l >= rule.min_grant())))?;
        w.put(b",\"is_admin\":")?;
        w.put(flag(state == State::GlobalAdmin))?;
    }
    w.put(b"}")?;
    let len = w.len;
    let out: &'o [u8] = out;
    out.get(..len)
        .and_then(|b| core::str::from_utf8(b).ok())
        .ok_or(Error::TooLong)
}

/// Whether a request is from one of the site's own pages, by what the
/// browser says of it: `site` is its `Sec-Fetch-Site`, `origin` its
/// `Origin` and `host` its `Host` (h2's `:authority`), each if it has
/// one.
///
/// `Sec-Fetch-Site` decides where there is one, which is every current
/// browser: it must be `same-origin`.  Without it, the `Origin` must
/// name the host asked.  A request with neither is not taken for the
/// site's own: a browser's POST always has an `Origin`.
///
/// This is what stands between another site's page and what a request
/// does to the session, which the session's cookie does not: logging
/// out needs no cookie.
///
/// ```
/// use npro_login::page::own;
///
/// assert!(own(Some(b"same-origin"), None, Some(b"npro.rs")));
/// assert!(!own(Some(b"cross-site"), Some(b"https://npro.rs"), Some(b"npro.rs")));
/// // a browser that says no Sec-Fetch-Site
/// assert!(own(None, Some(b"https://npro.rs"), Some(b"npro.rs")));
/// assert!(!own(None, Some(b"https://evil.example"), Some(b"npro.rs")));
/// assert!(!own(None, None, Some(b"npro.rs")));
/// ```
#[must_use]
pub fn own(site: Option<&[u8]>, origin: Option<&[u8]>, host: Option<&[u8]>) -> bool {
    if let Some(site) = site {
        return site.eq_ignore_ascii_case(b"same-origin");
    }
    let (Some(origin), Some(host)) = (origin, host) else {
        return false;
    };
    let authority = origin
        .strip_prefix(b"https://")
        .or_else(|| origin.strip_prefix(b"http://"));
    !host.is_empty() && authority.is_some_and(|a| a.eq_ignore_ascii_case(host))
}
