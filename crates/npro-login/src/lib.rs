//! npro-login: routes only someone logged in may reach, sans-IO.
//!
//! A route is guarded, and what it serves knows nothing of login: the
//! [`Guard`] is asked of each request first, and says whether it passes,
//! and as whom (docs/login.md).  Who someone is, is a session: a cookie
//! holding a JWT that an oauth2 authorization server signed, the lws
//! auth server's `auth_session`, verified by [`npro_jose`] with the
//! server's public key.  What passes goes on with headers saying who it
//! is ([`Who::headers`]), which are C's `lws-login`'s, since what is
//! behind a guard reads those.
//!
//! A guarded page shows who is logged in, and lets them out, by what
//! [`page`] has: the guard answers that too.
//!
//! Getting someone a session is [`flow`]: oauth2's authorization code
//! grant with PKCE, begun for whoever has none and finished when the
//! auth server sends them back.
//!
//! The auth server may be someone else's, an `OpenID` Connect provider
//! that knows who logs in and nothing of this site.  Then what comes
//! back is its ID token, checked by [`openid`], and the session is one
//! made here for whom it names ([`Minter`]), of the same shape, so the
//! guard and what is behind it see no difference.
//!
//! Nothing here knows a socket or an http server, or which crypto
//! library verifies: it is given what a request said and the time, and
//! answers with a [`Verdict`].  Nothing allocates: the work is done in
//! storage the caller gives ([`Work`]).
//!
//! ```
//! use npro_gencrypto::NoCrypto;
//! use npro_jose::jwk::{Jwk, Key, Oct};
//! use npro_jose::jwt::NumericDate;
//! use npro_login::{Anonymous, Config, Guard, Level, Rule, State, Verdict, Why, Work};
//!
//! // the auth server's key, and a crypto library where `NoCrypto` is
//! let key = Jwk::new(Key::Oct(Oct::new(&[7u8; 32])?))?;
//! let guard = Guard::new(&NoCrypto, &key, Config::new("auth_session"))?;
//!
//! let (mut out, mut token, mut names) = ([0u8; 512], [0u8; 256], [0u8; 256]);
//! let mut work = Work {
//!     out: &mut out,
//!     json: npro_json::Storage { token: &mut token, names: &mut names },
//! };
//! let now = NumericDate::new(1_800_000_000);
//!
//! // nobody is logged in: a route for those with a grant refuses
//! let users = Rule::new("sai", Level::new(1), Anonymous::Refused)?;
//! let cookies = [&b"theme=dark"[..]];
//! let verdict = guard.check(&NoCrypto, cookies, &users, now, &mut work);
//! assert_eq!(verdict, Verdict::Refuse(Why::NoSession));
//!
//! // and one that lets anyone look passes them, as nobody
//! let anyone = Rule::new("sai", Level::new(1), Anonymous::Allowed)?;
//! let Verdict::Pass(who) = guard.check(&NoCrypto, cookies, &anyone, now, &mut work) else {
//!     panic!("refused");
//! };
//! assert_eq!(who.state(), State::Anonymous);
//! # Ok::<(), Box<dyn core::error::Error>>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]

pub mod cookie;
mod error;
pub mod flow;
mod guard;
pub mod openid;
pub mod page;
mod session;

pub use error::{Claim, Error};
pub use guard::{
    Anonymous, Config, Guard, ONWARD, Rule, SERVICE_MAX, State, TOKEN_MAX, TRIED_MAX, User,
    Verdict, Who, Why, Work,
};
pub use session::{
    GRANTS_MAX, Granted, ISSUER_MAX, Level, MINTED_ROOM, Minter, PURPOSE, SUB_MAX, Session,
};
