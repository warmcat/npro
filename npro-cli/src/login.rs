//! Who is asking: a route's guard, over npro-login.
//!
//! A route's `guard` names one of the policy's `guards`, and the front
//! asks it before the route's service sees a request: C's
//! `interceptor-path`, which lws-login answers.  What is behind the
//! route knows nothing of sessions; it is told who is asking, if it is
//! an origin, in the `x-lws-login-*` headers C's plugin adds.
//!
//! A guard is a [`Gate`]: a [`Login`], which knows a session when it
//! sees one, and a rule, which is what this route asks of one: a
//! service's name, the least grant for it, and whether those with no
//! session may look.  The login's key is the auth server's, read once
//! when the policy is: its public key (`npro jwk --public`), or a
//! secret shared with it, and never its private key, which a front has
//! no business holding.  docs/login.md has the design.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use npro_aws_lc::crypto::AwsLc;
use npro_gencrypto::Zeroize;
use npro_jose::jwk::{self, Jwk};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::{Config, Guard, Rule, TOKEN_MAX, Verdict, Work};

use crate::jose::KEY_FILE_MAX;

/// The longest string of a session's claims the guard reads: a `sub`,
/// a service's name, or a number.
const CLAIM_MAX: usize = 256;

/// The names of the objects a session's claims may have open at once.
const NAMES_MAX: usize = 1024;

/// Why a login could not be made.
#[derive(Debug)]
pub enum Error {
    /// The key's file could not be read.
    Read(PathBuf, std::io::Error),
    /// The key's file is longer than [`KEY_FILE_MAX`].
    TooLong(PathBuf),
    /// The file is not a key.
    Key(PathBuf, npro_jose::Error),
    /// The key is a private one: the guard verifies, and is given the
    /// public key.
    Private(PathBuf),
    /// The guard will not have it: the cookie's name, or the key.
    Guard(npro_login::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(path, e) => write!(f, "{}: {e}", path.display()),
            Self::TooLong(path) => {
                write!(f, "{}: longer than {KEY_FILE_MAX} bytes", path.display())
            }
            Self::Key(path, e) => write!(f, "{}: {e}", path.display()),
            Self::Private(path) => write!(
                f,
                "{}: a private key; a guard verifies, with the public one (npro jwk --public)",
                path.display()
            ),
            Self::Guard(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for Error {}

/// What knows a session: the auth server's key, and the cookie its
/// sessions are in.
#[derive(Debug)]
pub struct Login {
    guard: Guard<'static, AwsLc>,
}

impl Login {
    /// A login whose sessions `key` verifies, set up as `config` says.
    ///
    /// # Errors
    ///
    /// [`Error::Guard`].
    pub fn new(key: &Jwk<'static>, config: Config<'static>) -> Result<Self, Error> {
        Guard::new(&AwsLc, key, config)
            .map(|guard| Self { guard })
            .map_err(Error::Guard)
    }

    /// A login whose key is the JWK in the file `path`: a public key, or
    /// a symmetric one.  The key is kept for the life of the process, as
    /// the policy is.
    ///
    /// # Errors
    ///
    /// [`Error`]; a private key is refused, and nothing of it is kept.
    pub fn load(path: &Path, config: Config<'static>) -> Result<Self, Error> {
        let mut json = Vec::with_capacity(KEY_FILE_MAX.saturating_add(1));
        let limit = u64::try_from(KEY_FILE_MAX)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let read = File::open(path).and_then(|f| f.take(limit).read_to_end(&mut json));
        let made = match read {
            Err(e) => Err(Error::Read(path.to_owned(), e)),
            Ok(_) if json.len() > KEY_FILE_MAX => Err(Error::TooLong(path.to_owned())),
            Ok(_) => Self::from_json(path, &json, config),
        };
        // the file may have held a secret
        json.zeroize();
        made
    }

    fn from_json(path: &Path, json: &[u8], config: Config<'static>) -> Result<Self, Error> {
        let (mut token, mut names) = (vec![0u8; jwk::TOKEN_LEN], vec![0u8; jwk::NAMES_LEN]);
        // read once to see what it is, where it can be wiped: a key
        // kept is kept in storage that is never given back
        let mut trial = vec![0u8; jwk::STORE_MAX];
        let private = Jwk::from_json(
            json,
            &mut trial,
            Storage {
                token: token.as_mut_slice(),
                names: names.as_mut_slice(),
            },
        )
        .map(|key| key.key().is_secret() && key.key().public().is_ok());
        trial.zeroize();
        let kept = match private {
            Err(e) => Err(Error::Key(path.to_owned(), e)),
            Ok(true) => Err(Error::Private(path.to_owned())),
            Ok(false) => {
                let store: &'static mut [u8] = Vec::leak(vec![0u8; jwk::STORE_MAX]);
                Jwk::from_json(
                    json,
                    store,
                    Storage {
                        token: token.as_mut_slice(),
                        names: names.as_mut_slice(),
                    },
                )
                .map_err(|e| Error::Key(path.to_owned(), e))
                .and_then(|key| Self::new(&key, config))
            }
        };
        token.zeroize();
        kept
    }

    /// Whether the request with these `Cookie` headers passes a route
    /// that asks `rule` of it, now.
    #[must_use]
    pub fn check<'r, 'h>(
        &self,
        cookies: impl IntoIterator<Item = &'h [u8]>,
        rule: &Rule<'r>,
    ) -> Verdict<'r> {
        // a clock before 1970 has no session that is live
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (mut out, mut token, mut names) = (
            vec![0u8; TOKEN_MAX],
            vec![0u8; CLAIM_MAX],
            vec![0u8; NAMES_MAX],
        );
        let mut work = Work {
            out: &mut out,
            json: Storage {
                token: &mut token,
                names: &mut names,
            },
        };
        self.guard
            .check(&AwsLc, cookies, rule, NumericDate::new(now), &mut work)
    }
}

/// A route's guard: who decides, and what it asks of a request.
#[derive(Clone, Copy, Debug)]
pub struct Gate<'p> {
    /// What knows a session.
    pub login: &'p Login,
    /// What the route asks of one.
    pub rule: Rule<'p>,
}

/// The guards, by the name a route's `guard` gives.
#[derive(Clone, Copy, Debug)]
pub struct Guards<'p> {
    /// Each, by name.
    pub by_name: &'p [(&'p str, Gate<'p>)],
}

impl<'p> Guards<'p> {
    /// None: every route is open.
    pub const NONE: Self = Self { by_name: &[] };

    /// The guard of that name.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<&Gate<'p>> {
        self.by_name
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, g)| g)
    }
}
