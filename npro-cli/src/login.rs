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
//! no business holding.
//!
//! A login that is told its auth server ([`Remote`]) sends there
//! whoever navigates to a guarded route with no session, and takes
//! them back at its own route, the client's redirect uri, with the
//! session the auth server gave: oauth2's authorization code flow, of
//! which this is the part that talks to npro-login; the front carries
//! it.  docs/login.md has the design.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use npro_aws_lc::crypto::AwsLc;
use npro_gencrypto::{Zeroize, Zeroizing};
use npro_jose::jwk::{self, Jwk};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::flow::{self, BEGUN_MAX, Callback, Client, STATE_COOKIE, Sealing};
use npro_login::page::{self, LogsIn};
use npro_login::{Config, Guard, Rule, TOKEN_MAX, Verdict, Work, cookie};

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
    /// The auth server's url is not `https://host[:port][/path]`.
    Auth(String),
    /// What the auth server is to know this site by cannot be sent:
    /// the client's id, its redirect uri, or the issuer.
    Client(npro_login::Error),
    /// The domain sessions are planted for is not a host's name.
    Domain(String),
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
            Self::Guard(e) | Self::Client(e) => write!(f, "{e}"),
            Self::Auth(url) => write!(f, "{url}: not https://host[:port][/path]"),
            Self::Domain(d) => write!(f, "{d}: not a host's name"),
        }
    }
}

impl core::error::Error for Error {}

/// The auth server a login sends people to, and this site as it knows
/// it: an oauth2 client, registered there with its redirect uri.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remote {
    /// The auth server: `https://host[:port][/path]`, under which are
    /// the lws auth server's `/api/authorize` and `/api/token`.
    pub auth: String,
    /// This site's id there.
    pub client_id: String,
    /// Where the auth server sends a login back: byte for byte the uri
    /// registered there, and a route here to this login service.
    pub redirect: String,
    /// What the auth server says it is when it sends a login back
    /// (`iss`, RFC 9207), if it is to be held to it.
    pub issuer: Option<String>,
    /// The CA file (PEM) the auth server's certificate is verified by,
    /// when the token is asked for.
    pub ca: PathBuf,
    /// The domain sessions are planted for, if not the host's alone
    /// that took the login back.
    pub domain: Option<String>,
}

/// Where a token is asked for.
#[derive(Debug)]
struct Endpoint {
    /// `host:port`, to connect to.
    address: String,
    /// The host, for tls and the request's `Host`.
    host: String,
    /// The token endpoint's path.
    path: String,
    /// The name its trust is known to the runner by.
    trust: String,
    /// The CA file that trust is read from.
    ca: PathBuf,
}

/// The flow of a login that has an auth server.
#[derive(Debug)]
struct Flow {
    client: Client<'static>,
    sealing: Sealing,
    endpoint: Endpoint,
    domain: Option<&'static str>,
}

/// What knows a session: the auth server's key, and the cookie its
/// sessions are in; and, told its auth server, how one is got.
#[derive(Debug)]
pub struct Login {
    guard: Guard<'static, AwsLc>,
    flow: Option<Flow>,
}

// a login is itself, and no other: what a service is compared by
impl PartialEq for Login {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

impl Eq for Login {}

/// The answer that sends a browser to log in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Begun {
    /// Where: the auth server's authorize url.
    pub location: String,
    /// The cookie it keeps until it is back.
    pub set_cookie: String,
}

/// A login come back: what is asked of the auth server next.
#[derive(Debug)]
pub struct Exchange {
    /// The token request's body, a form; it holds the PKCE verifier,
    /// and is wiped when dropped.
    pub form: Zeroizing<Vec<u8>>,
    /// Where the browser goes once it has its session.
    pub back: String,
}

/// Where a token request goes, as the front connects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token<'l> {
    /// `host:port`.
    pub address: &'l str,
    /// The host: the tls server name, and the request's `Host`.
    pub host: &'l str,
    /// The path to POST the form to.
    pub path: &'l str,
    /// The runner's name for the trust the connection is verified by.
    pub trust: &'l str,
}

/// Seconds since 1970: a clock before then has no session that is
/// live.
fn now() -> NumericDate {
    NumericDate::new(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    )
}

fn keep(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}

/// The parts of `https://host[:port][/path]`: `host:port`, the host,
/// and the path, with no `/` at its end.
fn auth_parts(url: &str) -> Option<(String, &str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().ok()?),
        None => (authority, 443),
    };
    let named = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.');
    if host.is_empty() || !host.bytes().all(named) || path.contains(['?', '#']) {
        return None;
    }
    Some((format!("{host}:{port}"), host, path.trim_end_matches('/')))
}

impl Login {
    /// A login whose sessions `key` verifies, set up as `config` says.
    ///
    /// # Errors
    ///
    /// [`Error::Guard`].
    pub fn new(key: &Jwk<'static>, config: Config<'static>) -> Result<Self, Error> {
        Guard::new(&AwsLc, key, config)
            .map(|guard| Self { guard, flow: None })
            .map_err(Error::Guard)
    }

    /// The login, sending those with no session to `remote`, its auth
    /// server; `name` is the login's own, by which the runner is told
    /// what the token connection trusts ([`Login::trust`]).  The key
    /// logins begun are sealed under is made here: one begun before a
    /// restart is begun again after it.
    ///
    /// # Errors
    ///
    /// [`Error::Auth`], [`Error::Client`], [`Error::Domain`];
    /// [`Error::Guard`] if the library has no random for the key.
    pub fn with_remote(mut self, name: &str, remote: &Remote) -> Result<Self, Error> {
        let (address, host, path) =
            auth_parts(&remote.auth).ok_or_else(|| Error::Auth(remote.auth.clone()))?;
        let base = remote.auth.trim_end_matches('/');
        let mut client = Client::new(
            keep(&format!("{base}/api/authorize")),
            keep(&remote.client_id),
            keep(&remote.redirect),
        )
        .map_err(Error::Client)?;
        if let Some(issuer) = &remote.issuer {
            client = client.with_issuer(keep(issuer)).map_err(Error::Client)?;
        }
        let domain = remote.domain.as_deref().map(keep);
        // refused now, and not when the first session is planted
        self.guard
            .forget(domain, &mut [0u8; 512])
            .map_err(|_| Error::Domain(remote.domain.clone().unwrap_or_default()))?;
        self.flow = Some(Flow {
            client,
            sealing: Sealing::new(&AwsLc).map_err(Error::Guard)?,
            endpoint: Endpoint {
                address,
                host: host.to_owned(),
                path: format!("{path}/api/token"),
                trust: format!("login:{name}"),
                ca: remote.ca.clone(),
            },
            domain,
        });
        Ok(self)
    }

    /// What the runner is to trust the auth server by, if this login
    /// has one: the name the token connection asks by, and the CA file.
    #[must_use]
    pub fn trust(&self) -> Option<(&str, &Path)> {
        self.flow
            .as_ref()
            .map(|f| (f.endpoint.trust.as_str(), f.endpoint.ca.as_path()))
    }

    /// Where a token is asked for, if this login has an auth server.
    #[must_use]
    pub fn token(&self) -> Option<Token<'_>> {
        self.flow.as_ref().map(|f| Token {
            address: &f.endpoint.address,
            host: &f.endpoint.host,
            path: &f.endpoint.path,
            trust: &f.endpoint.trust,
        })
    }

    /// Begins a login for someone going to `back`, a path here with its
    /// query, for the route's `service`, which the auth server shows
    /// them: the answer that sends them there.  `None` if this login
    /// has no auth server, or `back` is not somewhere to return to (it
    /// is too long): they are refused as anything else with no session
    /// is.
    #[must_use]
    pub fn begin(&self, service: &str, back: &[u8]) -> Option<Begun> {
        let f = self.flow.as_ref()?;
        // the client, for as long as the service's name is lent
        let client: Client<'_> = f.client;
        let client = client.with_service(service).ok()?;
        let mut out = vec![0u8; BEGUN_MAX];
        let begun = flow::begin(&AwsLc, &f.sealing, &client, back, now(), &mut out).ok()?;
        Some(Begun {
            location: begun.location.to_owned(),
            set_cookie: begun.set_cookie.to_owned(),
        })
    }

    /// Takes a login come back: `args` are the request's, decoded, and
    /// `cookies` the value of each of its `Cookie` headers.
    ///
    /// # Errors
    ///
    /// The status to answer with: 404 if this login has no auth server
    /// to come back from; 403 if the auth server refused the login;
    /// 400 for what is no login begun here, by this browser, in time;
    /// 500 if the library fails.
    pub fn returned<'a>(
        &self,
        args: impl IntoIterator<Item = &'a [u8]>,
        cookies: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Exchange, u16> {
        let f = self.flow.as_ref().ok_or(404u16)?;
        let callback = Callback::of(args).map_err(|_| 400u16)?;
        let state = cookies
            .into_iter()
            .find_map(|header| cookie::named(header, STATE_COOKIE).next());
        let mut out = Zeroizing::new(vec![0u8; BEGUN_MAX]);
        let returned = flow::finish(
            &AwsLc,
            &f.sealing,
            &f.client,
            &callback,
            state,
            now(),
            &mut out,
        )
        .map_err(|e| refusal(&e))?;
        Ok(Exchange {
            form: Zeroizing::new(returned.form.to_vec()),
            back: returned.back.to_owned(),
        })
    }

    /// The `Set-Cookie` that makes the token in `answer`, the auth
    /// server's to a token request, the browser's session: `None`
    /// unless the answer has a token and the token is a session now,
    /// signed by the auth server's key.
    #[must_use]
    pub fn session(&self, answer: &[u8]) -> Option<String> {
        let f = self.flow.as_ref()?;
        let (mut token, mut out, mut text, mut names) = (
            vec![0u8; TOKEN_MAX],
            vec![0u8; TOKEN_MAX],
            vec![0u8; TOKEN_MAX],
            vec![0u8; NAMES_MAX],
        );
        let scratch = Storage {
            token: text.as_mut_slice(),
            names: names.as_mut_slice(),
        };
        let token = flow::access_token(answer, &mut token, scratch).ok()?;
        let mut work = Work {
            out: &mut out,
            json: Storage {
                token: &mut text,
                names: &mut names,
            },
        };
        let mut set = vec![0u8; TOKEN_MAX.saturating_add(512)];
        self.guard
            .plant(&AwsLc, token, f.domain, now(), &mut work, &mut set)
            .ok()
            .map(str::to_owned)
    }

    /// What a page on a route that asks `rule` is told of who sent
    /// these `Cookie` headers, now: the status its script asks for, as
    /// JSON (`npro_login::page::status`).  `None` only if it could not
    /// be written, which its room does not allow.
    #[must_use]
    pub fn status<'h>(
        &self,
        cookies: impl IntoIterator<Item = &'h [u8]>,
        rule: &Rule<'_>,
    ) -> Option<String> {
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
        let at = now();
        let who = self.guard.who(&AwsLc, cookies, rule, at, &mut work);
        let logs_in = match self.flow {
            Some(_) => LogsIn::Here,
            None => LogsIn::Elsewhere,
        };
        let mut json = [0u8; page::STATUS_MAX];
        page::status(&who, rule, logs_in, at, &mut json)
            .ok()
            .map(str::to_owned)
    }

    /// The `Set-Cookie` that ends a browser's session here: for the
    /// domain sessions are planted for, if the login has one.
    #[must_use]
    pub fn forgotten(&self) -> Option<String> {
        let domain = self.flow.as_ref().and_then(|f| f.domain);
        let mut out = [0u8; 512];
        self.guard.forget(domain, &mut out).ok().map(str::to_owned)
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
        self.guard.check(&AwsLc, cookies, rule, now(), &mut work)
    }
}

/// The status a login come back and not taken is answered with.
const fn refusal(e: &npro_login::Error) -> u16 {
    use npro_login::Error as E;
    match e {
        E::Denied => 403,
        E::Issuer | E::Callback | E::State => 400,
        E::Cookie
        | E::Service
        | E::Key(_)
        | E::Json(_)
        | E::Scratch
        | E::Shape
        | E::Type(_)
        | E::Missing(_)
        | E::Unusable(_)
        | E::Purpose
        | E::Crypto(_)
        | E::TooLong
        | E::Client
        | E::Back
        | E::Token => 500,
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
