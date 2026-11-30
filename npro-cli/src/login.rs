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
//!
//! The auth server may be someone else's, an `OpenID` Connect provider
//! ([`OpenId`]): Google's, say.  It knows who logs in and nothing of
//! this site, so what it sends back says only who, in an ID token
//! signed by a key of a set it publishes and changes when it likes.
//! The set is fetched when a token names a key not known here
//! ([`Landing::Keys`]); and the session is made here, for whom the
//! token names, granting what the policy grants them.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use npro_aws_lc::crypto::AwsLc;
use npro_core::log::Log;
use npro_gencrypto::{Random, Zeroize, Zeroizing};
use npro_jose::jwk::{self, Jwk, Key, Oct};
use npro_jose::jwt::NumericDate;
use npro_json::Storage;
use npro_login::flow::{self, BEGUN_MAX, Callback, Client, SECRET_MAX, STATE_COOKIE, Sealing};
use npro_login::openid::{self, Names, Provider};
use npro_login::page::{self, LogsIn};
use npro_login::{
    Config, Guard, Level, MINTED_ROOM, Minter, Rule, TOKEN_MAX, Verdict, Work, cookie,
};

use crate::jose::KEY_FILE_MAX;

/// The longest string of a session's claims the guard reads: a `sub`,
/// a service's name, or a number.
const CLAIM_MAX: usize = 256;

/// The names of the objects a session's claims may have open at once.
const NAMES_MAX: usize = 1024;

/// The longest set of keys a provider publishes that is taken: Google's
/// two are under 2 KiB; one that sends each key's certificates with it
/// comes to tens.
pub const KEYS_MAX: usize = 128 * 1024;

/// How many keys of a provider's set are looked at.
const KEYS_TRIED: usize = 32;

/// How long a provider's keys are believed without being fetched
/// again: a key it has withdrawn is taken for no longer than this.
const KEYS_KEPT: Duration = Duration::from_secs(3600);

/// The longest file a client's secret is read from.
const SECRET_FILE_MAX: usize = 1024;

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
    /// The client's secret could not be read.
    Secret(PathBuf, std::io::Error),
    /// The file is not a client's secret: one line of visible ASCII.
    NotSecret(PathBuf),
    /// The provider's issuer or the client's id is not one an ID token
    /// can be held to, or the scope is not one to ask for.
    Provider(npro_login::Error),
    /// The key sessions are made with is not a secret of 32 bytes or
    /// more.
    SessionKey(npro_login::Error),
    /// Whom the policy grants to, or what, is not a name a session can
    /// carry.
    Grants(String, npro_login::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(path, e) | Self::Secret(path, e) => write!(f, "{}: {e}", path.display()),
            Self::TooLong(path) => {
                write!(f, "{}: longer than {KEY_FILE_MAX} bytes", path.display())
            }
            Self::Key(path, e) => write!(f, "{}: {e}", path.display()),
            Self::Private(path) => write!(
                f,
                "{}: a private key; a guard verifies, with the public one (npro jwk --public)",
                path.display()
            ),
            Self::Guard(e) | Self::Client(e) | Self::Provider(e) => write!(f, "{e}"),
            Self::Auth(url) => write!(f, "{url}: not https://host[:port][/path]"),
            Self::Domain(d) => write!(f, "{d}: not a host's name"),
            Self::NotSecret(path) => write!(
                f,
                "{}: not a client's secret: one line of visible ASCII, {SECRET_MAX} at most",
                path.display()
            ),
            Self::SessionKey(e) => write!(
                f,
                "the key sessions are made with: {e}; it is a secret (kty oct) of 32 bytes or more"
            ),
            Self::Grants(who, e) => write!(f, "what {who:?} is granted: {e}"),
        }
    }
}

impl core::error::Error for Error {}

/// The auth server a login sends people to, and this site as it knows
/// it: an oauth2 client, registered there with its redirect uri.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Remote {
    /// Where a login begins: the auth server's authorization endpoint,
    /// `https://host[:port]/path`.  The lws auth server's is
    /// `/api/authorize` under its own url ([`Remote::lws`]).
    pub authorize: String,
    /// Where a token is asked for: its token endpoint, which may be
    /// another host's.  The lws auth server's is `/api/token`.
    pub token: String,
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
    /// What a login asks leave for (RFC 6749 3.3), if anything:
    /// `openid email` of an `OpenID` provider.
    pub scope: Option<String>,
    /// The file the client's secret is in, if it has one: the token
    /// request then says who asks, by HTTP Basic.  The lws auth
    /// server's clients have none.
    pub secret: Option<PathBuf>,
}

impl Remote {
    /// The lws auth server at `auth`, `https://host[:port][/path]`,
    /// under which are its `/api/authorize` and `/api/token`: a client
    /// of it has no scope and no secret.
    #[must_use]
    pub fn lws(auth: &str, client_id: &str, redirect: &str, ca: &Path) -> Self {
        let base = auth.trim_end_matches('/');
        Self {
            authorize: format!("{base}/api/authorize"),
            token: format!("{base}/api/token"),
            client_id: client_id.to_owned(),
            redirect: redirect.to_owned(),
            issuer: None,
            ca: ca.to_owned(),
            domain: None,
            scope: None,
            secret: None,
        }
    }
}

/// What someone is granted: a level by each service's name, `*` being
/// every service.
pub type Grants = Vec<(String, Level)>;

/// Someone else's `OpenID` Connect provider, and what those it says
/// logged in are granted here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenId {
    /// The provider's issuer identifier: its ID tokens' `iss`, exactly.
    pub issuer: String,
    /// Where it publishes its keys, a JWK Set: its `jwks_uri`.
    pub keys: String,
    /// Which claim names people here.
    pub names: Names,
    /// How long past its end an ID token is taken, in seconds.
    pub leeway: u32,
    /// What each of those named is granted, by name: for
    /// [`Names::Email`], an address in lower case.
    pub users: Vec<(String, Grants)>,
    /// What anyone else the provider says logged in is granted, if
    /// they are let in at all: with none, they have a session that
    /// grants nothing.
    pub everyone: Option<Grants>,
    /// How long a session made here lasts, in seconds; with none, as
    /// long as the ID token it came of.
    pub session: Option<u64>,
}

/// Somewhere of the auth server's that is asked over tls.
#[derive(Debug)]
struct Endpoint {
    /// `host:port`, to connect to.
    address: String,
    /// The host, for tls and the request's `Host`.
    host: String,
    /// The path asked for.
    path: String,
}

impl Endpoint {
    /// The endpoint at `url`, `https://host[:port][/path]`: one with no
    /// path is at `/`.
    fn at(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        let (authority, path) = match rest.find('/') {
            Some(at) => rest.split_at(at),
            None => (rest, "/"),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().ok()?),
            None => (authority, 443),
        };
        let named = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.');
        let visible = path.bytes().all(|b| matches!(b, 0x21..=0x7e));
        if host.is_empty() || !host.bytes().all(named) || !visible || path.contains(['?', '#']) {
            return None;
        }
        Some(Self {
            address: format!("{host}:{port}"),
            host: host.to_owned(),
            path: path.to_owned(),
        })
    }
}

/// Whether `url` is somewhere of an auth server's that can be asked:
/// `https://host[:port][/path]`, with no query.
#[must_use]
pub fn is_asked_at(url: &str) -> bool {
    Endpoint::at(url).is_some()
}

/// What a token request says of who asks, kept out of what is printed.
struct Authorization(Zeroizing<Vec<u8>>);

impl core::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Authorization(..)")
    }
}

/// A provider's keys as it last published them, and when that was.
#[derive(Debug, Default)]
struct Published {
    /// The JWK Set's text; empty before any was fetched.
    set: Vec<u8>,
    /// When it was fetched.
    at: Option<Instant>,
}

/// Someone else's provider: what its word is held to, where its keys
/// are, and what makes the sessions of those it names.
#[derive(Debug)]
struct Provided {
    provider: Provider<'static>,
    keys: Endpoint,
    published: Mutex<Published>,
    minter: Minter<'static, AwsLc>,
    users: Vec<(String, Grants)>,
    everyone: Option<Grants>,
    session: Option<u64>,
}

/// The flow of a login that has an auth server.
#[derive(Debug)]
struct Flow {
    client: Client<'static>,
    sealing: Sealing,
    token: Endpoint,
    /// The token request's `Authorization`, for a client with a secret.
    authorization: Option<Authorization>,
    /// The name the auth server's trust is known to the runner by.
    trust: String,
    /// The CA file that trust is read from.
    ca: PathBuf,
    domain: Option<&'static str>,
    /// The provider, if the auth server is someone else's; with none
    /// it is the lws auth server, whose token is the session.
    provided: Option<Provided>,
}

/// What knows a session: the auth server's key, and the cookie its
/// sessions are in; and, told its auth server, how one is got.
#[derive(Debug)]
pub struct Login {
    guard: Guard<'static, AwsLc>,
    flow: Option<Flow>,
    /// Where it says why a login come back got no session.
    log: OnceLock<Log>,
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
    /// The nonce the login's authorize request carried, if it is a
    /// provider's: what its ID token must repeat ([`Login::landing`]).
    pub nonce: Option<String>,
}

/// Where the auth server is asked something, as the front connects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Token<'l> {
    /// `host:port`.
    pub address: &'l str,
    /// The host: the tls server name, and the request's `Host`.
    pub host: &'l str,
    /// The path asked for: a token request's form is sent to it, with POST.
    pub path: &'l str,
    /// The runner's name for the trust the connection is verified by.
    pub trust: &'l str,
    /// The `Authorization` a token request carries, for a client with
    /// a secret.
    pub authorization: Option<&'l [u8]>,
}

impl core::fmt::Debug for Token<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Token")
            .field("address", &self.address)
            .field("host", &self.host)
            .field("path", &self.path)
            .field("trust", &self.trust)
            .field("authorization", &self.authorization.map(|_| ".."))
            .finish()
    }
}

/// Whether a provider's keys were fetched for the login being landed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keys {
    /// They are as they were last published, if they ever were.
    Kept,
    /// They were fetched just now, for this login: what they do not
    /// have, the provider has not.
    Fetched,
}

/// What a login come back, its token request answered, comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Landing {
    /// A session: the `Set-Cookie` that makes it the browser's.
    Session(String),
    /// The provider's ID token names a key not known here: its keys
    /// are to be fetched ([`Login::keys`], [`Login::published`]) and
    /// the login landed again, with [`Keys::Fetched`].
    Keys,
    /// No session: the answer has no token that is one.  Why has been
    /// said to the log.
    Refused,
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

impl Login {
    /// A login whose sessions `key` verifies, set up as `config` says.
    ///
    /// # Errors
    ///
    /// [`Error::Guard`].
    pub fn new(key: &Jwk<'static>, config: Config<'static>) -> Result<Self, Error> {
        Guard::new(&AwsLc, key, config)
            .map(|guard| Self {
                guard,
                flow: None,
                log: OnceLock::new(),
            })
            .map_err(Error::Guard)
    }

    /// Why a login come back got no session is said to `log`: with
    /// none given, to nobody.  The first given is kept.
    pub fn hear(&self, log: Log) {
        let _ = self.log.set(log);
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
        self.flow = Some(self.flow_to(name, remote, None)?);
        Ok(self)
    }

    /// The flow to `remote`, for the login `name`.
    fn flow_to(
        &self,
        name: &str,
        remote: &Remote,
        provided: Option<Provided>,
    ) -> Result<Flow, Error> {
        let token = Endpoint::at(&remote.token).ok_or_else(|| Error::Auth(remote.token.clone()))?;
        // the browser goes there, and nothing here connects to it: it
        // is held to the same shape all the same
        Endpoint::at(&remote.authorize).ok_or_else(|| Error::Auth(remote.authorize.clone()))?;
        let mut client = Client::new(
            keep(&remote.authorize),
            keep(&remote.client_id),
            keep(&remote.redirect),
        )
        .map_err(Error::Client)?;
        if let Some(issuer) = &remote.issuer {
            client = client.with_issuer(keep(issuer)).map_err(Error::Client)?;
        }
        if let Some(scope) = &remote.scope {
            client = client.with_scope(keep(scope)).map_err(Error::Provider)?;
        }
        if provided.is_some() {
            client = client.with_nonce();
        }
        let authorization = match &remote.secret {
            Some(path) => Some(authorization(&client, path)?),
            None => None,
        };
        let domain = remote.domain.as_deref().map(keep);
        // refused now, and not when the first session is planted
        self.guard
            .forget(domain, &mut [0u8; 512])
            .map_err(|_| Error::Domain(remote.domain.clone().unwrap_or_default()))?;
        Ok(Flow {
            client,
            sealing: Sealing::new(&AwsLc).map_err(Error::Guard)?,
            token,
            authorization,
            trust: format!("login:{name}"),
            ca: remote.ca.clone(),
            domain,
            provided,
        })
    }

    /// A login by someone else's `OpenID` Connect provider, `openid`,
    /// reached as `remote` says; `name` is the login's own.  Its
    /// sessions are made here, in `cookie`, signed with the secret in
    /// the file `key` (a JWK, `kty` `oct`, of 32 bytes or more) for
    /// processes that share one or sessions that are to outlast this
    /// process; with none, with a secret made now, and a restart ends
    /// every session, which a navigation then gets again.
    ///
    /// # Errors
    ///
    /// [`Error`]: what [`Login::with_remote`] gives, and
    /// [`Error::Provider`], [`Error::SessionKey`], [`Error::Grants`],
    /// [`Error::Secret`], [`Error::NotSecret`].
    pub fn provided(
        name: &str,
        key: Option<&Path>,
        cookie: &'static str,
        remote: &Remote,
        openid: OpenId,
    ) -> Result<Self, Error> {
        let key = if let Some(path) = key {
            read_key(path)?
        } else {
            let secret: &'static mut [u8] = Vec::leak(vec![0u8; 32]);
            AwsLc
                .random(secret)
                .map_err(|e| Error::Guard(npro_login::Error::Crypto(e)))?;
            Oct::new(secret)
                .and_then(|k| Jwk::new(Key::Oct(k)))
                .map_err(|e| Error::SessionKey(npro_login::Error::Key(e)))?
        };
        // sessions made here are this login's, and no other's that has
        // the same secret
        let issuer = keep(&format!("npro:{name}"));
        let minter = Minter::new(&AwsLc, &key, issuer).map_err(Error::SessionKey)?;
        let login = Self::new(&key, Config::new(cookie).with_issuer(issuer))?;
        let provider = Provider::new(keep(&openid.issuer), keep(&remote.client_id))
            .map_err(Error::Provider)?
            .with_names(openid.names)
            .with_leeway(openid.leeway);
        let keys = Endpoint::at(&openid.keys).ok_or_else(|| Error::Auth(openid.keys.clone()))?;
        // what cannot be granted is refused now, and not when someone
        // logs in
        let at = now();
        let everyone = openid.everyone.iter().map(|g| ("everyone", g));
        let named = openid.users.iter().map(|(n, g)| (n.as_str(), g));
        for (who, grants) in named.chain(everyone) {
            let granted: Vec<(&str, Level)> =
                grants.iter().map(|(s, l)| (s.as_str(), *l)).collect();
            minter
                .session(&AwsLc, who, &granted, at, at, &mut [0u8; MINTED_ROOM])
                .map_err(|e| Error::Grants(who.to_owned(), e))?;
        }
        let theirs = Provided {
            provider,
            keys,
            published: Mutex::new(Published::default()),
            minter,
            users: openid.users,
            everyone: openid.everyone,
            session: openid.session,
        };
        let flow = login.flow_to(name, remote, Some(theirs))?;
        Ok(Self {
            flow: Some(flow),
            ..login
        })
    }

    /// What the runner is to trust the auth server by, if this login
    /// has one: the name the token connection asks by, and the CA file.
    #[must_use]
    pub fn trust(&self) -> Option<(&str, &Path)> {
        self.flow
            .as_ref()
            .map(|f| (f.trust.as_str(), f.ca.as_path()))
    }

    /// Where a token is asked for, if this login has an auth server.
    #[must_use]
    pub fn token(&self) -> Option<Token<'_>> {
        self.flow.as_ref().map(|f| Token {
            address: &f.token.address,
            host: &f.token.host,
            path: &f.token.path,
            trust: &f.trust,
            authorization: f.authorization.as_ref().map(|a| a.0.as_slice()),
        })
    }

    /// Where a provider's keys are fetched from, with a GET, if this
    /// login's auth server is a provider.
    #[must_use]
    pub fn keys(&self) -> Option<Token<'_>> {
        let f = self.flow.as_ref()?;
        f.provided.as_ref().map(|p| Token {
            address: &p.keys.address,
            host: &p.keys.host,
            path: &p.keys.path,
            trust: &f.trust,
            authorization: None,
        })
    }

    /// The provider's keys, as it just published them: `set` is what
    /// its keys' url answered, a JWK Set.  One that is no set, or
    /// longer than [`KEYS_MAX`], is no keys, and what was known before
    /// is forgotten all the same: it was asked for because it no
    /// longer served.
    pub fn published(&self, set: &[u8]) {
        let Some(p) = self.flow.as_ref().and_then(|f| f.provided.as_ref()) else {
            return;
        };
        let mut published = p.published.lock().unwrap_or_else(PoisonError::into_inner);
        published.set.clear();
        if set.len() <= KEYS_MAX {
            published.set.extend_from_slice(set);
        }
        published.at = Some(Instant::now());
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
        // the lws auth server shows who logs in what it is for;
        // nobody else's knows the word
        let client = match f.provided {
            None => client.with_service(service).ok()?,
            Some(_) => client,
        };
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
            nonce: returned.nonce.map(str::to_owned),
        })
    }

    /// What `answer`, the auth server's to the token request of a
    /// login come back, comes to.  `nonce` is the login's
    /// ([`Exchange::nonce`]).
    ///
    /// Of the lws auth server, the answer's access token is the
    /// session, if it is one now, signed by the auth server's key.  Of
    /// a provider, the answer's ID token says who logged in, if it
    /// verifies by the key of the provider's that it names and is of
    /// this login; the session is then made here, granting what the
    /// policy grants them.  A key not known is asked for
    /// ([`Landing::Keys`]) unless `keys` says that has just been done.
    #[must_use]
    pub fn landing(&self, answer: &[u8], nonce: Option<&str>, keys: Keys) -> Landing {
        let Some(f) = self.flow.as_ref() else {
            return Landing::Refused;
        };
        let landed = match &f.provided {
            None => self.own_session(f, answer).map(Some),
            Some(p) => self.made_session(f, p, answer, nonce, keys),
        };
        match landed {
            Ok(Some(set)) => Landing::Session(set),
            Ok(None) => Landing::Keys,
            Err(why) => {
                if let Some(log) = self.log.get() {
                    npro_core::warn!(*log, "{}: a login got no session: {why}", f.trust);
                }
                Landing::Refused
            }
        }
    }

    /// The lws auth server's answer, as the session it holds.
    fn own_session(&self, f: &Flow, answer: &[u8]) -> Result<String, Refusal> {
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
        let token = flow::access_token(answer, &mut token, scratch).map_err(Refusal::Answer)?;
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
            .map(str::to_owned)
            .map_err(Refusal::Session)
    }

    /// A provider's answer, as the session made here for whom its ID
    /// token names: `None` if the token's key is to be fetched first.
    fn made_session(
        &self,
        f: &Flow,
        p: &Provided,
        answer: &[u8],
        nonce: Option<&str>,
        keys: Keys,
    ) -> Result<Option<String>, Refusal> {
        let nonce = nonce.ok_or(Refusal::Token(npro_login::Error::Nonce))?;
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
        let token = flow::id_token(answer, &mut token, scratch).map_err(Refusal::Answer)?;
        let mut key_id = [0u8; jwk::KID_MAX];
        let for_header = Storage {
            token: text.as_mut_slice(),
            names: names.as_mut_slice(),
        };
        let kid = openid::kid(token.as_bytes(), &mut key_id, for_header).map_err(Refusal::Token)?;
        let mut work = Work {
            out: &mut out,
            json: Storage {
                token: &mut text,
                names: &mut names,
            },
        };
        let at = now();
        let who = {
            let published = p.published.lock().unwrap_or_else(PoisonError::into_inner);
            let fresh = published.at.is_some_and(|t| t.elapsed() < KEYS_KEPT);
            let set = if fresh { published.set.as_slice() } else { &[] };
            let checked = with_key(set, kid, |verifier| {
                openid::check(
                    &AwsLc,
                    verifier,
                    &p.provider,
                    token.as_bytes(),
                    nonce,
                    at,
                    &mut work,
                )
            });
            match (checked, keys) {
                (Some(checked), _) => checked.map_err(Refusal::Token)?,
                (None, Keys::Kept) => return Ok(None),
                (None, Keys::Fetched) => return Err(Refusal::NoKey),
            }
        };
        let grants = p
            .users
            .iter()
            .find(|(name, _)| name == who.name())
            .map(|(_, grants)| grants)
            .or(p.everyone.as_ref());
        let granted: Vec<(&str, Level)> = grants
            .into_iter()
            .flatten()
            .map(|(s, l)| (s.as_str(), *l))
            .collect();
        let exp = p.session.map_or_else(|| who.exp(), |secs| at.after(secs));
        let mut minted = [0u8; MINTED_ROOM];
        let session = p
            .minter
            .session(&AwsLc, who.name(), &granted, at, exp, &mut minted)
            .map_err(Refusal::Session)?;
        let mut set = vec![0u8; TOKEN_MAX.saturating_add(512)];
        self.guard
            .plant(&AwsLc, session, f.domain, at, &mut work, &mut set)
            .map(|set| Some(set.to_owned()))
            .map_err(Refusal::Session)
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
        read_key(path).and_then(|key| Self::new(&key, config))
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

/// The key in the file `path`, a JWK: a public key, or a symmetric one.
/// It is kept for the life of the process, as the policy is.
///
/// # Errors
///
/// [`Error`]; a private key is refused, and nothing of it is kept.
fn read_key(path: &Path) -> Result<Jwk<'static>, Error> {
    let mut json = Vec::with_capacity(KEY_FILE_MAX.saturating_add(1));
    let limit = u64::try_from(KEY_FILE_MAX)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let read = File::open(path).and_then(|f| f.take(limit).read_to_end(&mut json));
    let made = match read {
        Err(e) => Err(Error::Read(path.to_owned(), e)),
        Ok(_) if json.len() > KEY_FILE_MAX => Err(Error::TooLong(path.to_owned())),
        Ok(_) => key_of(path, &json),
    };
    // the file may have held a secret
    json.zeroize();
    made
}

fn key_of(path: &Path, json: &[u8]) -> Result<Jwk<'static>, Error> {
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
        }
    };
    token.zeroize();
    kept
}

/// The `Authorization` of `client`'s token requests, its secret being
/// the first line of the file `path`.
fn authorization(client: &Client<'_>, path: &Path) -> Result<Authorization, Error> {
    let mut text = Zeroizing::new(Vec::with_capacity(SECRET_FILE_MAX.saturating_add(1)));
    let limit = u64::try_from(SECRET_FILE_MAX)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    File::open(path)
        .and_then(|f| f.take(limit).read_to_end(&mut text))
        .map_err(|e| Error::Secret(path.to_owned(), e))?;
    let secret = text.trim_ascii_end();
    let mut said = Zeroizing::new(vec![0u8; SECRET_MAX.saturating_mul(16)]);
    let len = flow::basic(client, secret, &mut said)
        .map_err(|_| Error::NotSecret(path.to_owned()))?
        .len();
    said.truncate(len);
    Ok(Authorization(said))
}

/// Why a login come back got no session.
#[derive(Debug)]
enum Refusal {
    /// The auth server's answer has no token to take.
    Answer(npro_login::Error),
    /// The provider's ID token is not its word for who logged in.
    Token(npro_login::Error),
    /// The provider's keys, just fetched, have not the one the ID token
    /// names.
    NoKey,
    /// The token is no session, or none could be made.
    Session(npro_login::Error),
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Answer(e) => write!(f, "the auth server's answer: {e}"),
            Self::Token(e) => write!(f, "the ID token: {e}"),
            Self::NoKey => f.write_str("the provider publishes no key the ID token names"),
            Self::Session(e) => write!(f, "the session: {e}"),
        }
    }
}

/// Gives `check` the key of `set`, a JWK Set, that an ID token naming
/// `kid` was signed by, made ready: the key of that name, or with no
/// name given, the set's one key that verifies signatures.  `None` if
/// the set has no such key, and `check` was not asked.
fn with_key<T>(
    set: &[u8],
    kid: Option<&str>,
    check: impl FnOnce(&npro_jose::jws::Verifier<'_, AwsLc>) -> T,
) -> Option<T> {
    // a set's longest string may be a certificate, which is passed over
    let (mut text, mut names) = (vec![0u8; 16 * 1024], vec![0u8; NAMES_MAX]);
    let texts: Vec<&[u8]> = jwk::Keys::new(
        set,
        Storage {
            token: text.as_mut_slice(),
            names: names.as_mut_slice(),
        },
    )
    .ok()?
    .take(KEYS_TRIED)
    .filter_map(Result::ok)
    .collect();
    let mut stores: Vec<Vec<u8>> = texts.iter().map(|_| vec![0u8; jwk::STORE_MAX]).collect();
    let mut found = None;
    for (json, store) in texts.iter().zip(stores.iter_mut()) {
        let scratch = Storage {
            token: text.as_mut_slice(),
            names: names.as_mut_slice(),
        };
        let Ok(key) = Jwk::from_json(json, store, scratch) else {
            continue;
        };
        if kid.is_some() && key.kid() != kid {
            continue;
        }
        // one for encryption, or a secret, verifies no ID token
        let Ok(verifier) = openid::verifier(&AwsLc, &key) else {
            continue;
        };
        if found.is_some() {
            // two it could be, and nothing to say which
            return None;
        }
        found = Some(verifier);
        if kid.is_some() {
            break;
        }
    }
    found.map(|verifier| check(&verifier))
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
        | E::Token
        | E::Nonce
        | E::Grants => 500,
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

#[cfg(test)]
mod tests {
    use npro_jose::jwa::Signing;
    use npro_jose::jws::Verifier;

    use super::{Endpoint, with_key};

    /// Google's keys, as `https://www.googleapis.com/oauth2/v3/certs`
    /// published them on 2026-11-30: a set as a provider really writes
    /// one, its members in no order and with white space.
    const GOOGLE: &[u8] = br#"{
  "keys": [
    {
      "alg": "RS256",
      "use": "sig",
      "kty": "RSA",
      "kid": "943a3a5d7d919625a454e489b75c29adab57acba",
      "e": "AQAB",
      "n": "pIpnzA2ezyEERJSxiqpLBmMeIqATH-V6iuBtKIibXEyYovujrx8niqTeO6RIyXT6uDUUv0V2kJ8V_iWYFxzXY1BqK9IfcAmjg0XUDoyTVkoyLsF0gj299LH-zw5vCvy8jmamFIZKAbKcQ5hpHvSittM1vl-6vVL-i2GxyGbMA9aY6Hq15NylS1t7ELTYfQimlnvxcb7_DM0cuS5U1SfbCZMCpKhh0nrSlYds240oxpCJOV2rBahs_Ea5c7tezS1nwVC9W_E-bR9TF6BHkC_fv-E8DcWfkI_6geaJzBhINNxBfjx-w1-WUp2Jz3YYFWEfeQjxMqu-Fg6cGxwk7V16uQ"
    },
    {
      "kty": "RSA",
      "kid": "9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9",
      "alg": "RS256",
      "use": "sig",
      "e": "AQAB",
      "n": "7O_xgke58DhpSDJRmIMm-u4fcgxyybcqhkKLHesjVvRuhcxYWFUDkb4elTCgEZGH35JXHK0BDZzA1IDuNdum6wnHFC9emCtE0j781ZPVdpK40qBB_tCk05iJrBaeL92Ep4AznwgCUI0ETQkZHnRcHDn2u-XDlABu1a9nfi3ZNL-JYZEBioielRWvIST64Q7EADp8VglvLQTTNcIYXYSoySBlI4YLipMwJYlw49Skac2IunodvJB6z8Z8VcZKvM87uC00CZMfi6ZuIN7Qjval66BIgamM4sJ6W6aUHDFfCiDOuEQtsXo5ItWg70fItLeTpss1_pJdxkM0nzfx6ccmQQ"
    }
  ]
}"#;

    #[test]
    fn a_providers_key_is_found_by_the_name_a_token_gives() {
        for kid in [
            "943a3a5d7d919625a454e489b75c29adab57acba",
            "9e7b714e8bfb4ef03bac2570eb322bfb7d686ee9",
        ] {
            let accepts = with_key(GOOGLE, Some(kid), |v: &Verifier<'_, _>| v.accepts()).unwrap();
            // by what an RSA key does, and never by a secret
            assert!(accepts.has(Signing::Rs256), "{kid}");
            assert!(!accepts.has(Signing::Hs256), "{kid}");
            assert!(!accepts.has(Signing::Es256), "{kid}");
        }
        // a key it does not publish
        assert!(with_key(GOOGLE, Some("nobody"), |_| ()).is_none());
        // a token that names none, where there are two it could be
        assert!(with_key(GOOGLE, None, |_| ()).is_none());
        // and where there is one, that is the one
        let one = br#"{"keys":[{"kty":"oct","k":"GawgguFyGrWKav7AX4VKUg"},
            {"kty":"EC","crv":"P-256","use":"enc",
             "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
             "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"},
            {"kty":"EC","crv":"P-256",
             "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
             "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"#;
        let accepts = with_key(one, None, |v: &Verifier<'_, _>| v.accepts()).unwrap();
        assert!(accepts.has(Signing::Es256));
        // what is no set has no key
        for not in [
            &b""[..],
            b"[]",
            b"<html>",
            br#"{"keys":7}"#,
            br#"{"keys":[]}"#,
        ] {
            assert!(with_key(not, None, |_| ()).is_none());
        }
    }

    #[test]
    fn an_endpoint_is_an_https_url_with_no_query() {
        let at = |url: &str| Endpoint::at(url).map(|e| (e.address, e.host, e.path));
        assert_eq!(
            at("https://oauth2.googleapis.com/token"),
            Some((
                "oauth2.googleapis.com:443".to_owned(),
                "oauth2.googleapis.com".to_owned(),
                "/token".to_owned()
            ))
        );
        assert_eq!(
            at("https://localhost:8443"),
            Some((
                "localhost:8443".to_owned(),
                "localhost".to_owned(),
                "/".to_owned()
            ))
        );
        for not in [
            "http://a.example/t",
            "https://",
            "https:///t",
            "https://a.example:port/t",
            "https://a.example:70000/t",
            "https://a.example/t?x=1",
            "https://a.example/t#x",
            "https://a.example/a b",
            "https://user@a.example/t",
            "a.example/t",
        ] {
            assert_eq!(at(not), None, "{not}");
        }
    }
}
