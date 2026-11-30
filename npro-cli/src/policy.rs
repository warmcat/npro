//! The policy, from JSON: its layers read and merged, and the Rust
//! types the services and the runner take made from the result.
//!
//! A program's policy is five layers, lowest first, each overriding
//! those under it (docs/ss-policy.md, "Defaults, by layer"): what is
//! built in ([`BUILT_IN`]), the system's `/etc/npro/defaults.json`, the
//! user's `~/.config/npro/defaults.json`, the policy file, and the
//! fragments given on the command line.  Each is a JSON object as
//! npro-json reads it, so a member named twice in one layer is refused;
//! a higher layer's member replaces a lower's, except an object, which
//! is merged member by member ([`merge`]).  Nothing is accepted and
//! ignored: a member nothing is declared for fails the load, naming its
//! path.
//!
//! The first form of the policy, as this reads it:
//!
//! ```json
//! {
//!   "listeners": {
//!     "https": { "bind": "[::]:443",
//!                "tls": { "cert": "/path/fullchain.pem", "key": "/path/key.pem" },
//!                "h2": "on",
//!                "vhosts": ["example.com"] },
//!     "http":  { "bind": "[::]:80", "vhosts": ["example.com-http"] }
//!   },
//!   "vhosts": {
//!     "example.com": {
//!       "headers": { "strict-transport-security": "max-age=15768000" },
//!       "not-found": "/404.html",
//!       "routes": [
//!         { "path": "/",    "to": "www" },
//!         { "path": "/git", "to": "git", "headers": { "x-git": "1" } },
//!         { "path": "/chat", "to": "chat", "exact": true,
//!           "ws": { "protocols": ["chat"], "default": "chat" } },
//!         { "path": "/admin", "to": "git", "guard": "admins" }
//!       ]
//!     },
//!     "example.com-http": { "routes": [ { "path": "/", "to": "to-https" } ] }
//!   },
//!   "services": {
//!     "www":      { "type": "files", "root": "/var/www/example.com",
//!                   "default": "index.html",
//!                   "cache": { "max-age": 172800, "revalidate": false, "public": false },
//!                   "mimes": { ".tar.gz": "application/x-gtar" } },
//!     "git":      { "type": "proxy", "address": "unix:/var/run/gitohashi", "path": "/git" },
//!     "to-https": { "type": "redirect", "to": "https://example.com", "append-path": true },
//!     "chat":     { "type": "counter", "period": 1000 },
//!     "login":    { "type": "login", "key": "/etc/npro/auth.jwk",
//!                   "cookie": "auth_session", "issuer": "example.com", "leeway": 5,
//!                   "auth": "https://auth.example.com", "client-id": "example",
//!                   "redirect": "https://example.com/oauth/callback",
//!                   "ca": "/etc/ssl/certs/ca-bundle.crt" }
//!   },
//!   "guards": {
//!     "admins":   { "by": "login", "service": "git", "min-grant": 2, "anonymous": false }
//!   },
//!   "npro": { "slots": 64, "workers": 2, "tasks": 16, "task-queue": 0, "log": "warn" }
//! }
//! ```
//!
//! What comes of it borrows nothing: a [`Policy`] is made once for the
//! life of the process, and leaks its storage on purpose, since the
//! runner's listeners and the services borrow it for as long as the
//! server runs.

use core::time::Duration;
use std::fs;
use std::path::{Path, PathBuf};

use npro_certdist::valid_name;
use npro_cgi::Script;
use npro_core::log::Level;
use npro_files::{Cache, Intermediaries, Mount, Revalidate};
use npro_h1::server::Config as H1Config;
use npro_h2::server::Config as H2Config;
use npro_h2::settings::{Id as SettingId, Settings};
use npro_io::threads::tasks::Tasks;
use npro_json::{Config, Event, Parser, Storage};
use npro_login::openid::Names;
use npro_proxy::Upstream;
use npro_ss::policy::{Deflate, H2, Listener, Match, Payload, Route, Tls, Vhost, Ws, WsServer};

use crate::certdist::{DEFAULT_PKI, Server};
use crate::counter::Counter;
use crate::front::{Append, Redirect, Service, Services};
use crate::login::{Gate, Grants, Guards, Login, OpenId, Remote};

/// The lowest layer: what npro does with no policy at all.
pub const BUILT_IN: &str =
    r#"{"npro": {"slots": 64, "workers": 2, "tasks": 0, "task-queue": 0, "log": "warn"}}"#;

/// The log's level when the policy names none: what went wrong, and
/// nothing of what went right, as [`BUILT_IN`] has it.
const DEFAULT_LOG: Option<Level> = Some(Level::Warn);

/// The system's defaults.
pub const SYSTEM_DEFAULTS: &str = "/etc/npro/defaults.json";

/// The user's defaults, under the home directory.
pub const USER_DEFAULTS: &str = ".config/npro/defaults.json";

/// The policy, when none is named.
pub const DEFAULT_POLICY: &str = "/etc/npro/policy.json";

/// The longest string or number a policy holds, and all the names of
/// the objects open at once.
const TOKEN: usize = 4096;

/// A JSON value, owned.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as written.
    Number(String),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, its members in order; no name twice.
    Object(Vec<(String, Value)>),
}

/// Why a policy could not be loaded.
#[derive(Debug)]
pub enum PolicyError {
    /// A layer's file could not be read.
    Read {
        /// Which.
        path: PathBuf,
        /// Why.
        error: std::io::Error,
    },
    /// A layer is not JSON npro reads.
    Json {
        /// Which layer.
        layer: String,
        /// Why.
        error: npro_json::Error,
    },
    /// A layer is not an object.
    NotAnObject(String),
    /// A member is not of the type its place needs.
    Type {
        /// The member's path, `vhosts.example.com.routes[2].path`.
        at: String,
        /// What was needed.
        expected: &'static str,
    },
    /// A member nothing is declared for.
    Unknown(String),
    /// A member that must be there is not.
    Missing(String),
    /// A member refers to something not declared: a listener's vhost, a
    /// ws route's default protocol, a service's type.
    NoSuch {
        /// The member's path.
        at: String,
        /// What it named.
        name: String,
        /// What there is.
        known: Vec<String>,
    },
    /// A `-p` fragment is neither a JSON object nor `key.path=value`.
    Fragment(String),
    /// A login service could not be made.
    Login {
        /// The service's path.
        at: String,
        /// Why.
        error: crate::login::Error,
    },
}

impl core::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read { path, error } => write!(f, "{}: {error}", path.display()),
            Self::Json { layer, error } => write!(f, "{layer}: {error}"),
            Self::NotAnObject(layer) => write!(f, "{layer}: not a JSON object"),
            Self::Type { at, expected } => write!(f, "{at}: expected {expected}"),
            Self::Unknown(at) => write!(f, "{at}: nothing is declared under that name"),
            Self::Missing(at) => write!(f, "{at}: required, and not given"),
            Self::NoSuch { at, name, known } => {
                write!(f, "{at}: no {name:?}; there is {}", known.join(", "))
            }
            Self::Fragment(s) => write!(f, "{s:?}: not a JSON object, nor key.path=value"),
            Self::Login { at, error } => write!(f, "{at}: {error}"),
        }
    }
}

impl core::error::Error for PolicyError {}

/// Parses `text` as one JSON value, as npro-json reads it.
///
/// # Errors
///
/// [`PolicyError::Json`], naming `layer`.
pub fn parse(layer: &str, text: &[u8]) -> Result<Value, PolicyError> {
    let json = |error| PolicyError::Json {
        layer: layer.to_owned(),
        error,
    };
    let mut p = Parser::new(
        Storage {
            token: vec![0u8; TOKEN],
            names: vec![0u8; TOKEN],
        },
        Config::new(),
    )
    .map_err(|_| PolicyError::NotAnObject(layer.to_owned()))?;
    // the values being built, outermost first; a member's name waits
    // beside its object until its value comes
    let mut stack: Vec<(Value, Option<String>)> = Vec::new();
    let mut done: Option<Value> = None;
    let mut input = text;
    loop {
        let event = if input.is_empty() {
            match p.end().map_err(json)? {
                Some(e) => e,
                None => break,
            }
        } else {
            let step = p.next(input).map_err(json)?;
            input = input.get(step.consumed..).unwrap_or_default();
            match step.event {
                Some(e) => e,
                None => continue,
            }
        };
        let value = match event {
            Event::ObjectStart => {
                stack.push((Value::Object(Vec::new()), None));
                continue;
            }
            Event::ArrayStart => {
                stack.push((Value::Array(Vec::new()), None));
                continue;
            }
            Event::Name(n) => {
                if let Some((_, name)) = stack.last_mut() {
                    *name = Some(n.to_owned());
                }
                continue;
            }
            Event::ObjectEnd | Event::ArrayEnd => match stack.pop() {
                Some((v, _)) => v,
                None => break,
            },
            Event::String(s) => Value::String(s.to_owned()),
            Event::Number(n) => Value::Number(n.as_str().to_owned()),
            Event::Bool(b) => Value::Bool(b),
            Event::Null => Value::Null,
        };
        match stack.last_mut() {
            Some((Value::Object(members), name)) => {
                if let Some(n) = name.take() {
                    members.push((n, value));
                }
            }
            Some((Value::Array(items), _)) => items.push(value),
            Some(_) | None => done = Some(value),
        }
        if input.is_empty() && stack.is_empty() {
            // the end: nothing more may follow
            if p.end().map_err(json)?.is_some() {
                break;
            }
            break;
        }
    }
    done.ok_or_else(|| PolicyError::NotAnObject(layer.to_owned()))
}

/// `higher` over `lower`: an object's members are merged one by one,
/// anything else is replaced.
#[must_use]
pub fn merge(lower: Value, higher: Value) -> Value {
    match (lower, higher) {
        (Value::Object(mut low), Value::Object(high)) => {
            for (name, value) in high {
                match low.iter_mut().find(|(n, _)| *n == name) {
                    Some((_, slot)) => {
                        let was = core::mem::replace(slot, Value::Null);
                        *slot = merge(was, value);
                    }
                    None => low.push((name, value)),
                }
            }
            Value::Object(low)
        }
        (_, high) => high,
    }
}

/// A `-p` fragment: a JSON object, or `key.path=value`, the value JSON
/// if it reads as JSON (`443`, `true`, `"x"`), else a string.
///
/// # Errors
///
/// [`PolicyError`].
pub fn fragment(text: &str) -> Result<Value, PolicyError> {
    if text.trim_start().starts_with('{') {
        return match parse("-p", text.as_bytes())? {
            v @ Value::Object(_) => Ok(v),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => Err(PolicyError::Fragment(text.to_owned())),
        };
    }
    let (path, value) = text
        .split_once('=')
        .ok_or_else(|| PolicyError::Fragment(text.to_owned()))?;
    let value = parse("-p", value.as_bytes()).unwrap_or_else(|_| Value::String(value.to_owned()));
    let mut v = value;
    for key in path.rsplit('.') {
        if key.is_empty() {
            return Err(PolicyError::Fragment(text.to_owned()));
        }
        v = Value::Object(vec![(key.to_owned(), v)]);
    }
    Ok(v)
}

/// The layers, merged: built in, the system's, the user's, `policy` if
/// given (else [`DEFAULT_POLICY`], which may be absent), and the
/// `fragments`.  A default file that is not there is no error.
///
/// # Errors
///
/// [`PolicyError`].
pub fn layers(policy: Option<&Path>, fragments: &[String]) -> Result<Value, PolicyError> {
    let mut merged = parse("built in", BUILT_IN.as_bytes())?;
    let user = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(USER_DEFAULTS));
    let defaults = [Some(PathBuf::from(SYSTEM_DEFAULTS)), user];
    for p in defaults.iter().flatten() {
        if let Some(v) = read_layer(p, Present::MayBeAbsent)? {
            merged = merge(merged, v);
        }
    }
    let (file, must) = match policy {
        Some(p) => (p.to_path_buf(), Present::Must),
        None => (PathBuf::from(DEFAULT_POLICY), Present::MayBeAbsent),
    };
    if let Some(v) = read_layer(&file, must)? {
        merged = merge(merged, v);
    }
    for f in fragments {
        merged = merge(merged, fragment(f)?);
    }
    Ok(merged)
}

/// Whether a layer's file must be there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Present {
    Must,
    MayBeAbsent,
}

fn read_layer(path: &Path, present: Present) -> Result<Option<Value>, PolicyError> {
    let text = match fs::read(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && present == Present::MayBeAbsent => {
            return Ok(None);
        }
        Err(error) => {
            return Err(PolicyError::Read {
                path: path.to_path_buf(),
                error,
            });
        }
    };
    let layer = path.display().to_string();
    match parse(&layer, &text)? {
        v @ Value::Object(_) => Ok(Some(v)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_) => {
            Err(PolicyError::NotAnObject(layer))
        }
    }
}

/// The policy as the runner and the front take it, made once, its
/// storage leaked for the life of the process.
#[derive(Clone, Debug)]
pub struct Policy {
    /// The listeners, for the runner.
    pub listeners: &'static [Listener<'static>],
    /// The services, for the front.
    pub services: Services<'static>,
    /// The guards its routes name, for the front.
    pub guards: Guards<'static>,
    /// Each vhost's access log, by the vhost's name, for the front's
    /// [`crate::front::Logs`].
    pub logs: &'static [(&'static str, &'static str)],
    /// The certificate distribution client, if there is one.
    pub dist: Option<DistPolicy>,
    /// The listeners whose certificates the distribution client is to
    /// fetch: they may be absent when the listener is bound.
    pub awaited: &'static [&'static str],
    /// How many streams at once.
    pub slots: usize,
    /// How many worker threads for the application's jobs.
    pub workers: usize,
    /// How many tasks, threads that live with a stream, may run at
    /// once, and how many more may wait to.
    pub tasks: Tasks,
    /// What of npro's log goes to stderr: records at this level and
    /// above, or none of them.
    pub log: Option<Level>,
}

/// The certificate distribution client, as the policy's `cert-dist`
/// declares it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistPolicy {
    /// The distribution server.
    pub server: Server,
    /// The CA file the server's certificate is verified by.
    pub ca: PathBuf,
    /// Where the certificates fetched are installed, `<pki>/<name>/`.
    pub pki: PathBuf,
    /// Each certificate managed: the name it is installed under, and the
    /// client certificate and key the link for it presents.
    pub certs: Vec<DistCert>,
}

/// One certificate the distribution client manages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DistCert {
    /// The name, which is the directory under `pki` and the identity's.
    pub name: &'static str,
    /// The client certificate's path.
    pub cert: PathBuf,
    /// Its key's path.
    pub key: PathBuf,
}

/// A member of an object, by name, with what it may hold.
struct Members<'a> {
    at: String,
    members: &'a [(String, Value)],
}

impl<'a> Members<'a> {
    /// `v` as an object at `at`.
    fn of(at: String, v: &'a Value) -> Result<Self, PolicyError> {
        match v {
            Value::Object(members) => Ok(Self { at, members }),
            Value::Null
            | Value::Bool(_)
            | Value::Number(_)
            | Value::String(_)
            | Value::Array(_) => Err(PolicyError::Type {
                at,
                expected: "an object",
            }),
        }
    }

    fn path(&self, name: &str) -> String {
        if self.at.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.at)
        }
    }

    /// Refuses a member not in `allowed`.
    fn only(&self, allowed: &[&str]) -> Result<(), PolicyError> {
        match self
            .members
            .iter()
            .find(|(n, _)| !allowed.contains(&n.as_str()))
        {
            Some((n, _)) => Err(PolicyError::Unknown(self.path(n))),
            None => Ok(()),
        }
    }

    fn get(&self, name: &str) -> Option<&'a Value> {
        self.members.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    fn string(&self, name: &str) -> Result<Option<&'a str>, PolicyError> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s)),
            Some(_) => Err(PolicyError::Type {
                at: self.path(name),
                expected: "a string",
            }),
        }
    }

    fn required(&self, name: &str) -> Result<&'a str, PolicyError> {
        self.string(name)?
            .ok_or_else(|| PolicyError::Missing(self.path(name)))
    }

    fn bool(&self, name: &str) -> Result<Option<bool>, PolicyError> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(_) => Err(PolicyError::Type {
                at: self.path(name),
                expected: "true or false",
            }),
        }
    }

    /// A number of things this machine is to hold: one too big for it is
    /// refused, not taken for some other number.
    fn count(&self, name: &str) -> Result<Option<usize>, PolicyError> {
        self.number(name)?
            .map(|n| {
                usize::try_from(n).map_err(|_| PolicyError::Type {
                    at: self.path(name),
                    expected: "a count this machine can hold",
                })
            })
            .transpose()
    }

    fn number(&self, name: &str) -> Result<Option<u64>, PolicyError> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Number(n)) => n.parse().map(Some).map_err(|_| PolicyError::Type {
                at: self.path(name),
                expected: "a whole number, 0 or more",
            }),
            Some(_) => Err(PolicyError::Type {
                at: self.path(name),
                expected: "a number",
            }),
        }
    }

    fn object(&self, name: &str) -> Result<Option<Members<'a>>, PolicyError> {
        match self.get(name) {
            None => Ok(None),
            Some(v) => Members::of(self.path(name), v).map(Some),
        }
    }

    fn array(&self, name: &str) -> Result<Option<&'a [Value]>, PolicyError> {
        match self.get(name) {
            None => Ok(None),
            Some(Value::Array(items)) => Ok(Some(items)),
            Some(_) => Err(PolicyError::Type {
                at: self.path(name),
                expected: "an array",
            }),
        }
    }

    /// An array of strings.
    fn strings(&self, name: &str) -> Result<Option<Vec<&'a str>>, PolicyError> {
        let Some(items) = self.array(name)? else {
            return Ok(None);
        };
        items
            .iter()
            .enumerate()
            .map(|(i, v)| match v {
                Value::String(s) => Ok(s.as_str()),
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_) => Err(PolicyError::Type {
                    at: format!("{}[{i}]", self.path(name)),
                    expected: "a string",
                }),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    /// An object of string members, as headers or mime types are given.
    fn pairs(&self, name: &str) -> Result<Vec<(&'a str, &'a str)>, PolicyError> {
        let Some(m) = self.object(name)? else {
            return Ok(Vec::new());
        };
        m.members
            .iter()
            .map(|(n, v)| match v {
                Value::String(s) => Ok((n.as_str(), s.as_str())),
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_) => Err(PolicyError::Type {
                    at: m.path(n),
                    expected: "a string",
                }),
            })
            .collect()
    }
}

/// Leaks `s` for the life of the process.
fn keep(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}

fn keep_bytes(s: &str) -> &'static [u8] {
    Box::leak(s.as_bytes().to_vec().into_boxed_slice())
}

fn keep_headers(pairs: &[(&str, &str)]) -> &'static [(&'static [u8], &'static [u8])] {
    let v: Vec<(&'static [u8], &'static [u8])> = pairs
        .iter()
        .map(|(n, v)| (keep_bytes(n), keep_bytes(v)))
        .collect();
    Vec::leak(v)
}

/// How long a script may take to begin its answer when the policy does
/// not say, or says 0, in seconds.  A deadline of nothing would let no
/// script answer, so 0 takes the default, as C's mount `cgi-timeout` does.
const DEFAULT_TIMEOUT: u64 = 30;

/// A script's `timeout` as the policy gives it, `None` if it does not.
fn script_timeout(secs: Option<u64>) -> Duration {
    Duration::from_secs(secs.filter(|&t| t != 0).unwrap_or(DEFAULT_TIMEOUT))
}

/// The policy's Rust types from the merged layers `v`.
///
/// # Errors
///
/// [`PolicyError`].
pub fn policy(v: &Value) -> Result<Policy, PolicyError> {
    let top = Members::of(String::new(), v)?;
    top.only(&[
        "listeners",
        "vhosts",
        "services",
        "guards",
        "npro",
        "cert-dist",
    ])?;
    let (services, logins) = services(&top)?;
    let guards = guards(&top, &logins)?;
    let (vhosts, logs) = vhosts(&top, &services, &guards)?;
    let listeners = listeners(&top, &vhosts)?;
    let dist = dist(&top)?;
    // a listener whose certificate is one the client installs may be
    // bound before it is there
    let awaited: Vec<&'static str> = dist
        .as_ref()
        .map(|d| {
            listeners
                .iter()
                .filter(|l| match l.tls {
                    Tls::Server { cert, .. } => d.certs.iter().any(|c| {
                        Path::new(cert) == crate::certdist::Dist::fullchain_path(&d.pki, c.name)
                    }),
                    Tls::Plain => false,
                })
                .map(|l| l.name)
                .collect()
        })
        .unwrap_or_default();
    let npro = top.object("npro")?;
    let (slots, workers, tasks, log) = match npro {
        Some(n) => {
            n.only(&["slots", "workers", "tasks", "task-queue", "log"])?;
            let tasks = Tasks {
                threads: n.count("tasks")?.unwrap_or(0),
                queue: n.count("task-queue")?.unwrap_or(0),
            };
            let log = match n.string("log")? {
                None => DEFAULT_LOG,
                Some("off") => None,
                Some(name) => Some(Level::from_name(name).ok_or_else(|| {
                    PolicyError::NoSuch {
                        at: n.path("log"),
                        name: name.to_owned(),
                        known: core::iter::once("off")
                            .chain(Level::ALL.map(Level::name))
                            .map(str::to_owned)
                            .collect(),
                    }
                })?),
            };
            (n.count("slots")?, n.count("workers")?, tasks, log)
        }
        None => (None, None, Tasks::default(), DEFAULT_LOG),
    };
    // a service whose every stream needs a thread, and none to give it
    if tasks.threads == 0
        && services
            .iter()
            .any(|(_, s)| matches!(s, Service::Counter(_)))
    {
        return Err(PolicyError::Type {
            at: "npro.tasks".into(),
            expected: "at least 1: a counter service gives each of its streams a task",
        });
    }
    Ok(Policy {
        listeners: Vec::leak(listeners),
        services: Services {
            by_name: Vec::leak(services),
        },
        guards: Guards {
            by_name: Vec::leak(guards),
        },
        logs: Vec::leak(logs),
        dist,
        awaited: Vec::leak(awaited),
        slots: slots.unwrap_or(64),
        workers: workers.unwrap_or(2),
        tasks,
        log,
    })
}

/// A files service: the directory it serves, and how.
fn files(m: &Members<'_>) -> Result<Service<'static>, PolicyError> {
    m.only(&["type", "root", "default", "cache", "mimes"])?;
    let cache = match m.object("cache")? {
        None => Cache::NoStore,
        Some(c) => {
            c.only(&["no-cache", "max-age", "revalidate", "public"])?;
            if c.bool("no-cache")? == Some(true) {
                Cache::NoCache
            } else {
                match c.number("max-age")? {
                    None => Cache::NoStore,
                    Some(age) => Cache::For {
                        max_age: u32::try_from(age).map_err(|_| PolicyError::Type {
                            at: c.path("max-age"),
                            expected: "seconds, up to 4294967295",
                        })?,
                        revalidate: if c.bool("revalidate")? == Some(true) {
                            Revalidate::Must
                        } else {
                            Revalidate::NotNeeded
                        },
                        intermediaries: if c.bool("public")? == Some(true) {
                            Intermediaries::Public
                        } else {
                            Intermediaries::Private
                        },
                    },
                }
            }
        }
    };
    let mimes: Vec<(&'static str, &'static str)> = m
        .pairs("mimes")?
        .iter()
        .map(|(s, t)| (keep(s), keep(t)))
        .collect();
    Ok(Service::Files(Mount {
        root: keep(m.required("root")?),
        default: keep(m.string("default")?.unwrap_or("index.html")),
        cache,
        mimes: Vec::leak(mimes),
    }))
}

/// The cookie the lws auth server's sessions are in.
const DEFAULT_COOKIE: &str = "auth_session";

/// The cookie sessions made here, for those someone else's provider
/// says logged in, are in.
const PROVIDED_COOKIE: &str = "npro_session";

/// What only a login with an auth server reads.
const OF_THE_FLOW: [&str; 9] = [
    "authorize",
    "token",
    "client-id",
    "client-secret",
    "redirect",
    "auth-issuer",
    "ca",
    "domain",
    "scope",
];

/// What only a login by someone else's provider reads.
const OF_A_PROVIDER: [&str; 5] = ["keys", "names", "users", "everyone", "session"];

/// A login service: what knows a session, for the guards that are `by`
/// it.  Its key is read here, once.
///
/// With `auth`, the lws auth server's url, it is a route's service too:
/// those with no session are sent there, and come back to the route
/// that is `to` it, the `redirect` registered there for `client-id`.
///
/// With `"provider": "openid"` the auth server is someone else's
/// `OpenID` Connect provider, at the `authorize`, `token` and `keys`
/// urls it documents, and the sessions are made here ([`provided`]).
fn login(name: &str, m: &Members<'_>) -> Result<&'static Login, PolicyError> {
    m.only(&[
        "type",
        "provider",
        "key",
        "cookie",
        "issuer",
        "leeway",
        "auth",
        "authorize",
        "token",
        "client-id",
        "client-secret",
        "redirect",
        "auth-issuer",
        "ca",
        "domain",
        "scope",
        "keys",
        "names",
        "users",
        "everyone",
        "session",
    ])?;
    let leeway = m
        .number("leeway")?
        .map(|secs| {
            u32::try_from(secs).map_err(|_| PolicyError::Type {
                at: m.path("leeway"),
                expected: "seconds, fewer than 2^32",
            })
        })
        .transpose()?;
    match m.string("provider")? {
        None | Some("lws") => {}
        Some("openid") => return provided(name, m, leeway.unwrap_or(0)),
        Some(other) => {
            return Err(PolicyError::NoSuch {
                at: m.path("provider"),
                name: other.to_owned(),
                known: vec!["lws".into(), "openid".into()],
            });
        }
    }
    for of_a_provider in OF_A_PROVIDER {
        if m.get(of_a_provider).is_some() {
            return Err(PolicyError::Missing(m.path("provider")));
        }
    }
    let mut config = npro_login::Config::new(keep(m.string("cookie")?.unwrap_or(DEFAULT_COOKIE)));
    if let Some(issuer) = m.string("issuer")? {
        config = config.with_issuer(keep(issuer));
    }
    if let Some(secs) = leeway {
        config = config.with_leeway(secs);
    }
    let made =
        Login::load(Path::new(m.required("key")?), config).map_err(|error| PolicyError::Login {
            at: m.path("key"),
            error,
        })?;
    // said of the url as it was given, and not of what is made of it
    if let Some(auth) = m
        .string("auth")?
        .filter(|auth| !crate::login::is_asked_at(auth))
    {
        return Err(PolicyError::Login {
            at: m.path("auth"),
            error: crate::login::Error::Auth(auth.to_owned()),
        });
    }
    // the lws auth server's two endpoints are under its url; either may
    // be given whole, for one that is not where C has it
    let under = |path: &str| -> Result<Option<String>, PolicyError> {
        Ok(m.string("auth")?
            .map(|auth| format!("{}{path}", auth.trim_end_matches('/'))))
    };
    let authorize = match m.string("authorize")? {
        Some(url) => Some(url.to_owned()),
        None => under("/api/authorize")?,
    };
    let token = match m.string("token")? {
        Some(url) => Some(url.to_owned()),
        None => under("/api/token")?,
    };
    let (Some(authorize), Some(token)) = (authorize, token) else {
        // what only the flow reads, with no auth server to flow to
        for of_the_flow in OF_THE_FLOW {
            if m.get(of_the_flow).is_some() {
                return Err(PolicyError::Missing(m.path("auth")));
            }
        }
        return Ok(Box::leak(Box::new(made)));
    };
    let remote = remote(m, authorize, token, m.string("scope")?.map(str::to_owned))?;
    let made = made
        .with_remote(name, &remote)
        .map_err(|error| PolicyError::Login {
            at: m.path("auth"),
            error,
        })?;
    Ok(Box::leak(Box::new(made)))
}

/// The auth server of the login `m` is, and this site as its client.
fn remote(
    m: &Members<'_>,
    authorize: String,
    token: String,
    scope: Option<String>,
) -> Result<Remote, PolicyError> {
    Ok(Remote {
        authorize,
        token,
        client_id: m.required("client-id")?.to_owned(),
        redirect: m.required("redirect")?.to_owned(),
        issuer: m.string("auth-issuer")?.map(str::to_owned),
        ca: PathBuf::from(m.required("ca")?),
        domain: m.string("domain")?.map(str::to_owned),
        scope,
        secret: m.string("client-secret")?.map(PathBuf::from),
    })
}

/// What a member of a login grants: a level by each service's name.
fn grants(m: &Members<'_>) -> Result<Grants, PolicyError> {
    m.members
        .iter()
        .map(|(service, _)| {
            let level = m
                .number(service)?
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| PolicyError::Type {
                    at: m.path(service),
                    expected: "a grant's level, a whole number under 2^32",
                })?;
            Ok((service.clone(), npro_login::Level::new(level)))
        })
        .collect()
}

/// A login by someone else's `OpenID` Connect provider: its `issuer`,
/// and the `authorize`, `token` and `keys` urls it documents, each
/// whole; this site's `client-id` there, and the file its
/// `client-secret` is in if it has one.  `names` says which claim
/// names people, `sub` or `email`, and `users` what each so named is
/// granted, `everyone` what anyone else is.  The sessions are made
/// here, in `cookie`, to last `session` seconds, signed with the secret
/// in `key` if one is given.
fn provided(name: &str, m: &Members<'_>, leeway: u32) -> Result<&'static Login, PolicyError> {
    if m.get("auth").is_some() {
        return Err(PolicyError::Unknown(m.path("auth")));
    }
    let names = match m.string("names")? {
        None | Some("sub") => Names::Sub,
        Some("email") => Names::Email,
        Some(other) => {
            return Err(PolicyError::NoSuch {
                at: m.path("names"),
                name: other.to_owned(),
                known: vec!["sub".into(), "email".into()],
            });
        }
    };
    // `openid` is what makes a login one of OpenID Connect's, and an
    // address is only sent to who asks for it
    let scope = match (m.string("scope")?, names) {
        (Some(scope), _) if scope.split(' ').any(|word| word == "openid") => scope,
        (Some(_), _) => {
            return Err(PolicyError::Type {
                at: m.path("scope"),
                expected: "a scope with openid in it",
            });
        }
        (None, Names::Sub) => "openid",
        (None, Names::Email) => "openid email",
    };
    let mut users = Vec::new();
    if let Some(all) = m.object("users")? {
        for (who, _) in all.members {
            let Some(granted) = all.object(who)? else {
                continue;
            };
            // an address is its lower case, as it is read from a token
            let who = match names {
                Names::Sub => who.clone(),
                Names::Email => who.to_ascii_lowercase(),
            };
            users.push((who, grants(&granted)?));
        }
    }
    let openid = OpenId {
        issuer: m.required("issuer")?.to_owned(),
        keys: m.required("keys")?.to_owned(),
        names,
        leeway,
        users,
        everyone: m.object("everyone")?.map(|e| grants(&e)).transpose()?,
        session: m.number("session")?,
    };
    let remote = remote(
        m,
        m.required("authorize")?.to_owned(),
        m.required("token")?.to_owned(),
        Some(scope.to_owned()),
    )?;
    let cookie = keep(m.string("cookie")?.unwrap_or(PROVIDED_COOKIE));
    let key = m.string("key")?.map(Path::new);
    Login::provided(name, key, cookie, &remote, openid)
        .map(|login| &*Box::leak(Box::new(login)))
        .map_err(|error| PolicyError::Login {
            at: m.path("provider"),
            error,
        })
}

/// The logins, by name, for the guards that are `by` them.
type Logins = Vec<(&'static str, &'static Login)>;

/// The `guards` member: each a login and what a route asks of a session.
fn guards(
    top: &Members<'_>,
    logins: &Logins,
) -> Result<Vec<(&'static str, Gate<'static>)>, PolicyError> {
    let Some(all) = top.object("guards")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (name, v) in all.members {
        let m = Members::of(all.path(name), v)?;
        m.only(&["by", "service", "min-grant", "anonymous"])?;
        let by = m.required("by")?;
        let login = logins
            .iter()
            .find(|(n, _)| *n == by)
            .map(|(_, l)| *l)
            .ok_or_else(|| PolicyError::NoSuch {
                at: m.path("by"),
                name: by.to_owned(),
                known: logins.iter().map(|(n, _)| (*n).to_owned()).collect(),
            })?;
        let min =
            u32::try_from(m.number("min-grant")?.unwrap_or(1)).map_err(|_| PolicyError::Type {
                at: m.path("min-grant"),
                expected: "a grant level, less than 2^32",
            })?;
        let anonymous = if m.bool("anonymous")? == Some(true) {
            npro_login::Anonymous::Allowed
        } else {
            npro_login::Anonymous::Refused
        };
        let rule = npro_login::Rule::new(
            keep(m.required("service")?),
            npro_login::Level::new(min),
            anonymous,
        )
        .map_err(|_| PolicyError::Type {
            at: m.path("service"),
            expected: "a service's name as the auth server grants it: 1 to 63 printable characters, not `*`",
        })?;
        out.push((keep(name), Gate { login, rule }));
    }
    Ok(out)
}

/// The services a route may name, and the logins.
type Declared = (Vec<(&'static str, Service<'static>)>, Logins);

fn services(top: &Members<'_>) -> Result<Declared, PolicyError> {
    let Some(all) = top.object("services")? else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut out = Vec::new();
    let mut logins = Vec::new();
    for (name, v) in all.members {
        let m = Members::of(all.path(name), v)?;
        let kind = m.required("type")?;
        let service = match kind {
            "login" => {
                let login = login(name, &m)?;
                logins.push((keep(name), login));
                Service::Login(login)
            }
            "files" => files(&m)?,
            "proxy" => {
                m.only(&["type", "address", "path", "host"])?;
                Service::Proxy(Upstream {
                    address: keep(m.required("address")?),
                    path: keep(m.string("path")?.unwrap_or("/")),
                    host: keep(m.string("host")?.unwrap_or("")),
                })
            }
            "redirect" => {
                m.only(&["type", "to", "append-path"])?;
                Service::Redirect(Redirect {
                    to: keep(m.required("to")?),
                    append: if m.bool("append-path")? == Some(true) {
                        Append::Path
                    } else {
                        Append::Nothing
                    },
                })
            }
            "cgi" => {
                m.only(&["type", "exec", "env", "dir", "timeout"])?;
                let env: Vec<(&'static str, &'static str)> = m
                    .pairs("env")?
                    .iter()
                    .map(|(n, val)| (keep(n), keep(val)))
                    .collect();
                Service::Cgi(Script {
                    exec: keep(m.required("exec")?),
                    env: Vec::leak(env),
                    dir: m.string("dir")?.map(keep),
                    timeout: script_timeout(m.number("timeout")?),
                })
            }
            "counter" => {
                m.only(&["type", "period"])?;
                Service::Counter(Counter {
                    period: m
                        .number("period")?
                        .map_or(Counter::DEFAULT_PERIOD, Duration::from_millis),
                })
            }
            other => {
                return Err(PolicyError::NoSuch {
                    at: m.path("type"),
                    name: other.to_owned(),
                    known: vec![
                        "files".into(),
                        "proxy".into(),
                        "redirect".into(),
                        "cgi".into(),
                        "counter".into(),
                        "login".into(),
                    ],
                });
            }
        };
        out.push((keep(name), service));
    }
    Ok((out, logins))
}

/// The `cert-dist` member: the client, if there is one.
fn dist(top: &Members<'_>) -> Result<Option<DistPolicy>, PolicyError> {
    let Some(m) = top.object("cert-dist")? else {
        return Ok(None);
    };
    m.only(&["server", "ca", "pki", "certs"])?;
    let url = m.required("server")?;
    let server = Server::parse(url).ok_or_else(|| PolicyError::Type {
        at: m.path("server"),
        expected: "wss://host[:port], or ws:// for a test",
    })?;
    let ca = PathBuf::from(m.required("ca")?);
    let pki = PathBuf::from(m.string("pki")?.unwrap_or(DEFAULT_PKI));
    let mut certs = Vec::new();
    if let Some(all) = m.object("certs")? {
        for (name, v) in all.members {
            let c = Members::of(all.path(name), v)?;
            c.only(&["cert", "key"])?;
            if !valid_name(name) {
                return Err(PolicyError::Type {
                    at: all.path(name),
                    expected: "a plain name, [A-Za-z0-9._-], not starting with . or -",
                });
            }
            certs.push(DistCert {
                name: keep(name),
                cert: PathBuf::from(c.required("cert")?),
                key: PathBuf::from(c.required("key")?),
            });
        }
    }
    if certs.is_empty() {
        return Err(PolicyError::Missing(m.path("certs")));
    }
    Ok(Some(DistPolicy {
        server,
        ca,
        pki,
        certs,
    }))
}

/// The vhosts by name, and the access log of each that has one.
type Vhosts = (
    Vec<(&'static str, Vhost<'static>)>,
    Vec<(&'static str, &'static str)>,
);

/// A route's `ws`: whether it takes a request's upgrade, and how.
fn ws(rm: &Members<'_>) -> Result<Ws<'static>, PolicyError> {
    match rm.object("ws")? {
        None => Ok(Ws::NotTaken),
        Some(w) => {
            w.only(&["protocols", "default", "binary", "deflate"])?;
            let protocols: Vec<&'static [u8]> = w
                .strings("protocols")?
                .ok_or_else(|| PolicyError::Missing(w.path("protocols")))?
                .iter()
                .map(|p| keep_bytes(p))
                .collect();
            let default = match w.string("default")? {
                None => None,
                Some(d) => Some(
                    protocols
                        .iter()
                        .position(|p| *p == d.as_bytes())
                        .ok_or_else(|| PolicyError::NoSuch {
                            at: w.path("default"),
                            name: d.to_owned(),
                            known: protocols
                                .iter()
                                .map(|p| String::from_utf8_lossy(p).into_owned())
                                .collect(),
                        })?,
                ),
            };
            Ok(Ws::Taken(WsServer {
                protocols: Vec::leak(protocols),
                default,
                payload: if w.bool("binary")? == Some(true) {
                    Payload::Binary
                } else {
                    Payload::Text
                },
                deflate: if w.bool("deflate")? == Some(true) {
                    Deflate::Offered
                } else {
                    Deflate::Off
                },
            }))
        }
    }
}

fn vhosts(
    top: &Members<'_>,
    services: &[(&'static str, Service<'static>)],
    guards: &[(&'static str, Gate<'static>)],
) -> Result<Vhosts, PolicyError> {
    let Some(all) = top.object("vhosts")? else {
        return Ok((Vec::new(), Vec::new()));
    };
    let known: Vec<String> = services.iter().map(|(n, _)| (*n).to_owned()).collect();
    let mut out = Vec::new();
    let mut logs = Vec::new();
    for (name, v) in all.members {
        let m = Members::of(all.path(name), v)?;
        m.only(&["routes", "headers", "not-found", "access-log"])?;
        if let Some(path) = m.string("access-log")? {
            logs.push((keep(name), keep(path)));
        }
        let mut routes = Vec::new();
        for (i, r) in m.array("routes")?.unwrap_or_default().iter().enumerate() {
            let rm = Members::of(format!("{}[{i}]", m.path("routes")), r)?;
            rm.only(&["path", "to", "exact", "ws", "headers", "guard"])?;
            let guard = match rm.string("guard")? {
                None => None,
                Some(g) if guards.iter().any(|(n, _)| *n == g) => Some(keep(g)),
                Some(g) => {
                    return Err(PolicyError::NoSuch {
                        at: rm.path("guard"),
                        name: g.to_owned(),
                        known: guards.iter().map(|(n, _)| (*n).to_owned()).collect(),
                    });
                }
            };
            let to = rm.required("to")?;
            if !known.iter().any(|k| k == to) {
                return Err(PolicyError::NoSuch {
                    at: rm.path("to"),
                    name: to.to_owned(),
                    known: known.clone(),
                });
            }
            let ws = ws(&rm)?;
            routes.push(Route {
                path: keep(rm.required("path")?),
                matching: if rm.bool("exact")? == Some(true) {
                    Match::Exact
                } else {
                    Match::Prefix
                },
                to: keep(to),
                ws,
                headers: keep_headers(&rm.pairs("headers")?),
                guard,
            });
        }
        out.push((
            keep(name),
            Vhost {
                name: keep(name),
                routes: Vec::leak(routes),
                headers: keep_headers(&m.pairs("headers")?),
                not_found: m.string("not-found")?.map(keep),
            },
        ));
    }
    Ok((out, logs))
}

fn listeners(
    top: &Members<'_>,
    vhosts: &[(&'static str, Vhost<'static>)],
) -> Result<Vec<Listener<'static>>, PolicyError> {
    let Some(all) = top.object("listeners")? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (name, v) in all.members {
        let m = Members::of(all.path(name), v)?;
        m.only(&["bind", "tls", "h2", "vhosts"])?;
        let h2 = match m.string("h2")? {
            None | Some("off") => H2::Off,
            Some("on") => H2::Negotiated(h2_config()),
            Some("prior-knowledge") => H2::PriorKnowledge(h2_config()),
            Some(other) => {
                return Err(PolicyError::NoSuch {
                    at: m.path("h2"),
                    name: other.to_owned(),
                    known: H2_CHOICES.iter().map(|c| (*c).to_owned()).collect(),
                });
            }
        };
        let tls = match m.object("tls")? {
            None => Tls::Plain,
            Some(t) => {
                t.only(&["cert", "key"])?;
                Tls::Server {
                    cert: keep(t.required("cert")?),
                    key: keep(t.required("key")?),
                }
            }
        };
        let mut served = Vec::new();
        for (i, want) in m.strings("vhosts")?.unwrap_or_default().iter().enumerate() {
            match vhosts.iter().find(|(n, _)| n == want) {
                Some((_, vh)) => served.push(*vh),
                None => {
                    return Err(PolicyError::NoSuch {
                        at: format!("{}[{i}]", m.path("vhosts")),
                        name: (*want).to_owned(),
                        known: vhosts.iter().map(|(n, _)| (*n).to_owned()).collect(),
                    });
                }
            }
        }
        if served.is_empty() {
            return Err(PolicyError::Missing(m.path("vhosts")));
        }
        out.push(Listener {
            name: keep(name),
            bind: keep(m.required("bind")?),
            tls,
            h1: H1Config::default(),
            h2,
            vhosts: Vec::leak(served),
        });
    }
    Ok(out)
}

/// What a listener's `h2` may say: `off`, the default; `on`, h2 when the
/// peer asks for it, by ALPN on a tls listener or the h2c upgrade on a
/// plain one; `prior-knowledge`, h2 from the first byte on a plain
/// listener.
pub const H2_CHOICES: [&str; 3] = ["off", "on", "prior-knowledge"];

/// The `HEADER_TABLE_SIZE` an h2 listener advertises: the RFC's default
/// (RFC 9113 6.5.2), which is what every slot carries for an h2
/// connection's dynamic table.  C advertises 65536, which would be 64 KiB
/// a slot.
pub const H2_TABLE: u32 = 4096;

/// How an h2 listener takes its connections: C's stock settings, with the
/// dynamic table at [`H2_TABLE`].
#[must_use]
pub fn h2_config() -> H2Config {
    let mut s = Settings::STOCK;
    s.set(SettingId::HeaderTableSize, H2_TABLE);
    // never so: only the table size differs from the stock, which the
    // server keeps to; if it were, the stock itself
    H2Config::new()
        .with_settings(s)
        .unwrap_or_else(|_| H2Config::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_is_read_into_a_value_and_a_member_twice_is_refused() {
        let v = parse("t", br#"{"a": [1, "x", true, null], "b": {"c": 2}}"#).unwrap();
        assert_eq!(
            v,
            Value::Object(vec![
                (
                    "a".into(),
                    Value::Array(vec![
                        Value::Number("1".into()),
                        Value::String("x".into()),
                        Value::Bool(true),
                        Value::Null
                    ])
                ),
                (
                    "b".into(),
                    Value::Object(vec![("c".into(), Value::Number("2".into()))])
                ),
            ])
        );
        assert!(matches!(
            parse("t", br#"{"a": 1, "a": 2}"#),
            Err(PolicyError::Json { .. })
        ));
        assert!(matches!(parse("t", b"{"), Err(PolicyError::Json { .. })));
    }

    #[test]
    fn higher_layers_merge_objects_and_replace_the_rest() {
        let low = parse("l", br#"{"npro": {"slots": 64, "workers": 2}, "a": [1]}"#).unwrap();
        let high = parse("h", br#"{"npro": {"slots": 8}, "a": [2, 3], "b": true}"#).unwrap();
        let m = merge(low, high);
        assert_eq!(
            m,
            parse(
                "m",
                br#"{"npro": {"slots": 8, "workers": 2}, "a": [2, 3], "b": true}"#
            )
            .unwrap()
        );
    }

    #[test]
    fn a_fragment_is_an_object_or_a_dotted_path() {
        assert_eq!(
            fragment("npro.slots=8").unwrap(),
            parse("f", br#"{"npro": {"slots": 8}}"#).unwrap()
        );
        assert_eq!(
            fragment("a.b=hello").unwrap(),
            parse("f", br#"{"a": {"b": "hello"}}"#).unwrap()
        );
        assert_eq!(
            fragment(r#"{"a": 1}"#).unwrap(),
            parse("f", br#"{"a": 1}"#).unwrap()
        );
        assert!(matches!(fragment("[1]"), Err(PolicyError::Fragment(_))));
        assert!(matches!(fragment("novalue"), Err(PolicyError::Fragment(_))));
        assert!(matches!(fragment("a..b=1"), Err(PolicyError::Fragment(_))));
    }

    const FULL: &str = r#"{
        "listeners": { "l": { "bind": "unix:/tmp/x", "vhosts": ["v"] } },
        "vhosts": { "v": { "not-found": "/404.html", "headers": {"x-a": "1"},
                           "access-log": "/var/log/v.log",
                           "routes": [ { "path": "/", "to": "www" },
                                       { "path": "/up", "to": "up", "exact": true },
                                       { "path": "/go", "to": "go" },
                                       { "path": "/chat", "to": "www",
                                         "ws": { "protocols": ["a", "b"], "default": "b", "binary": true } } ] } },
        "services": { "www": { "type": "files", "root": "/srv", "cache": { "max-age": 10, "public": true },
                               "mimes": { ".tar.gz": "application/x-gtar" } },
                      "up": { "type": "proxy", "address": "unix:/tmp/o", "path": "/o" },
                      "go": { "type": "redirect", "to": "https://x", "append-path": true },
                      "cgi": { "type": "cgi", "exec": "/usr/bin/env", "env": { "A": "1" }, "timeout": 5 } },
        "npro": { "slots": 4 },
        "cert-dist": { "server": "wss://dist.example:8443", "ca": "/etc/npro/ca.pem",
                       "certs": { "v": { "cert": "/etc/npro/v.pem", "key": "/etc/npro/v.key" } } }
    }"#;

    #[test]
    fn the_policys_types_are_made_from_the_layers() {
        let p = policy(&parse("t", FULL.as_bytes()).unwrap()).unwrap();
        assert_eq!((p.slots, p.workers), (4, 2));
        assert_eq!(p.listeners.len(), 1);
        let dist = p.dist.as_ref().unwrap();
        assert_eq!(
            (dist.server.address.as_str(), dist.server.host.as_str()),
            ("dist.example:8443", "dist.example")
        );
        assert_eq!(dist.pki, PathBuf::from(DEFAULT_PKI));
        assert_eq!(dist.certs.len(), 1);
        assert_eq!(dist.certs[0].name, "v");
        assert_eq!(dist.certs[0].cert, PathBuf::from("/etc/npro/v.pem"));
        // the listener's certificate is a file, not one distributed
        assert_eq!(p.awaited.len(), 0);
        let l = &p.listeners[0];
        assert_eq!((l.name, l.bind, l.tls), ("l", "unix:/tmp/x", Tls::Plain));
        let v = &l.vhosts[0];
        assert_eq!((v.name, v.not_found), ("v", Some("/404.html")));
        assert_eq!(p.logs, &[("v", "/var/log/v.log")]);
        assert_eq!(v.headers, &[(&b"x-a"[..], &b"1"[..])]);
        assert_eq!(v.routes.len(), 4);
        assert_eq!(v.routes[1].matching, Match::Exact);
        let Ws::Taken(w) = v.routes[3].ws else {
            panic!("ws not taken");
        };
        assert_eq!(
            (w.default, w.payload, w.deflate),
            (Some(1), Payload::Binary, Deflate::Off)
        );
        assert_eq!(p.services.by_name.len(), 4);
        assert_eq!(
            p.services.by_name[3].1,
            Service::Cgi(Script {
                exec: "/usr/bin/env",
                env: &[("A", "1")],
                dir: None,
                timeout: Duration::from_secs(5),
            })
        );
        assert!(matches!(
            p.services.by_name[0].1,
            Service::Files(Mount {
                root: "/srv",
                default: "index.html",
                cache: Cache::For {
                    max_age: 10,
                    revalidate: Revalidate::NotNeeded,
                    intermediaries: Intermediaries::Public
                },
                ..
            })
        ));
        assert!(matches!(
            p.services.by_name[2].1,
            Service::Redirect(Redirect {
                to: "https://x",
                append: Append::Path
            })
        ));
    }

    #[test]
    fn a_scripts_timeout_of_0_or_none_is_the_default() {
        let timeout = |t: &str| {
            let text = format!(r#"{{"services": {{"s": {{"type": "cgi", "exec": "/x"{t}}}}}}}"#);
            let p = policy(&parse("t", text.as_bytes()).unwrap()).unwrap();
            let Service::Cgi(s) = &p.services.by_name[0].1 else {
                panic!("not a cgi");
            };
            s.timeout
        };
        let default = Duration::from_secs(DEFAULT_TIMEOUT);
        assert_eq!(timeout(""), default);
        assert_eq!(timeout(r#", "timeout": 0"#), default);
        assert_eq!(timeout(r#", "timeout": 1"#), Duration::from_secs(1));
    }

    #[test]
    fn what_is_wrong_is_said_with_its_path() {
        let bad = |text: &str| {
            policy(&parse("t", text.as_bytes()).unwrap())
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            bad(r#"{"listeners": {"l": {"bind": "x", "vhosts": ["nope"]}}}"#),
            "listeners.l.vhosts[0]: no \"nope\"; there is "
        );
        assert_eq!(
            bad(r#"{"vhosts": {"v": {"routes": [{"path": "/", "to": "none"}]}}}"#),
            "vhosts.v.routes[0].to: no \"none\"; there is "
        );
        assert_eq!(
            bad(r#"{"services": {"s": {"type": "php"}}}"#),
            "services.s.type: no \"php\"; there is files, proxy, redirect, cgi, counter, login"
        );
        assert_eq!(
            bad(r#"{"services": {"s": {"type": "files"}}}"#),
            "services.s.root: required, and not given"
        );
        assert_eq!(
            bad(r#"{"services": {"s": {"type": "files", "root": "/", "owner": 1}}}"#),
            "services.s.owner: nothing is declared under that name"
        );
        assert_eq!(
            bad(r#"{"npro": {"slots": "many"}}"#),
            "npro.slots: expected a number"
        );
        assert_eq!(
            bad(r#"{"listeners": {"l": {"bind": "x"}}}"#),
            "listeners.l.vhosts: required, and not given"
        );
        assert_eq!(
            bad(r#"{"listeners": {"l": {"bind": "x", "h2": "h3", "vhosts": ["v"]}}}"#),
            "listeners.l.h2: no \"h3\"; there is off, on, prior-knowledge"
        );
    }

    #[test]
    fn a_counter_is_read_and_wants_a_thread_for_its_tasks() {
        let with = |npro: &str, service: &str| {
            let text = format!(r#"{{"services": {{"c": {service}}}, "npro": {npro}}}"#);
            policy(&parse("t", text.as_bytes()).unwrap())
        };
        let p = with(
            r#"{"tasks": 16, "task-queue": 2}"#,
            r#"{"type": "counter", "period": 250}"#,
        )
        .unwrap();
        assert_eq!(
            p.tasks,
            Tasks {
                threads: 16,
                queue: 2
            }
        );
        assert_eq!(
            p.services.by_name[0].1,
            Service::Counter(Counter {
                period: Duration::from_millis(250)
            })
        );
        let plain = with(r#"{"tasks": 1}"#, r#"{"type": "counter"}"#).unwrap();
        assert_eq!(
            plain.services.by_name[0].1,
            Service::Counter(Counter {
                period: Counter::DEFAULT_PERIOD
            })
        );
        assert_eq!(plain.tasks.queue, 0);
        // each of its streams has a task: with no thread for one, every
        // stream would be refused
        for npro in ["{}", r#"{"tasks": 0}"#] {
            assert_eq!(
                with(npro, r#"{"type": "counter"}"#)
                    .unwrap_err()
                    .to_string(),
                "npro.tasks: expected at least 1: a counter service gives each of its streams a task"
            );
        }
        // and with no such service, none is the default
        let none = policy(&parse("t", BUILT_IN.as_bytes()).unwrap()).unwrap();
        assert_eq!(none.tasks, Tasks::default());
        assert_eq!(
            with("{}", r#"{"type": "counter", "every": 1}"#)
                .unwrap_err()
                .to_string(),
            "services.c.every: nothing is declared under that name"
        );
    }

    #[test]
    fn the_logs_level_is_read_and_is_warn_unless_said() {
        let level = |npro: &str| {
            let text = format!(r#"{{"npro": {npro}}}"#);
            policy(&parse("t", text.as_bytes()).unwrap()).map(|p| p.log)
        };
        assert_eq!(level("{}").unwrap(), Some(Level::Warn));
        assert_eq!(
            policy(&parse("t", BUILT_IN.as_bytes()).unwrap())
                .unwrap()
                .log,
            Some(Level::Warn)
        );
        assert_eq!(
            policy(&parse("t", b"{}").unwrap()).unwrap().log,
            Some(Level::Warn)
        );
        assert_eq!(level(r#"{"log": "off"}"#).unwrap(), None);
        for l in Level::ALL {
            assert_eq!(
                level(&format!(r#"{{"log": "{}"}}"#, l.name())).unwrap(),
                Some(l)
            );
        }
        assert_eq!(
            level(r#"{"log": "verbose"}"#).unwrap_err().to_string(),
            "npro.log: no \"verbose\"; there is off, error, warn, info, debug, trace"
        );
        assert_eq!(
            level(r#"{"log": 3}"#).unwrap_err().to_string(),
            "npro.log: expected a string"
        );
    }

    #[test]
    fn a_listener_takes_h2_as_it_says() {
        let text = br#"{
        "listeners": {
            "a": { "bind": "unix:/tmp/a", "vhosts": ["v"] },
            "b": { "bind": "unix:/tmp/b", "h2": "off", "vhosts": ["v"] },
            "c": { "bind": "unix:/tmp/c", "h2": "on", "vhosts": ["v"] },
            "d": { "bind": "unix:/tmp/d", "h2": "prior-knowledge", "vhosts": ["v"] }
        },
        "vhosts": { "v": { "routes": [ { "path": "/", "to": "s" } ] } },
        "services": { "s": { "type": "files", "root": "/" } }
        }"#;
        let v = parse("t", text).unwrap();
        let p = policy(&v).unwrap();
        let h2: Vec<&H2> = p.listeners.iter().map(|l| &l.h2).collect();
        assert!(matches!(
            h2[..],
            [H2::Off, H2::Off, H2::Negotiated(_), H2::PriorKnowledge(_)]
        ));
        assert_eq!(
            h2_config().settings().get(SettingId::HeaderTableSize),
            H2_TABLE
        );
    }
}
