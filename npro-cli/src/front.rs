//! The front: the server's application, answering each request from
//! the service its route names.
//!
//! A policy's route says `to: "www"`; the front has the services the
//! program was built with, by name ([`Services`]), and [`check`] refuses
//! a policy naming one it does not have, listing those it has, when the
//! policy is loaded.  The services are files ([`Service::Files`]):
//! npro-files over std's file system ([`StdFs`]), its reads done by the
//! adapter's jobs, off the application's turn; and the proxy
//! ([`Service::Proxy`]): npro-proxy, the request passed to its origin by
//! a stream connecting out, which the adapter connects.  A request on a
//! route naming no service, or on no route, gets the vhost's 404.
//!
//! Each request on a vhost with an access log ([`Logs`]) is written to
//! it as its transaction ends, in C's line ([`npro_ss::access`]).
//!
//! A cgi service ([`Service::Cgi`]) is npro-cgi: the script is spawned
//! here, given the request as its environment, its stdin fed the
//! request's body and its stdout read, a chunk at a time by the
//! adapter's jobs as a file is, the head parsed and the payload passed
//! to the client ([`Running`]).
//!
//! A counter service ([`Service::Counter`]) is the front's example of a
//! task, a thread that lives with a ws stream: [`crate::counter`].
//!
//! A route may have a guard ([`crate::login`]), asked before its
//! service is.  One whose login has an auth server sends whoever
//! navigates there with no session to log in; the login's own route
//! ([`Service::Login`]) takes them back, and there the front asks the
//! auth server for the session's token over a stream connecting out
//! ([`Asking`]), the browser's request waiting on it.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use npro_certdist::hash::MESSAGE_LEN;
use npro_cgi::{DEFAULT_DIR, Head, Progress, Script, Vars};
use npro_core::time::Instant;
use npro_files::{Fs, Mount, Opened, Scheme, Served, Serving, serve};
use npro_gencrypto::Zeroizing;
use npro_h1::client::{Connection, Request, RequestBody, Scheme as ClientScheme};
use npro_io::threads::Jobs;
use npro_io::tls::rustls::RustlsAny;
use npro_login::flow::STATE_FORGOTTEN;
use npro_login::page::{self, Asks};
use npro_login::{TOKEN_MAX, Verdict, Who, Why};
use npro_proxy::{Act, AskError, Asked, CAPACITY, Side, Storage, Upstream};
use npro_ss::access::{MAX_LINE, Record};
use npro_ss::event::{End, Ended, Filled, Flow, Kind, Response, Txn};
use npro_ss::id::StreamId;
use npro_ss::policy::{Listener, Tls};
use npro_ss::ss::ClientTls;

use crate::certdist::{self, Dist};
use crate::counter::{self, Counter, Counting};
use crate::login::{self, Begun, Exchange, Gate, Guards, Keys, Landing, Login};
use crate::random::ProviderRandom;
use crate::runner::Streams;

/// The front as a whole: what [`act`] is given on every turn.
#[derive(Debug)]
pub struct App<'p> {
    /// The services, by the name a route's `to` gives.
    pub services: Services<'p>,
    /// The access logs.
    pub logs: Logs,
    /// The certificate distribution client, if the policy has one.
    pub dist: Option<Dist>,
    /// The guards, by the name a route's `guard` gives.
    pub guards: Guards<'p>,
}

/// A service the front was built with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service<'p> {
    /// npro-files, serving this mount.
    Files(Mount<'p>),
    /// npro-proxy, passing requests to this origin.
    Proxy(Upstream<'p>),
    /// A redirect, the front's own: C's `>https://` mount origin.
    Redirect(Redirect<'p>),
    /// npro-cgi, each request answered by this script.
    Cgi(Script<'p>),
    /// The counter, for a route that takes ws: each stream has a task.
    Counter(Counter),
    /// A login that has an auth server: its route is where the auth
    /// server sends a login back, the client's redirect uri.
    Login(&'p Login),
}

/// A redirect: every request on the route is answered 301 to `to`, with
/// what came after the route's path appended if `append` says, as C's
/// `lws_http_redirect_hit()` does for a `>https://` origin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redirect<'p> {
    /// Where to: `https://example.com`.
    pub to: &'p str,
    /// Whether the rest of the request's path follows it.
    pub append: Append,
}

/// What follows a redirect's `to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Append {
    /// Nothing: every request goes to `to` as it is.
    Nothing,
    /// The rest of the request's path, after a `/`, and its query: C's
    /// `append-path`.
    Path,
}

/// The longest location a redirect composes.
const MAX_LOCATION: usize = 2048;

/// The services, by the name a route's `to` gives.
#[derive(Clone, Copy, Debug)]
pub struct Services<'p> {
    /// Each, by name.
    pub by_name: &'p [(&'p str, Service<'p>)],
}

impl<'p> Services<'p> {
    /// The logins among them: each that has an auth server connects
    /// out to it, and the runner must be told what that connection
    /// trusts ([`Login::trust`]).
    pub fn logins(&self) -> impl Iterator<Item = &'p Login> {
        self.by_name.iter().filter_map(|(_, s)| match s {
            Service::Login(login) => Some(*login),
            Service::Files(_)
            | Service::Proxy(_)
            | Service::Redirect(_)
            | Service::Cgi(_)
            | Service::Counter(_) => None,
        })
    }

    fn find(&self, name: &str) -> Option<&Service<'p>> {
        self.by_name
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, s)| s)
    }
}

/// A route names a service the front does not have.
#[derive(Debug)]
pub struct UnknownService {
    /// The listener, the vhost and the route's path.
    pub at: String,
    /// What it named.
    pub to: String,
    /// What there is.
    pub known: Vec<String>,
}

impl core::fmt::Display for UnknownService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}: no service {:?}; built in: {}",
            self.at,
            self.to,
            self.known.join(", ")
        )
    }
}

impl core::error::Error for UnknownService {}

/// Checks every route of `listeners` names a service of `services`.
///
/// # Errors
///
/// [`UnknownService`], the first found.
pub fn check(services: &Services<'_>, listeners: &[Listener<'_>]) -> Result<(), UnknownService> {
    for l in listeners {
        for v in l.vhosts {
            for r in v.routes {
                if services.find(r.to).is_none() {
                    return Err(UnknownService {
                        at: format!("{}, {}, {}", l.name, v.name, r.path),
                        to: r.to.to_owned(),
                        known: services
                            .by_name
                            .iter()
                            .map(|(n, _)| (*n).to_owned())
                            .collect(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// A route that goes to a login has a guard: where logins come back
/// is where those with no session yet arrive, and a guard there would
/// send each one off to log in again, for ever.
#[derive(Debug)]
pub struct GuardedLogin {
    /// The listener, the vhost and the route's path.
    pub at: String,
}

impl core::fmt::Display for GuardedLogin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}: a route to a login cannot have a guard: logins come back to it with no session yet",
            self.at
        )
    }
}

impl core::error::Error for GuardedLogin {}

/// Checks no route of `listeners` that goes to a login of `services`
/// has a guard.
///
/// # Errors
///
/// [`GuardedLogin`], the first found.
pub fn check_logins(
    services: &Services<'_>,
    listeners: &[Listener<'_>],
) -> Result<(), GuardedLogin> {
    for l in listeners {
        for v in l.vhosts {
            for r in v.routes {
                let to_login = matches!(services.find(r.to), Some(Service::Login(_)));
                if to_login && r.guard.is_some() {
                    return Err(GuardedLogin {
                        at: format!("{}, {}, {}", l.name, v.name, r.path),
                    });
                }
            }
        }
    }
    Ok(())
}

/// A route names a guard the front does not have.
#[derive(Debug)]
pub struct UnknownGuard {
    /// The listener, the vhost and the route's path.
    pub at: String,
    /// What it named.
    pub guard: String,
}

impl core::fmt::Display for UnknownGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: no guard {:?}", self.at, self.guard)
    }
}

impl core::error::Error for UnknownGuard {}

/// Checks every guarded route of `listeners` names a guard of `guards`:
/// one that names none would refuse every request.
///
/// # Errors
///
/// [`UnknownGuard`], the first found.
pub fn check_guards(guards: &Guards<'_>, listeners: &[Listener<'_>]) -> Result<(), UnknownGuard> {
    for l in listeners {
        for v in l.vhosts {
            for r in v.routes {
                if let Some(name) = r.guard.filter(|name| guards.find(name).is_none()) {
                    return Err(UnknownGuard {
                        at: format!("{}, {}, {}", l.name, v.name, r.path),
                        guard: name.to_owned(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// The access logs: a file for each vhost the policy gives one, C's
/// `access-log`, opened once however many vhosts share it, appended to a
/// line per request.  Opened before the listeners are bound, so a log
/// that cannot be is refused before anything is served.
#[derive(Debug)]
pub struct Logs {
    /// Each file, by its path, once.
    files: Vec<(String, File)>,
    /// Each vhost's file, by name, as an index into `files`.
    by_vhost: Vec<(String, usize)>,
}

/// An access log that could not be opened.
#[derive(Debug)]
pub struct LogError {
    /// Its path.
    pub path: String,
    /// Why.
    pub error: io::Error,
}

impl core::fmt::Display for LogError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "access log {}: {}", self.path, self.error)
    }
}

impl core::error::Error for LogError {}

impl Logs {
    /// No logs: nothing is written.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            files: Vec::new(),
            by_vhost: Vec::new(),
        }
    }

    /// Opens the log of each `(vhost, path)`, to append to, made if it is
    /// not there, as C opens it.
    ///
    /// # Errors
    ///
    /// [`LogError`], the first path that could not be opened.
    pub fn open(vhosts: &[(&str, &str)]) -> Result<Self, LogError> {
        let mut logs = Self::none();
        for (vhost, path) in vhosts {
            let at = logs.files.iter().position(|(p, _)| p == path);
            let at = match at {
                Some(at) => at,
                None => logs.open_one(path)?,
            };
            logs.by_vhost.push(((*vhost).to_owned(), at));
        }
        Ok(logs)
    }

    /// Opens the file at `path`: its index.
    fn open_one(&mut self, path: &str) -> Result<usize, LogError> {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map_err(|error| LogError {
                path: path.to_owned(),
                error,
            })?;
        self.files.push((path.to_owned(), file));
        Ok(self.files.len().saturating_sub(1))
    }

    /// The record of the request `txn` holds, and which log it goes to,
    /// if its vhost has one: taken now, at the wall clock's time, since
    /// the request is gone by the time its transaction ends.
    fn record<S: AsRef<[u8]> + AsMut<[u8]>>(&self, txn: &Txn<'_, S>) -> Option<(usize, Record)> {
        let name = txn.vhost().name;
        let (_, at) = self.by_vhost.iter().find(|(v, _)| v == name)?;
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Some((*at, Record::of(txn, wall)))
    }

    /// Writes the line for `record`, the transaction having ended as
    /// `ended` says, to the log `at`.  One write per line, so lines from
    /// every process appending to the file stay whole.  A write that
    /// fails is let go, as C's is: there is nothing to tell but the log.
    fn write(&self, at: usize, record: &Record, ended: Ended) {
        let Some((_, file)) = self.files.get(at) else {
            return;
        };
        let mut line = [0u8; MAX_LINE];
        let n = record.line(ended, &mut line);
        let mut f: &File = file;
        drop(f.write_all(line.get(..n).unwrap_or_default()));
    }
}

/// std's file system, as npro-files opens files on it.  A symbolic link
/// is followed, as C follows it.
#[derive(Clone, Copy, Debug, Default)]
pub struct StdFs;

/// A path as the service composed it, as std names it: any bytes, on
/// unix.
#[cfg(unix)]
fn os_path(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(OsStr::from_bytes(bytes))
}

/// A path as the service composed it, as std names it: UTF-8, elsewhere.
#[cfg(not(unix))]
fn os_path(bytes: &[u8]) -> Option<PathBuf> {
    core::str::from_utf8(bytes).ok().map(PathBuf::from)
}

impl Fs for StdFs {
    type File = File;

    fn open(&mut self, path: &[u8]) -> Option<Opened<File>> {
        #[cfg(unix)]
        let p = os_path(path);
        #[cfg(not(unix))]
        let p = os_path(path)?;
        let meta = std::fs::metadata(&p).ok()?;
        if meta.is_dir() {
            return Some(Opened::Dir);
        }
        if !meta.is_file() {
            return Some(Opened::Other);
        }
        let modified = meta
            .modified()
            .ok()
            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX));
        Some(Opened::File {
            file: File::open(&p).ok()?,
            len: meta.len(),
            modified,
        })
    }
}

/// A front stream's state.
#[derive(Debug, Default)]
pub struct Front {
    /// What it is sending.
    state: State,
    /// The access log's record of the request in hand, and which log it
    /// goes to, while the request is on a vhost with a log.
    log: Option<(usize, Record)>,
}

impl Front {
    /// A stream that is one side of a proxied request.
    fn proxy(side: Side<Vec<u8>>) -> Self {
        Self {
            state: State::Proxy(Box::new(side)),
            log: None,
        }
    }

    /// What it is sending, to change.
    pub(crate) const fn state_mut(&mut self) -> &mut State {
        &mut self.state
    }

    /// A stream that asks an auth server for a token.
    fn token(asking: Asking) -> Self {
        Self {
            state: State::Token(Box::new(asking)),
            log: None,
        }
    }

    /// A stream that is the certificate distribution client's link `i`.
    pub(crate) const fn dist(i: usize) -> Self {
        Self {
            state: State::Dist(i),
            log: None,
        }
    }
}

/// What a front stream is sending.
#[derive(Debug, Default)]
pub enum State {
    /// Nothing yet.
    #[default]
    Idle,
    /// The answer is whole: nothing more goes.
    Answered,
    /// A file's bytes, from npro-files.
    File(Serving<File, Vec<u8>>),
    /// One side of a proxied request, from npro-proxy: the client's
    /// stream or the one to the origin.  Boxed: its buffers are far
    /// larger than any other state, and a std program has a heap.
    Proxy(Box<Side<Vec<u8>>>),
    /// A script's answer, from npro-cgi: boxed, it holds the head
    /// being parsed.
    Cgi(Box<Running>),
    /// The certificate distribution client's link, by index.
    Dist(usize),
    /// A ws stream of the counter's, with its task: boxed, as the
    /// others that hold buffers are.
    Task(Box<Counting>),
    /// A login come back, its request waiting while this stream asks
    /// the auth server for the session's token.
    Login(StreamId),
    /// Asking an auth server for a token: boxed, it holds the answer.
    Token(Box<Asking>),
    /// What a guard answers itself, from memory: a page's status, or
    /// its script.
    Page(Sending),
}

/// A short answer's payload, and how much of it has gone.
#[derive(Debug)]
pub struct Sending {
    body: Cow<'static, [u8]>,
    sent: usize,
}

impl Sending {
    /// The next of it, into `buf`.
    fn fill(&mut self, buf: &mut [u8]) -> Filled {
        let left = self.body.get(self.sent..).unwrap_or_default();
        let n = left.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), left.get(..n)) {
            to.copy_from_slice(from);
        }
        self.sent = self.sent.saturating_add(n);
        if n == left.len() {
            Filled::Last(n)
        } else {
            Filled::More(n)
        }
    }
}

/// The longest answer to a token request taken: a provider's has an
/// access token, an ID token and sometimes one to renew by, and what
/// it says beside them.
const ANSWER_MAX: usize = TOKEN_MAX * 4;

/// What is being asked of an auth server, for a login come back.
#[derive(Debug)]
enum Wanted {
    /// The token the login's code is exchanged for.
    Token,
    /// A provider's keys, its ID token naming one not known here:
    /// `answer` is the token request's, kept until they are.
    Keys { answer: Vec<u8> },
}

/// Something being asked of an auth server, for a login come back.
#[derive(Debug)]
pub struct Asking {
    /// Whose auth server it is.
    login: &'static Login,
    /// The stream whose request waits on it.
    client: StreamId,
    /// What is asked.
    wanted: Wanted,
    /// The request's body, and how much of it has gone.
    form: Zeroizing<Vec<u8>>,
    sent: usize,
    /// Where the browser goes once it has its session.
    back: String,
    /// The login's nonce, which a provider's ID token is to repeat.
    nonce: Option<String>,
    /// The answer: its status, 0 until its head came, and its body.
    status: u16,
    answer: Vec<u8>,
}

impl Asking {
    /// The next of the form, into `buf`.
    fn fill(&mut self, buf: &mut [u8]) -> Filled {
        let left = self.form.get(self.sent..).unwrap_or_default();
        let n = left.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), left.get(..n)) {
            to.copy_from_slice(from);
        }
        self.sent = self.sent.saturating_add(n);
        if n == left.len() {
            Filled::Last(n)
        } else {
            Filled::More(n)
        }
    }

    /// A piece of the answer's body: one longer than any answer to
    /// what was asked is no answer.
    fn take(&mut self, data: &[u8]) {
        let most = match self.wanted {
            Wanted::Token => ANSWER_MAX,
            Wanted::Keys { .. } => login::KEYS_MAX,
        };
        if self.answer.len().saturating_add(data.len()) > most {
            self.status = 0;
        } else {
            self.answer.extend_from_slice(data);
        }
    }
}

/// The proxy's side of a front stream, if it is one.
fn proxy_side(u: &mut Front) -> Option<&mut Side<Vec<u8>>> {
    match &mut u.state {
        State::Proxy(s) => Some(s),
        State::Idle
        | State::Answered
        | State::File(_)
        | State::Cgi(_)
        | State::Dist(_)
        | State::Task(_)
        | State::Login(_)
        | State::Token(_)
        | State::Page(_) => None,
    }
}

/// How much of a script's output one read takes.
const CGI_CHUNK: usize = 16 * 1024;

/// A script answering a request: its process, and where its answer is.
#[derive(Debug)]
pub struct Running {
    child: Child,
    /// Its stdin, while the request's body is still to go to it; taken
    /// by a write job while one is out, and dropped, closing it, after
    /// the body's last piece.
    stdin: Option<ChildStdin>,
    /// Its stdout between reads: taken by the read job while one is
    /// out.
    stdout: Option<ChildStdout>,
    answer: Answer,
    /// What was read and not yet given, from `at`.
    chunk: Vec<u8>,
    at: usize,
    /// What its stdout came to.
    output: Output,
}

/// Where a script's answer is.
#[derive(Debug)]
enum Answer {
    /// Its head is being parsed: boxed, it is the one large state.
    Head(Box<Head>),
    /// Its head was passed to the client, and this much of its payload
    /// is still to come, if it gave a length.
    Started { left: Option<u64> },
}

/// What a script's stdout came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Output {
    /// More may come.
    Open,
    /// It ended: the script closed it, or exited.
    Ended,
}

impl Running {
    /// Spawns `script` to answer the request `txn` holds, with the
    /// request as its environment.  `None` if it could not be: the
    /// environment does not fit, or the program cannot be run.
    fn spawn<S: AsRef<[u8]> + AsMut<[u8]>>(script: &Script<'_>, txn: &Txn<'_, S>) -> Option<Self> {
        let vars = Vars::of(script, txn).ok()?;
        let mut command = Command::new(script.exec);
        command
            .env_clear()
            .current_dir(script.dir.unwrap_or(DEFAULT_DIR))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // what it says is this process' to say, as C logs it
            .stderr(Stdio::inherit());
        for (name, value) in vars.iter() {
            command.env(os(name), os(value));
        }
        let mut child = command.spawn().ok()?;
        let stdout = child.stdout.take();
        let mut stdin = child.stdin.take();
        // a request with no body: the script's stdin ends at once, so
        // one that reads it is not left waiting
        let has_body = txn.header(b"content-length").is_some_and(|v| v != b"0")
            || txn.header(b"transfer-encoding").is_some();
        if !has_body {
            stdin = None;
        }
        Some(Self {
            child,
            stdin,
            stdout,
            answer: Answer::Head(Box::new(Head::new())),
            chunk: Vec::new(),
            at: 0,
            output: Output::Open,
        })
    }

    /// Whether a read of its output is wanted: none is out, it has not
    /// ended, and what was read is given.
    fn wants_read(&self) -> bool {
        self.stdout.is_some() && self.output == Output::Open && self.at >= self.chunk.len()
    }

    /// Gives what was read into `buf`: how much, and whether that was
    /// the last of the payload.
    fn fill(&mut self, buf: &mut [u8]) -> Filled {
        // no room is wanted for none: a HEAD's answer takes no payload
        if buf.is_empty() {
            return Filled::Last(0);
        }
        let rest = self.chunk.get(self.at..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), rest.get(..n)) {
            to.copy_from_slice(from);
        }
        self.at = self.at.saturating_add(n);
        if self.at >= self.chunk.len() {
            self.chunk.clear();
            self.at = 0;
        }
        let left = match &mut self.answer {
            Answer::Started { left: Some(left) } => {
                *left = left.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
                Some(*left)
            }
            Answer::Started { left: None } | Answer::Head(_) => None,
        };
        let over = left == Some(0) || (self.output == Output::Ended && self.chunk.is_empty());
        if over {
            Filled::Last(n)
        } else {
            Filled::More(n)
        }
    }

    /// Ends the script, if it has not ended: C's `lws_cgi_kill()`.  The
    /// process is reaped by `reap`, off the turn.
    fn kill(mut self, jobs: &Jobs<'_, impl Send>) {
        // one that exited already cannot be killed, and is just reaped
        drop(self.child.kill());
        drop(self.stdin.take());
        drop(self.stdout.take());
        jobs.spawn(move || {
            drop(self.child.wait());
            move |_: &mut _, _: Instant| {}
        });
    }
}

/// `bytes` as a name or value for the environment.
#[cfg(unix)]
fn os(bytes: &[u8]) -> Cow<'_, OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Cow::Borrowed(OsStr::from_bytes(bytes))
}

/// `bytes` as a name or value for the environment: as text, which an
/// environment is on other platforms.
#[cfg(not(unix))]
fn os(bytes: &[u8]) -> Cow<'_, OsStr> {
    match String::from_utf8_lossy(bytes) {
        Cow::Borrowed(s) => Cow::Borrowed(OsStr::new(s)),
        Cow::Owned(s) => Cow::Owned(s.into()),
    }
}

/// Reads the next chunk of a script's output, off the turn, and hands
/// it to the stream: its head taken as far as it goes, and once whole
/// passed to the client as the answer; then its payload, which the
/// stream asks to write.
fn read_cgi_off_the_turn<'s, 'j>(
    running: &mut Running,
    stream: StreamId,
    jobs: &Jobs<'j, Streams<'s, Front>>,
) {
    let Some(mut stdout) = running.stdout.take() else {
        return;
    };
    jobs.spawn(move || {
        let mut chunk = vec![0u8; CGI_CHUNK];
        let got = stdout.read(&mut chunk).unwrap_or_default();
        chunk.truncate(got);
        move |streams: &mut Streams<'s, Front>, now: Instant| {
            // the stream may have gone meanwhile
            let Ok(Front {
                state: State::Cgi(r),
                ..
            }) = streams.user(stream)
            else {
                return;
            };
            if got == 0 {
                r.output = Output::Ended;
            } else {
                r.stdout = Some(stdout);
            }
            let whole = match &mut r.answer {
                Answer::Head(head) => match head.feed(&chunk) {
                    Ok(Progress::Done { consumed }) => {
                        r.chunk = chunk.get(consumed..).unwrap_or_default().to_vec();
                        true
                    }
                    Ok(Progress::More) if got > 0 => false,
                    // ended in its head, or no head at all: C drops the
                    // connection; the client gets a page
                    Ok(Progress::More) | Err(_) => {
                        status(streams, now, stream, 500);
                        return;
                    }
                },
                Answer::Started { .. } => {
                    r.chunk = chunk;
                    false
                }
            };
            if whole && !answer_from_head(streams, stream) {
                return;
            }
            // the chance to write brings the next read with it
            let _ = streams.request_tx(stream);
        }
    });
}

/// Passes a script's head, whole, to the client as the answer: whether
/// the stream took it.
fn answer_from_head(streams: &mut Streams<'_, Front>, stream: StreamId) -> bool {
    // what the head says, copied out: the answer borrows the streams
    let (status, content_type, content_length, kept) = {
        let Ok(Front {
            state: State::Cgi(r),
            ..
        }) = streams.user(stream)
        else {
            return false;
        };
        let Answer::Head(head) = &r.answer else {
            return true;
        };
        let parsed = head.parsed();
        let kept: Vec<(Vec<u8>, Vec<u8>)> = parsed
            .passed()
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect();
        (
            parsed.status,
            parsed.content_type.map(<[u8]>::to_vec),
            parsed.content_length,
            kept,
        )
    };
    let headers: Vec<(&[u8], &[u8])> = kept
        .iter()
        .map(|(n, v)| (n.as_slice(), v.as_slice()))
        .collect();
    let response = Response {
        status,
        content_type: content_type.as_deref(),
        content_length,
        headers: &headers,
    };
    let left = content_length;
    let taken = streams.respond(stream, response).is_ok();
    if let Ok(Front {
        state: State::Cgi(r),
        ..
    }) = streams.user(stream)
    {
        r.answer = Answer::Started { left };
    }
    taken
}

/// Writes `piece` of the request's body to the script's stdin, off the
/// turn, the stream's reading held until it is written; `end` closes
/// the stdin after it.
fn write_cgi_off_the_turn<'s, 'j>(
    running: &mut Running,
    stream: StreamId,
    piece: Vec<u8>,
    end: End,
    jobs: &Jobs<'j, Streams<'s, Front>>,
) -> Then {
    let Some(mut stdin) = running.stdin.take() else {
        return Then::Nothing;
    };
    jobs.spawn(move || {
        // a script that stopped reading: what is left is not its
        let written = stdin.write_all(&piece).is_ok();
        move |streams: &mut Streams<'s, Front>, _: Instant| {
            if let Ok(Front {
                state: State::Cgi(r),
                ..
            }) = streams.user(stream)
            {
                if written && end == End::More {
                    r.stdin = Some(stdin);
                }
            }
            let _ = streams.flow(stream, Flow::Given);
        }
    });
    Then::Flow(Flow::Held)
}

/// What the front does after an event, since the event borrows the
/// streams.
enum Then {
    Nothing,
    /// The stream has payload to write.
    Tx,
    /// A script's output is read, if a read is wanted.
    ReadCgi,
    /// The script is over with: ended and reaped.
    Reap,
    /// The certificate distribution client's link does something.
    Dist(certdist::Then),
    /// The stream's reading is held, or given back.
    Flow(Flow),
    /// A request to pass on, copied out: [`npro_proxy::start`].  Boxed:
    /// it carries the onward headers.
    Start(Upstream<'static>, Box<Asked>),
    /// The client is answered with this status page.
    Status(u16),
    /// A ws stream on a counter's route: start its task.
    Count(Counter),
    /// A request for ws its route's guard passed: take it, and then
    /// what serves ws on the route has the stream.
    Take(Option<Counter>),
    /// A counting stream's message has gone: on to its next.
    Pump,
    /// Close the stream's ws with this code.
    Close(u16),
    /// The proxy's calls.
    Acts(npro_proxy::Acts),
    /// The browser is sent to log in.
    LogIn(Box<Begun>),
    /// A login came back: its token is asked of the auth server.
    Exchange(&'static Login, Box<Exchange>),
    /// The auth server answered, or will not: the login's request is
    /// answered.
    Landed(Box<Asking>),
    /// That stream is over with.
    Destroy(StreamId),
}

/// Answers the stream with C's status page and ends its answer.
fn status(ss: &mut Streams<'_, Front>, now: Instant, stream: StreamId, code: u16) {
    if ss.status(now, stream, code).is_ok() {
        if let Ok(u) = ss.user(stream) {
            u.state = State::Answered;
        }
        let _ = ss.request_tx(stream);
    }
}

/// Answers the stream with a 302 to `location`, with `cookies` set,
/// and ends its answer: nothing of it is to be kept by a cache.
fn sent_away(
    ss: &mut Streams<'_, Front>,
    now: Instant,
    stream: StreamId,
    location: &str,
    cookies: &[&str],
) {
    let mut headers: Vec<(&[u8], &[u8])> = vec![
        (b"location", location.as_bytes()),
        (b"cache-control", b"no-store"),
    ];
    headers.extend(cookies.iter().map(|c| (&b"set-cookie"[..], c.as_bytes())));
    let answered = ss.respond(
        stream,
        Response {
            status: 302,
            content_type: None,
            content_length: Some(0),
            headers: &headers,
        },
    );
    match answered {
        Ok(()) => {
            if let Ok(u) = ss.user(stream) {
                u.state = State::Answered;
            }
            let _ = ss.request_tx(stream);
        }
        Err(_) => status(ss, now, stream, 500),
    }
}

/// Asks `login`'s auth server for the token of the login that came
/// back on `stream`, which waits for it.
fn exchange(
    ss: &mut Streams<'_, Front>,
    now: Instant,
    stream: StreamId,
    login: &'static Login,
    exchange: Exchange,
) {
    let Exchange { form, back, nonce } = exchange;
    ask(
        ss,
        now,
        Asking {
            login,
            client: stream,
            wanted: Wanted::Token,
            form,
            sent: 0,
            back,
            nonce,
            status: 0,
            answer: Vec::new(),
        },
    );
}

/// Asks an auth server what `asking` wants of it, over a stream of its
/// own; the login's request waits on that stream, or is answered if
/// the auth server cannot be asked.
fn ask(ss: &mut Streams<'_, Front>, now: Instant, asking: Asking) {
    let client = asking.client;
    let at = match asking.wanted {
        Wanted::Token => asking.login.token(),
        Wanted::Keys { .. } => asking.login.keys(),
    };
    let Some(at) = at else {
        return status(ss, now, client, 500);
    };
    let mut headers: Vec<(&[u8], &[u8])> = vec![(b"accept", b"application/json")];
    let (method, body): (&[u8], _) = match asking.wanted {
        Wanted::Token => {
            headers.push((b"content-type", b"application/x-www-form-urlencoded"));
            let len = u64::try_from(asking.form.len()).unwrap_or(u64::MAX);
            (b"POST", RequestBody::Length(len))
        }
        Wanted::Keys { .. } => (b"GET", RequestBody::None),
    };
    if let Some(authorization) = at.authorization {
        headers.push((b"authorization", authorization));
    }
    let request = Request {
        method,
        path: at.path.as_bytes(),
        host: Some(at.host.as_bytes()),
        origin: None,
        scheme: ClientScheme::Https,
        no_cache: false,
        connection: Connection::Close,
        headers: &headers,
        body,
    };
    let tls = ClientTls {
        server_name: at.host,
        identity: Some(at.trust),
    };
    let address = at.address.to_owned();
    let sends = matches!(body, RequestBody::Length(_));
    match ss.connect(&address, Some(tls), request, Front::token(asking)) {
        Ok(asked) => {
            // a form is there before the connection is
            if sends {
                let _ = ss.request_tx(asked);
            }
            if let Ok(u) = ss.user(client) {
                u.state = State::Login(asked);
            }
        }
        Err(_) => status(ss, now, client, 502),
    }
}

/// The auth server answered `asking`, on `stream`, or never will: the
/// login's request, if it still waits, is sent on with its session, or
/// told what became of it.  A token is a session only if it verifies
/// as one: C plants what the auth server answered unread.  A provider's
/// ID token signed by a key not known here has its keys asked for
/// first, once.
fn landed(ss: &mut Streams<'_, Front>, now: Instant, stream: StreamId, asking: Asking) {
    let _ = ss.destroy(now, stream);
    match ss.user(asking.client) {
        Ok(Front {
            state: State::Login(asked),
            ..
        }) if *asked == stream => {}
        Ok(_) | Err(_) => return,
    }
    let login = asking.login;
    let nonce = asking.nonce.as_deref();
    let landing = match (&asking.wanted, asking.status) {
        (Wanted::Token, 200) => login.landing(&asking.answer, nonce, Keys::Kept),
        // the auth server will not have the code
        (Wanted::Token, 400..=499) => return status(ss, now, asking.client, 403),
        (Wanted::Keys { answer }, 200) => {
            login.published(&asking.answer);
            login.landing(answer, nonce, Keys::Fetched)
        }
        (Wanted::Token | Wanted::Keys { .. }, _) => Landing::Refused,
    };
    match landing {
        Landing::Session(set) => sent_away(
            ss,
            now,
            asking.client,
            &asking.back,
            &[&set, STATE_FORGOTTEN],
        ),
        Landing::Keys => {
            // the same asking, of its keys now, with the token
            // request's answer kept for when they are here
            let answer = asking.answer;
            ask(
                ss,
                now,
                Asking {
                    wanted: Wanted::Keys { answer },
                    form: Zeroizing::new(Vec::new()),
                    sent: 0,
                    status: 0,
                    answer: Vec::new(),
                    login,
                    client: asking.client,
                    back: asking.back,
                    nonce: asking.nonce,
                },
            );
        }
        Landing::Refused => status(ss, now, asking.client, 502),
    }
}

/// A token stream's event: the form goes as it is asked for, the
/// answer is kept as it comes, and at its end, or the connection's,
/// the login lands.
fn asking(user: &mut State, kind: Kind<'_, Vec<u8>, ProviderRandom, RustlsAny>) -> Then {
    let State::Token(asking) = user else {
        return Then::Nothing;
    };
    // whether the asking is over with this
    let asked = match kind {
        Kind::Tx(tx) => {
            tx.fill(|buf| asking.fill(buf));
            End::More
        }
        Kind::Response(r) => {
            asking.status = r.status();
            End::More
        }
        Kind::Rx { data, end } => {
            asking.take(data);
            end
        }
        Kind::ConnectFailed | Kind::Disconnected => End::Last,
        Kind::ServerTxn(_)
        | Kind::ServerUpgrade { .. }
        | Kind::UpgradeRefused(_)
        | Kind::ServerTxnEnd(_)
        | Kind::ClientUpgraded { .. }
        | Kind::NotUpgraded { .. }
        | Kind::Pong
        | Kind::PeerClose { .. } => End::More,
    };
    if asked == End::More {
        return Then::Nothing;
    }
    match core::mem::replace(user, State::Answered) {
        State::Token(done) => Then::Landed(done),
        State::Idle
        | State::Answered
        | State::File(_)
        | State::Proxy(_)
        | State::Cgi(_)
        | State::Dist(_)
        | State::Task(_)
        | State::Login(_)
        | State::Page(_) => Then::Nothing,
    }
}

/// Applies one of the proxy's calls.
fn apply(ss: &mut Streams<'_, Front>, now: Instant, a: Act) {
    match a {
        Act::Move { from, to } => npro_proxy::moved(ss, from, to, proxy_side),
        Act::Answer { client, origin } => {
            // refused only for a stream that is gone: a head the client's
            // connection cannot make its answer of is answered 502 there
            let _ = npro_proxy::answer(ss, now, client, origin, proxy_side);
        }
        Act::Status(s, code) => status(ss, now, s, code),
        Act::OriginGone { client, origin } => {
            npro_proxy::origin_gone(ss, now, client, origin, proxy_side);
        }
        // the proxying is over with the client's transaction: its stream
        // takes the next request on its connection afresh
        Act::Over { client, origin } => {
            if let Ok(u) = ss.user(client) {
                u.state = State::Answered;
            }
            let _ = ss.destroy(now, origin);
        }
        Act::Destroy(s) => {
            let _ = ss.destroy(now, s);
        }
        Act::RequestTx(s) => {
            let _ = ss.request_tx(s);
        }
        Act::Flow(s, f) => {
            let _ = ss.flow(s, f);
        }
    }
}

/// Reads `read` of `file`, off the turn: what it got, short at the
/// file's end or on a failure.
fn read_chunk(file: &File, read: npro_files::Read) -> Vec<u8> {
    let mut chunk = vec![0u8; read.len];
    let mut f = file;
    let mut got = 0;
    if f.seek(SeekFrom::Start(read.at)).is_ok() {
        while got < chunk.len() {
            match f.read(chunk.get_mut(got..).unwrap_or_default()) {
                Ok(0) | Err(_) => break,
                Ok(n) => got = got.saturating_add(n),
            }
        }
    }
    chunk.truncate(got);
    chunk
}

/// The next read `serving` wants, if one, given to `jobs`: done off the
/// turn, and handed back to the stream, which then asks to write.
fn read_off_the_turn<'s, 'j>(
    serving: &mut Serving<File, Vec<u8>>,
    stream: StreamId,
    jobs: &Jobs<'j, Streams<'s, Front>>,
) {
    if let Some((file, read)) = serving.wanted() {
        jobs.spawn(move || {
            let chunk = read_chunk(&file, read);
            move |streams: &mut Streams<'s, Front>, _: Instant| {
                // the stream may have gone meanwhile
                if let Ok(Front {
                    state: State::File(back),
                    ..
                }) = streams.user(stream)
                {
                    back.read_done(file, chunk);
                    let _ = streams.request_tx(stream);
                }
            }
        });
    }
}

/// Answers the request with the redirect `r` says: 301 to its `to`, the
/// rest of the path after it and the request's query if it appends, as
/// C does since caa69dc7a, or 414 if that does not fit [`MAX_LOCATION`]:
/// never a redirect without the query.
fn redirect<S: AsRef<[u8]> + AsMut<[u8]>>(
    r: &Redirect<'_>,
    txn: &mut Txn<'_, S>,
) -> Result<(), npro_ss::event::RespondError> {
    let mut loc = Vec::with_capacity(MAX_LOCATION);
    loc.extend_from_slice(r.to.as_bytes());
    if let Append::Path = r.append {
        if let Some(routed) = txn.route() {
            if !routed.rest.is_empty() {
                if !loc.ends_with(b"/") {
                    loc.push(b'/');
                }
                loc.extend_from_slice(routed.rest);
            }
        }
        let mut query = [0u8; MAX_LOCATION];
        match txn.query(&mut query) {
            Ok(n) => loc.extend_from_slice(query.get(..n).unwrap_or_default()),
            Err(npro_ss::query::TooLong) => return txn.status(414),
        }
    }
    if loc.len() > MAX_LOCATION {
        txn.status(414)
    } else {
        txn.redirect(301, &loc)
    }
}

/// What a route's guard made of a request.
enum Guarded<'p> {
    /// The route has no guard.
    Open,
    /// The guard passed it, as this.
    Passed(Who<'p>),
    /// It is refused, with this status.
    Refused(u16),
    /// It has no session and can be sent for one.
    LogIn(Box<Begun>),
    /// It asked the guard itself, which answers it.
    Own(Own),
}

/// What a guard answers itself: `npro_login::page`.
enum Own {
    /// This, of that type, kept by a cache as `cache` says.
    Text {
        kind: &'static [u8],
        cache: &'static [u8],
        body: Cow<'static, [u8]>,
    },
    /// The session is ended here, by this `Set-Cookie`.
    LoggedOut(String),
}

/// How long a browser keeps the guard's script and stylesheet: they
/// change with npro, and not often.
const PAGE_CACHE: &[u8] = b"max-age=3600";

/// Where a login begun from a page goes back to: its `back`, or with
/// none, where the page is, which is where it asked from.
fn back_to(txn: &Txn<'_, Vec<u8>>) -> Option<Vec<u8>> {
    if let Some(back) = txn.args().find_map(|a| a.strip_prefix(b"back=")) {
        return Some(back.to_vec());
    }
    let path = txn.path()?;
    let dir = path.iter().rposition(|b| *b == b'/')?;
    path.get(..=dir).map(<[u8]>::to_vec)
}

/// Answers what a request asks of its route's guard itself.
fn asked_of<'p>(gate: &Gate<'p>, asks: Asks, txn: &Txn<'_, Vec<u8>>) -> Guarded<'p> {
    let Gate { login, rule } = gate;
    let text = |kind, body: &'static str| {
        Guarded::Own(Own::Text {
            kind,
            cache: PAGE_CACHE,
            body: Cow::Borrowed(body.as_bytes()),
        })
    };
    match (asks, txn.method()) {
        (Asks::Logout, Some(b"POST")) => {
            // only the site's own pages log anyone out
            let ours = page::own(
                txn.header(b"sec-fetch-site"),
                txn.header(b"origin"),
                txn.header(b"host"),
            );
            match login.forgotten() {
                Some(set) if ours => Guarded::Own(Own::LoggedOut(set)),
                Some(_) => Guarded::Refused(403),
                None => Guarded::Refused(500),
            }
        }
        (Asks::Status, Some(b"GET")) => {
            login
                .status(txn.values(b"cookie"), rule)
                .map_or(Guarded::Refused(500), |json| {
                    Guarded::Own(Own::Text {
                        kind: b"application/json",
                        cache: b"no-store",
                        body: Cow::Owned(json.into_bytes()),
                    })
                })
        }
        (Asks::Script, Some(b"GET")) => text(b"text/javascript", page::SCRIPT_TEXT),
        (Asks::Style, Some(b"GET")) => text(b"text/css", page::STYLE_TEXT),
        (Asks::Start, Some(b"GET")) => {
            // a login with no auth server begins none; and a `back`
            // that is nowhere on this site is not gone back to
            if login.token().is_none() {
                return Guarded::Refused(404);
            }
            back_to(txn)
                .and_then(|back| login.begin(rule.service(), &back))
                .map_or(Guarded::Refused(400), |b| Guarded::LogIn(Box::new(b)))
        }
        (Asks::Logout | Asks::Status | Asks::Script | Asks::Style | Asks::Start, _) => {
            Guarded::Refused(405)
        }
    }
}

/// Answers `txn` with what its guard answers itself.
fn own_answer(txn: &mut Txn<'_, Vec<u8>>, user: &mut State, own: Own) -> Then {
    let (answered, next) = match own {
        Own::Text { kind, cache, body } => (
            txn.respond(Response {
                status: 200,
                content_type: Some(kind),
                content_length: u64::try_from(body.len()).ok(),
                headers: &[(b"cache-control", cache)],
            }),
            State::Page(Sending { body, sent: 0 }),
        ),
        Own::LoggedOut(set) => (
            txn.respond(Response {
                status: 204,
                content_type: None,
                content_length: None,
                headers: &[
                    (b"set-cookie", set.as_bytes()),
                    (b"cache-control", b"no-store"),
                ],
            }),
            State::Answered,
        ),
    };
    match answered {
        Ok(()) => {
            *user = next;
            Then::Tx
        }
        Err(_) => Then::Nothing,
    }
}

/// Whether `txn` is a browser going somewhere, which can be sent
/// somewhere else and come back: a GET that says it navigates, or,
/// from what says nothing of that, one that would take a page.  A
/// script's request, a form's POST and a ws upgrade are not: sent to
/// the auth server they would be lost there.
fn navigates(txn: &Txn<'_, Vec<u8>>) -> bool {
    if txn.method() != Some(b"GET") || txn.asks_ws() {
        return false;
    }
    match txn.header(b"sec-fetch-mode") {
        Some(mode) => mode.eq_ignore_ascii_case(b"navigate"),
        None => txn
            .header(b"accept")
            .is_some_and(|a| a.windows(9).any(|w| w.eq_ignore_ascii_case(b"text/html"))),
    }
}

/// Where `txn` was going: its path and its query, to come back to.
fn going(txn: &Txn<'_, Vec<u8>>) -> Option<Vec<u8>> {
    let mut back = txn.path()?.to_vec();
    let mut query = [0u8; MAX_LOCATION];
    let n = txn.query(&mut query).ok()?;
    back.extend_from_slice(query.get(..n)?);
    Some(back)
}

/// Asks the guard of the route `txn` is on, if it has one.
fn guarded<'p>(guards: &Guards<'p>, txn: &Txn<'_, Vec<u8>>) -> Guarded<'p> {
    let Some(name) = txn.route().and_then(|r| r.route.guard) else {
        return Guarded::Open;
    };
    // never so, of a policy that was checked: and nothing is served
    // on the say-so of a guard that is not there
    let Some(gate) = guards.find(name) else {
        return Guarded::Refused(500);
    };
    // what is asked of the guard itself, anyone may ask
    if let Some(asks) = txn.path().and_then(Asks::of) {
        return asked_of(gate, asks, txn);
    }
    let Gate { login, rule } = gate;
    match login.check(txn.values(b"cookie"), rule) {
        Verdict::Pass(who) => Guarded::Passed(who),
        // whoever it is must log in, or is known and may not
        Verdict::Refuse(Why::NoSession) => {
            let begun = if navigates(txn) {
                going(txn).and_then(|back| login.begin(rule.service(), &back))
            } else {
                None
            };
            begun.map_or(Guarded::Refused(401), |b| Guarded::LogIn(Box::new(b)))
        }
        Verdict::Refuse(Why::NoGrant) => Guarded::Refused(403),
    }
}

/// The request to pass on to `up`, with what the route's guard found
/// out about who is asking, if it has one: C's `x-lws-login-*`.
fn asked_as(
    up: &Upstream<'_>,
    txn: &Txn<'_, Vec<u8>>,
    who: Option<&Who<'_>>,
) -> Result<Asked, AskError> {
    let mut asked = Asked::of(up, txn);
    if let Some(who) = who {
        who.headers(|name, value| {
            asked = core::mem::replace(&mut asked, Err(AskError::NoRoute))
                .and_then(|a| a.with_header(name.as_bytes(), value));
        });
    }
    asked
}

/// What serves ws on the route `txn` is on, for a request its guard
/// passed: the same as an unguarded route's upgrade is given to.
fn ws_service(services: &Services<'static>, txn: &Txn<'_, Vec<u8>>) -> Option<Counter> {
    match txn.route().and_then(|r| services.find(r.route.to)) {
        Some(Service::Counter(c)) => Some(*c),
        Some(
            Service::Files(_)
            | Service::Proxy(_)
            | Service::Redirect(_)
            | Service::Cgi(_)
            | Service::Login(_),
        )
        | None => None,
    }
}

/// Answers the request `txn` holds from the service its route names,
/// setting the stream's `state` for what follows.  `who` is who its
/// route's guard says is asking, if the route has one.
fn answer(
    services: &Services<'static>,
    txn: &mut Txn<'_, Vec<u8>>,
    user: &mut State,
    who: Option<&Who<'_>>,
) -> Then {
    let scheme = match txn.listener().tls {
        Tls::Plain => Scheme::Http,
        Tls::Server { .. } => Scheme::Https,
    };
    let service = txn.route().and_then(|r| services.find(r.route.to));
    match service {
        // refused only as the role refuses it: the request
        // stays unanswered, and its timeout ends the connection
        Some(Service::Files(mount)) => match serve(mount, txn, &mut StdFs, scheme) {
            Ok(Served::Answered) => {
                *user = State::Answered;
                Then::Tx
            }
            Ok(Served::Body(s)) => {
                *user = State::File(s);
                Then::Tx
            }
            Err(_) => Then::Nothing,
        },
        Some(Service::Proxy(up)) => match asked_as(up, txn, who) {
            Ok(asked) => Then::Start(*up, Box::new(asked)),
            Err(e) => Then::Status(e.status()),
        },
        Some(Service::Redirect(r)) => match redirect(r, txn) {
            Ok(()) => {
                *user = State::Answered;
                Then::Tx
            }
            Err(_) => Then::Nothing,
        },
        Some(Service::Cgi(script)) => match Running::spawn(script, txn) {
            Some(running) => {
                txn.answer_within(script.timeout);
                *user = State::Cgi(Box::new(running));
                Then::ReadCgi
            }
            None => Then::Status(500),
        },
        // it serves ws, and this did not ask for it
        Some(Service::Counter(_)) => Then::Status(426),
        // a login come back from the auth server
        Some(Service::Login(login)) => {
            if txn.method() != Some(b"GET") {
                return Then::Status(405);
            }
            match login.returned(txn.args(), txn.values(b"cookie")) {
                Ok(exchange) => Then::Exchange(login, Box::new(exchange)),
                Err(code) => Then::Status(code),
            }
        }
        None => match txn.status(404) {
            Ok(()) => {
                *user = State::Answered;
                Then::Tx
            }
            Err(_) => Then::Nothing,
        },
    }
}

/// A request in hand: its route's guard is asked, if it has one, and
/// what passes is answered from the route's service, or, asking for
/// ws, taken for it.
fn request(
    services: &Services<'static>,
    guards: &Guards<'static>,
    txn: &mut Txn<'_, Vec<u8>>,
    user: &mut State,
) -> Then {
    match guarded(guards, txn) {
        Guarded::Open => answer(services, txn, user, None),
        Guarded::Passed(_) if txn.asks_ws() => Then::Take(ws_service(services, txn)),
        Guarded::Passed(who) => answer(services, txn, user, Some(&who)),
        Guarded::Refused(code) => Then::Status(code),
        Guarded::LogIn(begun) => Then::LogIn(begun),
        Guarded::Own(own) => own_answer(txn, user, own),
    }
}

/// A counting stream's event: its peer's messages are periods for its
/// task, its chances to write are its task's counts, and its end lets
/// its state go, which stops its task.
fn counting(
    user: &mut State,
    kind: Kind<'_, Vec<u8>, ProviderRandom, RustlsAny>,
    log: &mut Option<(usize, Record)>,
    logs: &mut Logs,
) -> Then {
    let State::Task(c) = user else {
        return Then::Nothing;
    };
    match kind {
        Kind::Rx { data, end } => match c.rx(data, end) {
            counter::Rx::Nothing => Then::Nothing,
            counter::Rx::Hold => Then::Flow(Flow::Held),
            counter::Rx::Refuse => Then::Close(1008),
        },
        Kind::Tx(tx) => {
            tx.fill(|buf| c.fill(buf));
            Then::Pump
        }
        Kind::ServerTxnEnd(ended) => {
            if let Some((at, record)) = log.take() {
                logs.write(at, &record, ended);
            }
            *user = State::Answered;
            Then::Nothing
        }
        Kind::Disconnected => {
            *user = State::Answered;
            Then::Nothing
        }
        Kind::ServerTxn(_)
        | Kind::ServerUpgrade { .. }
        | Kind::UpgradeRefused(_)
        | Kind::ClientUpgraded { .. }
        | Kind::NotUpgraded { .. }
        | Kind::Pong
        | Kind::PeerClose { .. }
        | Kind::Response(_)
        | Kind::ConnectFailed => Then::Nothing,
    }
}

/// A stream's chance to write: it gives its payload, and what reads
/// the next of it is asked to.
fn payload(
    user: &mut State,
    tx: npro_ss::event::Tx<'_, Vec<u8>, ProviderRandom, RustlsAny>,
    stream: StreamId,
    jobs: &Jobs<'_, Streams<'_, Front>>,
) -> Then {
    tx.fill(|buf| match user {
        State::Idle | State::Answered | State::Proxy(_) | State::Dist(_) | State::Login(_) => {
            Filled::Last(0)
        }
        // not so: a token stream's events are asking()'s
        State::Token(a) => a.fill(buf),
        State::Page(p) => p.fill(buf),
        State::File(s) => s.fill(buf),
        State::Cgi(r) => r.fill(buf),
        // not so: a counting stream's events are counting()'s
        State::Task(c) => c.fill(buf),
    });
    match user {
        State::File(serving) => {
            read_off_the_turn(serving, stream, jobs);
            Then::Nothing
        }
        State::Cgi(r) => {
            if r.wants_read() {
                read_cgi_off_the_turn(r, stream, jobs);
            }
            Then::Nothing
        }
        State::Task(_) => Then::Pump,
        State::Idle
        | State::Answered
        | State::Proxy(_)
        | State::Dist(_)
        | State::Login(_)
        | State::Token(_)
        | State::Page(_) => Then::Nothing,
    }
}

/// The front's turn: every event answered, the file reads wanted given
/// to `jobs`, each transaction over written to its vhost's log, and the
/// certificate distribution client's links kept up.  This is what the
/// runner's `serve()` is given.
pub fn act<'s>(
    app: &mut App<'static>,
    ss: &mut Streams<'s, Front>,
    now: Instant,
    jobs: &Jobs<'_, Streams<'s, Front>>,
) {
    let App {
        services,
        logs,
        dist,
        guards,
    } = app;
    if let Some(d) = dist.as_mut() {
        d.tick(ss, now, jobs);
    }
    while let Some(ev) = ss.poll_event(now) {
        let stream: StreamId = ev.stream;
        let Front { state, log } = ev.user;
        let then = match (state, ev.kind) {
            (State::Dist(i), kind) => match dist.as_mut() {
                Some(d) => Then::Dist(d.event(*i, kind, now, jobs)),
                None => Then::Nothing,
            },
            (
                State::Idle | State::Answered | State::File(_) | State::Page(_),
                Kind::ServerTxnEnd(ended),
            ) => {
                if let Some((at, record)) = log.take() {
                    logs.write(at, &record, ended);
                }
                Then::Nothing
            }
            // a proxied transaction over: the proxy is over with it too
            (State::Proxy(side), kind @ Kind::ServerTxnEnd(ended)) => {
                if let Some((at, record)) = log.take() {
                    logs.write(at, &record, ended);
                }
                Then::Acts(npro_proxy::on_event(stream, side, kind))
            }
            // a script's transaction over, or its client gone: the script
            // is over with
            (State::Cgi(_), Kind::ServerTxnEnd(ended)) => {
                if let Some((at, record)) = log.take() {
                    logs.write(at, &record, ended);
                }
                Then::Reap
            }
            (State::Cgi(_), Kind::Disconnected) => Then::Reap,
            // a ws stream on a counter's route gets its task
            (State::Idle, Kind::ServerUpgrade { route, .. }) => match services.find(route.to) {
                Some(Service::Counter(c)) => Then::Count(*c),
                Some(
                    Service::Files(_)
                    | Service::Proxy(_)
                    | Service::Redirect(_)
                    | Service::Cgi(_)
                    | Service::Login(_),
                )
                | None => Then::Nothing,
            },
            (user @ State::Token(_), kind) => asking(user, kind),
            // a login's request over, or its browser gone, while its
            // token was asked for: nobody is waiting for the token
            (State::Login(asked), Kind::ServerTxnEnd(ended)) => {
                if let Some((at, record)) = log.take() {
                    logs.write(at, &record, ended);
                }
                Then::Destroy(*asked)
            }
            (State::Login(asked), Kind::Disconnected) => Then::Destroy(*asked),
            (user @ State::Task(_), kind) => counting(user, kind, log, logs),
            (State::Proxy(side), kind) => Then::Acts(npro_proxy::on_event(stream, side, kind)),
            (user, Kind::ServerTxn(mut txn)) => {
                *log = logs.record(&txn);
                request(services, guards, &mut txn, user)
            }
            (user, Kind::Tx(tx)) => payload(user, tx, stream, jobs),
            // the request's body goes to the script
            (State::Cgi(r), Kind::Rx { data, end }) => {
                write_cgi_off_the_turn(r, stream, data.to_vec(), end, jobs)
            }
            (
                State::Idle
                | State::Answered
                | State::File(_)
                | State::Cgi(_)
                | State::Login(_)
                | State::Page(_),
                Kind::ServerUpgrade { .. }
                | Kind::UpgradeRefused(_)
                | Kind::ClientUpgraded { .. }
                | Kind::NotUpgraded { .. }
                | Kind::Pong
                | Kind::PeerClose { .. }
                | Kind::Response(_)
                | Kind::ConnectFailed,
            )
            | (
                State::Idle | State::Answered | State::File(_) | State::Page(_),
                Kind::Rx { .. } | Kind::Disconnected,
            )
            | (State::Login(_), Kind::Rx { .. }) => Then::Nothing,
        };
        carry_out(then, stream, ss, now, jobs);
    }
}

/// Does what an event came to, once the event has let the streams go.
fn carry_out<'s>(
    then: Then,
    stream: StreamId,
    ss: &mut Streams<'s, Front>,
    now: Instant,
    jobs: &Jobs<'_, Streams<'s, Front>>,
) {
    {
        match then {
            Then::Nothing | Then::Dist(certdist::Then::Nothing) => {}
            Then::Tx => {
                let _ = ss.request_tx(stream);
            }
            Then::ReadCgi => {
                if let Ok(Front {
                    state: State::Cgi(r),
                    ..
                }) = ss.user(stream)
                {
                    if r.wants_read() {
                        read_cgi_off_the_turn(r, stream, jobs);
                    }
                }
            }
            Then::Flow(f) => {
                let _ = ss.flow(stream, f);
            }
            Then::Reap => {
                if let Ok(u) = ss.user(stream) {
                    if let State::Cgi(r) = core::mem::replace(&mut u.state, State::Answered) {
                        r.kill(jobs);
                    }
                }
            }
            Then::Dist(certdist::Then::Say) => {
                let _ = ss.request_tx_len(stream, u64::try_from(MESSAGE_LEN).unwrap_or(0));
            }
            Then::Dist(certdist::Then::Drop) => {
                let _ = ss.destroy(now, stream);
            }
            Then::Status(code) => status(ss, now, stream, code),
            Then::Count(c) => match Counting::start(c, stream, jobs) {
                Ok(counting) => {
                    if let Ok(u) = ss.user(stream) {
                        u.state = State::Task(Box::new(counting));
                    }
                }
                // C's 1013: try again later
                Err(why) => counter::close(ss, now, stream, 1013, why.to_string().as_bytes()),
            },
            Then::Take(serving) => {
                // refused, the refusal is its answer
                if ss.upgrade(now, stream).is_ok() {
                    if let Some(c) = serving {
                        carry_out(Then::Count(c), stream, ss, now, jobs);
                    }
                }
            }
            Then::Pump => counter::pump(ss, now, stream),
            Then::Close(code) => counter::close(ss, now, stream, code, b""),
            Then::Start(up, asked) => {
                let storage = || Storage {
                    staging: vec![0; CAPACITY],
                    out: vec![0; CAPACITY],
                };
                match npro_proxy::start(&up, &asked, stream, ss, storage(), storage(), Front::proxy)
                {
                    Ok(side) => {
                        if let Ok(u) = ss.user(stream) {
                            u.state = State::Proxy(Box::new(side));
                        }
                    }
                    Err(e) => status(ss, now, stream, e.status()),
                }
            }
            Then::Acts(acts) => {
                for a in acts.iter() {
                    apply(ss, now, a);
                }
            }
            Then::LogIn(begun) => {
                sent_away(ss, now, stream, &begun.location, &[&begun.set_cookie]);
            }
            Then::Exchange(login, came) => exchange(ss, now, stream, login, *came),
            Then::Landed(asking) => landed(ss, now, stream, *asking),
            Then::Destroy(other) => {
                let _ = ss.destroy(now, other);
            }
        }
    }
}
