//! The http transaction a server runs on a request, apart from its framing:
//! C's `lws_http_action()`, `lws_http_response_started()` and
//! `lws_http_transaction_completed()` as the h1 server and an h2 stream
//! share them.
//!
//! An h1 connection and an h2 stream frame a request's body and an
//! answer's head differently, and that is theirs; what they do between the
//! two is the same: the answer the application gives ([`Response`]) and
//! its checks, the payload owed from it, C's status pages and reason
//! phrases, and the timers a transaction runs under ([`Timeouts`]).  A
//! [`Transaction`] keeps that: how much body is still to come, whether the
//! answer has begun and how much payload it still owes, and what is being
//! waited on until when.  The carrier tells it what came and what went,
//! and asks it what to do next.

use core::time::Duration;

use npro_core::time::Instant;

/// The most a request body may be unless configured: C's default
/// `max_http_body_size`.
pub const DEFAULT_MAX_BODY: u64 = 100 * 1024 * 1024;

/// How long a server waits on each part of a transaction's life: C's
/// pending timeouts for an http server, with C's defaults.
///
/// Past `head`, `content` or `response`, the connection, or the h2
/// stream, is dropped with nothing more written, as C's timeouts mark the
/// socket unusable; past `keepalive`, an idle connection is shut down in
/// good order, as C closes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timeouts {
    /// A request's head must be whole within this of the connection's
    /// start, or of its first byte after an idle connection's: C's
    /// `PENDING_TIMEOUT_HOLDING_AH`, the vhost's `timeout_secs_ah_idle`,
    /// 10s.  A deadline, not renewed as bytes come.
    pub head: Duration,
    /// The request's body may pause this long, and the application take
    /// this long to begin its answer to a request without one: C's
    /// `PENDING_TIMEOUT_HTTP_CONTENT`, the context's `timeout_secs`, 15s.
    pub content: Duration,
    /// The answer, once begun, may stall this long: C's
    /// `PENDING_TIMEOUT_HTTP_RESPONSE`, `timeout_secs` but at least 30s.
    pub response: Duration,
    /// A kept-alive connection may sit idle between requests this long,
    /// or for ever with `None`: C's `PENDING_TIMEOUT_HTTP_KEEPALIVE_IDLE`,
    /// the vhost's `keepalive_timeout`, 5s, where 0 is `None`.
    pub keepalive: Option<Duration>,
}

impl Timeouts {
    /// C's defaults.
    pub const DEFAULT: Self = Self {
        head: Duration::from_secs(10),
        content: Duration::from_secs(15),
        response: Duration::from_secs(30),
        keepalive: Some(Duration::from_secs(5)),
    };
}

/// The application's answer to a request: C's
/// `lws_add_http_common_headers()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response<'a> {
    /// The status code.
    pub status: u16,
    /// The `content-type`, if any.
    pub content_type: Option<&'a [u8]>,
    /// The payload's length.  Without one, an h1 connection closes after
    /// it, and says so; an h2 stream ends it with `END_STREAM`.
    pub content_length: Option<u64>,
    /// The application's own headers, names and values, after the
    /// server's: C's `lws_add_http_header_by_name()` after
    /// `lws_add_http_common_headers()`.  A name must be a token, and a
    /// value must have no CR, LF or NUL, so neither can end its line
    /// early; the headers the server writes itself are refused here
    /// ([`HeaderRefused`]).
    pub headers: &'a [(&'a [u8], &'a [u8])],
}

impl Response<'_> {
    /// Whether the answer has no payload whatever its length says: a
    /// 1xx, 204 or 304 (RFC 9110 6.4.1).
    #[must_use]
    pub const fn is_bodiless(&self) -> bool {
        matches!(self.status, 100..=199 | 204 | 304)
    }
}

/// Why one of the application's headers is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderRefused {
    /// Its name is empty or not an RFC 9110 token.
    Name,
    /// Its value has a CR, LF or NUL.
    Value,
    /// It is one the connection writes itself, those the message's
    /// framing and the connection's fate depend on.  Sent by the
    /// application as well, the peer could read the message's framing
    /// differently from how it is sent.
    Reserved,
}

impl core::fmt::Display for HeaderRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Name => "a header name is not a token",
            Self::Value => "a header value has a CR, LF or NUL",
            Self::Reserved => "a header the connection writes itself",
        })
    }
}

impl core::error::Error for HeaderRefused {}

/// Why a head cannot be composed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RespondError {
    /// It is not the time for one: there is nothing to answer, or it is
    /// answered already.
    NotNow,
    /// The head does not fit the storage it is composed in.
    TooLong,
    /// One of the application's headers is refused.
    Header(HeaderRefused),
}

impl core::fmt::Display for RespondError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotNow => f.write_str("not the time for a head"),
            Self::TooLong => f.write_str("the head is too long"),
            Self::Header(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for RespondError {}

/// The headers the server writes itself, which the application may not:
/// `Content-Type`, given as [`Response::content_type`], and those the
/// response's framing and the connection's fate depend on,
/// `Content-Length`, `Transfer-Encoding`, `Connection` and `Upgrade`.
pub const RESERVED: [&[u8]; 5] = [
    b"content-type",
    b"content-length",
    b"transfer-encoding",
    b"connection",
    b"upgrade",
];

/// Whether `c` may be in an RFC 9110 token: `tchar`.
const fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Checks one of the application's headers: a token for a name, a value
/// that cannot end its line early, and none of `reserved`, the ones the
/// connection writes itself.
///
/// ```
/// use npro_h1::transaction::{check_header, HeaderRefused, RESERVED};
///
/// assert_eq!(check_header(b"x-a", b"1", &RESERVED), Ok(()));
/// assert_eq!(check_header(b"a b", b"1", &RESERVED), Err(HeaderRefused::Name));
/// assert_eq!(check_header(b"a", b"1\r\n", &RESERVED), Err(HeaderRefused::Value));
/// assert_eq!(check_header(b"Content-Length", b"1", &RESERVED), Err(HeaderRefused::Reserved));
/// ```
///
/// # Errors
///
/// [`HeaderRefused`], saying which.
pub fn check_header(name: &[u8], value: &[u8], reserved: &[&[u8]]) -> Result<(), HeaderRefused> {
    if name.is_empty() || !name.iter().all(|c| is_tchar(*c)) {
        return Err(HeaderRefused::Name);
    }
    if value.iter().any(|c| matches!(c, b'\r' | b'\n' | b'\0')) {
        return Err(HeaderRefused::Value);
    }
    if reserved.iter().any(|r| name.eq_ignore_ascii_case(r)) {
        return Err(HeaderRefused::Reserved);
    }
    Ok(())
}

/// C's reason phrase for a status code, empty for one it has none for;
/// and for 206, which C has none for, the standard's, since a server
/// that answers ranges says it on every one.
///
/// ```
/// use npro_h1::transaction::reason;
///
/// assert_eq!(reason(200), b"OK");
/// assert_eq!(reason(206), b"Partial Content");
/// assert_eq!(reason(431), b"Request Header Fields Too Large");
/// assert_eq!(reason(299), b"");
/// ```
#[must_use]
pub fn reason(code: u16) -> &'static [u8] {
    const E400: [&[u8]; 18] = [
        b"Bad Request",
        b"Unauthorized",
        b"Payment Required",
        b"Forbidden",
        b"Not Found",
        b"Method Not Allowed",
        b"Not Acceptable",
        b"Proxy Auth Required",
        b"Request Timeout",
        b"Conflict",
        b"Gone",
        b"Length Required",
        b"Precondition Failed",
        b"Request Entity Too Large",
        b"Request URI too Long",
        b"Unsupported Media Type",
        b"Requested Range Not Satisfiable",
        b"Expectation Failed",
    ];
    const E500: [&[u8]; 6] = [
        b"Internal Server Error",
        b"Not Implemented",
        b"Bad Gateway",
        b"Service Unavailable",
        b"Gateway Timeout",
        b"HTTP Version Not Supported",
    ];
    match code {
        100 => b"Continue",
        200 => b"OK",
        206 => b"Partial Content",
        304 => b"Not Modified",
        300..=399 => b"Redirect",
        400..=417 => E400
            .get(usize::from(code.saturating_sub(400)))
            .copied()
            .unwrap_or_default(),
        426 => b"Upgrade Required",
        431 => b"Request Header Fields Too Large",
        500..=505 => E500
            .get(usize::from(code.saturating_sub(500)))
            .copied()
            .unwrap_or_default(),
        _ => b"",
    }
}

/// `v` in decimal, written into the end of `d`.
#[must_use]
pub fn decimal(v: u64, d: &mut [u8; 20]) -> &[u8] {
    let mut n = d.len();
    let mut v = v;
    loop {
        n = n.saturating_sub(1);
        if let Some(slot) = d.get_mut(n) {
            // v % 10 < 10
            *slot = b'0'.saturating_add(u8::try_from(v % 10).unwrap_or(0));
        }
        v /= 10;
        if v == 0 {
            break;
        }
    }
    d.get(n..).unwrap_or_default()
}

/// C's status page body, `lws_http_status_page_body()`: the five pieces
/// it is written as, around `code` and `text`.
#[derive(Clone, Copy, Debug)]
pub struct StatusPage<'a> {
    digits: [u8; 20],
    from: usize,
    text: &'a [u8],
}

impl<'a> StatusPage<'a> {
    const PRE: &'static [u8] = b"<html><head><meta charset=utf-8 http-equiv=\"Content-Language\" \
content=\"en\"/><link rel=\"stylesheet\" type=\"text/css\" href=\"/error.css\"/>\
</head><body><h1>";
    const MID: &'static [u8] = b"</h1>";
    const POST: &'static [u8] = b"</body></html>";

    /// The page for `code`, with `text` after the code: C's own, or what
    /// the application gave.
    ///
    /// ```
    /// use npro_h1::transaction::StatusPage;
    ///
    /// let p = StatusPage::new(404, b"");
    /// // C's 404 page is 173 bytes
    /// assert_eq!(p.len(), Some(173));
    /// let mut out = [0u8; 256];
    /// let n = p.write(&mut out).unwrap();
    /// assert!(out[..n].ends_with(b"<h1>404</h1></body></html>"));
    /// ```
    #[must_use]
    pub fn new(code: u16, text: &'a [u8]) -> Self {
        let mut digits = [0u8; 20];
        let from = digits
            .len()
            .saturating_sub(decimal(u64::from(code), &mut digits).len());
        Self { digits, from, text }
    }

    /// The pieces, in order.
    #[must_use]
    pub fn pieces(&self) -> [&[u8]; 5] {
        [
            Self::PRE,
            self.digits.get(self.from..).unwrap_or_default(),
            Self::MID,
            self.text,
            Self::POST,
        ]
    }

    /// How long the page is, or `None` if that does not fit a `usize`.
    #[must_use]
    pub fn len(&self) -> Option<usize> {
        self.pieces()
            .iter()
            .try_fold(0usize, |a, p| a.checked_add(p.len()))
    }

    /// Whether the page is empty, which it never is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == Some(0)
    }

    /// Writes the page at the start of `out`: how long it is, or `None`
    /// if it does not fit, and then `out` is scratch.
    #[must_use]
    pub fn write(&self, out: &mut [u8]) -> Option<usize> {
        let mut at = 0usize;
        for p in self.pieces() {
            let end = at.checked_add(p.len())?;
            out.get_mut(at..end)?.copy_from_slice(p);
            at = end;
        }
        Some(at)
    }
}

/// How much of the request's body is still to come, and how it ends:
/// `F` is the carrier's own framing of a body with no length, h1's
/// chunked decoder, or nothing for an h2 stream, whose body ends with
/// `END_STREAM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body<F> {
    /// This much of a body of known length.
    Length(u64),
    /// A body the carrier frames, until it says the body ended.
    Framed(F),
    /// It is over, and its end is yet to be told.
    EndDue,
    /// It is over.
    Over,
}

impl<F> Body<F> {
    /// Whether the body is over, told or not.
    #[must_use]
    pub const fn is_over(&self) -> bool {
        matches!(self, Self::EndDue | Self::Over)
    }
}

/// The answer, and how far it has gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// None yet.
    Awaited,
    /// This much payload is still owed, or no length was given.
    Payload(Option<u64>),
}

/// What the transaction in hand is waiting on, and until when: C's
/// pending timeout while it lasts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watch {
    /// The body's next bytes: `PENDING_TIMEOUT_HTTP_CONTENT`.
    Body(Instant),
    /// The answer's start, due `within` this of when it began to be
    /// waited for: `PENDING_TIMEOUT_HTTP_CONTENT` with no body to come,
    /// or the application's own allowance
    /// ([`Transaction::answer_within`]).
    Answer {
        /// When it is due.
        until: Instant,
        /// How long that was.
        within: Duration,
    },
    /// The body that came is over, and the application has as long as it
    /// takes to begin its answer: C clears the timeout there
    /// (`lws_h1_body_timeout()`), unless the application asked for an
    /// allowance ([`Transaction::answer_within`]).
    App,
    /// The answer, begun, going on: `PENDING_TIMEOUT_HTTP_RESPONSE`.
    Response(Instant),
}

/// What a transaction was waiting on when its deadline passed, and how
/// long it had waited: [`Transaction::overdue`].  Displayed, it is what a
/// log says of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overdue {
    /// The request's body: no more of it came.
    Body(Duration),
    /// The application's answer: it did not begin one.
    Unanswered(Duration),
    /// The answer the application gave: none of it went.
    Unsent(Duration),
    /// The rest of an answer begun: the peer took no more of it.
    Stalled(Duration),
}

impl core::fmt::Display for Overdue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Body(d) => write!(f, "the request's body stopped coming, for {}s", d.as_secs()),
            Self::Unanswered(d) => write!(
                f,
                "the application did not begin its answer to the request within {}s",
                d.as_secs()
            ),
            Self::Unsent(d) => write!(
                f,
                "the answer was ready and the peer took none of it within {}s",
                d.as_secs()
            ),
            Self::Stalled(d) => write!(
                f,
                "the peer took nothing of the answer for {}s",
                d.as_secs()
            ),
        }
    }
}

/// Whether the transaction is over: [`Transaction::settlement`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// Not yet: the application has not completed it, its answer has not
    /// all gone, or its body is still coming.
    NotYet,
    /// The application completed it without answering: C closes.
    Unanswered,
    /// The answer went short of its length, or had none: on h1 the close
    /// ends it, since the peer would take what comes next as the rest of
    /// it; an h2 stream ends it.
    Short,
    /// Answered in full, and the body taken.
    Done,
}

/// One transaction, from a request's head to its answer's end.
///
/// ```
/// use core::time::Duration;
/// use npro_core::time::Instant;
/// use npro_h1::transaction::{Body, Response, Settlement, Timeouts, Transaction};
///
/// let now = Instant::from_micros(1_000_000);
/// let mut t: Transaction<()> = Transaction::new(Body::Over, false, now, &Timeouts::DEFAULT);
/// assert!(t.is_awaiting_answer());
/// // the answer must begin within the content timeout
/// assert_eq!(t.next_deadline(), Some(now.saturating_add(Duration::from_secs(15))));
/// let r = Response { status: 200, content_type: None, content_length: Some(2), headers: &[] };
/// assert_eq!(t.respond(&r), Ok(Some(2)));
/// // the head going, then the payload, under the response's watchdog
/// t.sent(0, now, &Timeouts::DEFAULT);
/// assert_eq!(t.next_deadline(), Some(now.saturating_add(Duration::from_secs(30))));
/// assert_eq!(t.payload_cap(100), 2);
/// t.sent(2, now, &Timeouts::DEFAULT);
/// assert_eq!(t.settlement(), Settlement::NotYet);
/// t.complete();
/// assert_eq!(t.settlement(), Settlement::Done);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transaction<F> {
    body: Body<F>,
    reply: Reply,
    watch: Watch,
    /// How long the application asked to be allowed to begin its answer
    /// ([`Transaction::answer_within`]).  The body's timeout stands in
    /// for it while the body comes; once the body is in, the allowance
    /// runs again from there, as C's `lws_cgi_stdin_body_end()` puts a
    /// cgi's own timeout back.
    allowance: Option<Duration>,
    /// The application said it is done.
    completed: bool,
    head_request: bool,
}

impl<F: Copy + PartialEq> Transaction<F> {
    /// A request in hand at `now`, its body as `body` says, a HEAD if
    /// `head_request`: C's `lws_http_action()`, content is due, or the
    /// answer, within [`Timeouts::content`].
    #[must_use]
    pub fn new(body: Body<F>, head_request: bool, now: Instant, t: &Timeouts) -> Self {
        Self {
            body,
            reply: Reply::Awaited,
            watch: if body.is_over() {
                Watch::Answer {
                    until: now.saturating_add(t.content),
                    within: t.content,
                }
            } else {
                Watch::Body(now.saturating_add(t.content))
            },
            allowance: None,
            completed: false,
            head_request,
        }
    }

    /// How much of the body is still to come.
    #[must_use]
    pub const fn body(&self) -> Body<F> {
        self.body
    }

    /// The carrier took some of the body: `body` is what is left now,
    /// `consumed` whether it took any bytes, at `now`.  C's
    /// `lws_h1_body_timeout()`: the body's bytes renew its timeout, and
    /// its end clears it, but not under an answer begun, unless the body
    /// is being discarded after the transaction.  At its end, an answer
    /// not yet begun has the application's allowance again.
    pub fn body_taken(&mut self, body: Body<F>, consumed: bool, now: Instant, t: &Timeouts) {
        let was = self.body;
        self.body = body;
        let ended = matches!(was, Body::Length(_) | Body::Framed(_)) && body == Body::EndDue;
        if self.completed || !matches!(self.watch, Watch::Response(_)) {
            if ended {
                self.watch = match self.allowance {
                    Some(d) if self.reply == Reply::Awaited => Watch::Answer {
                        until: now.saturating_add(d),
                        within: d,
                    },
                    Some(_) | None => Watch::App,
                };
            } else if consumed {
                self.watch = Watch::Body(now.saturating_add(t.content));
            }
        }
    }

    /// The body's end is due to be told: tells it, returning whether the
    /// application is to hear it, which it is not once it completed the
    /// transaction.
    pub fn end_due(&mut self) -> bool {
        if self.body != Body::EndDue {
            return false;
        }
        self.body = Body::Over;
        !self.completed
    }

    /// Whether the application is to be given the body's bytes: not once
    /// it completed the transaction, after which the rest of the body is
    /// taken without it.
    #[must_use]
    pub const fn gives_body(&self) -> bool {
        !self.completed
    }

    /// Whether the request is in hand and not yet answered.
    #[must_use]
    pub const fn is_awaiting_answer(&self) -> bool {
        matches!(self.reply, Reply::Awaited)
    }

    /// Whether the request is a HEAD, whose answer has no payload.
    #[must_use]
    pub const fn is_head(&self) -> bool {
        self.head_request
    }

    /// Whether the application completed the transaction.
    #[must_use]
    pub const fn is_completed(&self) -> bool {
        self.completed
    }

    /// Whether the answer has begun.
    #[must_use]
    pub const fn is_answered(&self) -> bool {
        matches!(self.reply, Reply::Payload(_))
    }

    /// The application answers with `r`: the payload it will owe, `None`
    /// for as much as it gives, or `Some(0)` for a HEAD's answer or a
    /// bodiless status.
    ///
    /// # Errors
    ///
    /// [`RespondError::NotNow`] if it is answered already.
    pub fn respond(&mut self, r: &Response<'_>) -> Result<Option<u64>, RespondError> {
        if self.reply != Reply::Awaited {
            return Err(RespondError::NotNow);
        }
        let owed = if self.head_request || r.is_bodiless() {
            Some(0)
        } else {
            r.content_length
        };
        self.reply = Reply::Payload(owed);
        Ok(owed)
    }

    /// The answer is the carrier's own bytes, whole, a status page or a
    /// redirect, and the transaction is done with: nothing is owed.
    ///
    /// # Errors
    ///
    /// [`RespondError::NotNow`] if it is answered already.
    pub fn answered_whole(&mut self) -> Result<(), RespondError> {
        if self.reply != Reply::Awaited {
            return Err(RespondError::NotNow);
        }
        self.reply = Reply::Payload(Some(0));
        self.completed = true;
        Ok(())
    }

    /// The application may take `d` from `now` to begin its answer,
    /// instead of [`Timeouts::content`]: what a script spawned for it is
    /// allowed, C's `lws_set_timeout()` with `PENDING_TIMEOUT_CGI`.
    /// Nothing changes once the answer has begun.
    pub fn answer_within(&mut self, now: Instant, d: Duration) {
        if self.reply == Reply::Awaited {
            self.allowance = Some(d);
            self.watch = Watch::Answer {
                until: now.saturating_add(d),
                within: d,
            };
        }
    }

    /// The application is done with the transaction: C's
    /// `lws_http_transaction_completed()`.
    pub const fn complete(&mut self) {
        self.completed = true;
    }

    /// How much payload may be pulled into `room` bytes now: none before
    /// the answer, no more than is owed after.
    #[must_use]
    pub fn payload_cap(&self, room: usize) -> usize {
        match self.reply {
            Reply::Awaited => 0,
            Reply::Payload(owed) => {
                owed.map_or(room, |o| usize::try_from(o).unwrap_or(usize::MAX).min(room))
            }
        }
    }

    /// Something of the answer went at `now`, `payload` bytes of it the
    /// application's: the owed payload comes down by that, and the
    /// answer, begun, is watched from `now`: C's
    /// `lws_http_response_started()` and `_progress()`.  Call it with 0
    /// when the head alone went, which begins the watch.
    pub fn sent(&mut self, payload: usize, now: Instant, t: &Timeouts) {
        if let Reply::Payload(owed) = self.reply {
            let n = u64::try_from(payload).unwrap_or(u64::MAX);
            self.reply = Reply::Payload(owed.map(|o| o.saturating_sub(n)));
            self.watch = Watch::Response(now.saturating_add(t.response));
        }
    }

    /// How much payload is still owed: `None` for no length given.
    /// Before the answer, `Some(0)` is never right, so `None`.
    #[must_use]
    pub const fn owed(&self) -> Option<u64> {
        match self.reply {
            Reply::Awaited => None,
            Reply::Payload(o) => o,
        }
    }

    /// Whether the transaction is over, once the application completed it
    /// and the carrier has nothing of the answer left to write: see
    /// [`Settlement`].  [`Settlement::NotYet`] until then.
    #[must_use]
    pub const fn settlement(&self) -> Settlement {
        if !self.completed {
            return Settlement::NotYet;
        }
        let Reply::Payload(owed) = self.reply else {
            return Settlement::Unanswered;
        };
        match owed {
            None => Settlement::Short,
            Some(o) if o > 0 => Settlement::Short,
            Some(_) => match self.body {
                Body::Over | Body::EndDue => Settlement::Done,
                Body::Length(_) | Body::Framed(_) => Settlement::NotYet,
            },
        }
    }

    /// Whether the answer is over, whatever of the body is still to come:
    /// for a carrier that frames each request on its own, an h2 stream,
    /// which ends with its answer and tells the peer to stop sending the
    /// rest.  [`Settlement::NotYet`] only until the application completed
    /// it and the carrier has nothing of the answer left to write.
    #[must_use]
    pub const fn answer_settlement(&self) -> Settlement {
        match self.settlement() {
            Settlement::NotYet
                if self.completed && matches!(self.reply, Reply::Payload(Some(0))) =>
            {
                Settlement::Done
            }
            s @ (Settlement::NotYet
            | Settlement::Unanswered
            | Settlement::Short
            | Settlement::Done) => s,
        }
    }

    /// What is overdue once [`Transaction::next_deadline`] has passed,
    /// under `t`: the one thing the transaction was waiting on, for a log
    /// to say.  `None` while it waits on nothing.
    ///
    /// ```
    /// use npro_core::time::Instant;
    /// use npro_h1::transaction::{Body, Overdue, Timeouts, Transaction};
    ///
    /// let t = Timeouts::DEFAULT;
    /// let txn = Transaction::<()>::new(Body::Over, false, Instant::from_micros(0), &t);
    /// // no body is to come: it is the application's answer that is waited for
    /// assert_eq!(txn.overdue(&t), Some(Overdue::Unanswered(t.content)));
    /// assert_eq!(
    ///     Overdue::Unanswered(t.content).to_string(),
    ///     "the application did not begin its answer to the request within 15s"
    /// );
    /// ```
    #[must_use]
    pub const fn overdue(&self, t: &Timeouts) -> Option<Overdue> {
        match (self.watch, self.reply) {
            (Watch::Body(_), _) => Some(Overdue::Body(t.content)),
            (Watch::Answer { within, .. }, Reply::Awaited) => Some(Overdue::Unanswered(within)),
            (Watch::Answer { within, .. }, Reply::Payload(_)) => Some(Overdue::Unsent(within)),
            (Watch::Response(_), _) => Some(Overdue::Stalled(t.response)),
            (Watch::App, _) => None,
        }
    }

    /// When the transaction next needs the time, if it is waiting on
    /// anything: see [`Timeouts`].
    #[must_use]
    pub const fn next_deadline(&self) -> Option<Instant> {
        match self.watch {
            Watch::Body(until) | Watch::Answer { until, .. } | Watch::Response(until) => {
                Some(until)
            }
            Watch::App => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: Instant = Instant::from_micros(1_000_000);

    fn at(secs: u64) -> Instant {
        T0.checked_add(Duration::from_secs(secs)).unwrap()
    }

    #[test]
    fn a_bodys_bytes_renew_its_timeout_and_its_end_clears_it() {
        let t = Timeouts::DEFAULT;
        let mut x: Transaction<()> = Transaction::new(Body::Length(4), false, T0, &t);
        assert_eq!(x.next_deadline(), Some(at(15)));
        x.body_taken(Body::Length(2), true, at(10), &t);
        assert_eq!(x.next_deadline(), Some(at(25)));
        x.body_taken(Body::EndDue, true, at(20), &t);
        assert_eq!(x.next_deadline(), None);
        assert!(x.end_due());
        assert!(!x.end_due());
        assert_eq!(x.body(), Body::Over);
    }

    #[test]
    fn an_allowance_stands_aside_for_the_body_and_runs_again_after_it() {
        let t = Timeouts::DEFAULT;
        let mut x: Transaction<()> = Transaction::new(Body::Length(4), false, T0, &t);
        x.answer_within(T0, Duration::from_secs(60));
        assert_eq!(x.next_deadline(), Some(at(60)));
        x.body_taken(Body::Length(2), true, at(10), &t);
        assert_eq!(x.next_deadline(), Some(at(25)));
        x.body_taken(Body::EndDue, true, at(20), &t);
        assert_eq!(x.next_deadline(), Some(at(80)));
    }

    #[test]
    fn an_answer_begun_keeps_its_watchdog_through_the_body() {
        let t = Timeouts::DEFAULT;
        let mut x: Transaction<()> = Transaction::new(Body::Length(4), false, T0, &t);
        let r = Response {
            status: 200,
            content_type: None,
            content_length: Some(2),
            headers: &[],
        };
        assert_eq!(x.respond(&r), Ok(Some(2)));
        assert_eq!(x.respond(&r), Err(RespondError::NotNow));
        x.sent(0, T0, &t);
        assert_eq!(x.next_deadline(), Some(at(30)));
        x.body_taken(Body::Length(2), true, at(10), &t);
        assert_eq!(x.next_deadline(), Some(at(30)));
        // completed, the rest of the body has its timeout again
        x.complete();
        x.body_taken(Body::Length(1), true, at(11), &t);
        assert_eq!(x.next_deadline(), Some(at(26)));
        assert!(!x.gives_body());
    }

    #[test]
    fn settlement_follows_what_is_owed_and_the_body() {
        let t = Timeouts::DEFAULT;
        let mut unanswered: Transaction<()> = Transaction::new(Body::Length(1), false, T0, &t);
        assert_eq!(unanswered.settlement(), Settlement::NotYet);
        unanswered.complete();
        assert_eq!(unanswered.settlement(), Settlement::Unanswered);
        let mut head: Transaction<()> = Transaction::new(Body::Length(1), true, T0, &t);
        let r = Response {
            status: 200,
            content_type: None,
            content_length: Some(2),
            headers: &[],
        };
        // a HEAD owes nothing
        assert_eq!(head.respond(&r), Ok(Some(0)));
        head.complete();
        // the body is still coming: an h1 connection waits for it, an h2
        // stream does not
        assert_eq!(head.settlement(), Settlement::NotYet);
        assert_eq!(head.answer_settlement(), Settlement::Done);
        head.body_taken(Body::EndDue, true, T0, &t);
        assert_eq!(head.settlement(), Settlement::Done);
        let mut unbounded: Transaction<()> = Transaction::new(Body::Over, false, T0, &t);
        let no_length = Response {
            content_length: None,
            ..r
        };
        assert_eq!(unbounded.respond(&no_length), Ok(None));
        assert_eq!(unbounded.payload_cap(10), 10);
        unbounded.complete();
        assert_eq!(unbounded.settlement(), Settlement::Short);
        let mut page: Transaction<()> = Transaction::new(Body::Over, false, T0, &t);
        assert_eq!(page.answered_whole(), Ok(()));
        assert_eq!(page.answered_whole(), Err(RespondError::NotNow));
        assert_eq!(page.settlement(), Settlement::Done);
    }

    #[test]
    fn the_status_page_is_cs() {
        let p = StatusPage::new(431, b"Oversized headers");
        assert_eq!(p.len(), Some(190));
        let mut out = [0u8; 200];
        let n = p.write(&mut out).unwrap();
        assert_eq!(n, 190);
        assert!(out[..n].ends_with(b"<h1>431</h1>Oversized headers</body></html>"));
        assert!(!p.is_empty());
        let mut small = [0u8; 10];
        assert_eq!(p.write(&mut small), None);
    }

    #[test]
    fn decimals_are_cs() {
        let mut d = [0u8; 20];
        assert_eq!(decimal(0, &mut d), b"0");
        assert_eq!(decimal(u64::MAX, &mut d), b"18446744073709551615");
    }
}
