//! The access log's line: C's `lws_access_log()`, one line per request
//! in the Apache form, so what reads lwsws' log reads npro's:
//!
//! ```text
//! 2.31.234.19 - - [27/Mar/2016:03:22:44 +0000] "GET /aep-screen.png HTTP/1.1" 200 152987 "https://libwebsockets.org/index.html" "Mozilla/5.0 (Macint... Chrome/49.0.2623.87 Safari/537.36"
//! ```
//!
//! A [`Record`] is taken from the request as it is told
//! ([`Kind::ServerTxn`], [`Kind::ServerUpgrade`] or
//! [`Kind::UpgradeRefused`]), as C prepares its `header_log` when the
//! request is parsed: by the time the transaction is over, the head is
//! gone.  The line is written when [`Kind::ServerTxnEnd`] says what the
//! answer was, as C writes it at `lws_http_transaction_completed()` or
//! at the close.  Writing it to a file is the application's: the record
//! is `no_std` storage, [`MAX_LINE`] bytes, kept with the stream.
//!
//! The peer's fields, the path, the referrer and the user agent, are
//! escaped as C escapes them, so a peer cannot add a record, hide the rest
//! of a line, break its quoting, or reach the terminal of whoever reads
//! the log with anything but printable ASCII: `"` becomes `'` and a C0
//! control `_`, as they always did, and `\` becomes `\\` and DEL and every
//! byte above it `\xhh`, as Apache's `mod_log_config` writes them.  Then a
//! reader of the format that honours escapes never sees a field's closing
//! quote escaped by the peer's backslash.
//!
//! One request is one line, always: the request line is never cut, so its
//! closing quote cannot be lost, and what is too long is cut from the
//! referrer and the user agent, never inside an escape.  The time is UTC,
//! where C's is local time with its offset: npro reads no time zone
//! (decided 2026-10-15).
//!
//! [`Kind::ServerTxn`]: crate::event::Kind::ServerTxn
//! [`Kind::ServerUpgrade`]: crate::event::Kind::ServerUpgrade
//! [`Kind::UpgradeRefused`]: crate::event::Kind::UpgradeRefused
//! [`Kind::ServerTxnEnd`]: crate::event::Kind::ServerTxnEnd

use core::fmt::{self, Write};
use core::net::IpAddr;

use npro_core::time::Civil;

use crate::event::{Ended, Txn, Version};

/// The longest peer: an IPv6 address written with an IPv4 tail.
const PEER_MAX: usize = 45;

/// The longest date, `dd/Mon/yyyy:hh:mm:ss +0000` with a year of twenty
/// digits, the most a `u64` of seconds comes to.
const DATE_MAX: usize = 7 + 20 + 15;

/// The longest method npro knows, `OPTIONS` or `CONNECT`.
const METHOD_MAX: usize = 7;

/// The most of the path that is logged, escaped: C's.
const PATH_MAX: usize = 255;

/// The line's first part around those: ` - - [`, `] "`, the space after
/// the method and ` HTTP/1.1"`.
const HEAD_AROUND: usize = 6 + 3 + 1 + 10;

/// The longest the line's first part, the peer to the request line, can
/// be: room for all of it, so it is never cut.
pub(crate) const MAX_HEAD: usize = PEER_MAX + DATE_MAX + METHOD_MAX + PATH_MAX + HEAD_AROUND;

/// What follows the first part before the referrer: ` ` and a status (five
/// digits at most), ` ` and the bytes (twenty digits at most), and ` "`.
const NUMBERS: usize = 1 + 5 + 1 + 20 + 2;

/// What closes the line around the user agent: `" "` after the referrer,
/// and `"` and the newline after the user agent.
const CLOSES: usize = 3 + 2;

/// The longest line, its newline included: as C's, the first part and
/// 512 bytes for the status, the size, the referrer and the user agent.
pub const MAX_LINE: usize = MAX_HEAD + 512;

/// The room the referrer and the user agent share, escaped, beside the
/// longest first part; also how much of each is kept, as it came, since
/// no more of either could be logged.  C gives them whatever its line has
/// left, which depends on how long the first part is; a fixed share makes
/// each line's cut the same whoever the peer is.
const FIELD_MAX: usize = MAX_LINE - MAX_HEAD - NUMBERS - CLOSES;

/// How much a record keeps: the first part, escaped, then the referrer
/// and the user agent, as they came.
const MAX_PARTS: usize = MAX_HEAD + 2 * FIELD_MAX;

/// What is known of a request when it is told, kept for the line written
/// when its transaction ends: the peer, the time and the request line,
/// escaped, and the referrer and the user agent, escaped when the line is
/// written, when it is known how much of each fits.
///
/// ```
/// use npro_ss::access::{MAX_LINE, Record};
/// use npro_ss::event::Ended;
///
/// # fn with(txn: &npro_ss::event::Txn<'_, Vec<u8>>) {
/// // when the request is told, with the wall clock's seconds since 1970
/// let record = Record::of(txn, 1_767_225_600);
/// // when its transaction ends
/// let mut line = [0u8; MAX_LINE];
/// let n = record.line(Ended { status: Some(200), sent: 1234 }, &mut line);
/// assert!(line[..n].ends_with(b"\n"));
/// # }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    buf: [u8; MAX_PARTS],
    /// Where the head ends and the referrer starts.
    head: u16,
    /// Where the referrer ends and the user agent starts.
    referrer: u16,
    /// Where the user agent ends.
    len: u16,
}

impl Record {
    /// What is known of the request `txn` holds, told at `wall`, in
    /// seconds since 1970 on the wall clock, which the adapter reads.
    #[must_use]
    pub fn of<S: AsRef<[u8]> + AsMut<[u8]>>(txn: &Txn<'_, S>, wall: u64) -> Self {
        let mut buf = [0u8; MAX_PARTS];
        let mut c = Cursor {
            buf: &mut buf,
            at: 0,
            end: MAX_HEAD,
        };
        c.head(txn, wall);
        let head = c.at;
        c.end = head.saturating_add(FIELD_MAX);
        c.bytes(txn.header(b"referer").unwrap_or_default());
        let referrer = c.at;
        c.end = referrer.saturating_add(FIELD_MAX);
        c.bytes(txn.header(b"user-agent").unwrap_or_default());
        let len = c.at;
        // each is at most MAX_PARTS, which fits
        Self {
            buf,
            head: u16::try_from(head).unwrap_or(0),
            referrer: u16::try_from(referrer).unwrap_or(0),
            len: u16::try_from(len).unwrap_or(0),
        }
    }

    /// The line, written into `out`, with what the transaction came to:
    /// how long it is.  Always whole, newline included.
    pub fn line(&self, ended: Ended, out: &mut [u8; MAX_LINE]) -> usize {
        let (head, referrer, ua) = self.parts();
        let mut c = Cursor {
            buf: out,
            at: 0,
            end: MAX_LINE,
        };
        c.bytes(head);
        // written whole: the head and the numbers fit by construction,
        // and `write!` only says what the cursor dropped
        let _ = write!(c, " {} {} \"", ended.status.unwrap_or(0), ended.sent);
        // the referrer and the user agent share what the longest first
        // part leaves, escaped: if both do not fit, each gets half, or
        // more if the other needs less, as C shares it
        let room = FIELD_MAX;
        let mut rl = escaped_len(referrer, room);
        let mut ul = escaped_len(ua, room);
        if rl.saturating_add(ul) > room {
            let half = room / 2;
            if rl > half {
                rl = if ul < half {
                    room.saturating_sub(ul)
                } else {
                    half
                };
            }
            ul = ul.min(room.saturating_sub(rl));
        }
        c.escaped(referrer, rl);
        c.bytes(b"\" \"");
        c.escaped(ua, ul);
        c.bytes(b"\"\n");
        c.at
    }

    /// The head, the referrer and the user agent.
    fn parts(&self) -> (&[u8], &[u8], &[u8]) {
        let (head, referrer, len) = (
            usize::from(self.head),
            usize::from(self.referrer),
            usize::from(self.len),
        );
        (
            self.buf.get(..head).unwrap_or_default(),
            self.buf.get(head..referrer).unwrap_or_default(),
            self.buf.get(referrer..len).unwrap_or_default(),
        )
    }
}

/// A byte of a peer's field as it is logged, and how long that is: C's
/// `lws_access_log_escape()`, a byte at a time.
fn escape(byte: u8) -> ([u8; 4], usize) {
    let hex = |n: u8| {
        b"0123456789abcdef"
            .get(usize::from(n & 15))
            .copied()
            .unwrap_or(b'0')
    };
    match byte {
        b'"' => ([b'\'', 0, 0, 0], 1),
        b'\\' => ([b'\\', b'\\', 0, 0], 2),
        0..=0x1f => ([b'_', 0, 0, 0], 1),
        0x7f..=0xff => ([b'\\', b'x', hex(byte >> 4), hex(byte)], 4),
        other => ([other, 0, 0, 0], 1),
    }
}

/// How long the escaped form of `b` is, as much of it as fits in `max`
/// bytes without part of an escape.
fn escaped_len(b: &[u8], max: usize) -> usize {
    let mut n = 0usize;
    for &byte in b {
        let next = n.saturating_add(escape(byte).1);
        if next > max {
            break;
        }
        n = next;
    }
    n
}

/// Writes into a buffer up to `end`, dropping what does not fit, as C's
/// `snprintf` does: the line's structure is kept, and what is cut is the
/// end of a field.
struct Cursor<'b> {
    buf: &'b mut [u8],
    at: usize,
    end: usize,
}

impl Cursor<'_> {
    /// Appends what fits of `b`.
    fn bytes(&mut self, b: &[u8]) {
        let room = self.end.min(self.buf.len()).saturating_sub(self.at);
        let n = b.len().min(room);
        if let (Some(to), Some(from)) = (
            self.buf.get_mut(self.at..self.at.saturating_add(n)),
            b.get(..n),
        ) {
            to.copy_from_slice(from);
            self.at = self.at.saturating_add(n);
        }
    }

    /// Appends the escaped form of `b`, no more than `max` bytes of it and
    /// as much as fits, never part of an escape.
    fn escaped(&mut self, b: &[u8], max: usize) {
        let end = self.at.saturating_add(max).min(self.end);
        for &byte in b {
            let (e, n) = escape(byte);
            if self.at.saturating_add(n) > end {
                break;
            }
            self.bytes(e.get(..n).unwrap_or_default());
        }
    }

    /// The line's first part: the peer, the time and the request line,
    /// C's `header_log`.
    fn head<S: AsRef<[u8]> + AsMut<[u8]>>(&mut self, txn: &Txn<'_, S>, wall: u64) {
        match txn.peer() {
            // a mapped v4 address as v4, as C writes it
            Some(a) => {
                let ip: IpAddr = a.ip().to_canonical();
                let _ = write!(self, "{ip}");
            }
            None => self.bytes(b"-"),
        }
        let t = Civil::from_unix(wall);
        let _ = write!(
            self,
            " - - [{:02}/{}{}{}/{}:{:02}:{:02}:{:02} +0000] \"",
            t.day,
            char::from(t.month_name()[0]),
            char::from(t.month_name()[1]),
            char::from(t.month_name()[2]),
            t.year,
            t.hour,
            t.minute,
            t.second
        );
        match txn.method() {
            Some(m) => self.bytes(m),
            None => self.bytes(b"-"),
        }
        self.bytes(b" ");
        self.escaped(txn.path().unwrap_or_default(), PATH_MAX);
        self.bytes(match txn.version() {
            Version::Http10 => b" HTTP/1.0\"",
            Version::Http11 => b" HTTP/1.1\"",
            Version::Http2 => b" HTTP/2\"",
        });
    }
}

impl Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let before = self.at;
        self.bytes(s.as_bytes());
        if self.at.saturating_sub(before) == s.len() {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cursor_cuts_at_its_end_and_keeps_what_fits() {
        let mut buf = [0u8; 8];
        let mut c = Cursor {
            buf: &mut buf,
            at: 0,
            end: 6,
        };
        c.bytes(b"abcd");
        assert!(write!(c, "{}", 12345).is_err());
        assert_eq!(c.at, 6);
    }

    #[test]
    fn a_field_is_escaped_as_c_and_apache_escape_it() {
        let mut buf = [0u8; 64];
        let mut c = Cursor {
            buf: &mut buf,
            at: 0,
            end: 64,
        };
        let field = b"a\"\n\x00\\\x7f\x9b\xc2\x9b~";
        c.escaped(field, 64);
        let n = c.at;
        assert_eq!(&buf[..n], br"a'__\\\x7f\x9b\xc2\x9b~");
        assert_eq!(escaped_len(field, 64), n);
    }

    #[test]
    fn an_escape_is_written_whole_or_not_at_all() {
        // `\x9b` needs four bytes: three are not enough for it, or for
        // what follows it
        assert_eq!(escaped_len(b"ab\x9bc", 5), 2);
        assert_eq!(escaped_len(b"ab\x9bc", 6), 6);
        assert_eq!(escaped_len(b"a\\", 2), 1);
        let mut buf = [0u8; 8];
        let mut c = Cursor {
            buf: &mut buf,
            at: 0,
            end: 8,
        };
        c.escaped(b"ab\x9bc", 5);
        assert_eq!(c.at, 2);
        // the cursor's own end cuts it the same way
        c.end = 4;
        c.escaped(b"\\\\", 8);
        let n = c.at;
        assert_eq!(&buf[..n], br"ab\\");
    }
}
