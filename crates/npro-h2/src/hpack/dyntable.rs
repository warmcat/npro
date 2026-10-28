//! hpack's tables (RFC 7541 2.3): the static table of 61 entries, and the
//! dynamic table the peer's encoder fills, kept in one caller-owned byte
//! buffer whose length is the size the connection advertises.
//!
//! The dynamic table is a ring of records, oldest at the tail, newest at
//! the head.  Each record is 32 bytes of its own (its lengths, its token
//! and the links the walk needs) and then its name and value text, which
//! is exactly what RFC 7541 4.1 charges an entry, so the buffer holds
//! what the peer may assume it holds and not a byte more: no entry the
//! peer still holds is ever evicted, and an index the peer uses means
//! the same entry here.  C keeps a superset instead (no overhead, a
//! slack of 1024, `size / 8` slots, 7de4016d1); exact accounting gives
//! the same guarantee and agrees with the peer index for index.
//!
//! A record is built in place as its field's bytes arrive, evicting the
//! oldest as it needs room, which comes to the same set of entries as
//! evicting once at the end (RFC 7541 4.4), and needs no buffer for the
//! value on the side.

use npro_h1::token::Token;

use crate::ConnError;
use crate::frame::ErrorCode;

/// The static table (RFC 7541 Appendix A), indexes 1 to 61: the token C
/// keeps each under (`static_token[]`), its name, and its value where
/// the entry has one (`http2_canned[]`).
const STATIC: [(Token, &[u8], &[u8]); 61] = [
    (Token::ColonAuthority, b":authority", b""),
    (Token::ColonMethod, b":method", b"GET"),
    (Token::ColonMethod, b":method", b"POST"),
    (Token::ColonPath, b":path", b"/"),
    (Token::ColonPath, b":path", b"/index.html"),
    (Token::ColonScheme, b":scheme", b"http"),
    (Token::ColonScheme, b":scheme", b"https"),
    (Token::ColonStatus, b":status", b"200"),
    (Token::ColonStatus, b":status", b"204"),
    (Token::ColonStatus, b":status", b"206"),
    (Token::ColonStatus, b":status", b"304"),
    (Token::ColonStatus, b":status", b"400"),
    (Token::ColonStatus, b":status", b"404"),
    (Token::ColonStatus, b":status", b"500"),
    (Token::AcceptCharset, b"accept-charset", b""),
    (Token::AcceptEncoding, b"accept-encoding", b"gzip, deflate"),
    (Token::AcceptLanguage, b"accept-language", b""),
    (Token::AcceptRanges, b"accept-ranges", b""),
    (Token::Accept, b"accept", b""),
    (
        Token::AccessControlAllowOrigin,
        b"access-control-allow-origin",
        b"",
    ),
    (Token::Age, b"age", b""),
    (Token::Allow, b"allow", b""),
    (Token::Authorization, b"authorization", b""),
    (Token::CacheControl, b"cache-control", b""),
    (Token::ContentDisposition, b"content-disposition", b""),
    (Token::ContentEncoding, b"content-encoding", b""),
    (Token::ContentLanguage, b"content-language", b""),
    (Token::ContentLength, b"content-length", b""),
    (Token::ContentLocation, b"content-location", b""),
    (Token::ContentRange, b"content-range", b""),
    (Token::ContentType, b"content-type", b""),
    (Token::Cookie, b"cookie", b""),
    (Token::Date, b"date", b""),
    (Token::Etag, b"etag", b""),
    (Token::Expect, b"expect", b""),
    (Token::Expires, b"expires", b""),
    (Token::From, b"from", b""),
    (Token::Host, b"host", b""),
    (Token::IfMatch, b"if-match", b""),
    (Token::IfModifiedSince, b"if-modified-since", b""),
    (Token::IfNoneMatch, b"if-none-match", b""),
    (Token::IfRange, b"if-range", b""),
    (Token::IfUnmodifiedSince, b"if-unmodified-since", b""),
    (Token::LastModified, b"last-modified", b""),
    (Token::Link, b"link", b""),
    (Token::Location, b"location", b""),
    (Token::MaxForwards, b"max-forwards", b""),
    (Token::ProxyAuthenticate, b"proxy-authenticate", b""),
    (Token::ProxyAuthorization, b"proxy-authorization", b""),
    (Token::Range, b"range", b""),
    (Token::Referer, b"referer", b""),
    (Token::Refresh, b"refresh", b""),
    (Token::RetryAfter, b"retry-after", b""),
    (Token::Server, b"server", b""),
    (Token::SetCookie, b"set-cookie", b""),
    (
        Token::StrictTransportSecurity,
        b"strict-transport-security",
        b"",
    ),
    (Token::TransferEncoding, b"transfer-encoding", b""),
    (Token::UserAgent, b"user-agent", b""),
    (Token::Vary, b"vary", b""),
    (Token::Via, b"via", b""),
    (Token::WwwAuthenticate, b"www-authenticate", b""),
];

/// How many entries the static table has.
pub const STATIC_LEN: u32 = 61;

/// What RFC 7541 4.1 charges an entry beyond its name and value, and
/// what a record takes here for its own fields.
pub const ENTRY_OVERHEAD: u32 = 32;

/// The largest table that can be advertised, 2^31 - 1.
pub const MAX_SIZE: u32 = 0x7fff_ffff;

/// The record's own 32 bytes: its total length including the text, the
/// total of the record before it (older), the name's and the value's
/// length, and the name's token or [`NO_TOKEN`].
const OFF_TOTAL: u32 = 0;
const OFF_PREV: u32 = 4;
const OFF_NAME_LEN: u32 = 8;
const OFF_VALUE_LEN: u32 = 12;
const OFF_TOKEN: u32 = 16;

/// The token byte of a record whose name is no token lws knows.
const NO_TOKEN: u8 = 0xff;

/// The storage is longer than [`MAX_SIZE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLarge;

impl core::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "an hpack table holds at most {MAX_SIZE} bytes")
    }
}

impl core::error::Error for TooLarge {}

/// A header field as a table has it: its name as a token when lws knows
/// the name, its name's text, and its value's text, each text a run of
/// bytes in a table read through [`Text`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The name's token, if lws knows the name.
    pub token: Option<Token>,
    /// The name.
    pub name: Text,
    /// The value.
    pub value: Text,
}

/// A run of bytes in a table: the static table's, or the dynamic
/// table's ring, where it may wrap.  Read with [`DynTable::byte`] or
/// iterated with [`DynTable::bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Text {
    at: Where,
    len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Where {
    /// The static table's entry, whose name or value this is.
    Static { index: u8, value: bool },
    /// An offset into the ring.
    Ring(u32),
}

impl Text {
    /// How long the text is.
    #[must_use]
    pub const fn len(&self) -> u32 {
        self.len
    }

    /// Whether it is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The dynamic table (RFC 7541 2.3.2), in `D`, a buffer of the size the
/// connection advertises as `SETTINGS_HEADER_TABLE_SIZE`.
///
/// ```
/// use npro_h2::hpack::dyntable::DynTable;
///
/// let mut t = DynTable::new([0u8; 4096]).map_err(|(e, _)| e)?;
/// assert_eq!((t.size(), t.used(), t.count()), (4096, 0, 0));
/// t.begin_entry();
/// for c in b"custom-key" {
///     t.append(*c);
/// }
/// t.name_ends(None);
/// for c in b"custom-header" {
///     t.append(*c);
/// }
/// t.end_entry();
/// // RFC 7541 C.2.1: the entry's size is 55
/// assert_eq!((t.used(), t.count()), (55, 1));
/// let e = t.entry(62).unwrap();
/// let name: Vec<u8> = t.bytes(e.name).collect();
/// assert_eq!(name, b"custom-key");
/// # Ok::<(), npro_h2::hpack::dyntable::TooLarge>(())
/// ```
#[derive(Clone, Debug)]
pub struct DynTable<D> {
    buf: D,
    /// The ring's length: what is advertised.
    cap: u32,
    /// The current maximum, set by size updates, at most `cap`.
    size: u32,
    /// What the entries come to, RFC 7541 4.1.
    used: u32,
    /// Where the next record starts.
    head: u32,
    /// Where the oldest record starts.
    tail: u32,
    /// How many entries.
    count: u32,
    /// The newest record's total length, to find it from `head`.
    newest_total: u32,
    /// A record being built at `head`.
    building: Option<Building>,
}

/// A record under construction: its name's length once the name has
/// ended, how much of its text is in, and whether it has outgrown the
/// table, in which case the rest is not kept and it is dropped at its
/// end (RFC 7541 4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Building {
    name_len: Option<u32>,
    token: Option<Token>,
    text: u32,
    too_big: bool,
}

impl<D: AsRef<[u8]> + AsMut<[u8]>> DynTable<D> {
    /// An empty table in `storage`, whose length is its size.
    ///
    /// # Errors
    ///
    /// [`TooLarge`] if `storage` is longer than [`MAX_SIZE`], with the
    /// storage back.
    pub fn new(storage: D) -> Result<Self, (TooLarge, D)> {
        let cap = match u32::try_from(storage.as_ref().len()) {
            Ok(cap) if cap <= MAX_SIZE => cap,
            Ok(_) | Err(_) => return Err((TooLarge, storage)),
        };
        Ok(Self {
            buf: storage,
            cap,
            size: cap,
            used: 0,
            head: 0,
            tail: 0,
            count: 0,
            newest_total: 0,
            building: None,
        })
    }

    /// The storage back.
    #[must_use]
    pub fn into_storage(self) -> D {
        self.buf
    }

    /// The size advertised: the storage's length.
    #[must_use]
    pub const fn advertised(&self) -> u32 {
        self.cap
    }

    /// The current maximum size, after any size update.
    #[must_use]
    pub const fn size(&self) -> u32 {
        self.size
    }

    /// What the entries come to.
    #[must_use]
    pub const fn used(&self) -> u32 {
        self.used
    }

    /// How many entries there are.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// A dynamic table size update (RFC 7541 6.3), as C takes it
    /// (`lws_hpack_dynamic_size()`): a size over what is advertised is
    /// clamped to it, except 65537 against 65536, which is
    /// `COMPRESSION_ERROR` (an h2spec case); 0 clears the table and
    /// keeps its size.  Entries are evicted, oldest first, down to the
    /// new size.
    ///
    /// # Errors
    ///
    /// [`ConnError`] for the one case above.
    pub fn resize(&mut self, size: u32) -> Result<(), ConnError> {
        if size == 65537 && self.cap == 65536 {
            return Err(ConnError {
                code: ErrorCode::CompressionError,
                reason: "Asked for header table bigger than we told",
            });
        }
        if size == 0 {
            self.clear();
            return Ok(());
        }
        self.size = size.min(self.cap);
        while self.used > self.size {
            self.evict_oldest();
        }
        Ok(())
    }

    /// Drops every entry.
    pub const fn clear(&mut self) {
        self.used = 0;
        self.head = 0;
        self.tail = 0;
        self.count = 0;
        self.newest_total = 0;
        self.building = None;
    }

    /// The entry at hpack `index`: 1 to 61 the static table's, 62 up
    /// the dynamic table's newest first.
    ///
    /// # Errors
    ///
    /// [`ConnError`] `COMPRESSION_ERROR` for 0 and for an index past the
    /// entries, as C.
    pub fn entry(&self, index: u32) -> Result<Entry, ConnError> {
        if index == 0 {
            return Err(ConnError {
                code: ErrorCode::CompressionError,
                reason: "hdr index 0 seen",
            });
        }
        if index <= STATIC_LEN {
            let i = usize::try_from(index.saturating_sub(1)).unwrap_or(usize::MAX);
            let (token, name, value) = STATIC.get(i).copied().ok_or(ConnError {
                code: ErrorCode::CompressionError,
                reason: "index out of range",
            })?;
            let slot = u8::try_from(i).unwrap_or(u8::MAX);
            return Ok(Entry {
                token: Some(token),
                name: Text {
                    at: Where::Static {
                        index: slot,
                        value: false,
                    },
                    len: u32::try_from(name.len()).unwrap_or(u32::MAX),
                },
                value: Text {
                    at: Where::Static {
                        index: slot,
                        value: true,
                    },
                    len: u32::try_from(value.len()).unwrap_or(u32::MAX),
                },
            });
        }
        let back = index.saturating_sub(STATIC_LEN).saturating_sub(1);
        if back >= self.count {
            return Err(ConnError {
                code: ErrorCode::CompressionError,
                reason: if self.count == 0 {
                    "index into empty dynamic table"
                } else {
                    "index out of range"
                },
            });
        }
        // walk back from the newest
        let mut rec = self.sub(self.head, self.newest_total);
        for _ in 0..back {
            let prev = self.u32_at(rec, OFF_PREV);
            rec = self.sub(rec, prev);
        }
        Ok(self.record(rec))
    }

    /// The byte at `i` of `text`, if it has one.
    #[must_use]
    pub fn byte(&self, text: Text, i: u32) -> Option<u8> {
        if i >= text.len {
            return None;
        }
        match text.at {
            Where::Static { index, value } => {
                let (_, name, v) = STATIC.get(usize::from(index))?;
                let t = if value { v } else { name };
                t.get(usize::try_from(i).ok()?).copied()
            }
            Where::Ring(at) => self.ring_byte(self.add(at, i)),
        }
    }

    /// The bytes of `text`, in order.
    pub fn bytes(&self, text: Text) -> impl Iterator<Item = u8> + '_ {
        (0..text.len).map_while(move |i| self.byte(text, i))
    }

    /// Starts a record for an entry being added (RFC 7541 6.2.1): its
    /// name's bytes are [`DynTable::append`]ed, then
    /// [`DynTable::name_ends`], then its value's, then
    /// [`DynTable::end_entry`].  A record left unfinished is dropped by
    /// the next [`DynTable::begin_entry`] or any eviction.
    pub const fn begin_entry(&mut self) {
        self.building = Some(Building {
            name_len: None,
            token: None,
            text: 0,
            too_big: false,
        });
    }

    /// The next byte of the entry's name or value, charged against the
    /// table as it comes, the oldest entries evicted as it needs room.
    pub fn append(&mut self, c: u8) {
        let Some(mut b) = self.building else {
            return;
        };
        if b.too_big {
            return;
        }
        let needed = ENTRY_OVERHEAD.saturating_add(b.text).saturating_add(1);
        while self.used.saturating_add(needed) > self.size && self.count > 0 {
            self.evict_oldest();
        }
        if self.used.saturating_add(needed) > self.size {
            // larger than the whole table: nothing is kept (RFC 7541 4.4)
            b.too_big = true;
            self.building = Some(b);
            return;
        }
        let at = self.add(self.head, ENTRY_OVERHEAD.saturating_add(b.text));
        self.set_ring_byte(at, c);
        b.text = b.text.saturating_add(1);
        self.building = Some(b);
    }

    /// The entry's name is all in, with `token` if lws knows it; what is
    /// appended next is its value.
    pub const fn name_ends(&mut self, token: Option<Token>) {
        if let Some(b) = &mut self.building {
            b.name_len = Some(b.text);
            b.token = token;
        }
    }

    /// The entry is all in: it becomes the newest, or is dropped if it
    /// outgrew the table, which is then empty.
    pub fn end_entry(&mut self) {
        let Some(b) = self.building.take() else {
            return;
        };
        let total = ENTRY_OVERHEAD.saturating_add(b.text);
        // an entry with no text was never charged: its 32 bytes are now
        while self.used.saturating_add(total) > self.size && self.count > 0 {
            self.evict_oldest();
        }
        if b.too_big || self.used.saturating_add(total) > self.size {
            self.clear();
            return;
        }
        let name_len = b.name_len.unwrap_or(b.text);
        let value_len = b.text.saturating_sub(name_len);
        let rec = self.head;
        self.set_u32_at(rec, OFF_TOTAL, total);
        self.set_u32_at(rec, OFF_PREV, self.newest_total);
        self.set_u32_at(rec, OFF_NAME_LEN, name_len);
        self.set_u32_at(rec, OFF_VALUE_LEN, value_len);
        let token = b
            .token
            .map_or(NO_TOKEN, |t| u8::try_from(t.index()).unwrap_or(NO_TOKEN));
        self.set_ring_byte(self.add(rec, OFF_TOKEN), token);
        self.head = self.add(self.head, total);
        self.used = self.used.saturating_add(total);
        self.count = self.count.saturating_add(1);
        self.newest_total = total;
    }

    /// The entries, newest first, as (token, name, value) texts.
    pub fn entries(&self) -> impl Iterator<Item = Entry> + '_ {
        (0..self.count).map_while(move |i| {
            self.entry(STATIC_LEN.saturating_add(1).saturating_add(i))
                .ok()
        })
    }

    fn evict_oldest(&mut self) {
        if self.count == 0 {
            return;
        }
        let total = self.u32_at(self.tail, OFF_TOTAL);
        self.tail = self.add(self.tail, total);
        self.used = self.used.saturating_sub(total);
        self.count = self.count.saturating_sub(1);
        if self.count == 0 {
            // nothing newest; the head stays where it is, since a record
            // may be building there
            self.newest_total = 0;
        }
    }

    fn record(&self, rec: u32) -> Entry {
        let name_len = self.u32_at(rec, OFF_NAME_LEN);
        let value_len = self.u32_at(rec, OFF_VALUE_LEN);
        let token = self.ring_byte(self.add(rec, OFF_TOKEN)).unwrap_or(NO_TOKEN);
        let token = Token::ALL.get(usize::from(token)).copied();
        Entry {
            token,
            name: Text {
                at: Where::Ring(self.add(rec, ENTRY_OVERHEAD)),
                len: name_len,
            },
            value: Text {
                at: Where::Ring(self.add(rec, ENTRY_OVERHEAD.saturating_add(name_len))),
                len: value_len,
            },
        }
    }

    // ring arithmetic, modulo the capacity

    fn add(&self, a: u32, b: u32) -> u32 {
        if self.cap == 0 {
            return 0;
        }
        let sum = u64::from(a)
            .saturating_add(u64::from(b))
            .checked_rem(u64::from(self.cap))
            .unwrap_or(0);
        u32::try_from(sum).unwrap_or(0)
    }

    const fn sub(&self, a: u32, b: u32) -> u32 {
        if self.cap == 0 {
            return 0;
        }
        let b = match b.checked_rem(self.cap) {
            Some(r) => r,
            None => 0,
        };
        if a >= b {
            a.saturating_sub(b)
        } else {
            self.cap.saturating_sub(b).saturating_add(a)
        }
    }

    fn ring_byte(&self, at: u32) -> Option<u8> {
        self.buf.as_ref().get(usize::try_from(at).ok()?).copied()
    }

    fn set_ring_byte(&mut self, at: u32, c: u8) {
        if let Some(b) = usize::try_from(at)
            .ok()
            .and_then(|i| self.buf.as_mut().get_mut(i))
        {
            *b = c;
        }
    }

    fn u32_at(&self, rec: u32, off: u32) -> u32 {
        let mut v = [0u8; 4];
        for (i, b) in (0..).zip(v.iter_mut()) {
            *b = self
                .ring_byte(self.add(rec, off.saturating_add(i)))
                .unwrap_or(0);
        }
        u32::from_be_bytes(v)
    }

    fn set_u32_at(&mut self, rec: u32, off: u32, v: u32) {
        for (i, b) in (0..).zip(v.to_be_bytes()) {
            let at = self.add(rec, off.saturating_add(i));
            self.set_ring_byte(at, b);
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn text(t: &DynTable<Vec<u8>>, x: Text) -> Vec<u8> {
        t.bytes(x).collect()
    }

    fn add(t: &mut DynTable<Vec<u8>>, name: &[u8], value: &[u8]) {
        t.begin_entry();
        for &c in name {
            t.append(c);
        }
        t.name_ends(None);
        for &c in value {
            t.append(c);
        }
        t.end_entry();
    }

    fn entries(t: &DynTable<Vec<u8>>) -> Vec<(Vec<u8>, Vec<u8>)> {
        t.entries()
            .map(|e| (text(t, e.name), text(t, e.value)))
            .collect()
    }

    #[test]
    fn the_static_table_is_the_rfcs() {
        let t = DynTable::new(Vec::new()).unwrap();
        assert_eq!(t.entry(0).unwrap_err().code, ErrorCode::CompressionError);
        let e = t.entry(2).unwrap();
        assert_eq!(e.token, Some(Token::ColonMethod));
        assert_eq!(text(&t, e.name), b":method");
        assert_eq!(text(&t, e.value), b"GET");
        let enc = t.entry(16).unwrap();
        assert_eq!(text(&t, enc.value), b"gzip, deflate");
        let last = t.entry(61).unwrap();
        assert_eq!(last.token, Some(Token::WwwAuthenticate));
        assert!(last.value.is_empty());
        assert_eq!(
            t.entry(62).unwrap_err().reason,
            "index into empty dynamic table"
        );
        // every static name is its token's spelling less the ':'
        for (i, (tok, name, _)) in STATIC.iter().enumerate() {
            let sp = tok.spelling();
            let sp = sp.strip_suffix(b":").unwrap_or(sp);
            assert_eq!(sp, *name, "static {}", i + 1);
        }
    }

    #[test]
    fn entries_are_added_newest_first_and_evicted_oldest_first() {
        // RFC 7541 C.3: three requests' entries, with the RFC's sizes
        let mut t = DynTable::new(vec![0; 4096]).unwrap();
        add(&mut t, b":authority", b"www.example.com");
        assert_eq!((t.used(), t.count()), (57, 1));
        add(&mut t, b"cache-control", b"no-cache");
        assert_eq!((t.used(), t.count()), (110, 2));
        add(&mut t, b"custom-key", b"custom-value");
        assert_eq!((t.used(), t.count()), (164, 3));
        assert_eq!(
            entries(&t),
            [
                (b"custom-key".to_vec(), b"custom-value".to_vec()),
                (b"cache-control".to_vec(), b"no-cache".to_vec()),
                (b":authority".to_vec(), b"www.example.com".to_vec()),
            ]
        );
        assert_eq!(text(&t, t.entry(64).unwrap().value), b"www.example.com");
        assert_eq!(t.entry(65).unwrap_err().reason, "index out of range");
        // RFC 7541 C.5: a 256-byte table evicts as the responses come
        let mut small = DynTable::new(vec![0; 256]).unwrap();
        add(&mut small, b":status", b"302");
        add(&mut small, b"cache-control", b"private");
        add(&mut small, b"date", b"Mon, 21 Oct 2013 20:13:21 GMT");
        add(&mut small, b"location", b"https://www.example.com");
        assert_eq!((small.used(), small.count()), (222, 4));
        // C.5.2: the 307 evicts the 302
        add(&mut small, b":status", b"307");
        assert_eq!((small.used(), small.count()), (222, 4));
        assert_eq!(
            entries(&small)
                .iter()
                .map(|(n, v)| (n.as_slice(), v.as_slice()))
                .collect::<Vec<_>>(),
            [
                (&b":status"[..], &b"307"[..]),
                (b"location", b"https://www.example.com"),
                (b"date", b"Mon, 21 Oct 2013 20:13:21 GMT"),
                (b"cache-control", b"private"),
            ]
        );
        add(&mut small, b"date", b"Mon, 21 Oct 2013 20:13:22 GMT");
        add(&mut small, b"content-encoding", b"gzip");
        add(
            &mut small,
            b"set-cookie",
            b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        );
        assert_eq!((small.used(), small.count()), (215, 3));
        assert_eq!(
            entries(&small)
                .iter()
                .map(|(n, _)| n.as_slice())
                .collect::<Vec<_>>(),
            [&b"set-cookie"[..], b"content-encoding", b"date"]
        );
    }

    #[test]
    fn the_ring_wraps_and_a_token_is_kept() {
        let mut t = DynTable::new(vec![0; 100]).unwrap();
        for i in 0..50u8 {
            t.begin_entry();
            for c in b"host" {
                t.append(*c);
            }
            t.name_ends(Some(Token::Host));
            for c in [b'v', b'0' + i % 10] {
                t.append(c);
            }
            t.end_entry();
            // 32 + 4 + 2 = 38 each: two fit in 100
            assert!(t.used() <= 100);
            assert_eq!(t.count(), if i == 0 { 1 } else { 2 });
            let e = t.entry(62).unwrap();
            assert_eq!(e.token, Some(Token::Host));
            assert_eq!(text(&t, e.value), [b'v', b'0' + i % 10]);
        }
        let e = t.entry(63).unwrap();
        assert_eq!(text(&t, e.value), b"v8");
    }

    #[test]
    fn an_entry_bigger_than_the_table_empties_it() {
        let mut t = DynTable::new(vec![0; 64]).unwrap();
        add(&mut t, b"a", b"b");
        assert_eq!(t.count(), 1);
        add(&mut t, b"name", &[b'x'; 40]);
        assert_eq!((t.count(), t.used()), (0, 0));
        add(&mut t, b"a", b"b");
        assert_eq!(t.count(), 1);
        // and a table too small for anything holds nothing
        let mut tiny = DynTable::new(vec![0; 16]).unwrap();
        add(&mut tiny, b"", b"");
        assert_eq!(tiny.count(), 0);
    }

    #[test]
    fn resizing_as_c_does() {
        let mut t = DynTable::new(vec![0; 65536]).unwrap();
        assert_eq!(
            t.resize(65537).unwrap_err().code,
            ErrorCode::CompressionError
        );
        assert_eq!(t.resize(100_000), Ok(()));
        assert_eq!(t.size(), 65536);
        add(&mut t, b"a", b"1");
        add(&mut t, b"b", b"2");
        add(&mut t, b"c", b"3");
        assert_eq!(t.resize(70), Ok(()));
        assert_eq!((t.size(), t.count()), (70, 2));
        assert_eq!(entries(&t)[0].0, b"c");
        assert_eq!(t.resize(0), Ok(()));
        assert_eq!((t.size(), t.count(), t.used()), (70, 0, 0));
        add(&mut t, b"d", b"4");
        assert_eq!(t.count(), 1);
        let mut small = DynTable::new(vec![0; 4096]).unwrap();
        assert_eq!(small.resize(65537), Ok(()));
        assert_eq!(small.size(), 4096);
    }

    #[test]
    fn a_name_from_the_entry_being_evicted_is_copied_whole() {
        // the oldest entry's name is referenced by the field whose
        // insertion evicts it: the copy reads ahead of the overwrite
        let mut t = DynTable::new(vec![0; 80]).unwrap();
        add(&mut t, b"custom-key-of-some-length", b"v1");
        assert_eq!((t.count(), t.used()), (1, 59));
        let old = t.entry(62).unwrap();
        t.begin_entry();
        for i in 0..old.name.len() {
            let c = t.byte(old.name, i).unwrap();
            t.append(c);
        }
        t.name_ends(None);
        for c in b"value-two" {
            t.append(*c);
        }
        t.end_entry();
        assert_eq!(t.count(), 1);
        let new = t.entry(62).unwrap();
        assert_eq!(text(&t, new.name), b"custom-key-of-some-length");
        assert_eq!(text(&t, new.value), b"value-two");
    }

    #[test]
    fn too_large_a_storage_is_refused() {
        assert!(DynTable::new(&mut [0u8; 8][..]).is_ok());
        let t = DynTable::new([0u8; 0]).unwrap();
        assert_eq!((t.advertised(), t.size()), (0, 0));
    }
}
