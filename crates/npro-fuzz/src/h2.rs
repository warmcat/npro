//! npro-h2's frames and hpack, under a model: a second hpack decoder
//! written from RFC 7541 in the plainest way, over `Vec`s, applying the
//! rules C adds (docs/port-plan.md, phase 2), whose header list and
//! dynamic table the real decoder's must match.
//!
//! The input is a control byte, then h2 frames as C's `fuzz-h2` seeds
//! are, taken a byte at a time through the frame parser's gathering so
//! a frame may end at any read.  HEADERS and CONTINUATION payloads, less
//! their padding and priority, go to both decoders; the other types go
//! through their fixed-size payloads and the peer's settings.  The real
//! decoder lands its fields in a header table; the model builds its own
//! from its list with the table's public writers, and the two tables
//! must list the same tokens and unknown headers.
//!
//! Three things the oracle does not judge, each because the two decode
//! at a different grain: the real decoder refuses a byte as it comes
//! where the model waits for the whole field, so a refusal mid-field is
//! held until the model has the field, and dropped if the input ends
//! first; a bad `:path` is judged only while the real decoder still had
//! a table to decode it into, which it has not once a block is
//! oversized, so with the model's own list overflow a `:path` verdict is
//! taken either way; and a block one side took oversized is compared by
//! its dynamic table alone, since the two fill the header table in a
//! different order and one may run out a few bytes before the other.

use npro_h1::head::Target;
use npro_h1::table::HeaderTable;
use npro_h1::token::{self, Lookup, Token};
use npro_h2::ConnError;
use npro_h2::frame::{self, FrameType, Header, HeaderBytes, Kind, padded_body};
use npro_h2::hpack::{Block, Decoder, Ended, is_field_name};
use npro_h2::huffman;
use npro_h2::settings::{Entry, Settings};

use crate::targets::{Pieces, control, finding};

const MAX_INPUT: usize = 64 * 1024;

/// The longest literal name the real decoder matches against the
/// tokens: `npro_h2::hpack::MAX_NAME`.
const MAX_NAME: usize = 48;

/// What a block came to in the model.
#[derive(Debug, PartialEq, Eq)]
struct ModelEnded {
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    oversized: bool,
    path_fault: Option<&'static str>,
}

/// The model's refusal: a connection error, whatever its code.
#[derive(Debug, PartialEq, Eq)]
struct Refused(&'static str);

/// A field's representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rep {
    Indexed,
    Incr,
    Literal,
}

/// The model decoder.
struct Model {
    advertised: u32,
    size: u32,
    /// Newest first.
    dynamic: Vec<(Vec<u8>, Vec<u8>)>,
    max_list: u32,
    /// The current block.
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    list_len: u32,
    seen_regular: bool,
    pseudo_seen: Vec<Vec<u8>>,
    oversized: bool,
    last_resize: bool,
    /// The block's kind: a `:path` is decoded only into a request's table.
    kind: Block,
    /// A `:path` the real decoder refuses while it still has a table to
    /// decode into, which it has not once the block is oversized: the
    /// fault's name.
    path_fault: Option<&'static str>,
    /// The block's bytes not yet decoded: a field may span frames.
    pending: Vec<u8>,
    failed: Option<Refused>,
}

const STATIC: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// An integer with an `n`-bit prefix (RFC 7541 5.1), from `bytes` at
/// `at`, taking at most four continuation bytes as C does.
fn integer(bytes: &[u8], at: &mut usize, n: u8) -> Result<Option<u32>, Refused> {
    let Some(&first) = bytes.get(*at) else {
        return Ok(None);
    };
    *at = at.saturating_add(1);
    let max = (1u32 << n).saturating_sub(1);
    let mut value = u32::from(first) & max;
    if value < max {
        return Ok(Some(value));
    }
    let mut shift = 0u8;
    loop {
        let Some(&c) = bytes.get(*at) else {
            return Ok(None);
        };
        // the fifth continuation byte is refused when it comes, as C's
        if shift > 21 {
            return Err(Refused("integer too long"));
        }
        *at = at.saturating_add(1);
        value = value.saturating_add(u32::from(c & 0x7f) << shift);
        shift = shift.saturating_add(7);
        if c & 0x80 == 0 {
            return Ok(Some(value));
        }
    }
}

/// A string (RFC 7541 5.2) from `bytes` at `at`.
fn string(bytes: &[u8], at: &mut usize) -> Result<Option<Vec<u8>>, Refused> {
    let Some(&first) = bytes.get(*at) else {
        return Ok(None);
    };
    let huff = first & 0x80 != 0;
    let Some(len) = integer(bytes, at, 7)? else {
        return Ok(None);
    };
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    let end = at.checked_add(len).ok_or(Refused("length overflow"))?;
    let Some(raw) = bytes.get(*at..end) else {
        return Ok(None);
    };
    *at = end;
    if !huff {
        return Ok(Some(raw.to_vec()));
    }
    let mut d = huffman::Decoder::new();
    let mut out = Vec::new();
    for &b in raw {
        out.extend(d.feed(b).map_err(|_| Refused("huffman"))?);
    }
    d.finish().map_err(|_| Refused("huffman padding"))?;
    Ok(Some(out))
}

const fn is_pseudo_name(name: &[u8]) -> bool {
    matches!(
        name,
        b":authority" | b":method" | b":path" | b":scheme" | b":status" | b":protocol"
    )
}

/// The token a name resolves to in the real decoder, if any.
fn token_of(name: &[u8]) -> Option<Token> {
    if name.len() > MAX_NAME {
        return None;
    }
    if name.first() == Some(&b':') {
        return match token::lookup(name) {
            Lookup::Matched(t) if t.is_pseudo() => Some(t),
            Lookup::Matched(_) | Lookup::Prefix | Lookup::Nothing => None,
        };
    }
    let mut with_colon = name.to_vec();
    with_colon.push(b':');
    match token::lookup(&with_colon) {
        Lookup::Matched(t) if is_field_name(t) => Some(t),
        Lookup::Matched(_) | Lookup::Prefix | Lookup::Nothing => None,
    }
}

impl Model {
    const fn new(advertised: u32, max_list: u32) -> Self {
        Self {
            advertised,
            size: advertised,
            dynamic: Vec::new(),
            max_list,
            headers: Vec::new(),
            list_len: 0,
            seen_regular: false,
            pseudo_seen: Vec::new(),
            oversized: false,
            last_resize: false,
            kind: Block::Nowhere,
            path_fault: None,
            pending: Vec::new(),
            failed: None,
        }
    }

    fn used(&self) -> u32 {
        self.dynamic
            .iter()
            .map(|(n, v)| {
                32u32
                    .saturating_add(u32::try_from(n.len()).unwrap_or(u32::MAX))
                    .saturating_add(u32::try_from(v.len()).unwrap_or(u32::MAX))
            })
            .fold(0u32, u32::saturating_add)
    }

    fn evict_to(&mut self, size: u32) {
        while self.used() > size {
            self.dynamic.pop();
        }
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry = 32u32
            .saturating_add(u32::try_from(name.len()).unwrap_or(u32::MAX))
            .saturating_add(u32::try_from(value.len()).unwrap_or(u32::MAX));
        if entry > self.size {
            self.dynamic.clear();
            return;
        }
        self.evict_to(self.size.saturating_sub(entry));
        self.dynamic.insert(0, (name, value));
    }

    fn entry(&self, index: u32) -> Result<(Vec<u8>, Vec<u8>), Refused> {
        if index == 0 {
            return Err(Refused("index 0"));
        }
        if let Some(i) = index.checked_sub(1).and_then(|i| usize::try_from(i).ok()) {
            if let Some((n, v)) = STATIC.get(i) {
                return Ok((n.to_vec(), v.to_vec()));
            }
            let i = i.saturating_sub(61);
            if let Some((n, v)) = self.dynamic.get(i) {
                return Ok((n.clone(), v.clone()));
            }
        }
        Err(Refused("index out of range"))
    }

    fn begin(&mut self, kind: Block) -> Result<(), Refused> {
        if let Some(e) = &self.failed {
            return Err(Refused(e.0));
        }
        if !self.pending.is_empty() {
            return self.fail("HEADERS mid field");
        }
        self.headers.clear();
        self.list_len = 0;
        self.seen_regular = kind == Block::Trailers;
        self.pseudo_seen.clear();
        self.oversized = false;
        self.last_resize = false;
        self.kind = kind;
        self.path_fault = None;
        Ok(())
    }

    const fn fail(&mut self, why: &'static str) -> Result<(), Refused> {
        self.failed = Some(Refused(why));
        Err(Refused(why))
    }

    /// Takes `bytes` of the block, decoding whole fields and keeping the
    /// rest for the next frame.
    fn feed(&mut self, bytes: &[u8]) -> Result<(), Refused> {
        if let Some(e) = &self.failed {
            return Err(Refused(e.0));
        }
        self.list_len = self
            .list_len
            .saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        if self.list_len > self.max_list {
            // C's rule for a block decoded into nothing: a request past
            // the list size is refused on its own, trailers fail their
            // stream, but a block for no stream has none to refuse, so
            // the connection goes (ENHANCE_YOUR_CALM)
            if self.kind == Block::Nowhere {
                return self.fail("header list size exceeded on a sink");
            }
            self.oversized = true;
        }
        self.pending.extend_from_slice(bytes);
        let pending = core::mem::take(&mut self.pending);
        let mut at = 0usize;
        while at < pending.len() {
            let start = at;
            match self.field(&pending, &mut at) {
                Ok(true) => {}
                Ok(false) => {
                    self.pending = pending.get(start..).unwrap_or_default().to_vec();
                    return Ok(());
                }
                Err(e) => {
                    self.failed = Some(Refused(e.0));
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// One field at `at`: whether it was whole.
    fn field(&mut self, b: &[u8], at: &mut usize) -> Result<bool, Refused> {
        let Some(&first) = b.get(*at) else {
            return Ok(false);
        };
        self.last_resize = false;
        let (rep, prefix) = if first & 0x80 != 0 {
            (Rep::Indexed, 7)
        } else if first & 0x40 != 0 {
            (Rep::Incr, 6)
        } else if first & 0x20 != 0 {
            // a size update
            let Some(v) = integer(b, at, 5)? else {
                return Ok(false);
            };
            if v == 65537 && self.advertised == 65536 {
                return Err(Refused("65537"));
            }
            if v == 0 {
                self.dynamic.clear();
            } else {
                self.size = v.min(self.advertised);
                self.evict_to(self.size);
            }
            self.last_resize = true;
            return Ok(true);
        } else {
            (Rep::Literal, 4)
        };
        let Some(index) = integer(b, at, prefix)? else {
            return Ok(false);
        };
        let (name, value) = if rep == Rep::Indexed {
            self.entry(index)?
        } else {
            let name = if index == 0 {
                let Some(n) = string(b, at)? else {
                    return Ok(false);
                };
                if n.is_empty() {
                    return Err(Refused("empty name"));
                }
                let mut first_byte = true;
                for &c in &n {
                    if c <= 0x20
                        || c >= 0x7f
                        || c.is_ascii_uppercase()
                        || (c == b':' && !first_byte)
                    {
                        return Err(Refused("name byte"));
                    }
                    first_byte = false;
                }
                n
            } else {
                self.entry(index)?.0
            };
            let Some(v) = string(b, at)? else {
                return Ok(false);
            };
            (name, v)
        };
        self.check(&name, &value)?;
        if rep == Rep::Incr {
            self.insert(name.clone(), value.clone());
        }
        self.headers.push((name, value));
        Ok(true)
    }

    /// The rules on a resolved field: C's, as the real decoder has them.
    fn check(&mut self, name: &[u8], value: &[u8]) -> Result<(), Refused> {
        if name.first() == Some(&b':') && !is_pseudo_name(name) {
            return Err(Refused("unknown pseudo"));
        }
        if is_pseudo_name(name) {
            if self.seen_regular {
                return Err(Refused("pseudo after regular"));
            }
            if name != b":status" && self.pseudo_seen.iter().any(|p| p == name) {
                return Err(Refused("duplicate pseudo"));
            }
            self.pseudo_seen.push(name.to_vec());
        } else {
            self.seen_regular = true;
        }
        if value.iter().any(|c| *c == b'\r' || *c == b'\n' || *c == 0) {
            return Err(Refused("CR LF NUL"));
        }
        if value.is_empty() && matches!(name, b":path" | b":method" | b":scheme") {
            return Err(Refused("empty pseudo"));
        }
        if name == b":path" && self.kind == Block::Request {
            // decoded as the real one decodes it, into a scratch table,
            // which the real does only while it has a table: a fault is
            // noted, and judged against whether the real still had one
            let mut t = HeaderTable::new(vec![0u8; 8192])
                .unwrap_or_else(|_| finding("h2-hpack", format_args!("no scratch table")));
            if t.start_fragment(Token::ColonPath).is_err() {
                finding("h2-hpack", format_args!("no scratch fragment"));
            }
            let mut target = Target::new();
            let mut fault = None;
            for &c in value {
                if target.byte(c, &mut t, None).is_err() {
                    fault = Some("evil uri");
                    break;
                }
            }
            if fault.is_none() && target.is_mid_escape() {
                fault = Some("unterminated escape");
            }
            if fault.is_none() && target.end(&mut t, None).is_err() {
                fault = Some("path end");
            }
            if fault.is_some() {
                self.path_fault = fault;
            }
        }
        Ok(())
    }

    fn end(&mut self) -> Result<ModelEnded, Refused> {
        if let Some(e) = &self.failed {
            return Err(Refused(e.0));
        }
        if self.last_resize {
            self.failed = Some(Refused("resize last"));
            return Err(Refused("resize last"));
        }
        if !self.pending.is_empty() {
            self.failed = Some(Refused("incomplete"));
            return Err(Refused("incomplete"));
        }
        Ok(ModelEnded {
            headers: core::mem::take(&mut self.headers),
            oversized: self.oversized,
            path_fault: self.path_fault,
        })
    }

    /// A header table built from the model's list with the table's
    /// public writers, as the real decoder builds its own, or `None` if
    /// it does not fit.
    fn build(headers: &[(Vec<u8>, Vec<u8>)], cap: usize) -> Option<HeaderTable<Vec<u8>>> {
        let mut t = HeaderTable::new(vec![0u8; cap]).ok()?;
        for (name, value) in headers {
            if let Some(tok) = token_of(name) {
                t.start_fragment(tok).ok()?;
                if tok == Token::ColonPath {
                    let mut target = Target::new();
                    for &c in value {
                        target.byte(c, &mut t, None).ok()?;
                    }
                    target.end(&mut t, None).ok()?;
                } else {
                    for &c in value {
                        t.issue(c, None).ok()?;
                    }
                    t.issue(0, None).ok()?;
                    t.uncount();
                }
            } else {
                let rec = t.begin_record();
                for &c in name {
                    t.push(c).ok()?;
                }
                t.push(b':').ok()?;
                t.end_record_name(rec);
                let v = t.pos();
                for &c in value {
                    t.push(c).ok()?;
                }
                t.end_record_value(rec, v);
            }
        }
        Some(t)
    }
}

/// What a header table holds: each token's fragments, and the unknown
/// headers.
type Listing = (Vec<(Token, Vec<Vec<u8>>)>, Vec<(Vec<u8>, Vec<u8>)>);

/// What a header table holds, for comparing two.
fn listing(t: &HeaderTable<Vec<u8>>) -> Listing {
    (
        Token::ALL
            .into_iter()
            .filter(|tok| t.is_present(*tok))
            .map(|tok| (tok, t.fragments(tok).map(<[u8]>::to_vec).collect()))
            .collect(),
        t.unknown_headers()
            .map(|(n, v)| (n.to_vec(), v.to_vec()))
            .collect(),
    )
}

fn dynamic(d: &Decoder<Vec<u8>>) -> Vec<(Vec<u8>, Vec<u8>)> {
    d.table()
        .entries()
        .map(|e| {
            (
                d.table().bytes(e.name).collect(),
                d.table().bytes(e.value).collect(),
            )
        })
        .collect()
}

/// The two decoders over one input.
struct Both {
    real: Decoder<Vec<u8>>,
    model: Model,
    table: Option<HeaderTable<Vec<u8>>>,
    table_cap: usize,
    /// Both refused: nothing more is compared.
    done: bool,
    /// The real decoder refused a byte while the model still waits for
    /// the field's rest: judged when the model has it.
    real_err: Option<ConnError>,
}

impl Both {
    fn check_dynamic(&self) {
        if dynamic(&self.real) != self.model.dynamic {
            finding(
                "h2-hpack",
                format_args!(
                    "dynamic tables differ: real {:?}, model {:?}",
                    dynamic(&self.real),
                    self.model.dynamic
                ),
            );
        }
        if self.real.table().used() != self.model.used() {
            finding(
                "h2-hpack",
                format_args!(
                    "dynamic table sizes differ: real {}, model {}",
                    self.real.table().used(),
                    self.model.used()
                ),
            );
        }
    }

    fn begin(&mut self, kind: Block) {
        let r = self.real.begin_block(kind);
        let m = self.model.begin(kind);
        self.agree(r.map(|()| None), m.map(|()| None));
        self.table = (kind == Block::Request).then(|| {
            HeaderTable::new(vec![0u8; self.table_cap])
                .unwrap_or_else(|_| finding("h2-hpack", format_args!("no table")))
        });
    }

    fn feed(&mut self, bytes: &[u8]) {
        if self.done {
            return;
        }
        let mut r: Result<(), ConnError> = self.real_err.map_or(Ok(()), Err);
        if r.is_ok() {
            for &b in bytes {
                r = self.real.feed(b, self.table.as_mut());
                if r.is_err() {
                    break;
                }
            }
        }
        let m = self.model.feed(bytes);
        self.agree(r.map(|()| None), m.map(|()| None));
    }

    fn end(&mut self) {
        if self.done {
            return;
        }
        let r = self.real_err.map_or_else(|| self.real.end_block(), Err);
        let m = self.model.end();
        self.agree(r.map(Some), m.map(Some));
    }

    /// The two verdicts must agree on refusing; when both take a block,
    /// its headers and the dynamic tables must match.
    fn agree(
        &mut self,
        real: Result<Option<Ended>, ConnError>,
        model: Result<Option<ModelEnded>, Refused>,
    ) {
        match (real, model) {
            (Err(_), Err(_)) => self.done = true,
            (Ok(_), Err(e)) => finding(
                "h2-hpack",
                format_args!("real took what the model refuses: {}", e.0),
            ),
            (Err(e), Ok(None)) if !self.model.pending.is_empty() => {
                // the real decoder refuses as the bytes come, the model
                // once it has the whole field: wait for it
                self.real_err = Some(e);
            }
            (Err(e), Ok(_))
                if (self.model.path_fault.is_some() || self.model.oversized)
                    && (e.reason == "Evil URI" || e.reason == "Unterminated escape in :path") =>
            {
                // a bad :path the real saw while it had a table, which it
                // has not once the block is oversized, where the model
                // cannot tell which fields it still looked at
                self.done = true;
            }
            (Err(e), Ok(_)) => finding(
                "h2-hpack",
                format_args!("real refused what the model takes: {e}"),
            ),
            (Ok(None), Ok(None)) => {}
            (Ok(Some(r)), Ok(Some(m))) => {
                self.check_dynamic();
                if m.path_fault.is_some() && !r.oversized && !m.oversized {
                    finding(
                        "h2-hpack",
                        format_args!(
                            "real took a :path the model refuses, with a table to decode it into"
                        ),
                    );
                }
                if r.oversized || m.oversized {
                    // the two fill the table in different orders, so one
                    // may run out a few bytes before the other: only a
                    // block both took whole is compared
                    return;
                }
                let Some(t) = &self.table else {
                    return;
                };
                let Some(want) = Model::build(&m.headers, self.table_cap) else {
                    finding(
                        "h2-hpack",
                        format_args!(
                            "model's headers do not fit the table the real took them into"
                        ),
                    );
                };
                if listing(t) != listing(&want) {
                    finding(
                        "h2-hpack",
                        format_args!(
                            "header tables differ: real {:?}, model {:?}",
                            listing(t),
                            listing(&want)
                        ),
                    );
                }
            }
            (Ok(Some(_)), Ok(None)) | (Ok(None), Ok(Some(_))) => finding(
                "h2-hpack",
                format_args!("one ended a block the other did not"),
            ),
        }
    }
}

/// A HEADERS or CONTINUATION frame's payload with its padding and
/// priority taken off, or `None` for padding the frame cannot hold,
/// which is a connection error.
fn block_of(h: &Header, payload: &[u8]) -> Option<Vec<u8>> {
    let mut body = payload;
    let mut pad = 0usize;
    if h.flags.padded() {
        let (&p, rest) = body.split_first()?;
        padded_body(h.length, p)?;
        pad = usize::from(p);
        body = rest;
    }
    if h.flags.priority() && h.kind == Kind::Known(FrameType::Headers) {
        // the dependency and weight, which the decoders never see
        let (_, rest) = body.split_at_checked(5)?;
        body = rest;
    }
    let keep = body.len().checked_sub(pad)?;
    body.get(..keep).map(<[u8]>::to_vec)
}

/// h2 frames carrying header blocks, decoded by npro-h2's hpack and by
/// the model, which must agree.
pub fn h2_hpack(data: &[u8]) {
    let (ctl, bytes) = control(data);
    if bytes.len() > MAX_INPUT {
        return;
    }
    let (dyn_size, table_cap) = if ctl & 0x80 == 0 {
        (65536usize, 4096usize)
    } else {
        (256, 512)
    };
    let max_list = if ctl & 0x40 == 0 { 65536 } else { 64 };
    let real = Decoder::new(vec![0u8; dyn_size], max_list)
        .unwrap_or_else(|(e, _)| finding("h2-hpack", format_args!("no decoder: {e}")));
    let mut both = Both {
        real,
        model: Model::new(u32::try_from(dyn_size).unwrap_or(u32::MAX), max_list),
        table: None,
        table_cap,
        done: false,
        real_err: None,
    };
    let mut peer = Settings::DEFAULTS;
    let ours = Settings::STOCK;
    let mut hb = HeaderBytes::new();
    let mut header: Option<Header> = None;
    let mut payload: Vec<u8> = Vec::new();
    let mut in_block = false;
    for piece in Pieces::new(ctl, bytes) {
        for &b in piece {
            let Some(h) = header else {
                if let Some(h) = hb.feed(b) {
                    if h.length > 16384 {
                        return;
                    }
                    header = Some(h);
                    payload.clear();
                    if h.length == 0 {
                        header = None;
                        if !frame(&h, &[], &mut both, &mut in_block, &mut peer, &ours) {
                            return;
                        }
                    }
                }
                continue;
            };
            payload.push(b);
            if payload.len() >= usize::try_from(h.length).unwrap_or(usize::MAX) {
                header = None;
                if !frame(&h, &payload, &mut both, &mut in_block, &mut peer, &ours) {
                    return;
                }
            }
        }
    }
    // what a frame may not carry to a connection, the real decoder may
    // not take: an unfinished block is the model's and the real's alike
    if in_block && !both.done && both.real_err.is_none() {
        let at_boundary = both.real.at_boundary();
        let model_mid = !both.model.pending.is_empty();
        if at_boundary == model_mid {
            finding(
                "h2-hpack",
                format_args!(
                    "mid-field disagreement at the end: real at boundary {at_boundary}, model pending {model_mid}"
                ),
            );
        }
    }
}

/// One whole frame.  Whether to go on.
fn frame(
    h: &Header,
    payload: &[u8],
    both: &mut Both,
    in_block: &mut bool,
    peer: &mut Settings,
    ours: &Settings,
) -> bool {
    match h.kind {
        Kind::Known(FrameType::Headers) => {
            if *in_block {
                // a HEADERS inside a block: a connection error for the
                // frame layer; the decoders are not asked
                return false;
            }
            let Some(block) = block_of(h, payload) else {
                return false;
            };
            let kind = if h.stream.is_connection() {
                Block::Nowhere
            } else {
                Block::Request
            };
            both.begin(kind);
            if both.done {
                return false;
            }
            both.feed(&block);
            if h.flags.end_headers() {
                both.end();
            } else {
                *in_block = true;
            }
            !both.done
        }
        Kind::Known(FrameType::Continuation) => {
            if !*in_block {
                return false;
            }
            let Some(block) = block_of(h, payload) else {
                return false;
            };
            both.feed(&block);
            if h.flags.end_headers() {
                *in_block = false;
                both.end();
            }
            !both.done
        }
        Kind::Known(FrameType::Settings) => {
            if h.flags.ack() {
                // an ACK with a payload is a connection error
                return payload.is_empty();
            }
            if payload.len() % 6 != 0 {
                return false;
            }
            for chunk in payload.chunks_exact(6) {
                let Ok(six) = <&[u8; 6]>::try_from(chunk) else {
                    return false;
                };
                let e = Entry::parse(six);
                if peer.apply(e, ours).is_err() {
                    return false;
                }
            }
            true
        }
        Kind::Known(FrameType::Ping) => payload.len() == 8,
        Kind::Known(FrameType::WindowUpdate) => {
            <&[u8; 4]>::try_from(payload).is_ok_and(|b| frame::window_increment(b) != 0)
        }
        Kind::Known(FrameType::RstStream) => {
            <&[u8; 4]>::try_from(payload).is_ok_and(|b| frame::error_code(b) < 14)
        }
        Kind::Known(FrameType::Priority) => <&[u8; 5]>::try_from(payload).is_ok(),
        Kind::Known(FrameType::Goaway) => payload.len() >= 8,
        Kind::Known(FrameType::Data) => block_of(h, payload).is_some(),
        Kind::Known(FrameType::PushPromise) => false,
        // ignored, whatever it carries
        Kind::Unknown(_) => true,
    }
}
