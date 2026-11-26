//! hpack (RFC 7541): the decoder, one per connection, landing each field
//! of a header block in the stream's [`HeaderTable`] as C's
//! `lws_hpack_interpret()` lands it in the ah, a byte at a time; and the
//! encoder C has, which indexes nothing.
//!
//! The decoder takes the block's bytes one at a time ([`Decoder::feed`]),
//! after the frame's padding and priority are gone, with the table the
//! block's headers go to, or none: a block for a stream that is gone, or
//! was refused, or trailers, which C never stores, is decoded into
//! nothing so the dynamic table stays in step with the peer's (C's
//! `hpack_sink`).  A block whose headers do not fit the table has the
//! table reset and the rest decoded the same way, and the stream answers
//! 431 (`h2-oversized-headers`); what the peer entered in the dynamic
//! table meanwhile is kept, with its value, as C keeps it (37996c74b).
//!
//! Every verdict is a [`ConnError`] with C's code and reason, and the
//! decoder takes nothing more after one: the fatal verdict stops the
//! parser (C's c806afc76, and agent-context's first trap).
//!
//! Where the port departs from C, each a deliberate choice in
//! docs/port-plan.md: an unknown `:name` is refused however it is
//! represented; a repeated field is chained with no space.  As C since
//! ac9c837ae and 82ef664d9, a `:path` that fills the table while being
//! decoded is oversized like any other field, and the dynamic table
//! keeps a name lws does not know, so a field the peer indexed is still
//! seen.

pub mod dyntable;
mod encode;

use npro_h1::head::{Target, TargetFault};
use npro_h1::table::HeaderTable;
use npro_h1::token::{self, Lookup, Token};

use crate::ConnError;
use crate::frame::ErrorCode;
use crate::huffman;
pub use dyntable::DynTable;
pub use encode::{Added, EncodeError, Encoder, is_field_name};

/// The longest literal name the decoder matches against the tokens, and
/// keeps for a block decoded into nothing: C's `LWS_H2_SINK_NAME_MAX`.
/// A longer name is one lws does not know.
pub const MAX_NAME: usize = 48;

/// What kind of block is being decoded, which decides what an oversized
/// one comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Block {
    /// A request's headers, to a stream's table: oversized is 431.
    Request,
    /// Trailers, decoded into nothing: no pseudo-header may come, and
    /// over the list size is the stream's `ENHANCE_YOUR_CALM`.
    Trailers,
    /// A block for no stream: over the list size is the connection's
    /// `ENHANCE_YOUR_CALM`.
    Nowhere,
}

/// How a block ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    /// The headers did not fit the stream's table, which was reset, or
    /// the block was over the list size: a request is answered 431.
    pub oversized: bool,
    /// The block's bytes were over `MAX_HEADER_LIST_SIZE`.
    pub list_overflow: bool,
}

/// The field representations (RFC 7541 6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rep {
    /// Indexed: name and value from the tables, nothing added.
    Indexed,
    /// Literal with incremental indexing: added to the dynamic table.
    Incr,
    /// Literal without indexing.
    NoIndex,
    /// Literal never indexed.
    Never,
}

/// Which integer is being continued past its prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Int {
    /// A field's index: the whole field for `Indexed`, the name for the
    /// others.
    Index(Rep),
    /// A dynamic table size update.
    Size,
}

/// Which string of a literal field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Part {
    Name,
    Value,
}

/// Where the decoder is in a field: C's `HPKS_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// At a field boundary, the next byte a representation's first.
    Type,
    /// The continuation bytes of an integer, `acc` so far, the next
    /// seven bits at `shift`.
    Int { what: Int, acc: u32, shift: u8 },
    /// The first byte of a string's length.
    Len { part: Part },
    /// The continuation bytes of a string's length.
    LenExt {
        part: Part,
        huff: bool,
        acc: u32,
        shift: u8,
    },
    /// A string's bytes, `remaining` of them.
    Str {
        part: Part,
        huff: bool,
        remaining: u32,
    },
}

/// The field's name, once known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Name {
    /// Not yet.
    Pending,
    /// A literal name coming in, kept in a record at `rec` in the
    /// stream's table in case it is one lws does not know.
    Literal { rec: u16 },
    /// A token lws knows, its fragment started in the stream's table.
    Token(Token),
    /// One it does not, its record in the stream's table, its value from
    /// `value`.
    Unknown { rec: u16, value: u16 },
    /// Nowhere to put it: no table, or the table is full.
    Lost,
}

/// The field being decoded.
#[derive(Clone, Copy, Debug)]
struct Field {
    rep: Rep,
    name: Name,
    /// The literal name's bytes so far, for the token lookup.
    name_buf: [u8; MAX_NAME],
    name_len: usize,
    /// Set once a name is longer than `name_buf`.
    name_long: bool,
    /// The decoding of a `:path`.
    path: Option<Target>,
    /// The value's decoded bytes so far.
    value_len: u32,
    /// Whether the value is from the table (an indexed field), to know a
    /// `:path` reference from a literal.
    token: Option<Token>,
}

impl Field {
    const fn new(rep: Rep) -> Self {
        Self {
            rep,
            name: Name::Pending,
            name_buf: [0; MAX_NAME],
            name_len: 0,
            name_long: false,
            path: None,
            value_len: 0,
            token: None,
        }
    }
}

/// The block being decoded.
#[derive(Clone, Copy, Debug)]
struct Current {
    kind: Block,
    /// The block's bytes so far: C's `hpack_total_hdr_len`.
    list_len: u32,
    /// A regular field has come: no pseudo-header may follow.
    seen_regular: bool,
    /// The request pseudo-headers seen, as bits.
    pseudo_seen: u8,
    /// Whether the block is oversized, and how.
    over: Over,
    /// The last field was a size update.
    last_resize: bool,
}

/// How a block is oversized, if it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Over {
    /// It is not.
    No,
    /// The stream's table could not hold it: reset, the rest decoded
    /// into nothing.
    Table,
    /// Its bytes went past `MAX_HEADER_LIST_SIZE`.
    List,
}

const PSEUDO_METHOD: u8 = 1;
const PSEUDO_PATH: u8 = 2;
const PSEUDO_SCHEME: u8 = 4;
const PSEUDO_AUTHORITY: u8 = 8;
const PSEUDO_PROTOCOL: u8 = 16;
const PSEUDO_STATUS: u8 = 32;

/// The request pseudo-headers, each as a bit, for the duplicate check.
const PSEUDO: [(Token, u8); 6] = [
    (Token::ColonMethod, PSEUDO_METHOD),
    (Token::ColonPath, PSEUDO_PATH),
    (Token::ColonScheme, PSEUDO_SCHEME),
    (Token::ColonAuthority, PSEUDO_AUTHORITY),
    (Token::ColonProtocol, PSEUDO_PROTOCOL),
    (Token::ColonStatus, PSEUDO_STATUS),
];

fn pseudo_bit(t: Token) -> Option<u8> {
    PSEUDO.iter().find(|(p, _)| *p == t).map(|(_, b)| *b)
}

/// The decoder of a connection's header blocks, its dynamic table in
/// `D`.
///
/// ```
/// use npro_h1::table::HeaderTable;
/// use npro_h1::token::Token;
/// use npro_h2::hpack::{Block, Decoder};
///
/// // RFC 7541 C.3.1: the first request, without Huffman
/// let mut d = Decoder::new([0u8; 4096], 65536).map_err(|(e, _)| e)?;
/// let mut t = HeaderTable::new([0u8; 1024]).map_err(|(e, _)| e)?;
/// d.begin_block(Block::Request)?;
/// for b in [0x82, 0x86, 0x84, 0x41, 0x0f, b'w', b'w', b'w', b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm'] {
///     d.feed(b, Some(&mut t))?;
/// }
/// let ended = d.end_block()?;
/// assert!(!ended.oversized);
/// assert_eq!(t.first(Token::ColonMethod), Some(&b"GET"[..]));
/// assert_eq!(t.first(Token::ColonPath), Some(&b"/"[..]));
/// assert_eq!(t.first(Token::ColonAuthority), Some(&b"www.example.com"[..]));
/// // :authority was added to the dynamic table, 57 bytes
/// assert_eq!((d.table().count(), d.table().used()), (1, 57));
/// # Ok::<(), Box<dyn core::error::Error>>(())
/// ```
#[derive(Clone, Debug)]
pub struct Decoder<D> {
    table: DynTable<D>,
    max_list: u32,
    huff: huffman::Decoder,
    state: State,
    field: Field,
    block: Current,
    /// After a verdict, nothing more is taken.
    failed: Option<ConnError>,
}

/// A fault in the stream's table: it is full, or the `:path` is bad.
enum Sink {
    Full,
    Uri,
}

impl<D: AsRef<[u8]> + AsMut<[u8]>> Decoder<D> {
    /// A decoder whose dynamic table is in `storage`, of the size the
    /// connection advertises, with `max_list_size` the connection's
    /// `MAX_HEADER_LIST_SIZE`, counted over a block's bytes as C counts
    /// it.
    ///
    /// # Errors
    ///
    /// [`dyntable::TooLarge`] if `storage` is longer than a table may be,
    /// with the storage back.
    pub fn new(storage: D, max_list_size: u32) -> Result<Self, (dyntable::TooLarge, D)> {
        Ok(Self {
            table: DynTable::new(storage)?,
            max_list: max_list_size,
            huff: huffman::Decoder::new(),
            state: State::Type,
            field: Field::new(Rep::Indexed),
            block: Current {
                kind: Block::Nowhere,
                list_len: 0,
                seen_regular: false,
                pseudo_seen: 0,
                over: Over::No,
                last_resize: false,
            },
            failed: None,
        })
    }

    /// The dynamic table.
    #[must_use]
    pub const fn table(&self) -> &DynTable<D> {
        &self.table
    }

    /// The dynamic table, to resize.
    pub const fn table_mut(&mut self) -> &mut DynTable<D> {
        &mut self.table
    }

    /// The table's storage back.
    #[must_use]
    pub fn into_storage(self) -> D {
        self.table.into_storage()
    }

    /// Whether the decoder is at a field boundary: where a HEADERS frame
    /// may start, and a block may end.
    #[must_use]
    pub fn at_boundary(&self) -> bool {
        self.state == State::Type
    }

    /// A HEADERS frame starts a block of `kind`.
    ///
    /// # Errors
    ///
    /// [`ConnError`] `COMPRESSION_ERROR` if the last block's field is
    /// not finished, which C refuses as "HEADERS mid hpack field": a
    /// connection's decoder state may not drive another stream's table.
    pub fn begin_block(&mut self, kind: Block) -> Result<(), ConnError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if !self.at_boundary() {
            return Err(self.fail(ErrorCode::CompressionError, "HEADERS mid hpack field"));
        }
        self.block = Current {
            kind,
            list_len: 0,
            seen_regular: kind == Block::Trailers,
            pseudo_seen: 0,
            over: Over::No,
            last_resize: false,
        };
        Ok(())
    }

    /// Takes the next byte of the block, `table` being the stream's, the
    /// same one for the whole block, or none.
    ///
    /// # Errors
    ///
    /// [`ConnError`], the connection's verdict; nothing more is taken
    /// after one.
    pub fn feed<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        c: u8,
        mut table: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        self.block.list_len = self.block.list_len.saturating_add(1);
        if self.block.list_len > self.max_list && self.block.over != Over::List {
            if self.block.kind == Block::Nowhere {
                return Err(self.fail(
                    ErrorCode::EnhanceYourCalm,
                    "header list size exceeded on a sink",
                ));
            }
            self.oversized(table.as_deref_mut());
            self.block.over = Over::List;
        }
        let r = self.byte(c, table);
        if let Err(e) = r {
            self.failed = Some(e);
        }
        r
    }

    /// The block's last frame ended.
    ///
    /// # Errors
    ///
    /// [`ConnError`] `COMPRESSION_ERROR` if a field is unfinished, or the
    /// last field was a size update.
    pub fn end_block(&mut self) -> Result<Ended, ConnError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.block.last_resize {
            return Err(self.fail(
                ErrorCode::CompressionError,
                "dyntable resize last in headers",
            ));
        }
        if !self.at_boundary() {
            return Err(self.fail(ErrorCode::CompressionError, "hpack incomplete"));
        }
        Ok(Ended {
            oversized: self.block.over != Over::No,
            list_overflow: self.block.over == Over::List,
        })
    }

    const fn fail(&mut self, code: ErrorCode, reason: &'static str) -> ConnError {
        let e = ConnError { code, reason };
        self.failed = Some(e);
        e
    }

    /// The stream's table cannot take the block: it is reset, the rest
    /// is decoded into nothing, and the stream answers 431.
    fn oversized<S: AsRef<[u8]> + AsMut<[u8]>>(&mut self, table: Option<&mut HeaderTable<S>>) {
        if self.block.over == Over::No {
            if let Some(t) = table {
                t.reset();
            }
            self.block.over = Over::Table;
        }
        if !matches!(self.field.name, Name::Pending) {
            self.field.name = Name::Lost;
        }
        self.field.path = None;
    }

    fn byte<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        c: u8,
        mut table: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        let sink = if self.block.over == Over::No {
            table.as_deref_mut()
        } else {
            None
        };
        match self.state {
            State::Type => self.type_byte(c, sink),
            State::Int { what, acc, shift } => match self.int_byte(c, acc, shift, what)? {
                Some(value) => self.int_done(what, value, sink),
                None => Ok(()),
            },
            State::Len { part } => {
                let huff = c & 0x80 != 0;
                let len = u32::from(c & 0x7f);
                if len == 0x7f {
                    self.state = State::LenExt {
                        part,
                        huff,
                        acc: 0,
                        shift: 0,
                    };
                    Ok(())
                } else {
                    self.string_starts(part, huff, len, sink)
                }
            }
            State::LenExt {
                part,
                huff,
                acc,
                shift,
            } => {
                if shift > 21 {
                    return Err(self.fail(
                        ErrorCode::CompressionError,
                        "HPACK integer exceeds uint32 range",
                    ));
                }
                let acc = acc | (u32::from(c & 0x7f) << shift);
                if c & 0x80 != 0 {
                    self.state = State::LenExt {
                        part,
                        huff,
                        acc,
                        shift: shift.saturating_add(7),
                    };
                    return Ok(());
                }
                self.string_starts(part, huff, acc.saturating_add(0x7f), sink)
            }
            State::Str {
                part,
                huff,
                remaining,
            } => {
                if huff {
                    let syms = self.huff.feed(c).map_err(|e| self.huff_fail(e))?;
                    for s in syms {
                        self.string_byte(part, s, table.as_deref_mut())?;
                    }
                } else {
                    self.string_byte(part, c, table.as_deref_mut())?;
                }
                let remaining = remaining.saturating_sub(1);
                if remaining == 0 {
                    if huff {
                        self.huff.finish().map_err(|e| self.huff_fail(e))?;
                    }
                    self.string_ends(part, table)
                } else {
                    self.state = State::Str {
                        part,
                        huff,
                        remaining,
                    };
                    Ok(())
                }
            }
        }
    }

    const fn huff_fail(&mut self, e: huffman::Error) -> ConnError {
        match e {
            huffman::Error::Eos => self.fail(ErrorCode::CompressionError, "Huffman EOT seen"),
            huffman::Error::Padding => self.fail(
                ErrorCode::CompressionError,
                "Huffman padding excessive or wrong",
            ),
        }
    }

    /// A field's first byte: its representation and the prefix of its
    /// integer.
    fn type_byte<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        c: u8,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        self.block.last_resize = false;
        if c & 0x80 != 0 {
            self.field = Field::new(Rep::Indexed);
            return self.prefix(Int::Index(Rep::Indexed), u32::from(c & 0x7f), 0x7f, sink);
        }
        if c & 0x40 != 0 {
            self.field = Field::new(Rep::Incr);
            let idx = u32::from(c & 0x3f);
            if idx == 0 {
                self.literal_name_starts(sink);
                return Ok(());
            }
            return self.prefix(Int::Index(Rep::Incr), idx, 0x3f, sink);
        }
        if c & 0x20 != 0 {
            return self.prefix(Int::Size, u32::from(c & 0x1f), 0x1f, sink);
        }
        let rep = if c & 0x10 != 0 {
            Rep::Never
        } else {
            Rep::NoIndex
        };
        self.field = Field::new(rep);
        let idx = u32::from(c & 0x0f);
        if idx == 0 {
            self.literal_name_starts(sink);
            return Ok(());
        }
        self.prefix(Int::Index(rep), idx, 0x0f, sink)
    }

    /// An integer's prefix: whole if under its maximum, else continued.
    fn prefix<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        what: Int,
        value: u32,
        max: u32,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        if value < max {
            return self.int_done(what, value, sink);
        }
        self.state = State::Int {
            what,
            acc: 0,
            shift: 0,
        };
        Ok(())
    }

    /// A continuation byte of an integer: C takes at most four, refusing
    /// the fifth as `COMPRESSION_ERROR`.
    fn int_byte(
        &mut self,
        c: u8,
        acc: u32,
        shift: u8,
        what: Int,
    ) -> Result<Option<u32>, ConnError> {
        if shift > 21 {
            return Err(self.fail(
                ErrorCode::CompressionError,
                "HPACK integer exceeds uint32 range",
            ));
        }
        let acc = acc | (u32::from(c & 0x7f) << shift);
        if c & 0x80 != 0 {
            self.state = State::Int {
                what,
                acc,
                shift: shift.saturating_add(7),
            };
            return Ok(None);
        }
        let max = match what {
            Int::Index(Rep::Indexed) => 0x7f,
            Int::Index(Rep::Incr) => 0x3f,
            Int::Index(Rep::NoIndex | Rep::Never) => 0x0f,
            Int::Size => 0x1f,
        };
        Ok(Some(acc.saturating_add(max)))
    }

    /// An integer is whole: the field's index, a name's, or a size.
    fn int_done<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        what: Int,
        value: u32,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        match what {
            Int::Size => {
                self.table
                    .resize(value)
                    .inspect_err(|e| self.failed = Some(*e))?;
                self.block.last_resize = true;
                self.state = State::Type;
                Ok(())
            }
            Int::Index(Rep::Indexed) => self.indexed_field(value, sink),
            Int::Index(_) => {
                self.name_from_index(value, sink)?;
                self.state = State::Len { part: Part::Value };
                Ok(())
            }
        }
    }

    /// The pseudo-header rules on a resolved name, and the field's
    /// place among regular ones.
    fn name_rules(&mut self, token: Option<Token>) -> Result<(), ConnError> {
        let Some(bit) = token.and_then(pseudo_bit) else {
            self.block.seen_regular = true;
            return Ok(());
        };
        if self.block.seen_regular {
            return Err(self.fail(
                ErrorCode::ProtocolError,
                if self.block.kind == Block::Trailers {
                    "Pseudoheader in trailers"
                } else {
                    "Pseudoheader after normal hdrs"
                },
            ));
        }
        if self.block.pseudo_seen & bit != 0 && bit != PSEUDO_STATUS {
            return Err(self.fail(ErrorCode::ProtocolError, "Duplicated pseudoheader"));
        }
        self.block.pseudo_seen |= bit;
        Ok(())
    }

    /// A field's name is a token, or one lws does not know: its place
    /// in the stream's table is begun.
    fn name_resolved<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        token: Option<Token>,
        name: Option<dyntable::Text>,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        self.name_rules(token)?;
        self.field.token = token;
        let Some(t) = sink else {
            self.field.name = Name::Lost;
            return Ok(());
        };
        // a literal name's bytes are in its record already; one from a
        // table is copied into a record now, in case it is unknown
        let rec = match (self.field.name, name) {
            (Name::Literal { rec }, _) => Some(rec),
            (Name::Pending | Name::Token(_) | Name::Unknown { .. } | Name::Lost, Some(text)) => {
                let rec = t.begin_record();
                for i in 0..text.len() {
                    let Some(b) = self.table.byte(text, i) else {
                        break;
                    };
                    if t.push(b).is_err() {
                        self.oversized(Some(t));
                        return Ok(());
                    }
                }
                Some(rec)
            }
            (Name::Pending | Name::Token(_) | Name::Unknown { .. } | Name::Lost, None) => None,
        };
        let placed = if let Some(tok) = token {
            // a token's: the name kept for it is dropped
            if let Some(rec) = rec {
                t.truncate(rec);
            }
            match t.start_fragment(tok) {
                Ok(_) => {
                    if tok == Token::ColonPath {
                        self.field.path = Some(Target::new());
                    }
                    Ok(Name::Token(tok))
                }
                Err(_) => Err(Sink::Full),
            }
        } else if let Some(rec) = rec {
            if t.push(b':').is_err() {
                Err(Sink::Full)
            } else {
                t.end_record_name(rec);
                Ok(Name::Unknown {
                    rec,
                    value: t.pos(),
                })
            }
        } else {
            Ok(Name::Lost)
        };
        match placed {
            Ok(n) => {
                self.field.name = n;
                Ok(())
            }
            Err(Sink::Full | Sink::Uri) => {
                self.oversized(Some(t));
                Ok(())
            }
        }
    }

    /// An indexed field (RFC 7541 6.1): name and value from the tables.
    fn indexed_field<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        index: u32,
        mut sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        let e = self
            .table
            .entry(index)
            .inspect_err(|e| self.failed = Some(*e))?;
        self.name_resolved(e.token, Some(e.name), sink.as_deref_mut())?;
        for i in 0..e.value.len() {
            let Some(b) = self.table.byte(e.value, i) else {
                break;
            };
            self.value_byte(b, sink.as_deref_mut())?;
        }
        self.value_ends(sink)
    }

    /// A literal field's name from the tables (RFC 7541 6.2.1, 6.2.2,
    /// 6.2.3 with an index).
    fn name_from_index<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        index: u32,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        let e = self
            .table
            .entry(index)
            .inspect_err(|e| self.failed = Some(*e))?;
        if self.field.rep == Rep::Incr {
            // the new entry's name, copied from the one referenced, which
            // may be the oldest and evicted as the copy makes room: the
            // copy reads each byte before the write reaches it
            self.table.begin_entry();
            for i in 0..e.name.len() {
                let Some(b) = self.table.byte(e.name, i) else {
                    break;
                };
                self.table.append(b);
            }
            self.table.name_ends(e.token);
        }
        self.name_resolved(e.token, Some(e.name), sink)
    }

    /// A literal name follows: a record is begun for it in the stream's
    /// table, as the h1 head begins one, dropped if the name turns out to
    /// be a token's.
    fn literal_name_starts<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        sink: Option<&mut HeaderTable<S>>,
    ) {
        if self.field.rep == Rep::Incr {
            self.table.begin_entry();
        }
        if let Some(t) = sink {
            let rec = t.begin_record();
            self.field.name = Name::Literal { rec };
        }
        self.state = State::Len { part: Part::Name };
    }

    /// A string's length is in.
    fn string_starts<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        part: Part,
        huff: bool,
        len: u32,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        if part == Part::Name && len == 0 {
            return Err(self.fail(ErrorCode::ProtocolError, "Zero-length header name"));
        }
        self.huff.reset();
        if len == 0 {
            return self.string_ends(part, sink);
        }
        self.state = State::Str {
            part,
            huff,
            remaining: len,
        };
        Ok(())
    }

    /// A decoded byte of a string.
    fn string_byte<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        part: Part,
        b: u8,
        table: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        let sink = if self.block.over == Over::No {
            table
        } else {
            None
        };
        match part {
            Part::Name => self.name_byte(b, sink),
            Part::Value => self.value_byte(b, sink),
        }
    }

    /// A byte of a literal name: checked as C's
    /// `lws_http_field_name_char_valid()` checks it, kept for the lookup,
    /// pushed into its record, and appended to the entry being added.
    fn name_byte<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        b: u8,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        let first = self.field.name_len == 0 && !self.field.name_long;
        if b <= 0x20 || b >= 0x7f || b.is_ascii_uppercase() || (b == b':' && !first) {
            return Err(self.fail(ErrorCode::ProtocolError, "Invalid literal hpack hdr name"));
        }
        if self.field.rep == Rep::Incr {
            self.table.append(b);
        }
        if let Some(slot) = self.field.name_buf.get_mut(self.field.name_len) {
            *slot = b;
            self.field.name_len = self.field.name_len.saturating_add(1);
        } else {
            self.field.name_long = true;
        }
        if let (Name::Literal { .. }, Some(t)) = (self.field.name, sink) {
            if t.push(b).is_err() {
                self.oversized(Some(t));
            }
        }
        Ok(())
    }

    /// A byte of a value: checked, appended to the entry being added,
    /// and written to the stream's table.
    fn value_byte<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        b: u8,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        if b == b'\r' || b == b'\n' || b == 0 {
            return Err(self.fail(ErrorCode::ProtocolError, "CR/LF/NUL in header value"));
        }
        if self.field.rep == Rep::Incr {
            self.table.append(b);
        }
        self.field.value_len = self.field.value_len.saturating_add(1);
        let Some(t) = sink else {
            return Ok(());
        };
        let r = match self.field.name {
            Name::Token(_) => match &mut self.field.path {
                Some(path) => match path.byte(b, t, None) {
                    Ok(()) => Ok(()),
                    Err(TargetFault::TooLong) => Err(Sink::Full),
                    Err(TargetFault::Uri(_)) => Err(Sink::Uri),
                },
                None => t.issue(b, None).map_err(|_| Sink::Full),
            },
            Name::Unknown { .. } => t.push(b).map_err(|_| Sink::Full),
            Name::Pending | Name::Literal { .. } | Name::Lost => Ok(()),
        };
        match r {
            Ok(()) => Ok(()),
            Err(Sink::Full) => {
                self.oversized(Some(t));
                Ok(())
            }
            Err(Sink::Uri) => Err(self.fail(ErrorCode::ProtocolError, "Evil URI")),
        }
    }

    /// A string is whole.
    fn string_ends<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        part: Part,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        match part {
            Part::Name => {
                self.literal_name_ends(sink)?;
                self.state = State::Len { part: Part::Value };
                Ok(())
            }
            Part::Value => self.value_ends(sink),
        }
    }

    /// A literal name is whole: matched against the tokens, as C feeds
    /// it to its lextable with the `:` h2 leaves out.
    fn literal_name_ends<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        let token = if self.field.name_long {
            // too long to be any token's; one starting with ':' is no
            // pseudo-header lws knows either
            if self.field.name_buf.first() == Some(&b':') {
                return Err(self.fail(ErrorCode::ProtocolError, "Unknown pseudoheader"));
            }
            None
        } else {
            let name = self
                .field
                .name_buf
                .get(..self.field.name_len)
                .unwrap_or_default();
            if name.first() == Some(&b':') {
                match token::lookup(name) {
                    Lookup::Matched(t) if t.is_pseudo() => Some(t),
                    Lookup::Matched(_) | Lookup::Prefix | Lookup::Nothing => {
                        return Err(self.fail(ErrorCode::ProtocolError, "Unknown pseudoheader"));
                    }
                }
            } else {
                let mut with_colon = [0u8; MAX_NAME + 1];
                let n = name.len();
                if let Some(d) = with_colon.get_mut(..n) {
                    d.copy_from_slice(name);
                }
                if let Some(c) = with_colon.get_mut(n) {
                    *c = b':';
                }
                match token::lookup(with_colon.get(..n.saturating_add(1)).unwrap_or_default()) {
                    Lookup::Matched(t) if is_field_name(t) => Some(t),
                    Lookup::Matched(_) | Lookup::Prefix | Lookup::Nothing => None,
                }
            }
        };
        if self.field.rep == Rep::Incr {
            self.table.name_ends(token);
        }
        self.name_resolved(token, None, sink)
    }

    /// A value is whole: the field is done, and added to the dynamic
    /// table if it is to be.
    fn value_ends<S: AsRef<[u8]> + AsMut<[u8]>>(
        &mut self,
        sink: Option<&mut HeaderTable<S>>,
    ) -> Result<(), ConnError> {
        if self.field.rep == Rep::Incr {
            self.table.end_entry();
        }
        // a request's :path, :method or :scheme may not be empty: C's
        // "Pseudoheader checks" at the block's end, here at the field's
        if self.field.value_len == 0
            && matches!(
                self.field.token,
                Some(Token::ColonPath | Token::ColonMethod | Token::ColonScheme)
            )
        {
            return Err(self.fail(ErrorCode::ProtocolError, "Pseudoheader checks"));
        }
        if let Some(t) = sink {
            let r = match self.field.name {
                Name::Token(_) => match self.field.path.take() {
                    Some(mut path) => {
                        if path.is_mid_escape() {
                            Err(Sink::Uri)
                        } else {
                            match path.end(t, None) {
                                Ok(()) => Ok(()),
                                Err(TargetFault::TooLong) => Err(Sink::Full),
                                Err(TargetFault::Uri(_)) => Err(Sink::Uri),
                            }
                        }
                    }
                    None => t
                        .issue(0, None)
                        .map(|()| t.uncount())
                        .map_err(|_| Sink::Full),
                },
                Name::Unknown { rec, value } => {
                    t.end_record_value(rec, value);
                    Ok(())
                }
                Name::Pending | Name::Literal { .. } | Name::Lost => Ok(()),
            };
            match r {
                Ok(()) => {}
                Err(Sink::Full) => self.oversized(Some(t)),
                Err(Sink::Uri) => {
                    return Err(self.fail(ErrorCode::ProtocolError, "Unterminated escape in :path"));
                }
            }
        }
        self.field = Field::new(Rep::Indexed);
        self.state = State::Type;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
