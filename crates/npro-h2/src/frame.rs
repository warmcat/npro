//! h2 frames (RFC 9113 4): the 9-byte header, the frame types and their
//! flags, the error codes, and the payloads of fixed size, each read from
//! the caller's bytes or written into its buffer.
//!
//! C parses a frame a byte at a time (`lws_h2_parser()`, `frame_state`
//! 0 to 9 through the header, `count` through the payload) so that a
//! frame may end at any read boundary.  [`HeaderBytes`] and [`Fixed`] are
//! that accumulation: fed a byte at a time, they give the header, or a
//! fixed-size payload, once it is whole.  What a connection does with a
//! frame is the connection's; here is only what the bytes say.

use core::fmt;

/// The length of a frame header: 3 bytes of length, type, flags, 4 of
/// stream id.
pub const HEADER_LEN: usize = 9;

/// The largest payload length a header can carry, 2^24 - 1.
pub const MAX_LENGTH: u32 = 0x00ff_ffff;

/// A stream's id, 31 bits; 0 is the connection itself.
///
/// ```
/// use npro_h2::frame::StreamId;
///
/// let s = StreamId::new(3).unwrap();
/// assert!(s.is_client_initiated());
/// assert!(!s.is_connection());
/// assert_eq!(StreamId::masked(0x8000_0001), StreamId::new(1).unwrap());
/// assert!(StreamId::new(0x8000_0000).is_none());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(u32);

impl StreamId {
    /// Stream 0: the connection.
    pub const CONNECTION: Self = Self(0);

    /// The largest id, 2^31 - 1.
    pub const MAX: Self = Self(0x7fff_ffff);

    /// The id `v`, if it is within 31 bits.
    #[must_use]
    pub const fn new(v: u32) -> Option<Self> {
        if v > Self::MAX.0 { None } else { Some(Self(v)) }
    }

    /// The id in the low 31 bits of `v`, the reserved bit dropped, as a
    /// header's is read (RFC 9113 4.1: the R bit is ignored).
    #[must_use]
    pub const fn masked(v: u32) -> Self {
        Self(v & Self::MAX.0)
    }

    /// The id as a number.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Whether this is stream 0, the connection.
    #[must_use]
    pub const fn is_connection(self) -> bool {
        self.0 == 0
    }

    /// Whether a client opened it: odd (RFC 9113 5.1.1).
    #[must_use]
    pub const fn is_client_initiated(self) -> bool {
        self.0 & 1 == 1
    }

    /// The next id of the same parity, if there is one: what C sets
    /// `highest_sid` to when a stream opens.
    #[must_use]
    pub const fn plus_two(self) -> Option<Self> {
        match self.0.checked_add(2) {
            Some(v) if v <= Self::MAX.0 => Some(Self(v)),
            Some(_) | None => None,
        }
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sid {}", self.0)
    }
}

/// The frame types (RFC 9113 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    /// `DATA`.
    Data = 0,
    /// `HEADERS`.
    Headers = 1,
    /// `PRIORITY`.
    Priority = 2,
    /// `RST_STREAM`.
    RstStream = 3,
    /// `SETTINGS`.
    Settings = 4,
    /// `PUSH_PROMISE`.
    PushPromise = 5,
    /// `PING`.
    Ping = 6,
    /// `GOAWAY`.
    Goaway = 7,
    /// `WINDOW_UPDATE`.
    WindowUpdate = 8,
    /// `CONTINUATION`.
    Continuation = 9,
}

impl FrameType {
    /// The type with this byte, if it is one of the ten.
    #[must_use]
    pub const fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::Data,
            1 => Self::Headers,
            2 => Self::Priority,
            3 => Self::RstStream,
            4 => Self::Settings,
            5 => Self::PushPromise,
            6 => Self::Ping,
            7 => Self::Goaway,
            8 => Self::WindowUpdate,
            9 => Self::Continuation,
            _ => return None,
        })
    }

    /// The type's byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Data => 0,
            Self::Headers => 1,
            Self::Priority => 2,
            Self::RstStream => 3,
            Self::Settings => 4,
            Self::PushPromise => 5,
            Self::Ping => 6,
            Self::Goaway => 7,
            Self::WindowUpdate => 8,
            Self::Continuation => 9,
        }
    }
}

/// A frame's type as the header has it: one of the ten, or a byte the
/// RFC leaves open, which is ignored (RFC 9113 4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// One of the ten.
    Known(FrameType),
    /// Any other type byte.
    Unknown(u8),
}

impl Kind {
    /// The kind with this byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        match FrameType::from_byte(b) {
            Some(t) => Self::Known(t),
            None => Self::Unknown(b),
        }
    }

    /// The byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Known(t) => t.byte(),
            Self::Unknown(b) => b,
        }
    }
}

/// A frame's flags.  Which bit means what depends on the type, so each is
/// named as the RFC names it, with the one bit `END_STREAM` and `ACK`
/// share.
///
/// ```
/// use npro_h2::frame::Flags;
///
/// let f = Flags::END_HEADERS | Flags::END_STREAM;
/// assert!(f.end_headers() && f.end_stream() && !f.padded());
/// assert_eq!(f.bits(), 0x05);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flags(u8);

impl Flags {
    /// No flag.
    pub const NONE: Self = Self(0);
    /// `END_STREAM`, on `DATA` and `HEADERS`.
    pub const END_STREAM: Self = Self(0x01);
    /// `ACK`, on `SETTINGS` and `PING`: the same bit as `END_STREAM`.
    pub const ACK: Self = Self(0x01);
    /// `END_HEADERS`, on `HEADERS`, `PUSH_PROMISE` and `CONTINUATION`.
    pub const END_HEADERS: Self = Self(0x04);
    /// `PADDED`, on `DATA`, `HEADERS` and `PUSH_PROMISE`.
    pub const PADDED: Self = Self(0x08);
    /// `PRIORITY`, on `HEADERS`.
    pub const PRIORITY: Self = Self(0x20);

    /// The flags with these bits.
    #[must_use]
    pub const fn from_bits(b: u8) -> Self {
        Self(b)
    }

    /// The bits.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Whether every bit of `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// `END_STREAM`.
    #[must_use]
    pub const fn end_stream(self) -> bool {
        self.contains(Self::END_STREAM)
    }

    /// `ACK`.
    #[must_use]
    pub const fn ack(self) -> bool {
        self.contains(Self::ACK)
    }

    /// `END_HEADERS`.
    #[must_use]
    pub const fn end_headers(self) -> bool {
        self.contains(Self::END_HEADERS)
    }

    /// `PADDED`.
    #[must_use]
    pub const fn padded(self) -> bool {
        self.contains(Self::PADDED)
    }

    /// `PRIORITY`.
    #[must_use]
    pub const fn priority(self) -> bool {
        self.contains(Self::PRIORITY)
    }
}

impl core::ops::BitOr for Flags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// The error codes (RFC 9113 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// `NO_ERROR`.
    NoError = 0,
    /// `PROTOCOL_ERROR`.
    ProtocolError = 1,
    /// `INTERNAL_ERROR`.
    InternalError = 2,
    /// `FLOW_CONTROL_ERROR`.
    FlowControlError = 3,
    /// `SETTINGS_TIMEOUT`.
    SettingsTimeout = 4,
    /// `STREAM_CLOSED`.
    StreamClosed = 5,
    /// `FRAME_SIZE_ERROR`.
    FrameSizeError = 6,
    /// `REFUSED_STREAM`.
    RefusedStream = 7,
    /// `CANCEL`.
    Cancel = 8,
    /// `COMPRESSION_ERROR`.
    CompressionError = 9,
    /// `CONNECT_ERROR`.
    ConnectError = 10,
    /// `ENHANCE_YOUR_CALM`.
    EnhanceYourCalm = 11,
    /// `INADEQUATE_SECURITY`.
    InadequateSecurity = 12,
    /// `HTTP_1_1_REQUIRED`.
    Http11Required = 13,
}

impl ErrorCode {
    /// The code with this value, if it is one the RFC defines; any other
    /// is to be taken as `INTERNAL_ERROR` (RFC 9113 7), which is the
    /// caller's to decide.
    #[must_use]
    pub const fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            0 => Self::NoError,
            1 => Self::ProtocolError,
            2 => Self::InternalError,
            3 => Self::FlowControlError,
            4 => Self::SettingsTimeout,
            5 => Self::StreamClosed,
            6 => Self::FrameSizeError,
            7 => Self::RefusedStream,
            8 => Self::Cancel,
            9 => Self::CompressionError,
            10 => Self::ConnectError,
            11 => Self::EnhanceYourCalm,
            12 => Self::InadequateSecurity,
            13 => Self::Http11Required,
            _ => return None,
        })
    }

    /// The code's value.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        match self {
            Self::NoError => 0,
            Self::ProtocolError => 1,
            Self::InternalError => 2,
            Self::FlowControlError => 3,
            Self::SettingsTimeout => 4,
            Self::StreamClosed => 5,
            Self::FrameSizeError => 6,
            Self::RefusedStream => 7,
            Self::Cancel => 8,
            Self::CompressionError => 9,
            Self::ConnectError => 10,
            Self::EnhanceYourCalm => 11,
            Self::InadequateSecurity => 12,
            Self::Http11Required => 13,
        }
    }

    /// The code's name, as the RFC spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NoError => "NO_ERROR",
            Self::ProtocolError => "PROTOCOL_ERROR",
            Self::InternalError => "INTERNAL_ERROR",
            Self::FlowControlError => "FLOW_CONTROL_ERROR",
            Self::SettingsTimeout => "SETTINGS_TIMEOUT",
            Self::StreamClosed => "STREAM_CLOSED",
            Self::FrameSizeError => "FRAME_SIZE_ERROR",
            Self::RefusedStream => "REFUSED_STREAM",
            Self::Cancel => "CANCEL",
            Self::CompressionError => "COMPRESSION_ERROR",
            Self::ConnectError => "CONNECT_ERROR",
            Self::EnhanceYourCalm => "ENHANCE_YOUR_CALM",
            Self::InadequateSecurity => "INADEQUATE_SECURITY",
            Self::Http11Required => "HTTP_1_1_REQUIRED",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The output buffer cannot hold what is to be written; nothing was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooSmall;

impl fmt::Display for TooSmall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the buffer is too small for the frame")
    }
}

impl core::error::Error for TooSmall {}

/// A frame header (RFC 9113 4.1).
///
/// ```
/// use npro_h2::frame::{Flags, FrameType, Header, Kind, StreamId};
///
/// // the `SETTINGS` ACK of C's transcripts
/// let h = Header::parse(&[0, 0, 0, 4, 1, 0, 0, 0, 0]);
/// assert_eq!(h.kind, Kind::Known(FrameType::Settings));
/// assert!(h.flags.ack());
/// assert_eq!((h.length, h.stream), (0, StreamId::CONNECTION));
///
/// let mut out = [0; 9];
/// h.write(&mut out)?;
/// assert_eq!(out, [0, 0, 0, 4, 1, 0, 0, 0, 0]);
/// # Ok::<(), npro_h2::frame::TooSmall>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Header {
    /// The payload's length, 24 bits.
    pub length: u32,
    /// The type.
    pub kind: Kind,
    /// The flags.
    pub flags: Flags,
    /// The stream, its reserved bit dropped.
    pub stream: StreamId,
}

impl Header {
    /// The header these nine bytes are.
    #[must_use]
    pub const fn parse(b: &[u8; HEADER_LEN]) -> Self {
        let length = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        let sid = u32::from_be_bytes([b[5], b[6], b[7], b[8]]);
        Self {
            length,
            kind: Kind::from_byte(b[3]),
            flags: Flags::from_bits(b[4]),
            stream: StreamId::masked(sid),
        }
    }

    /// Writes the header at the start of `out`.
    ///
    /// # Errors
    ///
    /// [`TooSmall`] if `out` is shorter than [`HEADER_LEN`], or the
    /// length is over [`MAX_LENGTH`]; nothing is written then.
    pub fn write(&self, out: &mut [u8]) -> Result<(), TooSmall> {
        if self.length > MAX_LENGTH {
            return Err(TooSmall);
        }
        let out: &mut [u8; HEADER_LEN] = out
            .get_mut(..HEADER_LEN)
            .and_then(|o| o.try_into().ok())
            .ok_or(TooSmall)?;
        let len = self.length.to_be_bytes();
        let sid = self.stream.value().to_be_bytes();
        *out = [
            len[1],
            len[2],
            len[3],
            self.kind.byte(),
            self.flags.bits(),
            sid[0],
            sid[1],
            sid[2],
            sid[3],
        ];
        Ok(())
    }
}

/// A frame header gathered a byte at a time: C's `frame_state`.
///
/// ```
/// use npro_h2::frame::{FrameType, HeaderBytes, Kind};
///
/// let mut hb = HeaderBytes::new();
/// let bytes = [0, 0, 8, 6, 0, 0, 0, 0, 0];
/// let mut got = None;
/// for b in bytes {
///     assert!(got.is_none());
///     got = hb.feed(b);
/// }
/// let h = got.unwrap();
/// assert_eq!((h.kind, h.length), (Kind::Known(FrameType::Ping), 8));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeaderBytes {
    buf: [u8; HEADER_LEN],
    n: u8,
}

impl HeaderBytes {
    /// Nothing gathered yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; HEADER_LEN],
            n: 0,
        }
    }

    /// How many of the nine bytes are in.
    #[must_use]
    pub fn len(&self) -> usize {
        usize::from(self.n)
    }

    /// Whether nothing is in.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Takes the next byte; the header once it is whole, and then nothing
    /// is gathered again.
    pub fn feed(&mut self, c: u8) -> Option<Header> {
        let slot = self.buf.get_mut(usize::from(self.n))?;
        *slot = c;
        self.n = self.n.saturating_add(1);
        if usize::from(self.n) == HEADER_LEN {
            self.n = 0;
            Some(Header::parse(&self.buf))
        } else {
            None
        }
    }
}

/// A payload of fixed size `N` gathered a byte at a time, as C gathers a
/// `SETTINGS` entry, a `PING` or a `WINDOW_UPDATE`.
///
/// ```
/// use npro_h2::frame::Fixed;
///
/// let mut f: Fixed<4> = Fixed::new();
/// assert_eq!(f.feed(0), None);
/// assert_eq!(f.feed(4), None);
/// assert_eq!(f.feed(0), None);
/// assert_eq!(f.feed(0), Some([0, 4, 0, 0]));
/// // and it starts again
/// assert_eq!(f.feed(9), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fixed<const N: usize> {
    buf: [u8; N],
    n: u8,
}

impl<const N: usize> Default for Fixed<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Fixed<N> {
    /// Nothing gathered yet.  `N` is at most 255.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: [0; N], n: 0 }
    }

    /// Takes the next byte; the payload once it is whole, after which the
    /// next byte starts another.
    pub fn feed(&mut self, c: u8) -> Option<[u8; N]> {
        let slot = self.buf.get_mut(usize::from(self.n))?;
        *slot = c;
        self.n = self.n.saturating_add(1);
        if usize::from(self.n) >= N {
            self.n = 0;
            Some(self.buf)
        } else {
            None
        }
    }

    /// Whether a payload is part way in.
    #[must_use]
    pub const fn is_mid_way(&self) -> bool {
        self.n != 0
    }
}

/// A `PRIORITY` payload, or a `HEADERS` frame's priority preamble (RFC 9113
/// 6.3): parsed and otherwise ignored, as C ignores it, but for the
/// dependency, which may not be the stream itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority {
    /// The E bit.
    pub exclusive: bool,
    /// The stream depended on.
    pub dependency: StreamId,
    /// The weight, 1 to 256 less one.
    pub weight: u8,
}

impl Priority {
    /// The priority these five bytes are.
    #[must_use]
    pub const fn parse(b: &[u8; 5]) -> Self {
        let dep = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        Self {
            exclusive: dep & 0x8000_0000 != 0,
            dependency: StreamId::masked(dep),
            weight: b[4],
        }
    }
}

/// A `WINDOW_UPDATE` payload's increment (RFC 9113 6.9): 31 bits, the
/// reserved bit dropped.
#[must_use]
pub const fn window_increment(b: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*b) & 0x7fff_ffff
}

/// An `RST_STREAM` payload's error code (RFC 9113 6.4), as the peer sent
/// it: [`ErrorCode::from_u32`] says whether it is one the RFC defines.
#[must_use]
pub const fn error_code(b: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*b)
}

/// How much of a padded frame's payload is its own, given the length and
/// the pad length byte (RFC 9113 6.1): the length less the byte itself
/// and the padding.
///
/// ```
/// use npro_h2::frame::padded_body;
///
/// assert_eq!(padded_body(10, 3), Some(6));
/// assert_eq!(padded_body(10, 9), Some(0));
/// // padding longer than the payload holds: a connection error
/// assert_eq!(padded_body(10, 10), None);
/// ```
#[must_use]
pub fn padded_body(length: u32, pad_length: u8) -> Option<u32> {
    length.checked_sub(1)?.checked_sub(u32::from(pad_length))
}

/// Writes a whole frame, header and `payload`, at the start of `out`,
/// returning how much of `out` it used.
///
/// ```
/// use npro_h2::frame::{write_frame, Flags, FrameType, StreamId};
///
/// let mut out = [0; 32];
/// let n = write_frame(&mut out, FrameType::Ping, Flags::ACK, StreamId::CONNECTION, &[1; 8])?;
/// assert_eq!(&out[..n], [0, 0, 8, 6, 1, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1]);
/// # Ok::<(), npro_h2::frame::TooSmall>(())
/// ```
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold both, or the payload is longer than
/// [`MAX_LENGTH`]; nothing is written then.
pub fn write_frame(
    out: &mut [u8],
    kind: FrameType,
    flags: Flags,
    stream: StreamId,
    payload: &[u8],
) -> Result<usize, TooSmall> {
    let length = u32::try_from(payload.len()).map_err(|_| TooSmall)?;
    let total = HEADER_LEN.checked_add(payload.len()).ok_or(TooSmall)?;
    let dst = out.get_mut(..total).ok_or(TooSmall)?;
    let (head, body) = dst.split_at_mut(HEADER_LEN);
    Header {
        length,
        kind: Kind::Known(kind),
        flags,
        stream,
    }
    .write(head)?;
    body.copy_from_slice(payload);
    Ok(total)
}

/// Writes a `SETTINGS` ACK.
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold it.
pub fn write_settings_ack(out: &mut [u8]) -> Result<usize, TooSmall> {
    write_frame(
        out,
        FrameType::Settings,
        Flags::ACK,
        StreamId::CONNECTION,
        &[],
    )
}

/// Writes a `PING`, or with `ack` the PONG answering one, carrying
/// `payload`.
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold it.
pub fn write_ping(out: &mut [u8], ack: bool, payload: &[u8; 8]) -> Result<usize, TooSmall> {
    let flags = if ack { Flags::ACK } else { Flags::NONE };
    write_frame(out, FrameType::Ping, flags, StreamId::CONNECTION, payload)
}

/// Writes an `RST_STREAM` of `stream` with `code`.
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold it.
pub fn write_rst_stream(
    out: &mut [u8],
    stream: StreamId,
    code: ErrorCode,
) -> Result<usize, TooSmall> {
    write_frame(
        out,
        FrameType::RstStream,
        Flags::NONE,
        stream,
        &code.to_u32().to_be_bytes(),
    )
}

/// Writes a `WINDOW_UPDATE` of `stream` (the connection's for stream 0)
/// by `increment`, which is kept to 31 bits as C keeps it.
///
/// ```
/// use npro_h2::frame::{write_window_update, StreamId};
///
/// // the stream grant C's transcripts show at a stream's `HEADERS`
/// let mut out = [0; 13];
/// let n = write_window_update(&mut out, StreamId::new(1).unwrap(), 0x40000)?;
/// assert_eq!(&out[..n], [0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 4, 0, 0]);
/// # Ok::<(), npro_h2::frame::TooSmall>(())
/// ```
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold it.
pub fn write_window_update(
    out: &mut [u8],
    stream: StreamId,
    increment: u32,
) -> Result<usize, TooSmall> {
    write_frame(
        out,
        FrameType::WindowUpdate,
        Flags::NONE,
        stream,
        &(increment & 0x7fff_ffff).to_be_bytes(),
    )
}

/// The most of a `GOAWAY`'s reason that is sent: C keeps 31 bytes of it.
pub const MAX_GOAWAY_REASON: usize = 31;

/// Writes a `GOAWAY` naming `last_stream` and `code`, with the first
/// [`MAX_GOAWAY_REASON`] bytes of `reason` as its debug data.
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold it.
pub fn write_goaway(
    out: &mut [u8],
    last_stream: StreamId,
    code: ErrorCode,
    reason: &[u8],
) -> Result<usize, TooSmall> {
    let reason = reason.get(..MAX_GOAWAY_REASON).unwrap_or(reason);
    let mut payload = [0u8; 8 + MAX_GOAWAY_REASON];
    let (fixed, text) = payload.split_at_mut(8);
    fixed.copy_from_slice(
        &[
            last_stream.value().to_be_bytes(),
            code.to_u32().to_be_bytes(),
        ]
        .concat_arrays(),
    );
    text.get_mut(..reason.len())
        .ok_or(TooSmall)?
        .copy_from_slice(reason);
    let len = 8usize.checked_add(reason.len()).ok_or(TooSmall)?;
    write_frame(
        out,
        FrameType::Goaway,
        Flags::NONE,
        StreamId::CONNECTION,
        payload.get(..len).ok_or(TooSmall)?,
    )
}

/// Writes a header `block` for `stream` as a HEADERS frame and the
/// CONTINUATION frames it needs, none longer than `max_frame`, the
/// peer's `MAX_FRAME_SIZE`: `END_HEADERS` on the last, `END_STREAM` on
/// the first if `end_stream`.  C sends one HEADERS whatever its length;
/// the port splits at the peer's size, as the RFC requires.
///
/// ```
/// use npro_h2::frame::{write_header_block, StreamId};
///
/// let mut out = [0; 64];
/// let n = write_header_block(&mut out, StreamId::new(1).unwrap(), &[1, 2, 3, 4, 5], 2, false)?;
/// // 2 + 2 + 1 bytes, in three frames
/// assert_eq!(n, 3 * 9 + 5);
/// assert_eq!(&out[..11], [0, 0, 2, 1, 0, 0, 0, 0, 1, 1, 2]);
/// assert_eq!(&out[22..], [0, 0, 1, 9, 4, 0, 0, 0, 1, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
/// # Ok::<(), npro_h2::frame::TooSmall>(())
/// ```
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold every frame, or `max_frame` is 0;
/// what was written is scratch then.
pub fn write_header_block(
    out: &mut [u8],
    stream: StreamId,
    block: &[u8],
    max_frame: u32,
    end_stream: bool,
) -> Result<usize, TooSmall> {
    let max = usize::try_from(max_frame).map_err(|_| TooSmall)?;
    if max == 0 {
        return Err(TooSmall);
    }
    let mut at = 0usize;
    let mut first = true;
    let mut rest = block;
    loop {
        let take = rest.len().min(max);
        let (piece, after) = rest.split_at(take);
        let last = after.is_empty();
        let kind = if first {
            FrameType::Headers
        } else {
            FrameType::Continuation
        };
        let mut flags = Flags::NONE;
        if first && end_stream {
            flags = flags | Flags::END_STREAM;
        }
        if last {
            flags = flags | Flags::END_HEADERS;
        }
        let room = out.get_mut(at..).ok_or(TooSmall)?;
        let n = write_frame(room, kind, flags, stream, piece)?;
        at = at.checked_add(n).ok_or(TooSmall)?;
        if last {
            return Ok(at);
        }
        first = false;
        rest = after;
    }
}

/// Two four-byte arrays as one of eight.
trait ConcatArrays {
    fn concat_arrays(&self) -> [u8; 8];
}

impl ConcatArrays for [[u8; 4]; 2] {
    fn concat_arrays(&self) -> [u8; 8] {
        let [a, b] = *self;
        [a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]]
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;

    #[test]
    fn a_header_round_trips_with_its_reserved_bit_dropped() {
        let bytes = [0x12, 0x34, 0x56, 1, 0x25, 0x80, 0, 0, 7];
        let h = Header::parse(&bytes);
        assert_eq!(h.length, 0x12_3456);
        assert_eq!(h.kind, Kind::Known(FrameType::Headers));
        assert!(h.flags.end_stream() && h.flags.end_headers() && h.flags.priority());
        assert_eq!(h.stream, StreamId::new(7).unwrap());
        let mut out = [0; 9];
        h.write(&mut out).unwrap();
        assert_eq!(out, [0x12, 0x34, 0x56, 1, 0x25, 0, 0, 0, 7]);
    }

    #[test]
    fn an_unknown_type_is_kept_as_its_byte() {
        let h = Header::parse(&[0, 0, 0, 0xff, 0, 0, 0, 0, 0]);
        assert_eq!(h.kind, Kind::Unknown(0xff));
        assert_eq!(h.kind.byte(), 0xff);
        for b in 0..=9 {
            assert_eq!(
                Kind::from_byte(b),
                Kind::Known(FrameType::from_byte(b).unwrap())
            );
        }
        assert_eq!(FrameType::from_byte(10), None);
    }

    #[test]
    fn a_short_buffer_or_a_long_length_is_refused_untouched() {
        let h = Header::parse(&[0, 0, 1, 0, 0, 0, 0, 0, 1]);
        let mut short = [0xaa; 8];
        assert_eq!(h.write(&mut short), Err(TooSmall));
        assert_eq!(short, [0xaa; 8]);
        let mut nine = [0xaa; 9];
        let big = Header {
            length: MAX_LENGTH + 1,
            ..h
        };
        assert_eq!(big.write(&mut nine), Err(TooSmall));
        assert_eq!(nine, [0xaa; 9]);
        let mut twenty = [0; 20];
        assert_eq!(
            write_frame(
                &mut twenty,
                FrameType::Data,
                Flags::NONE,
                StreamId::CONNECTION,
                &[0; 12]
            ),
            Err(TooSmall)
        );
        assert_eq!(twenty, [0; 20]);
    }

    #[test]
    fn header_bytes_gather_nine_and_start_again() {
        let mut hb = HeaderBytes::new();
        assert!(hb.is_empty());
        for (i, b) in [0u8, 0, 0, 4, 0, 0, 0, 0, 0].into_iter().enumerate() {
            assert_eq!(hb.len(), i);
            let got = hb.feed(b);
            assert_eq!(got.is_some(), i == 8, "{i}");
        }
        assert!(hb.is_empty());
        assert_eq!(hb.feed(0), None);
        assert_eq!(hb.len(), 1);
    }

    #[test]
    fn every_error_code_round_trips_and_the_rest_are_none() {
        for v in 0..=13 {
            let c = ErrorCode::from_u32(v).unwrap();
            assert_eq!(c.to_u32(), v);
            assert_eq!(ErrorCode::from_u32(v).map(ErrorCode::name), Some(c.name()));
        }
        assert_eq!(ErrorCode::from_u32(14), None);
        assert_eq!(ErrorCode::from_u32(u32::MAX), None);
        assert_eq!(
            alloc::format!("{}", ErrorCode::EnhanceYourCalm),
            "ENHANCE_YOUR_CALM"
        );
    }

    #[test]
    fn stream_ids() {
        assert_eq!(StreamId::new(0), Some(StreamId::CONNECTION));
        assert_eq!(StreamId::new(0x7fff_ffff), Some(StreamId::MAX));
        assert_eq!(StreamId::MAX.plus_two(), None);
        assert_eq!(
            StreamId::new(0x7fff_fffd).unwrap().plus_two(),
            Some(StreamId::MAX)
        );
        assert_eq!(StreamId::new(1).unwrap().plus_two(), StreamId::new(3));
        assert!(!StreamId::new(2).unwrap().is_client_initiated());
        assert_eq!(alloc::format!("{}", StreamId::new(5).unwrap()), "sid 5");
    }

    #[test]
    fn the_fixed_payloads() {
        let p = Priority::parse(&[0x80, 0, 0, 3, 15]);
        assert_eq!(
            p,
            Priority {
                exclusive: true,
                dependency: StreamId::new(3).unwrap(),
                weight: 15
            }
        );
        assert_eq!(window_increment(&[0xff, 0xff, 0xff, 0xff]), 0x7fff_ffff);
        assert_eq!(error_code(&[0, 0, 0, 8]), 8);
        assert_eq!(padded_body(0, 0), None);
        assert_eq!(padded_body(1, 0), Some(0));
        assert_eq!(padded_body(1, 1), None);
    }

    #[test]
    fn a_header_block_is_split_at_the_peers_frame_size() {
        let sid = StreamId::new(3).unwrap();
        let mut out = [0; 128];
        // whole in one HEADERS, with END_STREAM and END_HEADERS
        let n = write_header_block(&mut out, sid, &[7; 10], 16384, true).unwrap();
        assert_eq!(n, 19);
        assert_eq!(&out[..9], [0, 0, 10, 1, 0x05, 0, 0, 0, 3]);
        // an empty block is one empty HEADERS
        let empty = write_header_block(&mut out, sid, &[], 16384, false).unwrap();
        assert_eq!(&out[..empty], [0, 0, 0, 1, 0x04, 0, 0, 0, 3]);
        // exactly the frame size: one frame, not an empty CONTINUATION
        let exact = write_header_block(&mut out, sid, &[7; 16], 16, false).unwrap();
        assert_eq!(exact, 25);
        // one over: two
        let split = write_header_block(&mut out, sid, &[7; 17], 16, true).unwrap();
        assert_eq!(split, 9 + 16 + 9 + 1);
        assert_eq!(&out[..9], [0, 0, 16, 1, 0x01, 0, 0, 0, 3]);
        assert_eq!(&out[25..34], [0, 0, 1, 9, 0x04, 0, 0, 0, 3]);
        assert_eq!(
            write_header_block(&mut out[..30], sid, &[7; 17], 16, true),
            Err(TooSmall)
        );
        assert_eq!(
            write_header_block(&mut out, sid, &[7; 17], 0, true),
            Err(TooSmall)
        );
    }

    #[test]
    fn the_frames_a_server_sends() {
        let mut out = [0; 64];
        let ack = write_settings_ack(&mut out).unwrap();
        assert_eq!(&out[..ack], [0, 0, 0, 4, 1, 0, 0, 0, 0]);
        let ping = write_ping(&mut out, false, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        assert_eq!(
            &out[..ping],
            [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        let rst =
            write_rst_stream(&mut out, StreamId::new(1).unwrap(), ErrorCode::NoError).unwrap();
        // the transcripts' RST_STREAM NO_ERROR on sid 1
        assert_eq!(&out[..rst], [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        let wu = write_window_update(&mut out, StreamId::CONNECTION, 0xffff_ffff).unwrap();
        assert_eq!(
            &out[..wu],
            [0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff]
        );
        let ga = write_goaway(
            &mut out,
            StreamId::new(5).unwrap(),
            ErrorCode::ProtocolError,
            b"Even Stream ID",
        )
        .unwrap();
        assert_eq!(
            &out[..17],
            [0, 0, 22, 7, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1]
        );
        assert_eq!(&out[17..ga], b"Even Stream ID");
        // a reason is cut to what C keeps of it
        let long = [b'x'; 40];
        let cut = write_goaway(&mut out, StreamId::CONNECTION, ErrorCode::NoError, &long).unwrap();
        assert_eq!(cut, 9 + 8 + MAX_GOAWAY_REASON);
    }
}
