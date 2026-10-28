//! The SETTINGS parameters (RFC 9113 6.5): the peer's as it sends them,
//! ours as C's stock values have them, the checks C makes on what the
//! peer sends (`lws_h2_settings()`), our SETTINGS frame, and the
//! `HTTP2-Settings` of an h2c upgrade.
//!
//! A settings frame is applied an entry at a time as its bytes arrive, as
//! C applies it, so a bad entry is refused where it lies and what came
//! before it stands.

use npro_core::base64::{self, Alphabet};

use crate::frame::{self, ErrorCode, Fixed, Flags, FrameType, StreamId, TooSmall};

/// The parameters' ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Id {
    /// `SETTINGS_HEADER_TABLE_SIZE` (1): the hpack dynamic table of the
    /// sender's decoder.
    HeaderTableSize,
    /// `SETTINGS_ENABLE_PUSH` (2).
    EnablePush,
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` (3).
    MaxConcurrentStreams,
    /// `SETTINGS_INITIAL_WINDOW_SIZE` (4).
    InitialWindowSize,
    /// `SETTINGS_MAX_FRAME_SIZE` (5).
    MaxFrameSize,
    /// `SETTINGS_MAX_HEADER_LIST_SIZE` (6).
    MaxHeaderListSize,
    /// Id 7, reserved; C stores it.
    Reserved7,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL` (8, RFC 8441).
    EnableConnectProtocol,
}

impl Id {
    /// Every id, in order.
    pub const ALL: [Self; 8] = [
        Self::HeaderTableSize,
        Self::EnablePush,
        Self::MaxConcurrentStreams,
        Self::InitialWindowSize,
        Self::MaxFrameSize,
        Self::MaxHeaderListSize,
        Self::Reserved7,
        Self::EnableConnectProtocol,
    ];

    /// The id with this number, if it is one that is kept; 0 and 9 up
    /// are ignored (RFC 9113 6.5.2).
    #[must_use]
    pub const fn from_u16(v: u16) -> Option<Self> {
        Some(match v {
            1 => Self::HeaderTableSize,
            2 => Self::EnablePush,
            3 => Self::MaxConcurrentStreams,
            4 => Self::InitialWindowSize,
            5 => Self::MaxFrameSize,
            6 => Self::MaxHeaderListSize,
            7 => Self::Reserved7,
            8 => Self::EnableConnectProtocol,
            _ => return None,
        })
    }

    /// The id's number.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::HeaderTableSize => 1,
            Self::EnablePush => 2,
            Self::MaxConcurrentStreams => 3,
            Self::InitialWindowSize => 4,
            Self::MaxFrameSize => 5,
            Self::MaxHeaderListSize => 6,
            Self::Reserved7 => 7,
            Self::EnableConnectProtocol => 8,
        }
    }

    const fn slot(self) -> usize {
        match self {
            Self::HeaderTableSize => 0,
            Self::EnablePush => 1,
            Self::MaxConcurrentStreams => 2,
            Self::InitialWindowSize => 3,
            Self::MaxFrameSize => 4,
            Self::MaxHeaderListSize => 5,
            Self::Reserved7 => 6,
            Self::EnableConnectProtocol => 7,
        }
    }
}

/// One entry of a `SETTINGS` payload: six bytes, an id and a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The id, as sent.
    pub id: u16,
    /// The value.
    pub value: u32,
}

impl Entry {
    /// The entry these six bytes are.
    #[must_use]
    pub const fn parse(b: &[u8; 6]) -> Self {
        Self {
            id: u16::from_be_bytes([b[0], b[1]]),
            value: u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
        }
    }

    /// The entry's six bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 6] {
        let id = self.id.to_be_bytes();
        let v = self.value.to_be_bytes();
        [id[0], id[1], v[0], v[1], v[2], v[3]]
    }
}

/// A `SETTINGS` payload gathered an entry at a time.
pub type EntryBytes = Fixed<6>;

/// A set of the eight parameters.
///
/// ```
/// use npro_h2::settings::{Id, Settings};
///
/// let peer = Settings::DEFAULTS;
/// assert_eq!(peer.get(Id::InitialWindowSize), 65535);
/// let ours = Settings::STOCK;
/// assert_eq!(ours.get(Id::MaxConcurrentStreams), 24);
/// assert_eq!(ours.get(Id::InitialWindowSize), 0);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Settings {
    s: [u32; 8],
}

impl Settings {
    /// The RFC's initial values (RFC 9113 6.5.2), which are the peer's
    /// until it says otherwise: C's `lws_h2_defaults`.
    pub const DEFAULTS: Self = Self {
        s: [4096, 1, 0x7fff_ffff, 65535, 16384, 0x7fff_ffff, 0, 0],
    };

    /// C's stock values for its own side (`lws_h2_stock_settings`): a
    /// 65536-byte decoder table, no push, 24 streams, an initial window
    /// of 0 (the window is granted by `WINDOW_UPDATE` instead), the RFC's
    /// frame size, a 65536-byte header list, and the extended CONNECT.
    pub const STOCK: Self = Self {
        s: [65536, 0, 24, 0, 16384, 65536, 0, 1],
    };

    /// The value of `id`.
    #[must_use]
    pub fn get(&self, id: Id) -> u32 {
        self.s.get(id.slot()).copied().unwrap_or(0)
    }

    /// Sets `id` to `value`, with no check: for our own settings, whose
    /// values are the configuration's.
    pub fn set(&mut self, id: Id, value: u32) {
        if let Some(s) = self.s.get_mut(id.slot()) {
            *s = value;
        }
    }

    /// Whether `MAX_CONCURRENT_STREAMS` etc. differ from the RFC's
    /// initial values: the entries our `SETTINGS` frame carries, in id
    /// order, as C sends only what differs.
    pub fn differing(&self) -> impl Iterator<Item = Entry> + '_ {
        Id::ALL.into_iter().filter_map(move |id| {
            let value = self.get(id);
            (value != Self::DEFAULTS.get(id)).then_some(Entry {
                id: id.to_u16(),
                value,
            })
        })
    }

    /// Takes one entry the peer sent, with `ours` to check it against, as
    /// C's `lws_h2_settings()` does: `ENABLE_PUSH` over 1 is
    /// `PROTOCOL_ERROR`; `MAX_FRAME_SIZE` under our own, or over 2^24 - 1,
    /// `PROTOCOL_ERROR`; `INITIAL_WINDOW_SIZE` over 2^31 - 1
    /// `FLOW_CONTROL_ERROR`, and otherwise the change applies to every
    /// stream's credit, so the delta is given back; an id of 0 or over 8
    /// is ignored.
    ///
    /// ```
    /// use npro_h2::settings::{Applied, Entry, Id, Settings};
    ///
    /// let mut peer = Settings::DEFAULTS;
    /// let a = peer.apply(Entry { id: 4, value: 65536 }, &Settings::STOCK)?;
    /// assert_eq!(a, Applied::InitialWindowDelta(1));
    /// assert_eq!(peer.get(Id::InitialWindowSize), 65536);
    /// assert_eq!(peer.apply(Entry { id: 99, value: 1 }, &Settings::STOCK)?, Applied::Ignored);
    /// assert!(peer.apply(Entry { id: 2, value: 2 }, &Settings::STOCK).is_err());
    /// # Ok::<(), npro_h2::settings::Refused>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Refused`], the connection error to answer with; the entry is not
    /// kept.
    pub fn apply(&mut self, e: Entry, ours: &Self) -> Result<Applied, Refused> {
        let Some(id) = Id::from_u16(e.id) else {
            return Ok(Applied::Ignored);
        };
        let applied = match id {
            Id::EnablePush if e.value > 1 => {
                return Err(Refused {
                    code: ErrorCode::ProtocolError,
                    reason: "ENABLE_PUSH invalid",
                });
            }
            Id::InitialWindowSize if e.value > 0x7fff_ffff => {
                return Err(Refused {
                    code: ErrorCode::FlowControlError,
                    reason: "Initial Window beyond max",
                });
            }
            Id::InitialWindowSize => {
                let delta = i64::from(e.value).saturating_sub(i64::from(self.get(id)));
                Applied::InitialWindowDelta(delta)
            }
            Id::MaxFrameSize if e.value < ours.get(Id::MaxFrameSize) => {
                return Err(Refused {
                    code: ErrorCode::ProtocolError,
                    reason: "Frame size < initial",
                });
            }
            Id::MaxFrameSize if e.value > frame::MAX_LENGTH => {
                return Err(Refused {
                    code: ErrorCode::ProtocolError,
                    reason: "Settings Frame size above max",
                });
            }
            Id::HeaderTableSize
            | Id::EnablePush
            | Id::MaxConcurrentStreams
            | Id::MaxFrameSize
            | Id::MaxHeaderListSize
            | Id::Reserved7
            | Id::EnableConnectProtocol => Applied::Stored,
        };
        self.set(id, e.value);
        Ok(applied)
    }
}

/// What applying an entry came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Applied {
    /// Kept.
    Stored,
    /// An id that is not kept.
    Ignored,
    /// `INITIAL_WINDOW_SIZE` changed by this much: every stream's send
    /// credit moves by it (RFC 9113 6.9.2), and C refuses a credit that
    /// leaves i32 as `FLOW_CONTROL_ERROR`.
    InitialWindowDelta(i64),
}

/// A connection error: the GOAWAY's code and the reason C sends as its
/// debug data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The code.
    pub code: ErrorCode,
    /// The reason.
    pub reason: &'static str,
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl core::error::Error for Refused {}

/// The most entries our `SETTINGS` frame carries.
const MAX_ENTRIES: usize = 8;

/// Writes our `SETTINGS` frame at the start of `out`: the entries differing
/// from the RFC's initial values, in id order.  With [`Settings::STOCK`]
/// that is the 36-byte payload C's transcripts show.
///
/// ```
/// use npro_h2::settings::{write_settings, Settings};
///
/// let mut out = [0; 64];
/// let n = write_settings(&mut out, &Settings::STOCK)?;
/// assert_eq!(n, 9 + 36);
/// assert_eq!(&out[..9], [0, 0, 36, 4, 0, 0, 0, 0, 0]);
/// assert_eq!(&out[9..15], [0, 1, 0, 1, 0, 0]);
/// # Ok::<(), npro_h2::frame::TooSmall>(())
/// ```
///
/// # Errors
///
/// [`TooSmall`] if `out` cannot hold it.
pub fn write_settings(out: &mut [u8], ours: &Settings) -> Result<usize, TooSmall> {
    let mut payload = [0u8; MAX_ENTRIES * 6];
    let mut len = 0usize;
    for e in ours.differing() {
        let end = len.checked_add(6).ok_or(TooSmall)?;
        payload
            .get_mut(len..end)
            .ok_or(TooSmall)?
            .copy_from_slice(&e.to_bytes());
        len = end;
    }
    frame::write_frame(
        out,
        FrameType::Settings,
        Flags::NONE,
        StreamId::CONNECTION,
        payload.get(..len).ok_or(TooSmall)?,
    )
}

/// The most an `HTTP2-Settings` field decodes to: C's `tbuf[128]`; a
/// longer one closes the connection.
pub const MAX_HTTP2_SETTINGS: usize = 128;

/// Why an `HTTP2-Settings` field was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Http2SettingsError {
    /// Not base64url, or longer than [`MAX_HTTP2_SETTINGS`] decoded.
    Encoding,
    /// Not a whole number of entries.
    Length,
    /// An entry C refuses, with the verdict it would give.
    Entry(Refused),
}

impl core::fmt::Display for Http2SettingsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Encoding => f.write_str("HTTP2-Settings is not base64url, or too long"),
            Self::Length => f.write_str("HTTP2-Settings is not whole entries"),
            Self::Entry(r) => write!(f, "HTTP2-Settings entry refused: {r}"),
        }
    }
}

impl core::error::Error for Http2SettingsError {}

/// Takes the `HTTP2-Settings` of an h2c upgrade (RFC 9113 3.2.1, which
/// RFC 9113 deprecates and C still takes): base64url, no padding, a
/// `SETTINGS` payload, applied to `peer` as a SETTINGS frame would be, with
/// no ACK owed for it.
///
/// ```
/// use npro_h2::settings::{http2_settings, Id, Settings};
///
/// // the h2c-upgrade transcript's: MAX_CONCURRENT_STREAMS 100
/// let mut peer = Settings::DEFAULTS;
/// http2_settings(b"AAMAAABk", &mut peer, &Settings::STOCK)?;
/// assert_eq!(peer.get(Id::MaxConcurrentStreams), 100);
/// # Ok::<(), npro_h2::settings::Http2SettingsError>(())
/// ```
///
/// # Errors
///
/// [`Http2SettingsError`]; entries before a refused one are kept, as C
/// keeps them.
pub fn http2_settings(
    field: &[u8],
    peer: &mut Settings,
    ours: &Settings,
) -> Result<(), Http2SettingsError> {
    let mut buf = [0u8; MAX_HTTP2_SETTINGS];
    let n =
        base64::decode(field, &mut buf, Alphabet::Url).map_err(|_| Http2SettingsError::Encoding)?;
    let bytes = buf.get(..n).ok_or(Http2SettingsError::Encoding)?;
    if n % 6 != 0 {
        return Err(Http2SettingsError::Length);
    }
    for chunk in bytes.chunks_exact(6) {
        let six: &[u8; 6] = chunk.try_into().map_err(|_| Http2SettingsError::Length)?;
        peer.apply(Entry::parse(six), ours)
            .map_err(Http2SettingsError::Entry)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stock_settings_frame_is_cs_36_bytes() {
        // from h2-oversized-headers: the server's first frame
        let want = [
            0x00, 0x00, 0x24, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, //
            0x00, 0x01, 0x00, 0x01, 0x00, 0x00, //
            0x00, 0x02, 0x00, 0x00, 0x00, 0x00, //
            0x00, 0x03, 0x00, 0x00, 0x00, 0x18, //
            0x00, 0x04, 0x00, 0x00, 0x00, 0x00, //
            0x00, 0x06, 0x00, 0x01, 0x00, 0x00, //
            0x00, 0x08, 0x00, 0x00, 0x00, 0x01,
        ];
        let mut out = [0; 64];
        let n = write_settings(&mut out, &Settings::STOCK).unwrap();
        assert_eq!(&out[..n], want);
        // the defaults send an empty frame
        let empty = write_settings(&mut out, &Settings::DEFAULTS).unwrap();
        assert_eq!(&out[..empty], [0, 0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(
            write_settings(&mut out[..40], &Settings::STOCK),
            Err(TooSmall)
        );
    }

    #[test]
    fn ids_round_trip_and_entries_do() {
        for id in Id::ALL {
            assert_eq!(Id::from_u16(id.to_u16()), Some(id));
        }
        assert_eq!(Id::from_u16(0), None);
        assert_eq!(Id::from_u16(9), None);
        let e = Entry {
            id: 0x1234,
            value: 0xdead_beef,
        };
        assert_eq!(Entry::parse(&e.to_bytes()), e);
        let mut eb = EntryBytes::new();
        let mut got = None;
        for b in e.to_bytes() {
            got = eb.feed(b);
        }
        assert_eq!(got.map(|b| Entry::parse(&b)), Some(e));
    }

    #[test]
    fn the_peers_entries_are_checked_as_c_checks_them() {
        let ours = Settings::STOCK;
        let mut peer = Settings::DEFAULTS;
        let apply = |p: &mut Settings, id, value| p.apply(Entry { id, value }, &ours);
        assert_eq!(apply(&mut peer, 2, 1), Ok(Applied::Stored));
        assert_eq!(
            apply(&mut peer, 2, 2),
            Err(Refused {
                code: ErrorCode::ProtocolError,
                reason: "ENABLE_PUSH invalid"
            })
        );
        assert_eq!(peer.get(Id::EnablePush), 1);
        assert_eq!(
            apply(&mut peer, 5, 16383).unwrap_err().code,
            ErrorCode::ProtocolError
        );
        assert_eq!(
            apply(&mut peer, 5, 0x100_0000).unwrap_err().code,
            ErrorCode::ProtocolError
        );
        assert_eq!(apply(&mut peer, 5, 0xff_ffff), Ok(Applied::Stored));
        assert_eq!(
            apply(&mut peer, 4, 0x8000_0000).unwrap_err().code,
            ErrorCode::FlowControlError
        );
        assert_eq!(
            apply(&mut peer, 4, 0),
            Ok(Applied::InitialWindowDelta(-65535))
        );
        assert_eq!(
            apply(&mut peer, 4, 0x7fff_ffff),
            Ok(Applied::InitialWindowDelta(0x7fff_ffff))
        );
        assert_eq!(apply(&mut peer, 7, 5), Ok(Applied::Stored));
        assert_eq!(peer.get(Id::Reserved7), 5);
        assert_eq!(apply(&mut peer, 0, 5), Ok(Applied::Ignored));
        assert_eq!(apply(&mut peer, 9, 5), Ok(Applied::Ignored));
        // the peer's decoder table size is kept and, as C, never acted on
        assert_eq!(apply(&mut peer, 1, 0), Ok(Applied::Stored));
    }

    #[test]
    fn http2_settings_of_the_fuzz_prelude_and_its_faults() {
        let mut peer = Settings::DEFAULTS;
        // C's fuzz-h2 prelude: table 4096, 128 streams, window 65535,
        // frame 16384
        http2_settings(
            b"AAEAABAAAAMAAACAAAQAAP__AAUAAEAA",
            &mut peer,
            &Settings::STOCK,
        )
        .unwrap();
        assert_eq!(peer.get(Id::HeaderTableSize), 4096);
        assert_eq!(peer.get(Id::MaxConcurrentStreams), 128);
        assert_eq!(peer.get(Id::InitialWindowSize), 65535);
        assert_eq!(peer.get(Id::MaxFrameSize), 16384);
        assert_eq!(
            http2_settings(b"AAMAAAB", &mut peer, &Settings::STOCK),
            Err(Http2SettingsError::Length)
        );
        assert_eq!(
            http2_settings(b"AAMA+ABk", &mut peer, &Settings::STOCK),
            Err(Http2SettingsError::Encoding)
        );
        let long = [b'A'; 176];
        assert_eq!(
            http2_settings(&long, &mut peer, &Settings::STOCK),
            Err(Http2SettingsError::Encoding)
        );
        // ENABLE_PUSH 2: refused with C's verdict
        assert!(matches!(
            http2_settings(b"AAIAAAAC", &mut peer, &Settings::STOCK),
            Err(Http2SettingsError::Entry(Refused {
                code: ErrorCode::ProtocolError,
                ..
            }))
        ));
        // an empty field is whole entries: none
        assert_eq!(http2_settings(b"", &mut peer, &Settings::STOCK), Ok(()));
    }
}
