//! One stream of a connection: C's child wsi, its h2 state, its credit
//! each way, the storage the host lent it, and what the end we are has
//! it carry.

use npro_h1::Storage;
use npro_h1::table::HeaderTable;
use npro_h1::transaction::{self, RespondError};

use crate::frame::{Flags, FrameType, HEADER_LEN, Header, Kind, StreamId};
use crate::hpack::{EncodeError, Encoder};

/// RFC 9113 5.1's stream states, C's `lws_h2_states`: no stream is
/// reserved, since nothing is pushed either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Opened by the peer's HEADERS, its block not yet whole.
    Idle,
    /// Both sides may send.
    Open,
    /// The peer ended its side.
    HalfClosedRemote,
    /// We ended ours.
    HalfClosedLocal,
    /// Both ended, or it was reset.
    Closed,
}

impl State {
    /// Whether a frame of `kind` may arrive in this state: C's
    /// `http2_rx_validity[]`, which takes some the RFC does not, and
    /// refuses some it allows, deliberately (port-plan, phase 2).
    #[must_use]
    pub const fn takes(self, kind: FrameType) -> bool {
        use FrameType as F;
        match self {
            Self::Idle => matches!(
                kind,
                F::Settings | F::Priority | F::Headers | F::Continuation
            ),
            Self::Open | Self::HalfClosedLocal => matches!(
                kind,
                F::Data
                    | F::Headers
                    | F::Priority
                    | F::RstStream
                    | F::Settings
                    | F::PushPromise
                    | F::Ping
                    | F::Goaway
                    | F::WindowUpdate
                    | F::Continuation
            ),
            Self::HalfClosedRemote | Self::Closed => matches!(
                kind,
                F::Settings | F::WindowUpdate | F::Priority | F::RstStream
            ),
        }
    }
}

/// A stream is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Over {
    /// The peer reset it, with this code.
    pub(crate) by_peer: Option<u32>,
}

/// A stream of the connection, `role` being what the end we are keeps of
/// it.
#[derive(Clone, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "C's per-stream flags, each a fact of its own that no state implies: the peer's END_STREAM, the block's END_HEADERS, our END_STREAM, our RST_STREAM"
)]
pub(crate) struct Stream<S, X> {
    pub(crate) sid: StreamId,
    pub(crate) state: State,
    /// The peer's `END_STREAM` was taken: C's `END_STREAM`, the one source
    /// of "the peer closed its side".
    pub(crate) peer_ended: bool,
    /// The peer's header block is whole.
    pub(crate) end_headers: bool,
    /// Our `END_STREAM` has been written.
    pub(crate) we_ended: bool,
    /// Our `RST_STREAM` for it is queued or sent.
    pub(crate) rst_queued: bool,
    /// Our credit to send on it.
    pub(crate) tx_cr: i64,
    /// What we gave the peer to send on it.
    pub(crate) peer_cr_est: i64,
    /// The peer's headers.
    pub(crate) table: HeaderTable<S>,
    /// Its composed frames, and after them what the role keeps there.
    pub(crate) out: S,
    pub(crate) out_len: usize,
    pub(crate) out_sent: usize,
    /// Bytes written for it.
    pub(crate) sent: u64,
    pub(crate) peer_rst: Option<u32>,
    /// It is over, and its storage is to be taken.
    pub(crate) done: Option<Over>,
    /// What it carries.
    pub(crate) role: X,
}

impl<S: AsRef<[u8]> + AsMut<[u8]>, X> Stream<S, X> {
    pub(crate) const fn new(
        sid: StreamId,
        state: State,
        table: HeaderTable<S>,
        out: S,
        tx_cr: i64,
        peer_cr_est: i64,
        role: X,
    ) -> Self {
        Self {
            sid,
            state,
            peer_ended: false,
            end_headers: false,
            we_ended: false,
            rst_queued: false,
            tx_cr,
            peer_cr_est,
            table,
            out,
            out_len: 0,
            out_sent: 0,
            sent: 0,
            peer_rst: None,
            done: None,
            role,
        }
    }

    /// The storage back, the stream being done with.
    pub(crate) fn into_storage(self) -> Storage<S> {
        Storage {
            table: self.table.into_storage(),
            out: self.out,
        }
    }

    /// Whether composed frames are still to go, before anything else of
    /// the stream's.
    pub(crate) const fn frames_pending(&self) -> bool {
        self.out_sent < self.out_len
    }

    /// Writes what is left of the composed frames into `room`: how much.
    pub(crate) fn drain_frames(&mut self, room: &mut [u8]) -> usize {
        let rest = self
            .out
            .as_ref()
            .get(self.out_sent..self.out_len)
            .unwrap_or_default();
        let n = rest.len().min(room.len());
        if let (Some(d), Some(s)) = (room.get_mut(..n), rest.get(..n)) {
            d.copy_from_slice(s);
        }
        self.out_sent = self.out_sent.saturating_add(n);
        self.sent = self
            .sent
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        n
    }

    /// Composes a header block with `f` into the stream's storage, framed
    /// as HEADERS and what CONTINUATION it needs under `max_frame`, with
    /// `END_STREAM` on the HEADERS if `end_stream`.  What follows the
    /// frames in the storage is the role's.  All or nothing: on an error
    /// the storage holds nothing.
    pub(crate) fn compose(
        &mut self,
        max_frame: u32,
        end_stream: bool,
        f: impl FnOnce(&mut Encoder<'_>) -> Result<(), EncodeError>,
    ) -> Result<usize, RespondError> {
        self.out_len = 0;
        self.out_sent = 0;
        let out = self.out.as_mut();
        let block_len = {
            let room = out.get_mut(HEADER_LEN..).ok_or(RespondError::TooLong)?;
            let mut e = Encoder::new(room);
            f(&mut e).map_err(|err| match err {
                EncodeError::TooSmall => RespondError::TooLong,
                EncodeError::Name => RespondError::Header(transaction::HeaderRefused::Name),
                EncodeError::Value | EncodeError::DuplicatePseudo => {
                    RespondError::Header(transaction::HeaderRefused::Value)
                }
            })?;
            e.len()
        };
        let total = frame_block(out, block_len, max_frame, self.sid, end_stream)?;
        self.out_len = total;
        Ok(total)
    }
}

/// Frames a header block of `block_len` bytes lying at `out[HEADER_LEN..]`
/// in place: a HEADERS of at most `max_frame` bytes with `END_HEADERS` if
/// it is all, else CONTINUATION frames after it, each needing its own
/// header, for which the later pieces are moved up.  Returns the frames'
/// total length.
fn frame_block(
    out: &mut [u8],
    block_len: usize,
    max_frame: u32,
    sid: StreamId,
    end_stream: bool,
) -> Result<usize, RespondError> {
    let max = usize::try_from(max_frame).map_err(|_| RespondError::TooLong)?;
    if max == 0 {
        return Err(RespondError::TooLong);
    }
    // how many frames, and the last piece's length
    let frames = block_len.div_ceil(max).max(1);
    let total = frames
        .checked_mul(HEADER_LEN)
        .and_then(|h| h.checked_add(block_len))
        .ok_or(RespondError::TooLong)?;
    if total > out.len() {
        return Err(RespondError::TooLong);
    }
    // move the later pieces up, last first, so none is overwritten
    for i in (1..frames).rev() {
        let src = HEADER_LEN
            .checked_add(i.checked_mul(max).ok_or(RespondError::TooLong)?)
            .ok_or(RespondError::TooLong)?;
        let len = block_len.saturating_sub(i.saturating_mul(max)).min(max);
        let dst = src
            .checked_add(i.checked_mul(HEADER_LEN).ok_or(RespondError::TooLong)?)
            .ok_or(RespondError::TooLong)?;
        let src_end = src.checked_add(len).ok_or(RespondError::TooLong)?;
        if src_end > out.len() || dst.checked_add(len).is_none_or(|e| e > out.len()) {
            return Err(RespondError::TooLong);
        }
        out.copy_within(src..src_end, dst);
    }
    for i in 0..frames {
        let at = i
            .checked_mul(max.saturating_add(HEADER_LEN))
            .ok_or(RespondError::TooLong)?;
        let len = block_len.saturating_sub(i.saturating_mul(max)).min(max);
        let last = i.saturating_add(1) == frames;
        let mut flags = Flags::NONE;
        if last {
            flags = flags | Flags::END_HEADERS;
        }
        if i == 0 && end_stream {
            flags = flags | Flags::END_STREAM;
        }
        let kind = if i == 0 {
            FrameType::Headers
        } else {
            FrameType::Continuation
        };
        let hdr = Header {
            length: u32::try_from(len).map_err(|_| RespondError::TooLong)?,
            kind: Kind::Known(kind),
            flags,
            stream: sid,
        };
        hdr.write(out.get_mut(at..).ok_or(RespondError::TooLong)?)
            .map_err(|_| RespondError::TooLong)?;
    }
    Ok(total)
}

/// A DATA frame's header for `len` payload bytes on `sid`, `END_STREAM` if
/// `end`.
pub(crate) fn data_header(out: &mut [u8], sid: StreamId, len: usize, end: bool) -> bool {
    let Ok(length) = u32::try_from(len) else {
        return false;
    };
    let flags = if end { Flags::END_STREAM } else { Flags::NONE };
    Header {
        length,
        kind: Kind::Known(FrameType::Data),
        flags,
        stream: sid,
    }
    .write(out)
    .is_ok()
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use alloc::vec;

    #[test]
    fn a_block_over_the_peers_frame_size_is_continued() {
        let mut out = vec![0u8; 64];
        // a block of 10 bytes, framed at 4
        for (i, b) in out[HEADER_LEN..HEADER_LEN + 10].iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        let total = frame_block(&mut out, 10, 4, StreamId::new(3).unwrap(), true).unwrap();
        assert_eq!(total, 3 * 9 + 10);
        assert_eq!(&out[..13], [0, 0, 4, 1, 1, 0, 0, 0, 3, 0, 1, 2, 3]);
        assert_eq!(&out[13..26], [0, 0, 4, 9, 0, 0, 0, 0, 3, 4, 5, 6, 7]);
        assert_eq!(&out[26..37], [0, 0, 2, 9, 4, 0, 0, 0, 3, 8, 9]);
        // no room for the extra headers
        let mut small = vec![0u8; 9 + 10 + 8];
        assert_eq!(
            frame_block(&mut small, 10, 4, StreamId::new(3).unwrap(), false),
            Err(RespondError::TooLong)
        );
        // an empty block is one empty HEADERS
        let mut empty = vec![0u8; 16];
        assert_eq!(
            frame_block(&mut empty, 0, 4, StreamId::new(3).unwrap(), false),
            Ok(9)
        );
    }
}
