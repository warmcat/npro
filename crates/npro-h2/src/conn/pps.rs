//! The connection's own frames waiting to go: C's protocol sends, the
//! `pps` queue of `lws_h2_netconn`.
//!
//! Each is a small record; the frame is composed from it when the tx pull
//! has room.  They go oldest first, before anything a stream has, and a
//! peer that makes them faster than the connection can write them is cut
//! off at [`MAX_PENDING`], as C's `lws_pps_schedule()` cuts it off, by a
//! GOAWAY which is always allowed room.

use crate::frame::{ErrorCode, StreamId};

/// The most protocol sends waiting at once, past which the connection
/// answers `ENHANCE_YOUR_CALM`: C's 50.
pub const MAX_PENDING: usize = 50;

/// One of the connection's own frames to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pps {
    /// The http/1.1 101 answering an h2c upgrade: not a frame.
    H2c101,
    /// Our SETTINGS.
    MySettings,
    /// Our ACK of the peer's SETTINGS.
    AckSettings,
    /// Our answer to the peer's PING.
    Pong([u8; 8]),
    /// The connection's end.
    Goaway {
        /// The code.
        code: ErrorCode,
        /// The last stream we may have acted on.
        last: StreamId,
        /// Why, as C sends it.
        reason: &'static str,
    },
    /// A stream's end.
    RstStream {
        /// Which.
        sid: StreamId,
        /// Why.
        code: ErrorCode,
    },
    /// Credit for the peer, on a stream or the connection.
    WindowUpdate {
        /// Which, [`StreamId::CONNECTION`] for the connection's.
        sid: StreamId,
        /// How much more.
        credit: u32,
    },
}

/// The queue: a ring with one spare place, so a GOAWAY can always be
/// queued when the rest is full.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Queue {
    items: [Option<Pps>; MAX_PENDING + 1],
    head: usize,
    len: usize,
}

/// The queue is full: [`Queue::push`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Full;

impl Queue {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_PENDING + 1],
            head: 0,
            len: 0,
        }
    }

    #[cfg(test)]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    const fn slot(&self, i: usize) -> usize {
        // the ring has MAX_PENDING + 1 places, never none
        match self.head.wrapping_add(i).checked_rem(MAX_PENDING + 1) {
            Some(at) => at,
            None => 0,
        }
    }

    /// Queues `p` at the tail, if there is room: the GOAWAY may take the
    /// spare place, nothing else may.
    pub(crate) fn push(&mut self, p: Pps) -> Result<(), Full> {
        let cap = if matches!(p, Pps::Goaway { .. }) {
            MAX_PENDING.saturating_add(1)
        } else {
            MAX_PENDING
        };
        if self.len >= cap {
            return Err(Full);
        }
        let at = self.slot(self.len);
        if let Some(s) = self.items.get_mut(at) {
            *s = Some(p);
        }
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    /// Adds `credit` to a `WINDOW_UPDATE` for `sid` already waiting, if one
    /// is and the sum stays under 2^31: whether it did.  C's
    /// `lws_h2_pps_window_update()`: grants are additive, and each would
    /// otherwise take its own place.
    pub(crate) fn coalesce_window(&mut self, sid: StreamId, credit: u32) -> bool {
        for i in 0..self.len {
            let at = self.slot(i);
            if let Some(Some(Pps::WindowUpdate { sid: s, credit: c })) = self.items.get_mut(at) {
                if *s == sid && credit <= 0x7fff_ffff_u32.saturating_sub(*c) {
                    *c = c.saturating_add(credit);
                    return true;
                }
            }
        }
        false
    }

    /// The oldest, without taking it.
    pub(crate) fn peek(&self) -> Option<Pps> {
        if self.len == 0 {
            return None;
        }
        self.items.get(self.head).copied().flatten()
    }

    /// Takes the oldest.
    pub(crate) fn pop(&mut self) -> Option<Pps> {
        let p = self.peek()?;
        if let Some(s) = self.items.get_mut(self.head) {
            *s = None;
        }
        self.head = self.slot(1);
        self.len = self.len.saturating_sub(1);
        Some(p)
    }

    /// Drops everything waiting.
    pub(crate) const fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oldest_first_with_a_spare_place_for_the_goaway() {
        let mut q = Queue::new();
        assert!(q.is_empty());
        for _ in 0..MAX_PENDING {
            q.push(Pps::AckSettings).unwrap();
        }
        assert_eq!(q.push(Pps::AckSettings), Err(Full));
        let goaway = Pps::Goaway {
            code: ErrorCode::EnhanceYourCalm,
            last: StreamId::CONNECTION,
            reason: "too many pending pps",
        };
        assert_eq!(q.push(goaway), Ok(()));
        assert_eq!(q.push(goaway), Err(Full));
        assert_eq!(q.len(), MAX_PENDING + 1);
        for _ in 0..MAX_PENDING {
            assert_eq!(q.pop(), Some(Pps::AckSettings));
        }
        assert_eq!(q.peek(), Some(goaway));
        assert_eq!(q.pop(), Some(goaway));
        assert_eq!(q.pop(), None);
        // the ring wraps
        for i in 0..200u32 {
            q.push(Pps::WindowUpdate {
                sid: StreamId::CONNECTION,
                credit: i,
            })
            .unwrap();
            assert_eq!(
                q.pop(),
                Some(Pps::WindowUpdate {
                    sid: StreamId::CONNECTION,
                    credit: i
                })
            );
        }
    }

    #[test]
    fn window_updates_for_one_sid_coalesce_under_the_cap() {
        let mut q = Queue::new();
        let one = StreamId::new(1).unwrap();
        assert!(!q.coalesce_window(one, 5));
        q.push(Pps::WindowUpdate {
            sid: one,
            credit: 0x7fff_fff0,
        })
        .unwrap();
        assert!(q.coalesce_window(one, 0xf));
        assert!(!q.coalesce_window(one, 1));
        assert!(!q.coalesce_window(StreamId::CONNECTION, 1));
        assert_eq!(
            q.pop(),
            Some(Pps::WindowUpdate {
                sid: one,
                credit: 0x7fff_ffff
            })
        );
        q.push(Pps::Pong([0; 8])).unwrap();
        q.clear();
        assert!(q.is_empty());
    }
}
