//! The counter: a ws service whose every stream has a task, a thread
//! that lives with it (`npro_io::threads::tasks`, docs/tasks.md).
//!
//! It is here to show a task being used, as C's
//! `minimal-ws-server-threadpool` shows its threadpool, and to be what
//! the tests of tasks through a real server run against.  A stream on
//! its route is sent a count, a text message each, one a period; and the
//! peer sets the period, by sending the milliseconds in decimal.  So it
//! goes both ways:
//!
//! - **task to stream**: the task sends each count
//!   ([`Task::send`](npro_io::threads::tasks::Task::send)), and the
//!   stream, woken, takes it and writes it.  A peer that reads slowly
//!   fills the connection's buffer and then the task's queue, [`ROOM`],
//!   and the task waits: with a period of 0 it counts exactly as fast
//!   as its peer reads;
//! - **stream to task**: a period from the peer is given to the task
//!   ([`Link::give`]).  If the task has not taken the last one, the
//!   stream keeps it and stops taking what its peer sends
//!   (`Flow::Held`) until it is woken with room.
//!
//! The [`Link`] is in the stream's state, [`Counting`]: when the stream
//! ends the front lets the state go, and the task is told to stop.
//! Nothing here names a thread, a lock or a condition variable.
//!
//! In a real service the task would be what blocks: a database watched,
//! with [`Task::waker`](npro_io::threads::tasks::Task::waker) given to
//! whatever says it changed.

use core::num::NonZeroUsize;
use core::time::Duration;

use npro_core::time::Instant;
use npro_io::threads::Jobs;
use npro_io::threads::tasks::{Give, Link, Recv, Refused, Room, State as TaskState, Stopped, Task};
use npro_ss::event::{End, Filled, Flow};
use npro_ss::id::StreamId;

use crate::front::{Front, State};
use crate::runner::Streams;

/// A counter service, as the policy declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counter {
    /// How long between counts, until the peer says otherwise.
    pub period: Duration,
}

impl Counter {
    /// The period when the policy gives none.
    pub const DEFAULT_PERIOD: Duration = Duration::from_secs(1);
}

/// What may wait between a stream and its task: a period the task has
/// not taken, and four counts the stream has not.
pub const ROOM: Room = Room::new(NonZeroUsize::MIN, NonZeroUsize::MIN.saturating_add(3));

/// The longest message taken from the peer: the digits of a period.
pub const MAX_DIGITS: usize = 9;

/// The task: counts, a count a period, taking a new period whenever the
/// stream gives one, until told to stop.
fn count(task: &Task<'_, Duration, u64>, first: Duration) {
    let mut period = first;
    let mut n = 0u64;
    loop {
        match task.recv_timeout(period) {
            // the wait begins again, at the new period
            Ok(Recv::Input(p)) => period = p,
            Ok(Recv::TimedOut) => {
                n = n.wrapping_add(1);
                if task.send(n).is_err() {
                    return;
                }
            }
            Ok(Recv::Woken) => {}
            Err(Stopped) => return,
        }
    }
}

/// A period the peer sent, on its way to the task.
#[derive(Debug)]
enum Inbox {
    /// Nothing waits: what the peer sends is taken.
    Open,
    /// The task has not taken the one before: this waits, and the
    /// peer is held back.
    Held(Duration),
}

/// A counting stream's state: its end of its task, and the messages
/// passing each way.
#[derive(Debug)]
pub struct Counting {
    link: Link<Duration, u64>,
    inbox: Inbox,
    /// The peer's message, as it comes.
    digits: Vec<u8>,
    /// The count being written, and how much of it has gone.
    out: Vec<u8>,
    at: usize,
}

/// What a piece of the peer's message came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rx {
    /// Nothing to do.
    Nothing,
    /// The task has not taken the last period: take no more from the
    /// peer until there is room.
    Hold,
    /// It is not a period: close.
    Refuse,
}

/// What a counting stream is to do next.
enum Next {
    Nothing,
    /// Write a message this long.
    Message(u64),
    /// The task ended: close, with this code.
    Close(u16),
}

impl Counting {
    /// Starts `stream`'s task.
    ///
    /// # Errors
    ///
    /// [`Refused`]: there is no thread for it.
    pub(crate) fn start<'s>(
        counter: Counter,
        stream: StreamId,
        jobs: &Jobs<'_, Streams<'s, Front>>,
    ) -> Result<Self, Refused> {
        let link = jobs.task(
            ROOM,
            move |ss: &mut Streams<'s, Front>, now| pump(ss, now, stream),
            move |task: Task<'_, Duration, u64>| count(&task, counter.period),
        )?;
        Ok(Self {
            link,
            inbox: Inbox::Open,
            digits: Vec::new(),
            out: Vec::new(),
            at: 0,
        })
    }

    /// A piece of the peer's message: whole, it is a period for the
    /// task.
    pub(crate) fn rx(&mut self, data: &[u8], end: End) -> Rx {
        if self.digits.len().saturating_add(data.len()) > MAX_DIGITS
            || !data.iter().all(u8::is_ascii_digit)
        {
            return Rx::Refuse;
        }
        self.digits.extend_from_slice(data);
        if end == End::More {
            return Rx::Nothing;
        }
        let ms = core::str::from_utf8(&self.digits)
            .ok()
            .and_then(|d| d.parse::<u64>().ok());
        self.digits.clear();
        let Some(ms) = ms else {
            return Rx::Refuse;
        };
        match self.link.give(Duration::from_millis(ms)) {
            // one that has ended takes nothing: the close is on its way
            Ok(()) | Err(Give::Ended(_)) => Rx::Nothing,
            Err(Give::Full(period)) => {
                self.inbox = Inbox::Held(period);
                Rx::Hold
            }
        }
    }

    /// Fills `buf` with what is left of the count being written.
    pub(crate) fn fill(&mut self, buf: &mut [u8]) -> Filled {
        let rest = self.out.get(self.at..).unwrap_or_default();
        let n = rest.len().min(buf.len());
        if let (Some(to), Some(from)) = (buf.get_mut(..n), rest.get(..n)) {
            to.copy_from_slice(from);
        }
        self.at = self.at.saturating_add(n);
        if self.at >= self.out.len() {
            self.out.clear();
            self.at = 0;
            Filled::Last(n)
        } else {
            Filled::More(n)
        }
    }

    /// Gives the task the period that waited, if it has room now:
    /// whether the peer may be taken from again.
    fn give_held(&mut self) -> bool {
        match core::mem::replace(&mut self.inbox, Inbox::Open) {
            Inbox::Open => false,
            Inbox::Held(period) => match self.link.give(period) {
                Ok(()) | Err(Give::Ended(_)) => true,
                Err(Give::Full(still)) => {
                    self.inbox = Inbox::Held(still);
                    false
                }
            },
        }
    }

    /// The next count to write, if none is going and the task sent one;
    /// or that the task has ended, once all it sent has gone.
    fn next(&mut self) -> Next {
        if !self.out.is_empty() {
            return Next::Nothing;
        }
        if let Some(n) = self.link.take() {
            self.out = n.to_string().into_bytes();
            self.at = 0;
            return Next::Message(u64::try_from(self.out.len()).unwrap_or(0));
        }
        match self.link.state() {
            TaskState::Queued | TaskState::Running => Next::Nothing,
            TaskState::Finished => Next::Close(1000),
            // a bug in the task: C's 1011, the server met something
            // it did not expect
            TaskState::Panicked => Next::Close(1011),
        }
    }
}

/// Moves `stream` on, if it is counting: a period that waited is given
/// if there is room, and the next count is written if none is going.
/// It is the task's wake, applied under the adapter's lock, and what
/// the front does after each count has gone.
pub(crate) fn pump(ss: &mut Streams<'_, Front>, now: Instant, stream: StreamId) {
    let Ok(State::Task(c)) = ss.user(stream).map(Front::state_mut) else {
        return;
    };
    let given = c.give_held();
    let next = c.next();
    if given {
        let _ = ss.flow(stream, Flow::Given);
    }
    match next {
        Next::Nothing => {}
        Next::Message(len) => {
            let _ = ss.request_tx_len(stream, len);
        }
        Next::Close(code) => close(ss, now, stream, code, b""),
    }
}

/// Closes `stream`'s ws, and lets its state go: its task, if it has
/// one, is told to stop.
pub(crate) fn close(
    ss: &mut Streams<'_, Front>,
    now: Instant,
    stream: StreamId,
    code: u16,
    reason: &[u8],
) {
    let _ = ss.close(now, stream, code, reason);
    if let Ok(u) = ss.user(stream) {
        *u.state_mut() = State::Answered;
    }
}
