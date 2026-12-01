//! Tasks: a thread that lives with a stream (docs/tasks.md).
//!
//! A task is a function on a thread of its own that exists because of
//! one stream: it sends the stream things, held back when the peer is
//! slow; the stream sends it things, the peer held back when the task
//! is slow; and it is told to stop when the stream goes.  It is what C's
//! `lib/misc/threadpool` is for, and not its shape: nothing is shared
//! between the two threads, values move through two bounded queues.
//!
//! The application starts one on its turn with
//! [`Jobs::task`](super::Jobs::task), and is given the stream's end of
//! it, a [`Link`], to keep in that stream's own state: dropping the
//! `Link`, as the stream's state is dropped when the stream ends, is
//! what stops the task.  The task is given the other end, a [`Task`].
//! How many may run at once and how many more may wait to is fixed
//! when the adapter starts ([`Tasks`]), and the threads are made then,
//! as C's `lws_threadpool_create()` makes them.
//!
//! A thread cannot be killed: a task stops when it next calls its
//! [`Task`], every call of which then fails with [`Stopped`].

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use core::any::Any;
use core::fmt;
use core::num::NonZeroUsize;
use core::panic::AssertUnwindSafe;
use core::time::Duration;
use std::panic::catch_unwind;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use npro_core::log::Log;
use npro_core::time::Instant;

use super::{ACCEPT_RETRY, lock};

/// How many tasks may run at once, and how many more may wait to: both
/// fixed when the adapter starts, the threads made then.  The default
/// is none of either: a program that starts no task has no thread for
/// one.
///
/// For tasks that live as long as their streams a queue of 0 is right:
/// a queued one would wait for another's stream to end.
///
/// ```
/// use npro_io::threads::tasks::Tasks;
///
/// assert_eq!(Tasks::default(), Tasks { threads: 0, queue: 0 });
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tasks {
    /// The threads: the tasks that may run at once.
    pub threads: usize,
    /// The tasks that may wait for a thread.
    pub queue: usize,
}

/// How much may wait between a task and its stream, each way, in
/// values: what a value may hold is the application's to bound.
///
/// ```
/// use core::num::NonZeroUsize;
/// use npro_io::threads::tasks::Room;
///
/// let one = NonZeroUsize::MIN;
/// let room = Room::new(one, one.saturating_add(7));
/// assert_eq!(room.to_stream.get(), 8);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// What the stream may have given that the task has not taken.
    pub to_task: NonZeroUsize,
    /// What the task may have sent that the stream has not taken.
    pub to_stream: NonZeroUsize,
}

impl Room {
    /// Room for `to_task` values one way and `to_stream` the other.
    #[must_use]
    pub const fn new(to_task: NonZeroUsize, to_stream: NonZeroUsize) -> Self {
        Self { to_task, to_stream }
    }
}

/// Why a task was not started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Every thread is busy and as many tasks wait as may: answer 503,
    /// or close.
    Full,
    /// The adapter is stopping.
    Stopping,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Full => "no thread for a task, and no room to wait for one",
            Self::Stopping => "stopping",
        })
    }
}

impl core::error::Error for Refused {}

/// The task is to stop: its stream has gone, its [`Link`] was dropped,
/// or the adapter is stopping.  Return as soon as may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the task is to stop")
    }
}

impl core::error::Error for Stopped {}

/// What ended a task's wait: [`Task::recv`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recv<I> {
    /// The stream gave this.
    Input(I),
    /// The task's [`Waker`] was used.
    Woken,
    /// The time given passed.
    TimedOut,
}

/// Why [`Task::try_send`] did not send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrySend<O> {
    /// The stream has not taken what was sent before: here it is back.
    Full(O),
    /// The task is to stop.
    Stopped,
}

/// Where a task has got to: [`Link::state`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// It waits for a thread.
    Queued,
    /// It is running.
    Running,
    /// It returned.  What it sent before may still be there to take.
    Finished,
    /// It panicked, which is a bug in it: the stream and the server
    /// carry on.
    Panicked,
}

/// Why [`Link::give`] did not give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Give<I> {
    /// The task has not taken what it was given before: here it is
    /// back.  The stream is woken when there is room.
    Full(I),
    /// The task has ended: here it is back.
    Ended(I),
}

/// Whether the task is to run on: its [`Link`] dropped says not.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    Run,
    Stop,
}

/// Whether the task's [`Waker`] was used since its last wait ended by
/// one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Poked {
    No,
    Yes,
}

/// What both ends and the wakers share that is not the values: every
/// wait of the task's is on this.
struct Flags {
    state: State,
    ask: Ask,
    poked: Poked,
}

struct Gate {
    flags: Mutex<Flags>,
    /// Something the task may be waiting for changed.
    changed: Condvar,
}

impl Gate {
    /// Waits for a change, no longer than `wait`.
    fn wait<'g>(&self, flags: MutexGuard<'g, Flags>, wait: Duration) -> MutexGuard<'g, Flags> {
        self.changed
            .wait_timeout(flags, wait)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }
}

struct Queues<I, O> {
    to_task: VecDeque<I>,
    to_stream: VecDeque<O>,
}

/// A task and its stream's two queues.  The queues are locked only with
/// the gate's flags held, so the two are one lock in two parts: the
/// part a [`Waker`] needs has no type of the application's in it.
struct Chan<I, O> {
    gate: Arc<Gate>,
    queues: Mutex<Queues<I, O>>,
    room: Room,
}

/// What a running task's thread gives it of the adapter.
struct Hook<'t> {
    /// Wakes the stream: the task's `wake` applied to the host, under
    /// the adapter's lock, and the application's turn.
    notify: &'t dyn Fn(),
    /// Whether the adapter is stopping.
    stopping: &'t dyn Fn() -> bool,
}

/// The task's end: what the function [`Jobs::task`](super::Jobs::task)
/// starts is given.
///
/// A task watching something for its stream, told by the stream where
/// to look:
///
/// ```
/// use npro_io::threads::tasks::{Recv, Stopped, Task};
///
/// fn watch(task: Task<'_, u32, String>) {
///     let mut from = 0;
///     loop {
///         match task.recv() {
///             Ok(Recv::Input(n)) => from = n,
///             Ok(Recv::Woken | Recv::TimedOut) => {}
///             Err(Stopped) => return,
///         }
///         if task.send(format!("from {from}")).is_err() {
///             return;
///         }
///     }
/// }
/// # let _ = watch;
/// ```
pub struct Task<'t, I, O> {
    chan: Arc<Chan<I, O>>,
    hook: &'t Hook<'t>,
}

impl<I, O> fmt::Debug for Task<'_, I, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Task").finish_non_exhaustive()
    }
}

impl<I, O> Task<'_, I, O> {
    fn check(&self, flags: &Flags) -> Result<(), Stopped> {
        match flags.ask {
            Ask::Stop => Err(Stopped),
            Ask::Run if (self.hook.stopping)() => Err(Stopped),
            Ask::Run => Ok(()),
        }
    }

    /// Puts `o` in the stream's queue if there is room, waking the
    /// stream if it was empty: the value back if there is none.
    fn offer<'g>(
        &self,
        flags: MutexGuard<'g, Flags>,
        o: O,
    ) -> Result<(), (MutexGuard<'g, Flags>, O)> {
        let mut q = lock(&self.chan.queues);
        if q.to_stream.len() >= self.chan.room.to_stream.get() {
            drop(q);
            return Err((flags, o));
        }
        let first = q.to_stream.is_empty();
        q.to_stream.push_back(o);
        drop(q);
        drop(flags);
        if first {
            (self.hook.notify)();
        }
        Ok(())
    }

    /// Sends `o` to the stream, waiting while it has not taken what was
    /// sent before: its peer is slow.  C's `LWS_TP_RETURN_SYNC`.
    ///
    /// # Errors
    ///
    /// [`Stopped`]: the task is to stop, and `o` is dropped.
    ///
    /// ```
    /// # fn example(task: &npro_io::threads::tasks::Task<'_, (), u32>) {
    /// for n in 0..100 {
    ///     if task.send(n).is_err() {
    ///         return;
    ///     }
    /// }
    /// # }
    /// ```
    pub fn send(&self, o: O) -> Result<(), Stopped> {
        let mut o = o;
        let mut flags = lock(&self.chan.gate.flags);
        loop {
            self.check(&flags)?;
            match self.offer(flags, o) {
                Ok(()) => return Ok(()),
                Err((f, back)) => {
                    o = back;
                    flags = self.chan.gate.wait(f, ACCEPT_RETRY);
                }
            }
        }
    }

    /// Sends `o` to the stream if there is room.  For a task whose
    /// output goes stale: one with no room for a value sends a newer
    /// one later.
    ///
    /// # Errors
    ///
    /// [`TrySend::Full`], with `o`; [`TrySend::Stopped`].
    ///
    /// ```
    /// # use npro_io::threads::tasks::{Task, TrySend};
    /// # fn example(task: &Task<'_, (), u32>, newest: u32) {
    /// match task.try_send(newest) {
    ///     Ok(()) => {}
    ///     Err(TrySend::Full(_stale)) => {} // sent again when it changes
    ///     Err(TrySend::Stopped) => return,
    /// }
    /// # }
    /// ```
    pub fn try_send(&self, o: O) -> Result<(), TrySend<O>> {
        let flags = lock(&self.chan.gate.flags);
        if self.check(&flags).is_err() {
            return Err(TrySend::Stopped);
        }
        self.offer(flags, o)
            .map_err(|(_, back)| TrySend::Full(back))
    }

    /// What the stream gave, if anything, waking the stream if that
    /// makes room where there was none.
    fn pop(&self) -> Option<(I, bool)> {
        let mut q = lock(&self.chan.queues);
        let was_full = q.to_task.len() >= self.chan.room.to_task.get();
        q.to_task.pop_front().map(|i| (i, was_full))
    }

    fn wait_for(&self, wait: Option<Duration>) -> Result<Recv<I>, Stopped> {
        let start = std::time::Instant::now();
        let mut flags = lock(&self.chan.gate.flags);
        loop {
            self.check(&flags)?;
            if let Some((i, was_full)) = self.pop() {
                drop(flags);
                if was_full {
                    (self.hook.notify)();
                }
                return Ok(Recv::Input(i));
            }
            if flags.poked == Poked::Yes {
                flags.poked = Poked::No;
                return Ok(Recv::Woken);
            }
            let step = match wait {
                None => ACCEPT_RETRY,
                Some(w) => {
                    let left = w.saturating_sub(start.elapsed());
                    if left.is_zero() {
                        return Ok(Recv::TimedOut);
                    }
                    left.min(ACCEPT_RETRY)
                }
            };
            flags = self.chan.gate.wait(flags, step);
        }
    }

    /// Waits until the stream gives something, or the task's [`Waker`]
    /// is used; what the stream gave comes first.  It never returns
    /// [`Recv::TimedOut`].
    ///
    /// # Errors
    ///
    /// [`Stopped`]: the task is to stop.
    ///
    /// ```
    /// # use npro_io::threads::tasks::{Recv, Task};
    /// # fn example(task: &Task<'_, u32, ()>) {
    /// while let Ok(got) = task.recv() {
    ///     if let Recv::Input(n) = got {
    ///         drop(n);
    ///     }
    /// }
    /// # }
    /// ```
    pub fn recv(&self) -> Result<Recv<I>, Stopped> {
        self.wait_for(None)
    }

    /// As [`Task::recv`], for no longer than `wait`.
    ///
    /// # Errors
    ///
    /// [`Stopped`]: the task is to stop.
    ///
    /// ```
    /// # use core::time::Duration;
    /// # use npro_io::threads::tasks::{Recv, Task};
    /// # fn example(task: &Task<'_, u32, ()>) {
    /// if let Ok(Recv::TimedOut) = task.recv_timeout(Duration::from_secs(1)) {
    ///     // a second with nothing from the stream
    /// }
    /// # }
    /// ```
    pub fn recv_timeout(&self, wait: Duration) -> Result<Recv<I>, Stopped> {
        self.wait_for(Some(wait))
    }

    /// What the stream gave, if anything, without waiting.
    ///
    /// # Errors
    ///
    /// [`Stopped`]: the task is to stop.
    ///
    /// ```
    /// # use npro_io::threads::tasks::Task;
    /// # fn example(task: &Task<'_, u32, ()>) {
    /// while let Ok(Some(n)) = task.try_recv() {
    ///     drop(n);
    /// }
    /// # }
    /// ```
    pub fn try_recv(&self) -> Result<Option<I>, Stopped> {
        let flags = lock(&self.chan.gate.flags);
        self.check(&flags)?;
        let got = self.pop();
        drop(flags);
        Ok(got.map(|(i, was_full)| {
            if was_full {
                (self.hook.notify)();
            }
            i
        }))
    }

    /// Whether the task is to stop: for one long between sends and
    /// receives to ask.  C's `LWS_TP_RETURN_CHECKING_IN`.
    ///
    /// ```
    /// # use npro_io::threads::tasks::Task;
    /// # fn example(task: &Task<'_, (), ()>) {
    /// while !task.stopped() {
    ///     // a piece of a long computation
    /// }
    /// # }
    /// ```
    #[must_use]
    pub fn stopped(&self) -> bool {
        self.check(&lock(&self.chan.gate.flags)).is_err()
    }

    /// Something another thread can end this task's wait with.
    ///
    /// ```
    /// # use npro_io::threads::tasks::Task;
    /// # fn example(task: &Task<'_, (), ()>) {
    /// let waker = task.waker();
    /// std::thread::spawn(move || waker.wake());
    /// # }
    /// ```
    #[must_use]
    pub fn waker(&self) -> Waker {
        Waker {
            gate: Arc::clone(&self.chan.gate),
        }
    }
}

/// Ends a task's [`Task::recv`] from another thread, as
/// [`Recv::Woken`]: the thread of whatever the task watches, when it
/// changed.  Used while the task is not waiting, it ends the next wait
/// at once; used many times before then, it ends one.  After the task
/// ended it does nothing.
#[derive(Clone)]
pub struct Waker {
    gate: Arc<Gate>,
}

impl fmt::Debug for Waker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Waker").finish_non_exhaustive()
    }
}

impl Waker {
    /// Ends the task's wait, or its next.
    ///
    /// ```
    /// # fn example(waker: &npro_io::threads::tasks::Waker) {
    /// waker.wake();
    /// # }
    /// ```
    pub fn wake(&self) {
        lock(&self.gate.flags).poked = Poked::Yes;
        self.gate.changed.notify_all();
    }
}

/// The stream's end of a task: kept in the stream's own state, so that
/// it is dropped with it, which stops the task.  No call on it waits.
///
/// On the application's turn, for a stream with a task:
///
/// ```
/// use npro_io::threads::tasks::{Give, Link, State};
///
/// fn turn(link: &mut Link<u32, String>, from_peer: Option<u32>) {
///     if let Some(n) = from_peer {
///         match link.give(n) {
///             Ok(()) => {}
///             // keep it, and take no more from the peer until woken
///             Err(Give::Full(_n)) => {}
///             Err(Give::Ended(_)) => {}
///         }
///     }
///     while let Some(text) = link.take() {
///         drop(text); // written to the stream
///     }
///     if link.state() == State::Finished {
///         // close the stream, say
///     }
/// }
/// # let _ = turn;
/// ```
pub struct Link<I, O> {
    chan: Arc<Chan<I, O>>,
}

impl<I, O> fmt::Debug for Link<I, O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl<I, O> Link<I, O> {
    /// Gives the task `i`.  One still waiting for a thread is given it
    /// too, to find when it starts.
    ///
    /// # Errors
    ///
    /// [`Give::Full`] or [`Give::Ended`], each with `i`.
    ///
    /// ```
    /// # use npro_io::threads::tasks::{Give, Link};
    /// # fn example(link: &mut Link<u32, ()>) {
    /// if let Err(Give::Full(kept)) = link.give(7) {
    ///     // hold the peer back; give `kept` when the stream is woken
    /// #   drop(kept);
    /// }
    /// # }
    /// ```
    pub fn give(&mut self, i: I) -> Result<(), Give<I>> {
        let flags = lock(&self.chan.gate.flags);
        match flags.state {
            State::Finished | State::Panicked => return Err(Give::Ended(i)),
            State::Queued | State::Running => {}
        }
        let mut q = lock(&self.chan.queues);
        if q.to_task.len() >= self.chan.room.to_task.get() {
            return Err(Give::Full(i));
        }
        q.to_task.push_back(i);
        drop(q);
        drop(flags);
        self.chan.gate.changed.notify_all();
        Ok(())
    }

    /// What the task sent, oldest first, if anything.  What it sent
    /// before it ended is still given.
    ///
    /// ```
    /// # fn example(link: &mut npro_io::threads::tasks::Link<(), u32>) {
    /// while let Some(n) = link.take() {
    ///     drop(n);
    /// }
    /// # }
    /// ```
    pub fn take(&mut self) -> Option<O> {
        let flags = lock(&self.chan.gate.flags);
        let got = lock(&self.chan.queues).to_stream.pop_front();
        drop(flags);
        if got.is_some() {
            self.chan.gate.changed.notify_all();
        }
        got
    }

    /// Whether the task sent something not yet taken.
    ///
    /// ```
    /// # fn example(link: &npro_io::threads::tasks::Link<(), u32>) {
    /// if link.has_output() {
    ///     // ask to write
    /// }
    /// # }
    /// ```
    #[must_use]
    pub fn has_output(&self) -> bool {
        let flags = lock(&self.chan.gate.flags);
        let has = !lock(&self.chan.queues).to_stream.is_empty();
        drop(flags);
        has
    }

    /// Where the task has got to.
    ///
    /// ```
    /// # use npro_io::threads::tasks::{Link, State};
    /// # fn example(link: &Link<(), ()>) {
    /// if link.state() == State::Panicked {
    ///     // a bug in the task: close its stream
    /// }
    /// # }
    /// ```
    #[must_use]
    pub fn state(&self) -> State {
        lock(&self.chan.gate.flags).state
    }
}

impl<I, O> Drop for Link<I, O> {
    /// Stops the task: one still waiting for a thread never starts.
    fn drop(&mut self) {
        lock(&self.chan.gate.flags).ask = Ask::Stop;
        self.chan.gate.changed.notify_all();
    }
}

/// The way back to the host from a task's thread.
pub(super) trait Back<H> {
    /// Applies `wake` to the host, under the adapter's lock, with the
    /// application's turn after.
    fn apply(&self, wake: &dyn Fn(&mut H, Instant));

    /// Whether the adapter is stopping.
    fn stopping(&self) -> bool;

    /// The adapter's log.
    fn log(&self) -> Log;
}

/// What a panic was raised with, as a log says it: its message, if it
/// had one, as `panic!` gives them.
struct Panic<'a>(&'a (dyn Any + Send));

impl fmt::Display for Panic<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = self
            .0
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| self.0.downcast_ref::<String>().map(String::as_str));
        f.write_str(message.unwrap_or("with no message"))
    }
}

/// A task waiting for a thread, its types erased.
trait Queued<H>: Send {
    /// Its [`Link`] was dropped: it is not to start.
    fn dead(&self) -> bool;

    /// Runs it to its end, on this thread.
    fn run(self: Box<Self>, back: &dyn Back<H>);
}

struct Entry<I, O, F, W> {
    chan: Arc<Chan<I, O>>,
    task: F,
    wake: W,
}

impl<H, I, O, F, W> Queued<H> for Entry<I, O, F, W>
where
    I: Send,
    O: Send,
    F: for<'t> FnOnce(Task<'t, I, O>) + Send,
    W: Fn(&mut H, Instant) + Send,
{
    fn dead(&self) -> bool {
        lock(&self.chan.gate.flags).ask == Ask::Stop
    }

    fn run(self: Box<Self>, back: &dyn Back<H>) {
        let Self { chan, task, wake } = *self;
        {
            let mut flags = lock(&chan.gate.flags);
            if flags.ask == Ask::Stop {
                return;
            }
            flags.state = State::Running;
        }
        let notify = || back.apply(&wake);
        let stopping = || back.stopping();
        let hook = Hook {
            notify: &notify,
            stopping: &stopping,
        };
        let end = Task {
            chan: Arc::clone(&chan),
            hook: &hook,
        };
        // a task that panics is a bug in the task, which its stream is
        // told of; the thread goes on to the next.  Nothing of the
        // adapter's is left half changed: its locks are held only
        // inside the calls above, none of which panics
        let state = match catch_unwind(AssertUnwindSafe(move || task(end))) {
            Ok(()) => State::Finished,
            Err(why) => {
                // the panic's own message went to stderr by the panic
                // hook, if the program left it one; the log has it too
                npro_core::error!(back.log(), "a task panicked: {}", Panic(&*why));
                State::Panicked
            }
        };
        let mut flags = lock(&chan.gate.flags);
        flags.state = state;
        // nobody is left to take what the stream gave
        lock(&chan.queues).to_task.clear();
        let wanted = flags.ask == Ask::Run;
        drop(flags);
        if wanted {
            notify();
        }
    }
}

struct Waiting<'j, H> {
    queue: VecDeque<Box<dyn Queued<H> + 'j>>,
    /// The threads with no task.
    idle: usize,
}

/// The tasks waiting for a thread, and the count of threads free: what
/// [`Tasks`] bounds.
pub(super) struct Pool<'j, H> {
    waiting: Mutex<Waiting<'j, H>>,
    /// A task is waiting.
    ready: Condvar,
    limits: Tasks,
}

impl<H> fmt::Debug for Pool<'_, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<'j, H> Pool<'j, H> {
    /// A pool whose `limits.threads` threads are about to be started,
    /// each running [`Pool::work`].
    pub(super) fn new(limits: Tasks) -> Self {
        Self {
            waiting: Mutex::new(Waiting {
                queue: VecDeque::new(),
                idle: limits.threads,
            }),
            ready: Condvar::new(),
            limits,
        }
    }

    /// How many threads it is to have.
    pub(super) const fn threads(&self) -> usize {
        self.limits.threads
    }

    /// Queues `task` for a thread, if one is free or there is room to
    /// wait for one: the stream's end of it.
    pub(super) fn start<I, O, F, W>(
        &self,
        room: Room,
        wake: W,
        task: F,
    ) -> Result<Link<I, O>, Refused>
    where
        I: Send + 'j,
        O: Send + 'j,
        F: for<'t> FnOnce(Task<'t, I, O>) + Send + 'j,
        W: Fn(&mut H, Instant) + Send + 'j,
    {
        let mut w = lock(&self.waiting);
        // those whose streams went while they waited hold no place
        w.queue.retain(|e| !e.dead());
        if w.queue.len() >= w.idle.saturating_add(self.limits.queue) {
            return Err(Refused::Full);
        }
        let chan = Arc::new(Chan {
            gate: Arc::new(Gate {
                flags: Mutex::new(Flags {
                    state: State::Queued,
                    ask: Ask::Run,
                    poked: Poked::No,
                }),
                changed: Condvar::new(),
            }),
            queues: Mutex::new(Queues {
                to_task: VecDeque::new(),
                to_stream: VecDeque::new(),
            }),
            room,
        });
        w.queue.push_back(Box::new(Entry {
            chan: Arc::clone(&chan),
            task,
            wake,
        }));
        drop(w);
        self.ready.notify_one();
        Ok(Link { chan })
    }

    /// A thread of the pool's: runs the tasks that wait, one at a time,
    /// until the adapter stops.
    pub(super) fn work(&self, back: &dyn Back<H>) {
        loop {
            let entry = {
                let mut w = lock(&self.waiting);
                loop {
                    if back.stopping() {
                        return;
                    }
                    if let Some(e) = w.queue.pop_front() {
                        w.idle = w.idle.saturating_sub(1);
                        break e;
                    }
                    w = self
                        .ready
                        .wait_timeout(w, ACCEPT_RETRY)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            };
            entry.run(back);
            let mut w = lock(&self.waiting);
            w.idle = w.idle.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::thread;

    use npro_core::log::{Level, Record, Sink};
    use npro_core::random::SeededRandom;

    use super::*;

    const ONE: NonZeroUsize = NonZeroUsize::MIN;

    fn room(to_task: usize, to_stream: usize) -> Room {
        Room::new(
            NonZeroUsize::new(to_task).unwrap(),
            NonZeroUsize::new(to_stream).unwrap(),
        )
    }

    /// A host that counts its wakes, as the adapter would carry it.
    #[derive(Default)]
    struct Host {
        wakes: Mutex<usize>,
        woken: Condvar,
        stop: AtomicBool,
    }

    impl Back<Self> for &Host {
        fn apply(&self, wake: &dyn Fn(&mut Self, Instant)) {
            let mut me = *self;
            wake(&mut me, Instant::from_micros(0));
        }

        fn stopping(&self) -> bool {
            self.stop.load(Ordering::Acquire)
        }

        fn log(&self) -> Log {
            Log::to(&SAID)
        }
    }

    /// What the pools of every test here said: only a task's panic is
    /// said at all.
    struct Said(Mutex<Vec<String>>);

    impl Sink for Said {
        fn enabled(&self, _: Level, _: &str) -> bool {
            true
        }

        fn log(&self, record: &Record<'_>) {
            lock(&self.0).push(format!("{record:?}"));
        }
    }

    static SAID: Said = Said(Mutex::new(Vec::new()));

    fn count(h: &mut &Host, _: Instant) {
        let mut w = lock(&h.wakes);
        *w = w.saturating_add(1);
        drop(w);
        h.woken.notify_all();
    }

    impl Host {
        fn wakes(&self) -> usize {
            *lock(&self.wakes)
        }

        /// Waits until `until` says so, looked at after each wake.
        fn wait(&self, mut until: impl FnMut() -> bool) {
            for _ in 0..500 {
                if until() {
                    return;
                }
                // a wake between the look and the wait is caught by the
                // next look, 20ms on
                let w = lock(&self.wakes);
                drop(
                    self.woken
                        .wait_timeout(w, Duration::from_millis(20))
                        .unwrap(),
                );
            }
            panic!("waited 10s");
        }
    }

    /// Stops a host's threads when it goes, however the scope holding it
    /// ends.
    struct Stopper<'h>(&'h Host);

    impl Drop for Stopper<'_> {
        fn drop(&mut self) {
            self.0.stop.store(true, Ordering::Release);
        }
    }

    /// Runs `body` with a pool of `limits` over a host, its threads
    /// started, and stops them after: also when `body` panics, so that a
    /// failed test fails, instead of waiting on its threads for ever.
    fn with_pool(limits: Tasks, body: impl for<'j> FnOnce(&Pool<'j, &'j Host>, &'j Host)) {
        let host = &Host::default();
        let pool = Pool::new(limits);
        thread::scope(|s| {
            let _stopper = Stopper(host);
            for _ in 0..pool.threads() {
                s.spawn(|| pool.work(&host));
            }
            body(&pool, host);
        });
    }

    const ONE_THREAD: Tasks = Tasks {
        threads: 1,
        queue: 0,
    };

    #[test]
    fn what_a_task_sends_arrives_in_order_and_its_end_is_told() {
        with_pool(ONE_THREAD, |pool, host| {
            let mut link: Link<(), u32> = pool
                .start(room(1, 4), count, |task| {
                    for n in 0..100 {
                        task.send(n).unwrap();
                    }
                })
                .unwrap();
            let mut got = Vec::new();
            host.wait(|| {
                while let Some(n) = link.take() {
                    got.push(n);
                }
                link.state() == State::Finished && !link.has_output()
            });
            assert_eq!(got, (0..100).collect::<Vec<_>>());
            assert_eq!(link.give(()), Err(Give::Ended(())));
        });
    }

    #[test]
    fn a_stream_that_takes_nothing_holds_the_task_at_its_room() {
        with_pool(ONE_THREAD, |pool, host| {
            let sent = Arc::new(AtomicUsize::new(0));
            let in_task = Arc::clone(&sent);
            let mut link: Link<(), u32> = pool
                .start(room(1, 3), count, move |task| {
                    for n in 0..10 {
                        if task.send(n).is_err() {
                            return;
                        }
                        in_task.fetch_add(1, Ordering::AcqRel);
                    }
                })
                .unwrap();
            host.wait(|| sent.load(Ordering::Acquire) == 3);
            // blocked in send(): no more goes while nothing is taken
            thread::sleep(Duration::from_millis(250));
            assert_eq!(sent.load(Ordering::Acquire), 3);
            // sent into an empty queue once: woken once, not three times
            assert_eq!(host.wakes(), 1);
            assert_eq!(link.take(), Some(0));
            host.wait(|| sent.load(Ordering::Acquire) == 4);
            // the stream going lets the task out of its send()
            drop(link);
            host.wait(|| lock(&pool.waiting).idle == 1);
            assert_eq!(sent.load(Ordering::Acquire), 4);
        });
    }

    #[test]
    fn try_send_gives_back_what_there_is_no_room_for() {
        with_pool(ONE_THREAD, |pool, host| {
            let (tx, rx) = mpsc::channel();
            let mut link: Link<(), u32> = pool
                .start(room(1, 1), count, move |task| {
                    tx.send(task.try_send(1)).unwrap();
                    tx.send(task.try_send(2)).unwrap();
                    // until the stream takes the first
                    while task.try_send(3) == Err(TrySend::Full(3)) {
                        thread::yield_now();
                    }
                })
                .unwrap();
            assert_eq!(rx.recv().unwrap(), Ok(()));
            assert_eq!(rx.recv().unwrap(), Err(TrySend::Full(2)));
            assert_eq!(link.take(), Some(1));
            host.wait(|| link.state() == State::Finished);
            assert_eq!(link.take(), Some(3));
            assert_eq!(link.take(), None);
        });
    }

    #[test]
    fn what_the_stream_gives_reaches_the_task_and_a_full_queue_says_so() {
        with_pool(ONE_THREAD, |pool, host| {
            let (go, wait) = mpsc::channel::<()>();
            let mut link: Link<u32, u32> = pool
                .start(room(2, 8), count, move |task: Task<'_, u32, u32>| {
                    // not taking yet
                    wait.recv().unwrap();
                    while let Ok(Recv::Input(n)) = task.recv() {
                        if task.send(n.saturating_mul(10)).is_err() {
                            return;
                        }
                    }
                })
                .unwrap();
            assert_eq!(link.give(1), Ok(()));
            assert_eq!(link.give(2), Ok(()));
            assert_eq!(link.give(3), Err(Give::Full(3)));
            let before = host.wakes();
            go.send(()).unwrap();
            // woken when the task took from the full queue: there is room
            host.wait(|| host.wakes() > before);
            host.wait(|| link.give(3).is_ok());
            let mut got = Vec::new();
            host.wait(|| {
                got.extend(link.take());
                got.len() == 3
            });
            assert_eq!(got, [10, 20, 30]);
        });
    }

    #[test]
    fn dropping_the_link_ends_a_task_waiting_in_recv() {
        with_pool(ONE_THREAD, |pool, host| {
            let (tx, rx) = mpsc::channel();
            let link: Link<u32, ()> = pool
                .start(room(1, 1), count, move |task| {
                    tx.send(task.recv()).unwrap();
                    assert!(task.stopped());
                    assert_eq!(task.try_recv(), Err(Stopped));
                    assert_eq!(task.try_send(()), Err(TrySend::Stopped));
                    assert_eq!(task.send(()), Err(Stopped));
                })
                .unwrap();
            host.wait(|| link.state() == State::Running);
            drop(link);
            assert_eq!(rx.recv().unwrap(), Err(Stopped));
            // and nobody is woken for a stream that has gone
            host.wait(|| lock(&pool.waiting).idle == 1);
            assert_eq!(host.wakes(), 0);
        });
    }

    #[test]
    fn the_adapter_stopping_stops_every_task() {
        let (tx, rx) = mpsc::channel();
        with_pool(
            Tasks {
                threads: 2,
                queue: 0,
            },
            |pool, host| {
                let links: Vec<Link<(), ()>> = (0..2)
                    .map(|_| {
                        let tx = tx.clone();
                        pool.start(room(1, 1), count, move |task| {
                            tx.send(task.recv()).unwrap();
                        })
                        .unwrap()
                    })
                    .collect();
                host.wait(|| links.iter().all(|l| l.state() == State::Running));
                host.stop.store(true, Ordering::Release);
                assert_eq!(rx.recv().unwrap(), Err(Stopped));
                assert_eq!(rx.recv().unwrap(), Err(Stopped));
                drop(links);
            },
        );
    }

    #[test]
    fn no_more_start_or_wait_than_the_pool_was_made_for() {
        with_pool(
            Tasks {
                threads: 1,
                queue: 1,
            },
            |pool, host| {
                let ran = Arc::new(AtomicUsize::new(0));
                let start = || {
                    let ran = Arc::clone(&ran);
                    pool.start::<(), (), _, _>(room(1, 1), count, move |task| {
                        ran.fetch_add(1, Ordering::AcqRel);
                        let _ = task.recv();
                    })
                };
                let first = start().unwrap();
                host.wait(|| first.state() == State::Running);
                let second = start().unwrap();
                assert_eq!(second.state(), State::Queued);
                assert_eq!(start().err(), Some(Refused::Full));
                // one that waited and whose stream went holds no place,
                // and never starts
                drop(second);
                let third = start().unwrap();
                assert_eq!(start().err(), Some(Refused::Full));
                drop(first);
                host.wait(|| third.state() == State::Running);
                assert_eq!(ran.load(Ordering::Acquire), 2);
            },
        );
        // a pool with no threads takes nothing
        let none: Pool<'_, &Host> = Pool::new(Tasks::default());
        let refused = none.start::<(), (), _, _>(room(1, 1), count, |_| {});
        assert_eq!(refused.err(), Some(Refused::Full));
    }

    #[test]
    fn a_task_that_panics_is_told_and_its_thread_goes_on() {
        with_pool(ONE_THREAD, |pool, host| {
            let mut link: Link<(), u32> = pool
                .start(room(1, 2), count, |task| {
                    task.send(1).unwrap();
                    panic!("a task's bug, on purpose");
                })
                .unwrap();
            host.wait(|| link.state() == State::Panicked);
            // and the log has what it panicked with
            assert_eq!(
                *lock(&SAID.0),
                ["E npro_io::threads::tasks: a task panicked: a task's bug, on purpose"]
            );
            // what it sent before is still there
            assert_eq!(link.take(), Some(1));
            assert_eq!(link.give(()), Err(Give::Ended(())));
            drop(link);
            // the thread tells the stream before it is free again
            host.wait(|| lock(&pool.waiting).idle == 1);
            let next: Link<(), ()> = pool.start(room(1, 1), count, |_| {}).unwrap();
            host.wait(|| next.state() == State::Finished);
        });
    }

    #[test]
    fn a_waker_ends_a_wait_once_and_does_nothing_after_the_end() {
        with_pool(ONE_THREAD, |pool, host| {
            let (tx, rx) = mpsc::channel();
            let (wtx, wrx) = mpsc::channel();
            let mut link: Link<u32, ()> = pool
                .start(room(1, 1), count, move |task| {
                    wtx.send(task.waker()).unwrap();
                    tx.send(task.recv_timeout(Duration::from_millis(1)))
                        .unwrap();
                    tx.send(task.recv()).unwrap();
                    // what the stream gave comes before a wake
                    tx.send(task.recv()).unwrap();
                    tx.send(task.recv()).unwrap();
                })
                .unwrap();
            let waker = wrx.recv().unwrap();
            assert_eq!(rx.recv().unwrap(), Ok(Recv::TimedOut));
            // from another thread, twice: one wait ends
            let w2 = waker.clone();
            thread::spawn(move || {
                w2.wake();
                w2.wake();
            })
            .join()
            .unwrap();
            assert_eq!(rx.recv().unwrap(), Ok(Recv::Woken));
            waker.wake();
            link.give(5).unwrap();
            let mut both = [rx.recv().unwrap(), rx.recv().unwrap()];
            both.sort_by_key(|r| *r == Ok(Recv::Woken));
            assert_eq!(both, [Ok(Recv::Input(5)), Ok(Recv::Woken)]);
            host.wait(|| link.state() == State::Finished);
            waker.wake();
            assert_eq!(format!("{waker:?}"), "Waker { .. }");
        });
    }

    #[test]
    fn a_task_queued_is_given_what_it_finds_when_it_starts() {
        with_pool(
            Tasks {
                threads: 1,
                queue: 1,
            },
            |pool, host| {
                let first: Link<(), ()> = pool
                    .start(room(1, 1), count, |task| {
                        let _ = task.recv();
                    })
                    .unwrap();
                let mut second: Link<String, String> = pool
                    .start(room(1, 1), count, |task| {
                        if let Ok(Recv::Input(s)) = task.recv() {
                            let _ = task.send(s);
                        }
                    })
                    .unwrap();
                second.give("early".into()).unwrap();
                drop(first);
                host.wait(|| second.has_output());
                assert_eq!(second.take().as_deref(), Some("early"));
            },
        );
    }

    /// Any interleaving of the two ends keeps order, loses nothing and
    /// never holds more than its room: the queues against a model, the
    /// task's end driven without waiting from the stream's thread
    /// through a channel of operations.
    #[test]
    fn the_queues_match_a_model_under_any_interleaving() {
        enum Op {
            TrySend(u32),
            TryRecv,
        }
        #[derive(Debug, PartialEq)]
        enum Did {
            Sent,
            Full(u32),
            Got(Option<u32>),
        }
        for seed in 0..40 {
            let mut r = SeededRandom::new(seed);
            let mut pick = |n: u64| usize::try_from(r.next_u64() % n).unwrap();
            let (rt, rs) = (pick(4) + 1, pick(4) + 1);
            with_pool(ONE_THREAD, |pool, _host| {
                let (ops, todo) = mpsc::channel::<Op>();
                let (done, did) = mpsc::channel::<Did>();
                let mut link: Link<u32, u32> = pool
                    .start(room(rt, rs), count, move |task| {
                        for op in todo {
                            let d = match op {
                                Op::TrySend(n) => match task.try_send(n) {
                                    Ok(()) => Did::Sent,
                                    Err(TrySend::Full(n)) => Did::Full(n),
                                    Err(TrySend::Stopped) => return,
                                },
                                Op::TryRecv => Did::Got(task.try_recv().unwrap()),
                            };
                            done.send(d).unwrap();
                        }
                    })
                    .unwrap();
                let mut to_task = VecDeque::new();
                let mut to_stream = VecDeque::new();
                for n in 0..400u32 {
                    match pick(4) {
                        0 => {
                            let want = if to_task.len() < rt {
                                to_task.push_back(n);
                                Ok(())
                            } else {
                                Err(Give::Full(n))
                            };
                            assert_eq!(link.give(n), want);
                        }
                        1 => assert_eq!(link.take(), to_stream.pop_front()),
                        2 => {
                            ops.send(Op::TrySend(n)).unwrap();
                            let want = if to_stream.len() < rs {
                                to_stream.push_back(n);
                                Did::Sent
                            } else {
                                Did::Full(n)
                            };
                            assert_eq!(did.recv().unwrap(), want);
                        }
                        _ => {
                            ops.send(Op::TryRecv).unwrap();
                            assert_eq!(did.recv().unwrap(), Did::Got(to_task.pop_front()));
                        }
                    }
                }
            });
        }
    }

    #[test]
    fn a_link_says_where_its_task_is() {
        with_pool(ONE_THREAD, |pool, host| {
            let link: Link<(), ()> = pool.start(Room::new(ONE, ONE), count, |_| {}).unwrap();
            host.wait(|| link.state() == State::Finished);
            assert_eq!(format!("{link:?}"), "Link { state: Finished, .. }");
            assert_eq!(
                format!("{pool:?}"),
                "Pool { limits: Tasks { threads: 1, queue: 0 }, .. }"
            );
        });
    }
}
