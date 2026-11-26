# Tasks: a thread that lives with a stream

**Built (2026-11-26)** as `npro_io::threads::tasks`, as decided with
Andy that day; what is still open is marked.
[io-model.md](io-model.md) is the layer it sits in, and npro-cli's
`counter` service (`npro-cli/src/counter.rs`) is the example of one in
use.

## What it is for

A stream sometimes needs work done for as long as it lives, that cannot
be done on the application's turn: the turn holds the adapter's lock and
must not block.  The case in hand: each browser tab holds a ws stream
open; behind it something watches a database and sends the tiles of a
drawing that changed, for the part the tab is looking at.  When the user
moves, the tab says so, and that has to reach whatever is choosing the
tiles.

So a **task** is a function on a thread of its own that

- exists because of one stream, and is told to stop when the stream goes;
- sends things to its stream, and is held back when the peer is slow;
- is sent things by its stream, and holds the peer back when it is slow;
- needs nothing of the platform from the application: no thread, lock or
  condition variable appears in the application's code.

## What it is in C

`lib/misc/threadpool`: a pool of pthreads made at init, a bounded queue
of tasks each bound to a wsi (or an ss), and a task function that is
called again and again and returns what it wants next: `CHECKING_IN` (am
I stopped?), `SYNC` (block me until the service thread has had its
WRITEABLE and let me go on), `FINISHED`, `STOPPED`.  The task and the
service thread share a `user` pointer, which is safe because a task
blocked in SYNC and the WRITEABLE it asked for exclude each other; a
`cleanup` callback frees it, since the task may outlive the wsi.

npro keeps what that is for and not its shape.  Most of the shape is how
C shares memory between two threads safely, and Rust has a better way:

| C | npro |
|---|---|
| the task function, re-entered, returning what it wants | a closure that runs once, start to end, and calls a handle |
| `LWS_TP_RETURN_SYNC`, then `lws_threadpool_task_sync()` | `send()` blocks while the stream has not taken what was sent before |
| `LWS_TP_RETURN_CHECKING_IN`, `LWS_TP_STATUS_STOPPING` | `send()` and `recv()` fail with `Stopped`; `stopped()` for a task doing neither |
| `user`, shared, with the rule that SYNC and WRITEABLE exclude each other | values moved through two bounded queues; nothing is shared |
| `cleanup` | the closure owns what it uses, and dropping it frees it |
| `lws_threadpool_task_status()` reaping, like `wait()` | the stream's end of the task says how it ended; dropping that end is the reap |
| the wsi's close stopping the task | the stream's state holds its end of the task; dropping it stops the task |
| nothing: C's task hears from its peer only through `user` | a queue to the task, with the peer held back when it is full |
| `LWS_TP_RETURN_FLAG_OUTLIVE`, `async_task` | not built: see Open |

A thread cannot be killed, in Rust as in C: a task stops when it next
asks.  One that computes for a minute without sending, receiving or
asking runs for that minute after its stream has gone.

## Where it sits

In `npro_io::threads`, the adapter that is std and already owns the lock,
the clock and the threads.  No protocol crate and nothing in npro-ss
changes, so the rule against shared, locked state in the core is not
touched: the `Arc`, `Mutex` and `Condvar` a task's two queues need are
the adapter's.

The adapter is generic over its `Host` and knows nothing of streams, and
stays so.  Two things bind a task to a stream, and both are the
application's to give:

- **ownership**: starting a task returns the stream's end of it, a
  `Link`, which the application puts in that stream's own state (npro-ss'
  `U`).  When the stream ends and its state is dropped, the `Link` goes
  with it, and that is what stops the task.  There is no table of tasks
  by stream to keep in step, and no way to forget to stop one;
- **a wake**: a closure the adapter applies to the host under the lock,
  followed by the application's turn, when the task has done something
  the stream should look at.  For npro-ss it is one line,
  `move |ss, _| drop(ss.request_tx(stream))`.  It is the same route back
  to the host a job's result takes today (`Done`).

It is not `Jobs::spawn` grown longer.  A job is one blocking call whose
result is applied once; the file server's reads and cgi's are that, and
stay that.  Tasks have their own threads, so tasks that live for hours
cannot hold up a file read.  What they share with jobs is the handle the
application is given on its turn, and the route back under the lock.

## The API, a sketch

```rust
/// How many tasks may run at once, and how many more may wait to.
/// Both are fixed when serve() starts, as C's lws_threadpool_create()
/// fixes them; the threads are made then.  The default is none of
/// either: a program that starts no task has no thread for one.
pub struct Tasks {
    pub threads: usize,
    pub queue: usize,
}

/// How much may wait between a task and its stream, each way, in
/// values.  Neither may be 0.
pub struct Room {
    pub to_task: NonZeroUsize,
    pub to_stream: NonZeroUsize,
}

impl<'j, H> Jobs<'j, H> {
    /// Starts `task`, or queues it to start when a thread is free.
    /// `wake` is applied to the host, under the lock, with the
    /// application's turn after, whenever the Link has something new
    /// to say.
    ///
    /// # Errors
    ///
    /// `Refused::Full`: every thread is busy and the queue is full.
    /// `Refused::Stopping`: the adapter is stopping.
    pub fn task<I, O, F, W>(&self, room: Room, wake: W, task: F)
        -> Result<Link<I, O>, Refused>
    where
        I: Send + 'j,
        O: Send + 'j,
        F: for<'t> FnOnce(Task<'t, I, O>) + Send + 'j,
        W: Fn(&mut H, Instant) + Send + 'j;
}
```

`I` is what the stream sends the task and `O` what the task sends the
stream, and both are the application's types: a `Viewport` one way and a
`Tile` the other, say.  The application turns the peer's bytes into an
`I` on its turn, where it has them, and an `O` into bytes when the stream
may write.  A queue's room is counted in values, so the application
bounds what a value may hold.

### The task's end

```rust
/// 't: it borrows its thread's way back to the host, so it cannot be
/// kept past the task's end or sent to another thread.  A Waker can.
pub struct Task<'t, I, O> { /* its end of the two queues */ }

/// The stream has gone, the Link was dropped, or the adapter is
/// stopping: return as soon as may be.
pub struct Stopped;

pub enum Recv<I> {
    /// The stream sent this.
    Input(I),
    /// Its Waker was used.
    Woken,
    /// The time given passed.
    TimedOut,
}

pub enum TrySend<O> {
    /// There is no room: here it is back.
    Full(O),
    Stopped,
}

impl<I, O> Task<'_, I, O> {
    /// Sends `o` to the stream, waiting while there is no room: the
    /// peer is slow.  C's SYNC.
    pub fn send(&self, o: O) -> Result<(), Stopped>;

    /// Sends `o` if there is room.  For a task whose output goes stale:
    /// one with no room for a tile sends a newer one later.
    pub fn try_send(&self, o: O) -> Result<(), TrySend<O>>;

    /// Waits for the stream to send something, or for its Waker; what
    /// the stream sent comes first.
    pub fn recv(&self) -> Result<Recv<I>, Stopped>;

    /// As recv(), for no longer than `wait`.
    pub fn recv_timeout(&self, wait: Duration) -> Result<Recv<I>, Stopped>;

    /// What the stream has sent, if anything, without waiting.
    pub fn try_recv(&self) -> Result<Option<I>, Stopped>;

    /// Whether to stop, for a task long between sends and receives.
    /// C's CHECKING_IN.
    pub fn stopped(&self) -> bool;

    /// Something another thread can end this task's wait with.
    pub fn waker(&self) -> Waker;
}

/// Ends a task's recv() from another thread: the database's, when
/// something changed.  Cheap to clone; using it after the task ended
/// does nothing.
#[derive(Clone)]
pub struct Waker { /* */ }

impl Waker {
    pub fn wake(&self);
}
```

The task for the case in hand:

```rust
jobs.task(room, wake, move |task: Task<'_, Viewport, Tile>| {
    db.on_change(task.waker());               // the database's thread wakes it
    let mut view = Viewport::default();
    loop {
        match task.recv() {
            Ok(Recv::Input(v)) => view = v,   // the user moved
            Ok(Recv::Woken | Recv::TimedOut) => {}
            Err(Stopped) => return,           // the tab closed
        }
        for tile in db.changed_in(&view) {
            if task.send(tile).is_err() {
                return;
            }
        }
    }
})
```

### The stream's end

```rust
pub struct Link<I, O> { /* its end of the two queues */ }

pub enum State {
    /// Waiting for a thread.
    Queued,
    Running,
    /// It returned.  What it sent before may still be here to take.
    Finished,
    /// It panicked, which is a bug in it; the stream and the server
    /// carry on.
    Panicked,
}

pub enum Give<I> {
    /// The task has not taken what it was given before: here it is
    /// back.  The stream is woken when there is room.
    Full(I),
    /// The task has ended: here it is back.
    Ended(I),
}

impl<I, O> Link<I, O> {
    /// Gives the task `i`.
    pub fn give(&mut self, i: I) -> Result<(), Give<I>>;

    /// What the task sent, oldest first, if anything.
    pub fn take(&mut self) -> Option<O>;

    /// Whether the task sent something not yet taken.
    pub fn has_output(&self) -> bool;

    pub fn state(&self) -> State;
}

// Dropping a Link stops its task: one still queued never starts.
```

The application never blocks on a `Link`: every call returns at once.

## How it flows

**Task to stream.**  The task sends an `O`.  If the queue was empty the
stream is woken: the adapter takes the lock, applies the task's `wake`
(which asks for the stream's tx), and gives the application its turn.
On the stream's `Tx` event the application takes an `O` and writes it.
If there is more it asks for tx again.  Taking from a full queue lets a
task blocked in `send()` go on.  The peer's TCP window, the stream's tx
buffer and the queue are one chain: a slow browser stops the task, with
no more held in memory than the queue's room.

**Stream to task.**  On the stream's `Rx` event the application makes an
`I` and gives it.  If the task has not taken the last, `give` returns it
as `Full`: the application keeps it, and stops taking what the peer
sends (`Flow::Held`).  When the task takes one, leaving room, the stream
is woken; the application gives what it kept and takes the peer's again
(`Flow::Given`).  So a task that is slow holds its own peer back and
nobody else.

**Wakes are few.**  A task sending a hundred tiles into a queue the
stream has not looked at yet wakes it once, not a hundred times: only
the change the stream could be waiting for wakes it.  The wake is
applied on the task's own thread, which takes the adapter's lock for
it.  The stream is woken when

- the task sent into an empty queue;
- the task took from a full one;
- the task ended.

So the stream's side is a loop it runs on each wake and after each
value it has written: give what it kept, if there is room now; take
the next value, if none is being written.  `counter::pump` is that
loop.

**Stopping.**  Dropping the `Link` marks the task stopped and wakes it
from whatever it waits in.  Every call on its `Task` then fails with
`Stopped`, and it returns.  What it had sent and the stream had not
taken is dropped.  The adapter's own `Stop` does the same to every task,
and `serve()` returns once they have: a task that does not ask delays
that, as in C.

**Ending.**  When the closure returns the stream is woken, and its
`Link` says `Finished`, still giving up what was sent before the end.
What the application does then is its own: close the stream, start
another task.

**A panic** in a task is caught at the thread's edge.  The thread goes
back to the pool, the `Link` says `Panicked`, and the stream is woken.
Nothing of the task's is left locked: the queues' locks are the
adapter's, held only inside its own calls.

## Limits

Every one is declared, none is a comment:

| what | where it is set | reaching it |
|---|---|---|
| tasks running | `Tasks::threads`, at `serve()` | the next is queued |
| tasks waiting | `Tasks::queue`, at `serve()` | `Refused::Full`: the application answers 503, or closes |
| values to a task | `Room::to_task`, per task | `Give::Full`: the peer is held back |
| values to a stream | `Room::to_stream`, per task | `send()` waits; `try_send()` gives it back |

For a task that lives as long as its stream, a queue of 0 is right: a
queued one waits for somebody else's tab to close.  The queue is for
tasks that end by themselves.

It is a thread a task, on top of the adapter's reader and writer a
connection.  That suits hundreds of streams with tasks.  Tens of
thousands want a readiness adapter and tasks that are not threads, and
are not what this is.

## What was built

- `npro_io::threads::tasks`: `Tasks`, `Room`, `Task`, `Link`, `Waker`,
  and in `npro_io::threads`, `Jobs::task`; `serve()` takes a `Tasks`
  beside its `Workers`.  A blocked task looks whether the adapter is
  stopping every 100ms, as an idle worker does.
- npro-cli's runner passes it through, and the policy's `npro` object
  has `tasks` and `task-queue` beside `workers`, both 0 unless given.
- The example is a service of npro-cli's, `counter`
  (`npro-cli/src/counter.rs`, npro-cli/README.md), since npro-cli is
  where npro's examples live: a ws route whose every stream has a task
  sending it a count each period, the peer setting the period by
  sending a number.  It is C's `minimal-ws-server-threadpool`, made to
  go both ways.  A policy with a counter and no `tasks` is refused.
- Tests.  In `tasks.rs`, against a real pool of threads and a host
  that counts its wakes: order; a stream that takes nothing holding its
  task at its room, woken once; `try_send` giving back; a full
  `to_task` and its wake; the `Link` dropped with the task in `recv()`
  and in `send()`; the adapter stopping; the pool and the queue full,
  and a queued task whose `Link` went never starting; a task that
  panics; a `Waker` from another thread, twice, and after the end; and
  the queues against a model over 40 seeded interleavings of the two
  ends.  In `npro-cli/tests/counter.rs`, through a real server over
  sockets: counts in order; the peer setting the period; a stream
  closed, and one dropped, freeing its thread; no thread, closed 1013;
  a peer that does not read holding its task back, 30000 counts in
  order with nothing lost, its own periods held back meanwhile; what is
  not a period, closed 1008; a request that is not ws, 426.

## What building it found

A task writes to its stream at moments nothing else did, and the
counter's tests, run a hundred times over under load, found three
things below it, each fixed apart from this with its own test:

- npro-ss lost a ws message asked for (`request_tx_len`) while the
  connection's own bytes, the 101 above all, were still to go: a
  stream with something to say on connecting never said it;
- npro-ss stopped asking a stream for a message's payload when the
  message's frame header took exactly the last of the tx buffer's
  room, which a slow peer brings about: the header went, and the
  payload never;
- npro-io's driver forgot a FIN that came while it was flushing or
  about to half-close, and then waited its 15 seconds for it: a peer
  that closed first, by a hair, held its slot that long.

## Decided

- 2026-11-26: built, in the threads adapter, as tasks; it is not C's
  API ported.
- 2026-11-26: the count of threads and the queue's depth are fixed at
  start, as in C.
- 2026-11-26: both ways: the stream can send its task things.
- 2026-11-26: a task cannot outlive its stream, to begin with.
- 2026-11-26: no newest-wins `give` to begin with: a reliable way
  through to the thread first.  A task that is behind takes what
  waits (`try_recv`) before going on with what it was sending, so a
  viewport countermanded mid-send is dropped by the task itself.
- 2026-11-26: the example is a service of npro-cli's, not an examples
  directory.
- 2026-11-26: the policy's names are `npro.tasks` and
  `npro.task-queue`.

## Open

- **A newest-wins `give`**, `Link::replace(i)`, putting `i` in place
  of what waits.  Left out on purpose (Decided); the day a storm of
  viewport changes shows the peer held back for nothing, it is small
  to add.
- **Outliving the stream** (C's `OUTLIVE`).  It needs a way to find the
  task again from a later stream, which is a feature of its own.
- **Other adapters.**  A mio adapter could carry the same `Task` and
  `Link` with threads of its own; nothing here is in its way, and
  nothing here builds it.
- **Bounding `Jobs::spawn`'s queue**, which is unbounded today.  Apart
  from this, and its own patch.
