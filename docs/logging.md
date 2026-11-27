# Logging

**Built (2026-11-27)**, as decided with Andy that day, the protocol
machines saying what happens to them added the same day; what is still
open is at the end.  `npro_core::log` is the mechanism,
`npro_io::log` the sinks that come with it.

When everything goes right nobody wants to see a log.  When something
goes wrong it may be the only way to understand what is not happening,
and why.  So npro says what it does, and above all why a thing failed,
and says it to nobody unless the application asks to hear it.

## What it is in C

`lwsl_err()`, `lwsl_warn()`, `lwsl_notice()`, `lwsl_info()`,
`lwsl_debug()` and the rest end in one emit function.  The default
writes to stderr with a timestamp; `lws_set_log_level()` sets a mask of
levels and may replace the emit function.  Log contexts (`lws_log_cx`)
give objects their own mask and a tag, `[wsi|3|h1|...]`, at the front of
each line.  `LWS_LOGGING_BITFIELD_CLEAR` compiles levels out.

## What it is here

A library does not choose where its log goes, at what level, or whether
there is one.  The application does, by giving npro a sink:

```rust
pub trait Sink: Sync {
    /// Whether a record at `level` from `target` is wanted.
    fn enabled(&self, level: Level, target: &str) -> bool;
    /// A record that `enabled` wanted.
    fn log(&self, record: &Record<'_>);
}
```

- **`Level`** is the `log` crate's five, a threshold: `Error`, `Warn`,
  `Info`, `Debug`, `Trace`.  C's are a mask and have one more:
  `lwsl_err` is `Error`, `lwsl_warn` `Warn`, `lwsl_notice` `Info`,
  `lwsl_info` `Debug`, `lwsl_debug` and below `Trace`.
- **`Record`** is one thing said: its level; its target, the module it
  was said in (`npro_ss::ss`), which a sink may filter by as `RUST_LOG`
  does; its tag, who it is about (`conn 3.1`, `listener 0`), C's log
  context tag; and its message, as `fmt::Arguments`, which is not
  formatted until a sink writes it.
- **`Log`** is the handle the crates carry: a `Copy` reference to a
  sink.  `Log::none()` is the default everywhere.
- **`Cx`** is C's log context: a `Log` and the `Tag` of the thing it is
  about (`conn 3.1`), which a protocol machine carries so that what it
  says is under its connection's name.  `Cx::none()` is the default.
- **The sink is `'static`**, as the `log` crate's logger is.  A handle
  is then a plain value every layer and every thread of an adapter can
  hold, with no lifetime added to their types.  A sink with nothing in
  it is a `static`; one made at run time is leaked once, and lives as
  long as the process, as a logger does.

Time is not in a record: the core's clock is relative, and a sink that
writes lines stamps them with the wall clock itself.

### A log site costs nothing when nobody listens

A log site is one of the macros, `npro_core::warn!(log, on conn, "closed:
{why}")` (`error!`, `warn!`, `info!`, `debug!`, `trace!`, and `log!` with
the level given; `on tag,` is left out for what is about nothing in
particular; `warn!(in self.cx, "...")` is the form for what carries a
`Cx`).  The macro asks the sink first, and when it does not want
the record, neither the tag nor the message's arguments are evaluated.
With no sink that is a call returning `false`.

It follows that **a log site may not do anything**: what it is made
from must be at hand, or cheap, and nothing may depend on its having
run.  This is tested (`what_a_sink_does_not_want_is_not_evaluated`).

### A peer's text goes through `Masked`

What came from a peer is written to a log only through
`npro_core::log::Masked`: every byte that is not printable ASCII shown
as `.`, so no control character or newline of the peer's reaches a
terminal or splits a line, and at most `Masked::MAX` (96) bytes, so a
peer cannot fill a log with one message.  `Masked::path` cuts a request
target at its `?`.  What must not be logged at all (credentials,
cookies, keys, tokens) is not made safe by masking: it is not given to a
log site (agent-context.md, "Logging").

## Where it goes

The application chooses one, or writes its own:

- **Nothing**, the default.  A program that never mentions logging
  behaves as before there was any.
- **`npro_io::log::Stderr::new(level)`** (`std`): lines to stderr in C's
  form, `[2026/11/27 14:03:01:1234] W: [conn 3.1] closed: tls failed:
  ...`, the time UTC to a tenth of a millisecond.
- **`npro_io::log::Lines::new(level, writer)`** (`std`): the same lines
  to anything that is `Write`.
- **`npro_io::log::ToLog`** (the `log` feature): every record passed to
  the `log` crate's logger, whatever the application installed there.
  A program on `tracing` hears them through its `tracing-log` bridge.
  With the feature off the `log` crate is not built; with it on and no
  logger installed, `log`'s own default discards.

The sink reaches npro through the host: `Ss::set_log(log)`.  An adapter
asks its host once (`Host::log`), so one call covers both, and npro-ss
gives each connection it makes a `Cx` of that log and the connection's
tag (`Conn::set_log`), which goes to whichever protocol the connection
has and comes to have.  An application driving a protocol machine
itself calls its `set_log`.  npro-cli's
runner takes it as `Bound::with_log`, and `npro serve` gives it a
`Stderr` at the policy's `npro.log` (`off`, `error`, `warn`, `info`,
`debug`, `trace`; `warn` if not given).

## What is said

| level | by | what |
|---|---|---|
| error | threads adapter | `accept()` failing (once per run of the same failure, not every retry); a connection accepted or made whose socket could not be shared between its threads; a task that panicked, with its message |
| error | npro-ss | a connection made with tls where none was asked for, or without where it was |
| warn | npro-ss | a connection refused, and why (no slot free; tls does not fit the listener), with its peer's address |
| warn | npro-ss | a connection that ended badly below its protocol, and why: tls failed, with the record layer's own account of it (rustls': the alert, what was wrong with the certificate); the tls handshake not done in time; the peer not taking what was written in time |
| warn | h1 server | a request refused, what it had that it may not, and the status it was answered with or that it got none; a chunked body that is malformed, and how; a deadline that passed, and which: the head begun and not whole, the body stopped coming, the application not beginning its answer, the peer not taking the answer, each with the seconds it had; the application completing a request unanswered or short of its length |
| warn | h1 client | what failed the response: what its head had, its framing, a malformed chunked body; the server closing, or leaving it too long, and what was awaited of it then |
| warn | ws | what the peer sent that ws does not allow, in C's word for it, and the close code it got; a close code the peer may not send; a close not taken, or not answered, in time, and which; nothing from the peer and a ping unanswered; a mask or permessage-deflate failing |
| warn | h2 server | a connection error, its code and C's reason, as the GOAWAY carries them; what came that is not h2; the peer's GOAWAY with an error, and its code; a stream reset, which, its code and what was wrong; a request a stream refused, with its status; a stream's deadline, as h1 says them; the peer silent past the keep-alive with streams live |
| warn | threads adapter | a connect that failed, with its address and the system's error; no tls to make for a connect that asked for it |
| info | threads adapter | accepting again after it failed |
| info | npro-cli | each listener, its name and where it listens |
| debug | npro-ss | each connection accepted, with its peer; each closed in order, hung up, or given up by its protocol (which said why), with the bytes sent; each connect asked for, made, or not |
| debug | the protocols | what ends a connection with nothing wrong: something connecting and saying nothing, idle past its keep-alive, the peer closing mid-request, the peer's GOAWAY in order, the application dropping it |
| debug | threads adapter | a read or a write that failed, with the system's error; serving, with its threads; stopped |

npro-cli's certificate distribution client says its own through the
same log, tagged `cert-dist <name>`: a link down and when it is tried
again, a refusal to switch, a certificate that could not be installed
(warn and error); link up and certificate installed (info).

A protocol's line is tagged with its connection, and its target is the
protocol's module:

```
[2026/11/27 14:03:01:1234] W: [conn 3.1] request refused: more than one Host; answering 400
[2026/11/27 14:03:09:0412] W: [conn 4.1] the request's body stopped coming, for 15s: dropped
[2026/11/27 14:03:09:0412] D: [conn 4.1] closed: given up by its protocol, 0 bytes sent
```

The access log is not this: it is the record of requests, one line
each with its status and the bytes sent, in C's form, written per vhost
by the application with `npro_ss::access`.  npro-cli's front writes it
where a vhost's policy has `"access-log": "/path"`; an application with
its own front writes it itself.

### Who says what

Whoever knows the detail says it, once, and what it says is the one
thing that happened: not "a deadline passed, or it failed", but which
deadline, of how many seconds.  The layers above then say no more than
that the connection is gone, at debug.

- **A protocol machine** (`npro_h1::server::Server`, `client::Client`,
  `npro_ws::conn::Ws`, `npro_h2::server::Server`) knows what was wrong
  with a request, which of its deadlines passed, what the peer sent
  that it may not.  It carries a `Cx` and says so where it happens.
  Every path by which one closes a connection has its line; one with
  none is a bug.
- **The adapter** has the `io::Error`.  So a failed connect is the
  adapter's warning and npro-ss' debug line, not two warnings.
- **npro-ss** knows which connection, which listener, the peer's
  address, and what ended a connection below its protocol.
- **The driver and the record layer** hold no log: why the driver ended
  is a value (`Driver::ended() -> Option<Why>`), and what tls has to add
  is the record layer's (`RecordLayer::failure()`), which npro-ss
  writes.  `Why::Aborted` says only that the protocol gave the
  connection up; the protocol has said why.

## Open

- **Which request.**  A refusal's line names its connection (and, on
  h2, its stream) and what was wrong, not the request's target: for a
  head refused there may be none to name.  The access log has the
  target and the status; the two are matched by time.
- **ws's and h2's reasons are C's words**, the ones sent in the close
  and the GOAWAY (`client unmasked`, `Zero length window update`):
  exact, and terse.
- **Trace.**  Nothing is said at `Trace` yet: per-read, per-frame.
- **The other services**: npro-files, npro-proxy and npro-cgi say
  nothing yet (a script that could not be run, an origin that could not
  be reached, are told to the client as a status and not to the log).
- **A refusal per connection** when every slot is taken is one warning
  each: a flood of connections is a flood of lines.  C does the same; a
  sink may limit it, and none here does.
- **Local time**: `Stderr` stamps UTC.
- **A native `tracing` sink**: its levels and targets are fixed at each
  call site at compile time, so a forwarder loses per-module filtering;
  the bridge from `log` serves until someone needs the fields.
