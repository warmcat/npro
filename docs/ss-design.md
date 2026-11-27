# Secure Streams in npro: SS2

**Draft, 2026-10-12, for Andy to review before any of it is built.**  It
is the stream and service API that [ss-policy.md](ss-policy.md)
configures, over the driver of [io-model.md](io-model.md).  What is not
yet agreed is marked, and listed at the end.

**SS2** is npro's Secure Streams as a whole: the streams, the policy of
ss-policy.md (C's SS policy and lejp-conf blended into one), and the
serialised form for remote devices (SSPC, below).  Its main departure
from C's SS is that the policy is flexible and mostly invisible: a
program that names a URL needs none, and one that has a policy is not
shaped by it.  The crate is `npro-ss`, reserved on crates.io.

## Why it comes before the examples

C lws has around a hundred minimal examples, one per feature, each with its
own `main()` and its own way of doing the same few things.  npro is not to
repeat that: the boilerplate and the effort of keeping them are too
much, and the story they tell users is too complex.  SS is npro's user
API for client and server ([ss-policy.md](ss-policy.md)), so what the
examples did is done by **one utility**, as busybox is one program, or
curl one tool with many options.  Its command is `npro` (Andy,
2026-10-12).  Not yet designed; what is agreed of it (Andy,
2026-10-12):

- **It is also npro's lwsws.**  Given a site's policy, it is the
  server: npro.rs is served by it (below).
- **One program, client and server.**  What C has a minimal example for
  is an option or a subcommand of it: fetch, post, ws, raw, a large URL,
  metadata, many streams at once; serve a status page, files, ws echo,
  raw echo.
- **What it can do as a client it can test against itself as a server,
  and the reverse.**  Every client capability has its server
  counterpart in the same program, so each feature is checked end to end
  by the program against itself, and then against C's.  It is also
  autobahn's two ends.
- **What it does is said by policy.**  A policy fragment given on the
  command line, or the name of a streamtype or service in a policy it
  was given, says what to do, rather than options mirroring the policy's
  keys one by one.  On the command line, a fragment is one more layer of
  ss-policy.md, merged by namespace like the others, and binds
  parameters only.  *(How, open.)*
- **Services are crates any application can use**, whether in npro's
  tree or not.  lwsws with plugins was the better model on the server
  side, but its plugins only worked for protocols in lws' own tree, and
  could not be used as the base of an application outside lws.  A
  service in npro (files, a proxy, ws echo, later webrtc) is a crate
  implementing SS2's service trait, used the same way by the utility, by
  an application, or by a separate process fronted over a unix socket.

Between them, the utility and the service crates cover what C's minimal
examples and lwsws' plugins were for: showing how a thing is done, being
the program a test runs against, and being something to build on.

So the order is: SS, then the utility, then autobahn and the runs
against C over them.  The threads adapter (phase 1g) is built under SS,
since SS is what it is for.

## What SS is, from C

A **stream** is the user's object.  It carries payload and metadata, and
says nothing of addresses, tls or protocol: those are the streamtype's,
from the policy.  A client stream outlives its connections: it may
connect, lose the connection and retry by its backoff, and is told
"all retries failed" only when its retry policy stops concealing
failures.  A server streamtype is a listener; each connection, or h2
stream, that arrives is an accepted stream with the connection's
lifetime, and no retry.

What C does that npro keeps:

- the user API is payload in, payload out, and state as information;
- metadata, by name, is how anything else crosses: the endpoint, headers,
  the path and method on a server;
- `request_tx` asks for a chance to write, and the write is a pull into a
  buffer the library owns (C's `tx(buf, *len)`); `request_tx_len` says
  how long the whole of it is, so http can send a Content-Length;
- an http transaction's success is `QOS_ACK_REMOTE` (2xx) or `NACK`;
- a server sees `SERVER_TXN` once the request's head is in, to set its
  response's metadata, and `SERVER_UPGRADE` when the request became ws;
- the `__default` streamtype, made from a URL with no policy.

What changes, and why:

- **Events, not callbacks.**  As the driver: the user loops on
  `poll_event()`, and an `App` trait over it is for whoever prefers
  callbacks (Andy, 2026-10-09).  C's return codes from a callback
  (`DISCONNECT_ME`, `DESTROY_ME`, `SS_HANDLE_DESTROYED`) become calls the
  user makes after the event, and the trouble C had with a callback
  destroying its own stream cannot arise.
- **Streams are ids**, not pointers (port plan, "cross-owner references
  are ids").  An id whose stream has gone is refused, not a dangling
  pointer; ids carry a generation so a reused slot is not mistaken for the
  old stream.
- **C's states are split in two.**  `lws_ss_constate_t` mixes where the
  stream is (connecting, connected) with things that happened to it (an
  ack, a timeout).  npro has a `Stream` state enum, private, and events
  that report changes of it and the rest.
- **Metadata is copied**, never held by pointer, so a stream can cross a
  process boundary (ss-policy.md); C's `lws_ss_alloc_set_metadata()` is
  the only form.
- **The API is values both ways**: the user's calls and SS2's events are
  enums, so the same API can be fulfilled in the process or serialised
  to a proxy (SSPC, below) without the user's code changing.

## Where it sits

```
  user code:  the utility, an application, a service
     |  events, calls on stream ids
  npro-ss     streams, streamtypes, retry, metadata    sansIO, no_std
     |  one Driver per connection; requests for IO
  npro-io     Driver, Conn, tls                         sansIO, no_std
     |
  adapter     sockets, dns, timers, the loop           std / mio / tokio / embassy
```

**`npro-ss` is sansIO**, as the protocol crates are.  It holds the
streams and their connections' drivers, and asks for what it cannot do:

| npro-ss asks | the adapter does, and answers |
|---|---|
| `Resolve { conn, host }` | dns; `resolved(conn, addrs)` or `unresolved(conn)` |
| `Connect { conn, addr }` | a non-blocking connect; `connected(conn)` or `connect_failed(conn)` |
| `Listen { listener, addr }` | bind and listen; `accepted(listener, peer)` as each comes |
| the connection's `Want` | as io-model.md; `read_done`, `write_done`, `hangup` |
| `until` | the earliest deadline of everything it holds |

This keeps "anything that could block is a request" (io-model.md) for
the parts the driver never had: dns, connect and listen.  It also means
SS is tested as the driver is, over the in-memory transport, with no
sockets: a stream's whole life, with retries and redirects, in
`cargo test`.

So npro-ss is a loop of many connections, where a driver is one.  That
suits a readiness loop (mio, embassy, your own) directly.  The threads
adapter can host it, with npro-ss behind one `Mutex` and a thread per
connection doing the socket calls; tokio, with npro-ss in one task.
The threads adapter is first (Andy, 2026-10-12): it is std alone, and
the utility needs little scale.  `mio` comes when a server needs
it, with its dependencies' admission.

## The API, a sketch

```rust
let mut ss = Ss::new(policy, Storage { streams: .., conns: .. }, random);

let id = ss.create(&streamtype, user)?;   // CREATING; no connection yet
ss.set_metadata(id, "endpoint", b"https://warmcat.com/")?;
ss.request_tx(id)?;                       // connects, if it needs to

loop {
    // the adapter's part: act on ss.want(now), feed back what happened
    while let Some(ev) = ss.poll_event(now) {
        let user: &mut U = ev.user;        // this stream's own state
        match ev.kind {
            Event::Rx { payload, som, eom } => user.got(payload),
            Event::Tx { buf } => { let n = fill(buf); ev.wrote(n, Eom::Yes) }
            Event::State(State::Connected) => ..,
            Event::QosAck | Event::QosNack(status) => ..,
            Event::Disconnected => ..,
            Event::AllRetriesFailed => ..,
            Event::ServerTxn => { ev.set_metadata("mime", b"text/html"); .. }
            Event::ServerUpgrade => ..,
            Event::Timeout => ..,
        }
    }
}
```

- **The methods are `Call`s.**  `ss.set_metadata(id, ..)` and the rest
  are each a short form of `ss.call(id, Call::SetMetadata { .. })`, the
  value SSPC serialises (below); the front they are made on is npro-ss
  in the process, or an SSPC client.
- **`Event::Tx` hands the user a buffer** the core owns, to fill, and
  `Rx` one to read (Andy, 2026-10-09).  `Tx` is the pull through the
  driver into the frame or chunk npro has reserved, with no copy.
- **The user's per-stream state** is a value `U` the stream holds, given
  at `create`, and every event comes with `&mut U` beside it, as the
  driver's `Delivery` comes with `&mut Conn`.  This is C's user object
  (`userobj` in each callback, `lws_ss_from_user()` back to the handle),
  typed instead of `void *`: reaching it costs nothing, there is no map
  from id to state for the user to keep, and the compiler checks its
  type.  The event borrows the stream table, so the user cannot destroy
  the stream while holding its `U`; destroying is a call made after the
  event.  One `U` per `Ss`: a program with several kinds of stream makes
  `U` an enum of them, which a `match` on the streamtype picks.
- **Storage** is the caller's and bounded, as everywhere in npro: the
  number of streams, connections and listeners, metadata bytes per
  stream.  Each limit, when hit, is an error the user sees, never a
  quiet refusal (agent-context, "silent limits").  `alloc` is an
  additive feature that makes them growable up to a configured maximum.
- **Time** is `now` on every call; **random** (for the backoff's jitter
  and the ws key) is the `Random` the user gives.

### The stream's states

One enum, private, each variant carrying what exists only then:

- client: `Idle`, `Resolving`, `Connecting { attempt }`,
  `Joining { conn }`, `Connected { conn }`, `Backoff { until, attempt }`, `Failed` (all
  retries), and `Restarting { conn }` for a redirect, which C found to
  need its own transport phase (agent-context);
- accepted: `Connected { conn }`, then gone with the connection.

**`Connected` means the stream can communicate now, as the peer has
agreed** (Andy, 2026-10-12).  It is not given when a connection is
merely to hand: a stream whose request goes on a kept-warm connection
is `Joining { conn }` until the peer answers (the response's head on
h1, the 101 on ws), since the peer may already have closed that
connection without our having heard, and the stream is then doomed.
This differs from C, whose SS is told `CONNECTED` at the join, with
status 0.  The answer's outcome is still `QosAck` or `QosNack`.

A warm connection found dead before the peer answered (closed, or reset,
with no byte of a response) is the connection's failure, not the
stream's (Andy, 2026-10-12).  The stream backs up: it takes no other
warm connection, a new one is made, and the stream is put on it as for
the first time, without this counting against its retry policy.

This resends nothing the stream would not resend anyway: any retry of a
stream puts its request on a new connection, and its payload is pulled
from the user again there, as C's SS calls tx again after a reconnect.
Whether a request may be acted on twice is the same question for every
retry, not one this case adds.  The window is also kept small: a warm
connection keeps reading while it is idle, so a FIN or reset that has
already arrived ends it before any stream can join it, and only one
still in flight is found by a joiner.

`Destroying` is not a state: `destroy(id)` ends the stream at once,
closing its connection by the role's own close, and the id is refused
from then on.

### What the policy gives a stream, first

Of ss-policy.md, the first form needs only the streamtype, as Rust
types: endpoint and port, protocol (`h1`, `ws`, `raw`), tls and its
trust, retry, `allow_redirects`, `timeout_ms`, metadata names and their
header mappings, `http_method`, `http_url`, `ws_subprotocol`, `ws_binary`,
and for a server, listeners with their bind address and certs.  The
layers, the distribution link and the authority come after; nothing in
the first form stops them.

JSON is how the utility takes a policy, so `npro-json` comes with
them: in-tree, no serde, restartable, bounded depth, refusing a member
named twice (ss-policy.md).  A program that builds its policy in Rust
does not link it.

### The server half, as built

Phase 2 is in `npro-ss` (2026-10-12).  How it came out, where it
differs from the sketch above, and why:

- **A slot holds a stream and its connection.**  The caller gives a
  table of slots, each with the storage of one connection (the h1
  role's, the driver's buffers, and tls' records for a tls listener).
  An accepted stream and its connection share a slot for their life;
  when the connection is released its storage carries the next one.
  This is also what lets `poll_event()` return an event borrowing a
  stream's `U` and its connection together: one pass over the slots
  borrows each slot once.  A loop over two separate tables, finding a
  stream's connection by id, is a borrow the compiler holds over the
  loop's next turn, and cannot be written in safe Rust.  For client
  streams a warm connection is moved into the stream's slot when it
  joins; that stream's id stays the same, through a map from stream ids
  to slots, which comes with the client half.
- **Ids carry a generation**: a `StreamId` or `ConnId` whose stream or
  connection is gone is refused even once its slot carries another.
- **The adapter drives connections by `ConnId`**, with the driver's
  calls: `accepted()` on a listener, then `want()`, `read_done()`,
  `received()`, `write_done()`, `half_closed()`, `timer()`, `hangup()`,
  and `released()` once it closed the socket.  `listeners()` gives what
  to bind.  An accept with no slot free is refused, and the adapter
  closes the socket.
- **An accepted stream's `U` is `U::default()`**, since the adapter
  that accepts knows nothing of the application.
- **The application loops on `poll_event()`**, each event naming the
  stream, lending its `&mut U`, and saying what happened:
  `ServerTxn(Txn)`, a request to read (method, path, arguments, headers
  by name, the peer's address, the version) and answer; `ServerUpgrade`;
  `UpgradeRefused`; `ServerTxnEnd`, the request's transaction over,
  with the status it was answered and the bytes that took (below);
  `Rx` with whether it is the last of a body or message; `Tx`; `Pong`;
  `PeerClose`; `Disconnected`.  **Calls on the `Ss` come after the
  event**: the event borrows it, so the compiler holds the application
  to that.  Every event a connection makes is told to its stream, a
  pong and the peer's close among them, which C's SS does not tell:
  dropping one inside `poll_event()` and looking at the same connection
  again is the same borrow the slots avoid.
- **`Tx` is filled by a closure**, `tx.fill(|buf| ...)`, not the
  sketch's `Tx { buf }` and `ev.wrote(n, eom)`.  The buffer it is
  given is the room the role leaves after its framing: the response's
  head, the ws frame header.  So the payload lands where it goes, with
  no copy, the role pulling as its own `tx()` does.  The closure says
  how much it gave and whether it was the last (`Filled::More`,
  `Filled::Last`); the last of a response ends its transaction.  Giving
  nothing ends the stream's asking to write, as C's
  `LWSSSSRET_TX_DONT_SEND` does.
- **A response** is made in `ServerTxn`, or later by `Ss::respond()`
  (C's `lws_ss_server_ack()`), once the stream has the request's body,
  say.  The vhost's headers go first, then the route's, then the
  application's, up to 64 in all.  A response saying a length of 0
  still ends by the stream's `Filled::Last(0)`, as C's SS server
  completes only at the tx callback's EOM.
- **A request is routed before the stream hears** (2026-10-14): a
  listener serves vhosts, a vhost has routes, C's mounts.  The vhost is
  the one the `Host` names, exactly, else the nearest it is under
  (`a.rtc.example.com` reaches `rtc.example.com` before `example.com`,
  where C takes whichever is first), else the listener's first.  The
  route is the longest whose path leads the request's, an exact one
  before a prefix as long: C's `lws_find_mount()`.  `Txn::route()` gives
  the route, its `to` naming what serves it (a name the application
  resolves: npro-ss carries it and nothing more), and the rest of the
  path under it; `None` if nothing matched, which the stream answers as
  it chooses, `Txn::status(404)` giving C's page with the connection
  kept, or, on a vhost with a 404 document (C's `error-document-404`),
  C's redirect to it; `Txn::redirect()` is C's `lws_http_redirect()`.
  The policy is checked when the streams are made: a listener
  with no vhost, a vhost with no name or named twice, a route whose
  path does not start with `/` or given twice, each refused saying
  where.
- **ws is the route's**: if the route takes ws, npro-ss answers a
  request for it with the 101, or refuses it as C does, before the
  stream hears, and `ServerUpgrade` names the route; a route that does
  not take ws gives the request to the stream like any other.  A
  message's length is said first, by `request_tx_len()`, as the frame
  header needs it; whether messages are text or binary is the route's
  (`ws_binary`).
- **`destroy()`** ends the stream at once, and closes its connection by
  its role's close: an h1 transaction is dropped, ws closes once what
  was sent has gone.  The stream is not told `Disconnected`: it is gone
  already.

Not yet, in this half:

- the request's path and headers are not given to a stream whose
  request became ws, beyond its route: they would have to be copied
  into the stream's metadata;
- a request's body is pulled by the client role only for a
  `Content-Length`: a chunked request body's chunks are not declared
  through the stream yet;
- the 101 and the h1 role's own refusal pages carry none of the
  vhost's headers, where C adds them; the status page a stream answers
  with (`Txn::status()`) does;
- `Txn::header()` gives the first of a header sent more than once,
  where C's `lws_hdr_copy()` joins them;
- `destroy()` on ws closes with no close frame, where C sends one: the
  application's own close with a code is still to do in npro-ws;
- no tls listener is exercised by the tests yet: it is the record layer
  the adapter gives, and comes with the first adapter;
- there is no `until` across all connections: the adapter keeps the
  earliest of each connection's.

`Ss` is a `npro_io::host::Host`, so npro-io's threads adapter carries its
streams over real sockets (2026-10-12): its tests serve h1 over TCP and
a unix domain socket, echo ws, send an answer far larger than the
buffers, and take more clients than there are slots.

- **The access log** (2026-10-15) is C's line, one per request, as
  lwsws writes it, so what reads one log reads the other.  What C
  prepares when the request is parsed, npro-ss gives the application
  as `npro_ss::access::Record::of(&txn, wall)` at `ServerTxn`: the
  peer (from the adapter, through `accepted()`; `-` on a unix domain
  socket), the time (UTC: nothing here reads a time zone, where C's is
  local), the request line, the referrer and the user agent, sanitized
  as C sanitizes them, in 512 bytes of the stream's own storage.  What
  C writes at `lws_http_transaction_completed()`, or at the close,
  npro-ss tells as `ServerTxnEnd`: once for every request told, when
  the h1 role settles the transaction (its answer handed to the
  connection whole, which the h1 server now reports, with the status it
  composed last), or, for a connection that goes first or carried ws,
  before `Disconnected`, with 101 for ws.  The bytes are the driver's
  count of plaintext the roles wrote since the request's head, as C
  counts `lws_write()`.  Writing the line to a file is the front's
  (`npro_cli::front::Logs`), one write per line, the file opened before
  the listeners are bound; the policy names it per vhost, as C does.
  Not yet: a request upgraded to ws is told its end but the upgrade
  event lends no request to take a record from, so it is not logged;
  reopening the log on a signal, for rotation.

- **CGI** (2026-10-15) is `npro-cgi`, for `/repo`'s `git-http-backend`:
  the sans-IO parts are the script's environment (`Vars::of`, C's
  `lws_cgi()` variable for variable: `REQUEST_METHOD`, `QUERY_STRING`
  re-encoded argument by argument, `REQUEST_URI`, `PATH_INFO` the path
  after the route's, the `HTTP_*` C passes, `CONTENT_TYPE` and
  `CONTENT_LENGTH`, `PATH`, `SCRIPT_PATH`, the script's own, and
  `SERVER_SOFTWARE`) composed into 8K of caller storage and refused if
  it does not fit, as C refuses it; and the head parsed from the
  script's stdout as it comes (`Head`: `Status`, `Location` making a
  302, `Content-Length`, `Transfer-Encoding: chunked` passed through,
  the rest passed on, lines ending in CRLF or LF, 2K at most).  The
  process is the front's: `std::process::Command` with the environment
  and nothing else, its stdin the request's body (written off the turn,
  the stream's reading held meanwhile), its stdout read 16K at a time
  by the adapter's jobs as a file is, its stderr this process', killed
  and reaped when the transaction ends or the client goes.  The
  script's `timeout` is given to the h1 server as the time its answer
  may take to begin (`Txn::answer_within`, C's `PENDING_TIMEOUT_CGI`);
  once begun, the response timeout governs.  An answer with no length
  is close-delimited, which is what C does for git (its
  `GIT_PROJECT_ROOT` sets `explicitly_chunked`); for other scripts C
  frames it chunked, which needs chunked output in the h1 server,
  not yet built.  Not yet: `cgi-chroot`, the login guard's headers.

- **The certificate distribution client** (2026-10-15) is what lets
  npro.rs be deployed at all: its tls certificate comes from the
  distribution server, as lwsws' does through `lws-cert-dist-client`.
  `npro-certdist` is the protocol, wire-compatible with the C server:
  a ws link per certificate under mTLS, the client certificate saying
  which name it manages; the hash of the installed chain said first;
  the server's `{"subdomain","fullchain","privkey"}` parsed as the
  frames bring it into caller storage, each side at most 256K and
  plausibly PEM, both empty for unchanged; C's backoffs.  `npro serve`
  runs it in its own process (`npro_cli::certdist`): the links are
  client streams of the front's (`Ss::connect_ws`, the identity named
  per link), their tls from the identities the runner holds, reconnects
  by the adapter's timers, and the install is lws' `cdc_install()` done
  by this process into `<pki>/<name>/`, a directory it owns, since npro
  runs unprivileged and needs no root stub: timestamped files, the key
  readable by this user alone, and `fullchain.pem` and `privkey.pem`
  symlinks moved onto them atomically, the key's first.  A listener
  whose certificate is one the client installs may be bound before it
  is there (`Presence::Awaited`): it refuses connections until the
  files come, and serves each renewal as the runner's look at its
  files finds it.  Tested against a server the test plays over mTLS
  with the test CA: nothing installed, the pair fetched and installed;
  then the hash said and unchanged taken.  Not yet: the supervisor's
  instance for it, the server's `dist-client/` provisioning (the
  monitor's), reloading anything but the listener's own look.

### The client half, first form

Built 2026-10-14, as far as the proxy needs it.  `Ss::connect(address,
tls, request, user)` makes a stream in a free slot with its h1 request
composed, and asks the adapter for the connection: `Ss::next_connect()`
gives the adapter what to connect (`unix:/path` or a host and port, and
the server name if tls), `connected()` or `connect_failed()` is its
answer, and from there the connection is driven by its id as an
accepted one is.  The stream is told `Response` when the answer's head
is in (the peer has agreed: C's `ESTABLISHED_CLIENT_HTTP`, and the
`Connected` of the sketch), with the status and the headers by name,
each value of a repeated one; `Rx` for the body and its end; `Tx` for
the request's body, pulled as it goes; `Disconnected` when the
connection goes; `ConnectFailed` when it could not be made, after
which the stream is gone.  A request the h1 client refuses makes no
stream and keeps the slot's storage: `Client::new()` gives it back.
`Ss::flow()` holds a stream's rx (C's `lws_rx_flow_control()`): what
its peer sends waits in the connection's buffer, and once that is full
the socket is not read, so the peer is held back; for a proxy, which
reads a side only when the other has room.

C's h1 client transcripts replay through a client stream as they do
through the client role (`ss_client_replay.rs`); the threads test
fetches an answer from its own listener by a stream connecting out;
the fuzz target makes streams connect, with a body or not, and
answers or fails their connects.

**Client ws, and identities** (2026-10-15, for the certificate
distribution client): `Ss::connect_ws(address, tls, host, path,
protocols, payload, random, user)` composes the upgrade request with
npro-ws' `ClientKey` (the key from `random`, which must be a source the
server cannot predict), and when the answer's head is in checks it as
`ClientKey::check` does: a 101 the key accepts makes the connection ws
(`Conn::upgraded_ws`, the h1 storage back to the slot) and the stream
is told `ClientUpgraded { protocol }`, from when its payload is
messages, sent by `request_tx_len` and masked by the ws client role,
received as `Rx`, with the role's own validity pings; anything else is
told as `NotUpgraded` with the status (101 for an agreement the key
did not accept), and the connection is hung up at the next look, as C
drops it, so `Disconnected` follows.  (The fuzzer caught the first
form, which reused the server's `UpgradeRefused`: that one is followed
by a transaction's end, and a client stream has none.)  The tls a connect asks for is
`ClientTls { server_name, identity }`: the identity names, for the
adapter's tls, which client certificate to present if the server asks
(mTLS); it goes through `Connect.identity` to `Makes::for_connect
(server_name, identity)`.  What the names mean is between the
application and the runner.  Names are at most `MAX_NAME` (64) bytes,
as is the protocol list offered.

Not yet, of the sketch: streamtypes from the policy (the address and
the request are the caller's for now), retry and backoff, redirects
followed, a connection kept warm and joined, dns beyond the adapter's
blocking resolver, tls on a connection made (the adapter's `Makes` has
the hook; no runner makes one yet), ws client streams, and `QosAck` /
`QosNack`.

Tests: C's server transcripts (h1, ws, permessage-deflate) replay
through an accepted stream as they do through the driver; unit tests
for the rest; and the `ss-server` fuzz target, which drives the streams
with a script of accepts, a peer's bytes, the application's answers,
short writes, hangups, FINs and time, against a model of what each
stream may be told.

## What the layers below lack

SS asks for these, and each is its own commit in its own crate, ahead of
the SS commit that needs it.  Done (2026-10-12):

- **h1 client**: a request body, by Content-Length and chunked;
  redirects; keep-alive, kept warm for the next request; the
  application's headers.
- **h1 server**: the application's headers on a response, in storage
  the caller sizes (npro.rs' vhost headers alone are over a kilobyte);
  a 101 of its own for an upgrade it does not carry as ws
  (`Server::switch`).  A request's headers are already the
  transaction's alone: the table is emptied for the next request, and
  npro-ss copies what it keeps as metadata.
- **raw**: the role, and h1 switching to it from either end, for a
  proxy passing ws through.
- **npro-io**: the tls handshake, flush and `SHUTDOWN_FLUSH` deadlines
  were already the driver's, and so is backpressure: what the
  application does not take stays in the rx buffer, and once that is
  full nothing more is read.  The connect's deadline is npro-ss's,
  which asks for the connect.
- **The request path** a file is served from is already safe: the h1
  parser decodes it and takes out `//`, `/./` and `/../`, never above
  the root, as C's `lws_parse_urldecode()` does, and the `h1-request`
  fuzz target checks every path it accepts is so.  Mapping it onto a
  mount, and what the file system may still do (symlinks, `\` on
  Windows), are the file service's.

Still to do:

- **ws**: the application's own close with a code; a configured frame
  and message maximum.  Both are "not yet" in phase 1e.
- **dns**: the adapter's for now, by the platform's resolver (with std,
  `ToSocketAddrs`, which blocks, so off the loop's thread).  Porting C's
  async dns, with its dnssec validation, is its own phase, later.

## Phases

The order below was written client first.  The first goal (below)
brings the server forward: phase 2, then 3, then the client parts the
proxy needs, then the rest of phase 1.

1. **`npro-ss`, client**, over the in-memory transport: create, connect
   by request, rx and tx, metadata to h1 headers, QoS from the status,
   retry and backoff with C's table and conceal count, redirects, ws.
   Tests: every C h1 client and ws client transcript replays through a
   stream as it does through the driver; retry and backoff against C's
   `lws_retry_get_delay_ms()` over a table of cases; a stream's life
   across a lost connection, a refused connect and a redirect, each by
   the in-memory transport.
2. **`npro-ss`, server**: listeners, accepted streams, `SERVER_TXN`,
   metadata from the request and into the response, `SERVER_UPGRADE` to
   ws.  Tests: C's server transcripts replay through an accepted stream.
   Done 2026-10-12: "The server half, as built", above.
3. **The first adapter** with real sockets and the platform's dns, and
   `npro-json` for policies.
4. **The utility**, with its `--help` and README, and the first
   services, doing over sockets what the tests did in memory: npro against itself, then against C's
   `minimal-examples/client/*` and `server/*`, then the same over tls.
5. **autobahn** both ways against it, as phase 1g planned it.

### Where the utility lives, and what applications may know

**An SS2 application is the same code whatever is underneath it**
(Andy, 2026-10-12).  It is written against SS2's calls and events and
nothing else: it does not know which loop drives it, whether its streams
are fulfilled in the process or by a proxy, or whether tls is there and
whose it is.  Trust, certs and the protocol are the streamtype's, from
the policy; the loop and the tls provider are bound where the program is
linked, never in it.  An application that has to name any of them is a
sign that SS2's API is missing something, to be fixed in SS2.

So the utility, `npro`, is a workspace of its own, beside
`npro-aws-lc/` and `fuzz/`:

- what it does is applications and services, each a type implementing
  SS2's application or service trait, none knowing the utility;
- its `main()` hands what the command line chose to a runner;
- the runner is the only code that names a loop and a provider: the
  threads adapter and aws-lc, to begin with, through `npro-aws-lc`.
  Another runner (tokio, mio) is an additive feature of the workspace,
  chosen when the program starts, and the applications do not change;
- its tests run each application over the in-memory transport, as
  `npro-test` runs the roles, and over sockets against C.

A workspace of its own, rather than a crate under `crates/`, because the
runner links aws-lc, and npro's own graph may hold no provider's C
(io-model.md): `cargo deny` checks every optional dependency too, so even
an opt-in feature naming aws-lc would put it in npro's graph.  The
services and applications do not depend on that, and are crates in
npro's own workspace, usable by anyone; only the utility, which links
them to a runner, is outside it.

### The policy picks the loop and the tls

An application's own code is sansIO already: SS2 lends it a buffer to
read or fill, with its `&mut U`, and takes back what it did.  It never
waits, so nothing about it is sync or async.  So the policy, not the
program, says which loop drives it and which tls each connection uses,
and has defaults, so a policy that says nothing gets a working program
(Andy, 2026-10-12).  The user's story is: write the guts, buffers in and
out; the policy says, hides or defaults everything under them.

What Rust allows for that:

- **The policy chooses among what was built in.**  There are no plugins
  loaded at run time: Rust has no stable ABI, and loading one is
  `unsafe`.  A runner crate builds in a set of loops and tls providers,
  each an additive feature; the policy names one, and a name not built
  in is refused when the policy is loaded, saying what was built in.
  This refines "the runner is the only code that names a loop and a
  provider", above: the runner names what can be chosen, the policy
  chooses.
- **The loop is the process's, the tls the connection's.**  The loop is
  chosen once, in the policy's global part, by a `match` in the
  runner's `run()` before anything starts: threads, mio, or a tokio
  runtime the runner builds and blocks on.  tls is chosen per trust
  store or vhost, so it is a choice per connection in the driver,
  behind the record-layer trait io-model.md already has: rustls over
  aws-lc, rustls over another provider, later others.
- **One bound for the application's type.**  Bounds are checked when
  the program is built, so `U` meets the strictest of the loops built
  in: with threads, `U: Send`.  An application whose type is not `Send`
  builds only a runner without that loop.
- **A program with its own loop** (an existing tokio program) does not
  use the runner: it drives `npro-ss` itself, as any adapter does, and
  its policy's loop choice does not apply.
- **Blocking work in the guts blocks the loop**, as in C.  What the
  guts may need that could block is offered by the runner as a request,
  as dns and connect are; reading files is the first case (below).

The runner crate links aws-lc, so it is a workspace outside npro's own,
as the utility is, and the utility becomes a user of it.

**Begun (2026-10-12)** in `npro-cli/`, the utility's workspace, as its
`runner` module: for now it builds in the threads adapter and rustls
over aws-lc alone, so the policy has nothing yet to choose between.
`runner::bind()` binds each listener, loads each tls one's certificate
and key, then drops every capability; `Bound::serve()` makes the
streams in slots sized for tls records and carries them with the threads
adapter, the application given the streams after every change, and the
adapter's jobs, for what it must not do on its turn (2026-10-14: a job
runs on one of the adapter's worker threads with no lock held, and what
it comes to is applied to the streams under the lock, the application's
turn after; C's `LWS_WITH_ASYNC_QUEUE`).  A
listener's certificate and key are looked at, at most every 10s, when a
connection is accepted, and the config made again if they changed; a
pair that does not load keeps the old one, as C does.  npro's random is
the provider's.  Its `front` module (2026-10-14) is the server's
application: the services the program was built with, by the name a
route's `to` gives (`Services`), checked against the policy when it is
loaded so a route naming a service not built in is refused with the
list of those that are; npro-files over std's file system, its reads
given to the adapter's jobs; and a request on no route, or on a route
naming no service, answered with the vhost's 404; and a redirect
service of its own, C's `>https://` origin, for the port-80 vhost.

**The command, `npro`** (2026-10-14): `npro serve [--policy FILE] [-p
FRAGMENT]...` serves everything its policy says, as decided.  The
policy is JSON, read by npro-json into an owned value, in the five
layers decided (built in, `/etc/npro/defaults.json`,
`~/.config/npro/defaults.json`, the policy file, the `-p` fragments,
each a JSON object or `key.path=value`), merged member by member, and
made into the listeners, vhosts, routes and services of the Rust
types; nothing is accepted and ignored, and what is wrong is said with
its path.  The shape this version reads is `npro-cli/README.md`'s;
it is the first form, before the layers, parameters and authority of
ss-policy.md.  Its tests run the binary on a policy serving a
directory over a unix domain socket with a fragment over it.

### The first goal: npro.rs served by npro

The first thing SS2 is for (Andy, 2026-10-12): replace the lwsws
serving npro.rs with an npro server whose whole configuration is a
policy, not C and not lejp-conf.

#### What the vhost does now

From its lwsws conf (Andy, 2026-10-12), one vhost on 443:

| mount | origin | needs |
|---|---|---|
| `/` | files, `/var/www/npro.rs` | default `index.html`, cache-control (max-age 172800, reuse, no revalidate, no intermediaries), extra mime types |
| `/git` | h1 over UDS, gitohashi | proxy |
| `/sai` | h1 and ws over UDS, sai | proxy, behind the login interceptor |
| `/npro-login-sai` | `lws-login` plugin | login against auth.warmcat.com, JWT cookie checked with a JWK |
| `/oauth` | `lws-oauth2-client` plugin | an oauth2 client: an h1 client over tls to auth.warmcat.com |
| `/repo` | CGI, `git-http-backend` | spawning a process, its environment, a timeout |
| `/npro-login-deaddrop` | `lws-login` | as above, no unauthenticated access |
| `/docrepo` | files, behind the interceptor | |
| `/docrepo/upload` | `lws-deaddrop` plugin | uploads up to 50 MB, multipart, behind the interceptor |
| `/docrepo/get` | files, behind the interceptor | its own extra mime types, `.tar.gz` among them |

and for the vhost: the cert and key by path (`-latest` names, renewed
on disk), an access log, a 404 document, response headers on
everything (CSP, HSTS and the rest), ws upgrades refused where no
protocol takes them, and client tls for the oauth2 client.  A vhost on
port 80 redirecting to https is assumed, as before.

`/npro-login-sai` was mounted twice, with and without `unauth-allow`.
C takes the first of two equally long matches (`lws_find_mount()`
takes a later one only if it is longer, or exact), so the second was
never used, though it was the one meant; Andy has removed the first
(2026-10-12).  A policy refuses a mountpoint given twice, as npro-json
refuses a member named twice.

#### In stages

So it is more than files and proxies.  It is moved over in stages, and
**until a stage is done, npro proxies its mounts to an lwsws** kept
listening on a unix domain socket.  npro takes the public port from the
first stage, and the C plugins carry on behind it until each is
replaced.

1. **Serve npro.rs**: the listening half of SS2 (phase 2 below,
   brought forward); the runner, with unix domain sockets as well as
   tcp; rustls over aws-lc, chosen by the policy, with the cert and key
   it names, reloaded when they change on disk as C's
   `tls-cert-watch.c` does (by looking at the paths periodically at
   first: watching a directory needs inotify, which std does not have);
   the file service; the proxy, which needs the client half too; the
   vhost's headers, the 404 document and the access log; the redirect
   to https.  Everything else is proxied to lwsws.
2. **Login and oauth2**: the interceptor, checking the JWT cookie
   against the JWK, and the oauth2 client.  The JWK is an EC P-256
   key (Andy, 2026-10-12).  lws-login lists `ES256,ES384,ES512,RS256,
   RS384,RS512,HS256` as acceptable, but C's `lws_jws_sig_confirm()`
   also insists the key's type, and for EC its curve, match the
   token's alg, so with this key only ES256 can verify: ECDSA over
   P-256 with SHA-256, the signature R and S, 32 bytes each.  npro goes
   further and takes the algorithm from the key alone, refusing a token
   whose header names another.  The verification is the tls provider's,
   reached through rustls (its `SignatureVerificationAlgorithm` for
   ECDSA P-256 SHA-256, given the point and a DER signature, which R
   and S are re-encoded as), so the login service in npro's graph links
   no crypto of its own.  *Superseded (2026-11-27)*: rustls' provider
   offers what tls needs and little else, so JOSE is built whole on a
   generic crypto layer a backend implements ([crypto.md](crypto.md));
   npro's graph still links none.  npro.rs is to be served by npro
   alone, with no lwsws behind it (Andy, 2026-11-27).
3. **Uploads**: a multipart parser, with its fuzz target, and the
   deaddrop service.
4. **CGI**, for `/repo`, which serves git over https (Andy,
   2026-10-12): spawning the process is a request to the runner, as a
   file read is; its stdin and stdout are flow controlled as the proxy's
   two sides are; its response head (`Status:`, `Location:`, the rest)
   has a parser with its fuzz target; and the mount's timeout and
   environment come from the policy.

**The file service** maps a url prefix to a directory: the default
document, mime types from the extension and the policy's extras
(longest suffix first, for `.tar.gz`), cache-control, and refusing `..`
and anything resolving outside the mount.  Reading a file is a request,
as dns and connect are: the service's tx pull says "not yet" and asks
for a read, the runner does it on a worker thread, as C's
`LWS_WITH_ASYNC_QUEUE` takes the file server's reads off the service
thread (Andy, 2026-10-12), and the result wakes the stream.  So the loop
never waits on a disk.  The reads go through a small file-ops trait, as
C's `lws_plat_file_ops`, so a romfs or a test's in-memory tree serve the
same way.

*Built (2026-10-14)* as `npro-files`, no_std, a service over npro-ss'
streams: `serve()` answers a request on a files route from a `Mount`
(root, default document, cache rule, extra mime types) as C's
`lws_http_serve()` does: the `/` redirect for a route asked for without
it, the path composed under the root into storage of C's 1024 bytes
with `..` components and `\` refused 403, the directory's default
document, the suffix's type (the mount's first, then C's table, else
415), C's cache-control forms (`no-store` by default), C's ETag and the
304 for a matching `if-none-match`, a HEAD's head alone, and the
vhost's 404 document through `Txn::status()`.  Opening is the runner's
`Fs` trait, on the turn, as C opens; the bytes go through `Serving`,
which asks for each chunk (16KiB) as a read the runner does off the
turn and hands back, a file that shrank ending short so the connection
closes, as C's `file_had_it`.  C's `h1-404-keepalive` transcript
replays through it byte for byte; its fuzz target checks every path it
opens is under its mount.  Not yet: precompressed variants, byte
ranges, interpreted files, basic auth, on-the-fly compression, and
refusing a symbolic link that leaves the root, which C does not do
either.

**The proxy** forwards each request to its origin, `unix:/path` or
`http://..`, always as h1, whatever the return side is (h1 now, h2 and
h3 later): C's translated headers and `X-Forwarded-For`, the bodies both
ways, and a 503 when the origin cannot be reached.  After a ws upgrade
both sides have agreed, it passes bytes both ways.  A ws frame over h2
(RFC 8441) is the same bytes inside DATA frames, so that holds when
the return side is h2.

*Built (2026-10-14)* as `npro-proxy`, no_std, over npro-ss' streams,
with the client half's first form: `Asked::of()` copies out of the
request what goes onward (the method, the path re-encoded under the
origin's own with the arguments put back as C's `lws_proxy_pct_encode()`
does, the `Host`, the body's framing, and C's list of forwarded
headers), `start()` makes the stream to the origin, and `on_event()`
takes what either stream is told: what it received is staged in its
own `U` and moved to the other's buffer right after the event
(`moved()`), the origin's head copied out and the client answered from
it (`answer()`) with C's list of headers passed back, an origin not
reached answered 503 and one gone before its head 502.  An origin gone
after sending still has what it staged moved to the client first: a
stream told it is gone keeps its `U` until the next look, for just
this.  The front's `Service::Proxy` names an `Upstream`; over sockets,
a 300KB answer passes through with its cookie and without the origin's
own header.  Where it differs from C: the request's own `Host` goes
onward, not the origin's address; a chunked request body is refused
411 where C chunks it onward; the client's connection is kept alive
when the origin gave a length, where C adds `connection: close`.  Not
yet: ws passed through, an origin over tls, and the connection to the
origin kept warm.

**The proxy is flow controlled** (Andy, 2026-10-12): passing bytes
through is still networking.  Between the two sides there is one
bounded buffer per direction, its size from the policy, and nothing
else: no list of buffers that grows with whatever the origin sends.  It
reads from a side only when the other side has room for what it reads,
so when the return side cannot take more (a slow client, h2 credit the
client has not given), the proxy stops reading from the origin.  The
origin's socket fills and it feels the backpressure, however fast it
would like to send.  Uploads are regulated the same way, the other way
round.  In sansIO this is the driver's `Want` without a read buffer:
the connection simply is not asked to read.  *As built*: each
direction's buffer is 64KiB (`npro_proxy::CAPACITY`), the giving
stream's rx held (`Ss::flow()`, C's `lws_rx_flow_control()`) once 16KiB
is held and given again below 8KiB; the capacity leaves room for what
a held giver had staged, so nothing is lost when it goes.  Its tests
pass a 200KB answer to a client taking 100 bytes at a time.

**Privileges**: the process does not start as root.  systemd starts it
as its own user, with `AmbientCapabilities=CAP_NET_BIND_SERVICE` and
`CapabilityBoundingSet=CAP_NET_BIND_SERVICE` in its unit, so binding a
port below 1024 is the only privilege it has.  Once its listeners are
bound it drops that too (Andy, 2026-10-12), so an attacker who gets
code running in it cannot bind a port of their own.  Dropping it needs
`capset()` (or `prctl()`), which std does not have, so a dependency:
`caps` (Andy, 2026-10-12), not `rustix`, which opens the way to the
rest of POSIX that npro means to leave behind.  `caps` 0.5.6 is MIT or
Apache-2.0, its only dependency is `libc` (which has a build script),
and its `unsafe` is the syscalls themselves.  It is the runner's, in the
runner's workspace and its `deny.toml`, never npro's graph, and is
entered in the register when the runner is written.

Dropping the capability guards only ports below 1024: anyone may bind
above.  The unit closes the rest with no code, by systemd's cgroup bind
filter (systemd 249 and later): `SocketBindAllow=tcp:80`,
`SocketBindAllow=tcp:443` and `SocketBindDeny=any` let the service bind
those two ports and no other, privileged or not, and
`NoNewPrivileges=yes` stops it gaining privileges by exec.  Both are
used: the filter from the first deployment, the drop when its
dependency is admitted.  The user needs read
access to the key and the served trees, write access to the log, and to
connect to the UDS of gitohashi, sai and lwsws.

**Each stage is tested** in memory first, then against the C server and
with browsers, then by serving npro.rs from it on another port beside
the lwsws one, before it takes 443.

## SSPC: the working plan

Not to be built yet (Andy, 2026-10-12), but the API is shaped now so
that it can be.

### What it is for

A remote, dumb microcontroller, with no network of its own, connected to
a smarter box by UART, bluetooth or similar, uses the smart box's
network, tls and policy through the SS API, so it can still do what
needs the internet, a firmware update among them, without a tcp/ip
stack.  In C that is `LWS_ONLY_SSPC`: under 25KB of text on armv7, no
tls, no IP, no lws event loop.

The other ways to do it are worse for that device:

- **IP over the serial link** (SLIP or PPP, and smoltcp on the device):
  the device then needs tls, a trust store and the protocols, which is
  what it cannot afford, and its credentials and policy live on it.
- **Bytes forwarded by the smart box** (SOCKS-like, the cut below SS
  rather than at it): the same, the device runs tls and h1 itself.

The cost SSPC most avoids is tls on the device: the record buffers
alone are about 40KB per connection (a 16KB record each way, and its
overheads), and each stream would be a connection.  SSPC's cut, the SS
API itself, leaves the device nothing but payload and metadata, and
keeps the trust, the policy, the protocols and their buffers on the box
that can hold them.  So the cut is kept, and what is improved is the
link.

### The shape

```
  device                                  smart box
  user code                               npro-ss, policy, tls, h1, ws ...
     | Call / Event                          ^ Call / Event, per client stream
  npro-sspc client role  == link ==>      npro-sspc proxy role (an npro-ss app)
     | rx / tx pull                          | rx / tx pull
  device's UART / BT                      its UART / BT / UDS / tcp
```

- **The user's API is two enums**, `Call` (create a streamtype, set
  metadata, request tx with an optional length, payload, connect,
  destroy, timeout, tx credit) and `Event` (created or refused, state,
  rx payload, metadata, tx credit).  They are near one for one C's
  `LWSSS_SER_TXPRE_*` and `LWSSS_SER_RXPRE_*`.  User code takes events
  and makes calls on a front that is either `npro-ss` in the process, or
  `npro-sspc`'s client.  The code is the same either way, where C swaps
  `lws_ss_*` for `lws_sspc_*` with `LWS_SS_USE_SSPC` in the preprocessor.
- **`npro-sspc` is sansIO**, a role like h1 or ws: `rx(now, &[u8])`, the
  `tx` pull, deadlines.  On the device it needs `npro-core` and nothing
  else: no tls, no h1, no `alloc`, its streams in caller storage.  The
  device's adapter drives it directly, or through the driver.
- **The proxy is an npro-ss application**: each link is an accepted
  connection whose role turns the client's calls into calls on the local
  npro-ss, for that client's streams, and their events back into frames.

### What the link does better than C's

- **Credit both ways, always.**  Locally, a tx is pulled at the
  connection's pace.  Across the link the payload has to wait in the
  proxy until the onward connection takes it, so each stream has a
  bounded window each way, and payload crosses only within it.  That is
  C's `TXCR_UPDATE` and its `proxy_buflen` rx flow thresholds, made the
  only way, so a firmware image fetched faster than the UART drains
  is held back by the onward TCP window, not buffered in the proxy.
- **Channels in the link**, one link for every stream, over any
  transport: a channel id in each frame.  C has a UDS connection per
  stream, and `lws_transport_mux`'s 250 channels added for UART; npro
  has one form.
- **Integrity on links that need it.**  C's mux over UART has link
  detection by PING but no check of the bytes: a corrupted frame is a
  lost coherence and a reset.  Over UART and bluetooth, frames resync on
  a marker and are checked (by the link's encryption, below, or a CRC
  without it); lost or bad frames are resent by the sequencing C already
  has for the DHT (`lws_transport_sequencer`: offsets, SACK, retransmit
  with backoff), so a long download survives a noisy line rather than
  starting again.  Over UDS or tcp the transport is already reliable,
  and the layer is not there.
- **Link loss is a stream state** on the device, `LinkDown { since }`,
  with backoff to the proxy by the same retry policy as any connection;
  its streams are made again on the new link.  C's
  `UPSTREAM_LINK_RETRY`.
- **Who may use what.**  C's proxy lets anything that can reach its
  socket use every streamtype.  npro's proxy knows the link's identity
  (the peer's credentials on UDS, a client cert on tcp, the port it is
  wired to on UART), and its policy says which streamtypes each identity
  may create.

### Securing the link, cheaply

The link itself should be encrypted and authenticated (bluetooth can be
overheard, and a UART can be tapped), at a cost the device can carry:
records the size of a link frame, a few hundred bytes, not 16KB; no
x.509; one algorithm each for key agreement, signatures, the cipher and
the hash, with no negotiation.  Since the link has its own security,
there is no wire compatibility with C's SSPC to keep (Andy,
2026-10-12).

**Trust is by a vendor's key, not only by the peer's** (Andy,
2026-10-12).  A vendor signs each of its devices' keys with a key of
its own, and a hub that trusts the vendor's key accepts any of that
vendor's devices, so an accessory works with any of the vendor's hubs.
The same holds the other way, a device trusting a hub because a vendor
key it carries signed the hub's.  Trusting a single peer's key as it is
configured is also supported, but secondary.  So each end has:

- its own key pair, and a **credential**: its public key, an id (the
  vendor's and the device's), and the signature over them of the key
  that vouches for it.  A small fixed binary layout, not x.509;
- a set of **trusted keys**: vendor keys, which vouch for others, and
  optionally individual peers' keys, trusted as they are.

A chain is bounded: a credential is signed by a trusted key directly,
or through at most one intermediate, a vendor's per-product key, whose
credential is sent with it.  Validity periods are carried, but a device
with no clock cannot check them, so expiry and revocation are the hub's
side, where there is time and a policy: the hub's policy can refuse a
device id, or a whole intermediate.

Candidates, to be decided when SSPC is built:

- **Noise** (the framework WireGuard uses), the `XX` pattern, in which
  neither end knows the other's key beforehand: each sends its static
  key encrypted in the handshake, with its credential as the
  handshake's payload, and each checks the other's against its trusted
  keys.  `IK` or `KK` when a peer's key is configured directly.  One
  fixed suite: X25519, ChaCha20-Poly1305, BLAKE2s, and Ed25519 for the
  credentials' signatures.  Three handshake messages, 16 bytes of tag
  per frame, no buffers beyond the frame.  As in WireGuard, each frame
  carries its counter, so a lost or bad frame is dropped and resent by
  the sequencing above without breaking the cipher's state, and a
  replay window refuses old ones.  The credential format is then npro's
  own, which is small but is a format to define and fuzz.  The
  primitives would come from the RustCrypto crates (`x25519-dalek`,
  `ed25519-dalek`, `chacha20poly1305`, `blake2`), `no_std`, without
  `alloc`, pure Rust: admitting them is the dependency decision this
  needs.
- **EDHOC** (RFC 9528), the IETF's key exchange for constrained devices,
  whose credentials can be CWTs or compact certificates (C509) signed by
  a trusted key, which is this trust model as a standard.  EDHOC does
  not need CoAP (OSCORE, which is often used after it, does), so after
  the handshake its keys can drive the same per-frame AEAD as above.
  It brings CBOR and COSE encodings, which are more to parse.
- **DTLS 1.3** (RFC 9147) with x.509 for the vendor chain: the standard
  answer, but x.509 and DTLS's handshake fragmentation, cookies and
  suite negotiation are what this link is meant to avoid, and there is
  little of it in Rust without `alloc`.  picotls is TLS 1.3, as far as
  found, not DTLS, and is C, so it could only be a binding outside
  npro's graph, as aws-lc is.

All three are feasible (Andy, 2026-10-12), but CBOR and COSE are a lot
of code, as C's lecp and cose showed, and EDHOC and C509 bring both.
So the leaning is Noise `XX` with npro's own small credential: the least
code for exactly this trust model.

### What this asks of what is built now

- The SS2 API is `Call` and `Event` values from the start, not methods
  acting on the core directly (above).
- **The driver is generic over its role**, so a link role can use its
  buffer, close and deadline rules without bringing in h1 and ws:
  `npro_io::conn::Conn` stays as the default role set.  *(Proposal; it
  is a change to npro-io when SSPC is built, not before.)*

### Open, for when it is built

- **The link's security**: Noise `XX` or EDHOC, above, the credential's
  format, and the primitives' admission.
- **The front and its instances** (ss-policy.md, "Proxying between
  participants"): whether that link is SSPC carrying accepted streams,
  so an instance needs no h1, ws or tls, or stays h1 and ws over UDS,
  which ordinary tools can talk to.

## Decided

- 2026-10-12: SS2 is npro's Secure Streams as a whole, and comes before
  the examples.  It is sansIO, asking the adapter for dns, connect and
  listen.
- 2026-10-12: the threads adapter carries it first.
- 2026-10-12: an SS2 application is the same code whatever loop, tls or
  proxy is underneath; the examples are a workspace of their own whose
  runner alone binds those.
- 2026-10-12: SSPC is planned for, not built: the API is shaped for it
  now.  Its link is secured cheaply, trusting vendor keys that sign
  device keys, and it keeps no wire compatibility with C's.
- 2026-10-12: `Connected` means the peer has agreed: a stream joining a
  kept-warm connection is told so when the peer answers, not at the join.
- 2026-10-12: the utility's command is `npro`, and it is the server
  for npro.rs too.  Its package needs another name, since `npro` is the
  library's on crates.io: `npro-cli` is proposed, and free.
- 2026-10-12: the application's code is sansIO, and the policy picks
  the loop and the tls among those the runner built in, with defaults.
- 2026-10-12: the first goal is npro.rs served by npro, configured by a
  policy: files, and h1 and ws proxied to gitohashi and sai over unix
  domain sockets.  It moves over in stages, npro proxying to an lwsws
  what is not done yet.
- 2026-10-12: the proxy is flow controlled, with one bounded buffer per
  direction, reading from a side only when the other has room.
- 2026-10-12: file reads are requests, done on a worker thread, as C's
  async queue; npro.rs is h1 only until there is h2; the server runs
  unprivileged with `CAP_NET_BIND_SERVICE` from systemd, drops it once
  bound, by `caps`, and is kept by systemd's bind filter to its own
  ports.
- 2026-10-12: JWTs are verified by the algorithm the key says (ES256
  for npro.rs' P-256 key) through the tls provider; CGI is kept, for
  git over https.
- 2026-10-12: `npro serve` serves everything its policy says, and takes
  no names.  The system and the user have default layers under the
  policy, for things like the tls and the loop (ss-policy.md, "Defaults,
  by layer").
- 2026-10-12: the server process is not where service code piles up.
  lws' plugins, whatever their faults, kept the large amount of user
  code (login, deaddrop, dnssec-monitor, webrtc) contained and apart
  from the core; linking every service into one process would grow a
  monolith.  Services that are code, not configuration, run in
  processes of their own.
- 2026-10-14: `npro` supervises them: it spawns the instances the
  deployment layer declares, as their users, and restarts them
  (ss-policy.md, "Instances and the supervisor").  The platform's
  service manager starts only the supervisor.  Privilege is the
  supervisor's alone; the front holds none.  A datagram listener is the
  instance's own and reached directly.
- 2026-10-15: the access log is C's line, byte for byte but for the
  time, which is UTC with `+0000`, since npro reads no time zone; a
  unix domain socket's peer is `-`.  Every request told is followed by
  one `ServerTxnEnd`, which is what the line is written on.
- 2026-10-15: CGI's process is the front's, read and written by the
  adapter's jobs as files are, a read occupying a worker while the
  script is silent; the script's environment and head are sans-IO in
  npro-cgi.  An answer without a length is close-delimited until the
  h1 server frames chunked output.
- 2026-10-15: a client stream names the identity it connects with,
  and the runner's tls holds the identities (certificate and key) by
  name; the threads adapter gives the application timers
  (`Jobs::after`) and its first turn at the start, for links it keeps
  up of its own accord.
- 2026-10-15: the certificate distribution client runs inside `npro
  serve`, as a `cert-dist` section of the policy, installing into
  `/var/npro/pki` (Andy's suggestion of `/var/npro`) as this process,
  with no privileged stub: the pki directory is the service user's.  A
  listener whose certificate is distributed is bound before the
  certificate comes, refusing connections until it does.

## Open

For Andy:

1. **The utility's client side**: `npro get URL` and `npro ws URL`,
   needing no policy, are proposed and not built; `serve`, `--policy`
   and `-p` are built as decided.
2. SSPC's two questions above, when it is built.
3. **The login guard**: the JWT cookie is checked in the front, on
   every request to a guarded route, with the login itself in an
   instance of its own; the identity goes to the instance in a header
   the front sets after stripping any the client sent.  Proposed, not
   yet confirmed.
