# lws agent context

This is distilled from the working notes that coding agents kept while
working on the C libwebsockets tree with Andy, up to 2026-09-29, and
refreshed on 2026-10-22 against C main-dev 845ab4c7, after the hundreds of
fixes of C's security audit (the `G-nnn` in its commit subjects) and the
C tree's own agent notes, `.agents/`, again on 2026-10-28 against
f3a0359f, and on 2026-11-26 against 4ceb3415f.  It holds
what an agent starting on lws-rs would otherwise have to rediscover: who you
are working with, how Andy wants the work done, the decisions already taken
for this project, and what the C library taught us the hard way.

It is a starting point, not the authority.  Where it disagrees with the C
tree's own documents, the C tree wins; where it disagrees with AGENTS.md,
AGENTS.md wins.  Facts about the C code are as of the date above and the C
tree keeps moving.

Agent memory does not persist between cloud sessions: each one starts on a
fresh machine.  If you learn something durable that a later session needs,
propose an edit to this file in your commit rather than relying on memory.

## Who you are working with

Andy Green is the author and maintainer of libwebsockets (C, MIT, since
2010: http/1, h2, h3/quic, ws, WebTransport, mqtt, tls on several backends,
many platforms down to microcontrollers).  Andy has deep C and protocol
knowledge and wants precise root-cause analysis, not hand-holding.

Andy is relatively new to Rust.  This port exists so that Andy's
understanding of lws carries over, so:

- explain Rust-specific choices in terms of what the C does and why the
  Rust shape is better or safer, briefly, in commit messages and replies;
- never lean on "that's idiomatic" alone as a justification;
- keep the correspondence to the C design visible (names, state machines,
  the sans-IO interface) unless there is a stated reason to depart.

Since mid-2026 Andy has used AI models to find and fix bugs in C lws and
pushes the results straight to the public tree, which is also deployed to
production Internet servers.  Treat that as the bar: what you commit may
be running on a public server soon after.

## How the work is to be done

These came from real incidents, not taste.

- **One commit per logical change.**  A fix, a feature and a refactor are
  separate commits, each building and passing tests on its own, so history
  can be reviewed and bisected.  Subjects are prefixed with the area
  touched, as in the C tree (`h2: ...`, `quic: ...`).
- **A claim needs a test.**  Twice in C, an agent's confident reading of a
  flow was wrong ("the form posts here", "releasing this early is safe"),
  every existing test passed, and production broke within the hour.
  "All tests pass" is not evidence for a path no test exercises.  Before
  relying on a behavioural claim, add a test that exercises it, or read the
  code that defines the other side (the peer, the asset, the RFC text).
  Treat "by design" and "not reachable" as unverified until shown.
- **No exploit-style reproducers.**  Find and fix problems by reading, by
  tests of correct behaviour, and by fuzzing; do not write attack tools or
  crafted attack payloads as deliverables.
- **Don't brute-force sporadic failures.**  Many parallel test loops once
  exhausted a machine's memory and orphaned processes, and the bug was
  then found by reading.  Prefer one instrumented run and reading.  Keep
  test parallelism moderate (`-j4` rather than `-j8` on a shared box).
- **Ask before installing tools or system packages.**  Never install
  Node.js or anything with an npm-style uncontrolled dependency tree, even
  in a throwaway environment.  New crate dependencies are covered by
  AGENTS.md: close to zero, each justified in its commit.  `deny.toml`
  admits crates only by name, and docs/dependencies.md says how one is
  admitted; never add one without asking.
- **Say what is not done.**  If a phase ends incomplete, list exactly
  what is missing.  Never leave something silently half-done.
- **When a partner makes a design call, record it and don't reopen it.**
  Suggest alternatives once, with reasons, then follow the decision.

## Decisions already taken for lws-rs

- Brand and crate name is `lws` (reserved on crates.io as a placeholder,
  0.0.1, MIT, edition 2024).  Not `libwebsockets`: in Rust a crate named
  after a C library reads as bindings or a wrapper.  The repository may be
  called `lws-rs`, but no crate name carries a `-rs` suffix.
- Home is libwebsockets.org; the repository is
  https://libwebsockets.org/git/lws-rs .  There is no `.rs` domain.
- One repository, one Cargo workspace, members under `crates/*`:
  `lws-core` (the sans-IO core), protocol crates `lws-h1`, `lws-h2`,
  `lws-h3`, `lws-ws`, `lws-wt`, an IO crate `lws-io` for sockets, tls and
  the event loop, and `lws` as the facade crate re-exporting the rest
  behind features.  quinn / quinn-proto is the model for the split.  No
  git submodules.  Member crate names are not yet reserved on crates.io:
  check before assuming one is free.
- **Superseded 2026-09-30: the project is `npro`**, with its site at
  https://npro.rs (Andy's domain, DNSSEC signed, on the libwebsockets.org
  server).  `lws-core` had been taken by an unrelated project.
  - Wherever this file says `lws`, `lws-core`, `lws-h1` and so on for the
    Rust crates, read `npro`, `npro-core`, `npro-h1`.
  - The workspace's members today: `npro-core`, `npro-h1`, `npro-h2`,
    `npro-ws`, `npro-io`, `npro-json`, `npro-ss`, `npro-files`,
    `npro-proxy`, `npro-cgi`, `npro-certdist`, `npro-gencrypto`,
    `npro-jose`, `npro-login` and the facade `npro`;
    `npro-test` and `npro-fuzz`, which are not published; and `npro-cli`,
    a workspace of its own.
  - Reserved on crates.io by Andy: `npro`, `npro-core`, `npro-h1`,
    `npro-ws`, `npro-h2`, `npro-h3`, `npro-quic`, `npro-wt`, `npro-io`,
    `npro-mqtt`, `npro-http`, `npro-json` and `npro-ss`, all owned by
    `lws-team`.
  - The `lws` crate is kept, not deleted.  Its 0.0.2 points at npro, and
    goes out once npro.rs and the npro git repository are up.
- The port plan, phases, exit checks and the running assessment of the C
  tree as a basis are in docs/port-plan.md.
- Trust posture: `forbid(unsafe_code)`, a tiny dependency tree, the
  conformance suites (autobahn for ws, h2spec, h3spec), cargo-fuzz seeded
  from the C corpus, differential tests against C lws, clippy with
  warnings as errors, a pinned MSRV, cargo deny / cargo audit, and a README
  that says plainly that the port is AI-driven and how it is checked.
- Publishing tokens go through a cargo credential provider
  (`cargo:libsecret`), never the plaintext `credentials.toml`; tokens are
  scoped and expiring; CI publishing uses trusted publishing.

## The C tree as your reference

A checkout of C lws is your reference, never your output.  In cloud
sessions the environment's setup script puts one outside this repository;
if you cannot find it, say so rather than cloning it into this tree.  Do
not copy C sources in, and do not transliterate C: the goal is the same
behaviour and design with Rust's guarantees.

Read these first; they are the design documents written for this port:

- `READMEs/README.sans-io-split.md`: the two halves, the interface
  between them, the contract, and a section "Open before it is done"
  whose part "Before it is the port's source" lists what the C split
  still gets wrong for a port.  Read that list before designing an
  interface.
- `READMEs/README.wsi-state-machines.md`: the per-connection state
  machines, what each state means, the events that move them, and the
  close invariants.
- `READMEs/README.sans-io-port.md`: the guide to porting the sansIO
  half, which docs/port-plan.md puts into practice.
- `.agents/library-traps.md`: the C tree's running list of traps,
  kept by its agents; the protocol ones are distilled below, but it
  grows with every audit.

Where the C code's history matters, the commit messages explain the
reasons for most of the rules below; `git log -S` on the C tree finds
them, if the reference checkout has history.

## sans-IO: what was learned splitting the C library

The C library was restructured in September 2026 into a sansIO half and
an IO half precisely so this port could follow it.  Terms: call them
**sansIO** and **IO**; "core" in C lws means `lib/core`, not the sansIO
half.

- The placement test: if deleting the code would change the bytes on the
  wire or the state transitions for a given input, it is sansIO; if it
  only changes when or how the same bytes move, it is IO.
- rx: IO hands sansIO bytes and learns how many were consumed.  A
  zero-length rx is the peer closing.  Datagram rx is taken whole with
  its peer address and ECN bits.
- tx is a **pull**: IO offers a buffer and a maximum; sansIO writes from
  where it got to.  No parking of composed output on the heap.  The one
  exception C kept for now is the application's own data (`lws_write()`
  framing in place, zero-copy); the README lists turning that into a pull
  as required for the port.
- The client response body is deliberately a pull at the application's
  pace (`lws_http_client_read()` in C): the application's buffer and the
  TCP window provide back-pressure.  Do not replace it with buffering.
- Hangup: POLLHUP was found more trustworthy than the read's return value
  across platforms and tls libraries.  In Rust this is the IO crate's
  concern, but the sansIO side must accept "peer closed" as an input at
  any point.
- A hangup is not the end of what came before it.  OSX and the BSDs
  report the peer's FIN as a bare POLLHUP to a socket asking for neither
  read nor write, as a client's is while its app has not pulled the
  body; WSAPoll does the same to one not asking to read.  C took that as
  the connection being done, with the body's tail unread in the kernel
  and, for a body running to the close, its end unheard (a044ee2b9).
  npro's threads adapter learns of the FIN from a read of 0, after
  everything before it, and the driver passes it on only once that was
  taken; an adapter over poll or kqueue must keep that order.
- Time must be an input.  The C sansIO half still reads the clock itself
  in about 56 places (quic congestion control, loss detection, pacing
  among them); the port must pass "now" in on every entry point instead.
- IO's requests of sansIO turned out to be about twenty calls, not four:
  want-write, want-read, deadline and close, plus transport phase
  changes, tls session queries and a few more.  "The contract" in the
  README lists them; that is what `lws-io` implements.
- A test transport that replaces the socket, driving both a client and a
  server through in-memory buffers, is how C tests the split
  (`api-test-sansio`, `api-test-sansio-split`).  Design `lws-core` so the
  same harness is trivial: that is the no-IO test surface for everything.
- The peer is a **stack of addresses**, not one: the transport's own
  peer, then any a trusted front vouched for (a PROXY v2 header), each
  with a credibility (HEARSAY < VOUCHED < ROUTABLE < CRYPTO; quic raises
  its entries as it proves them).  The C README's contract now has
  `peer_describe`, `peer_walk` and `peer_raise`.  Per-client policy
  (limits, bans, keys) must not key on hearsay, and what is decided at
  accept runs before any PROXY header is read.  npro's `Txn::peer()`, one
  `SocketAddr`, will have to become this.
- A writable offer can come that nobody asked for (h2's WINDOW_UPDATE on
  stream 0 wakes every child).  Whatever waits on a side channel tracks
  its own completion, and never takes "offered" as "my turn".
- A failed write leaves the connection unusable: report it as a close,
  never leave a stream waiting for an offer that will not come.
- Closing tls: send close_notify, then read and discard until FIN, as
  for plaintext.  Closing over unread rx makes the kernel send RST, which
  drops the tail of what was just flushed.
- An optional IO hook asking permission defaults to allow when absent;
  every other optional hook defaults to "cannot be done".  Say which
  kind each hook is.
- A write of nothing queued behind a partial write only drains what is
  held; it is not an error and not new data (C e5132354b).  npro's
  adapter pulls what to write, so nothing queues behind a partial.
- Reaping a child does not wait on his pipes: a script's descendants can
  hold his stdio open long after he has gone, or been killed for his
  timeout (C ccf735b83, da0ecca6d).  npro-cli's cgi pool reads a
  script's output with blocking reads, so a killed script whose
  descendants keep its stdout can still hold a pool worker: open.
- A deadline starts when what it bounds can start.  A tls server's wait
  for its first request runs from its handshake's end, not from accept,
  or a slow handshake uses it up (C 26335c1d1; npro-h1's `Wait::First`
  and `transport_up`).
- An accept pass yields after a bounded time, not after the whole
  backlog (C 2fb4f878a).
- An event that comes once is kept until it is used.  npro-io's driver
  dropped a peer's FIN that came while it was flushing, then waited 15
  seconds for it: a readiness loop would read the FIN again, a reader
  thread that ends at it never does.  What one adapter repeats, another
  says once; the core may not lean on the repeat.
- "Nothing to write now" and "nothing to write" are different, and the
  place that decides a stream has stopped asking must know which: npro-ss
  twice dropped a ws message whose turn had not come (its connection's
  own bytes going first; its frame header taking the last room).
- A thread that lives with a stream is a task (docs/tasks.md), C's
  `lib/misc/threadpool`: the stream's state owns its end of it, so the
  stream going stops it, and nothing is shared, values move.

## State machines: lessons that apply directly

- A connection in C had one flat state enum, and it was found to be four
  machines stacked in one word: **transport** (dns, connect, tls,
  socks/proxy legs), **carrier** (the per-protocol handshake: h2 preface
  and SETTINGS, h1 upgrade...), **transaction** (headers, body, file
  serving, completion) and **close**.  203 distinct transitions were
  observed, 99 of them crossing between these notional machines.  In Rust
  each machine is its own enum, as AGENTS.md says.
- Carrier and transaction are sequential, not stacked, and the boundary
  differs per protocol: on an h1 client, "waiting for the server's reply"
  is a carrier state for the first request only and a per-transaction
  phase for later pipelined ones.  Design this per role; do not apply one
  recipe everywhere.
- Most C bugs of the last phase were **bools living beside the state**
  that some resets cleared and some did not.  Every one of them was
  folded into a state or derived from one.  The Rust rule in AGENTS.md
  (state in enums, no duplicate flags) is the cure.
- Attributes that belong to the connection rather than the protocol must
  survive a change of role (h1 -> ws, h1 -> h2c, quic -> h3).  Losing one
  at a role transition hung every http client once.
- Transitions are driven by named events through a table; an unlisted
  transition is a bug.  A table row that accepts **any** source state
  hides bugs: one such row masked a raw socket reporting "connected" in
  the middle of a SOCKS handshake.  Prefer explicit source states.  In
  Rust, exhaustive `match` without `_ =>` gives this for free.
- A step that is usually asynchronous can finish inside the call that
  starts it: a resumed tls handshake, a dns cache hit or NXDOMAIN, a
  failed connect to a numeric address.  The connection's end is then
  decided before the caller holds its handle; design entry points so a
  caller can never act on a connection whose end is already decided.
- Every client connection gets exactly one terminal event, "never
  connected" or "closed", teardown included.  Callers track closure by
  it, never by watching a handle.
- When a request moves to another object, its state moves with it: C's
  redirect counter stayed behind when an h2 client request moved to a
  new stream, so it reset on every redirect needing a new connection
  (G-026).  In Rust, keep such state in the request's own type.
- Twins drift: C's two ws writeable paths, its server and client ws rx
  parsers and its two compositions of the client handshake each had
  fixes land in one twin only (G-036..G-044).  Share one implementation,
  or test both; and when one request type hardens its file access, look
  at its siblings (G-098).
- A client multiplexed connection (h2, h3) whose last stream has closed
  is kept warm for a few seconds (idle state with a timeout) so a new
  request to the same endpoint joins it.  This is design intent, not dead
  code.
- A request that joins a kept-warm h2/h3 connection is told
  "established" at the join with status 0, before any response arrives,
  and C's Secure Streams relies on that; C's own notes now call it an
  open design question, and its tests skip a status-0 established.
  npro does not copy it (Andy, 2026-10-12): a stream is connected when
  the peer has answered, since a warm connection may already be closed
  at the peer (docs/ss-design.md).
- A client redirect is a transport phase ("restarting") of the same
  connection object, and its tests found three separate defects in the C
  h2 path.  Test redirects over every protocol.
- A timeout that is cancelled takes its reason with it, and whatever it
  had decided, a pending close among them (C 8e18b7032, 0e82cb95d).  In
  npro a deadline is data of the state it bounds, so leaving the state
  drops both; keep it so.
- Per-request storage comes with the request, not with the stream: an h2
  server stream closed before any request bound a protocol has nothing
  to drop, and must not be told it had (G-690, G-556).
- A property of the connection is asked of the connection, not of the
  stream that happens to be asking: C's https to http redirect guard
  read tls from an h2 stream, which has none (G-699).

## Protocol traps found in C (each deserves a Rust test)

- **A fatal verdict must stop parsing.**  An h2 connection error was
  queued as GOAWAY while the parser returned success and carried on over
  the rest of the buffer; connection-scoped hpack state then drove
  per-stream header storage out of bounds.  Every check was individually
  correct; the bridge between "detected" and "enforced" was missing.
  Ask of every verdict: what does the caller do with it?
- **h2c upgrade**: stream 1's send window was overwritten with our own
  advertised window, so the upgraded stream could not send until the peer
  happened to send WINDOW_UPDATE (most clients do, so it went unseen).
- An **h2 client stream with no body** went straight to "established"
  with no response timeout; it must wait for the reply like h1 and h3.
- **Header presence** must be explicit.  C decides whether a header
  exists from a flag each fragment creator had to remember to set; one
  path forgot, and every h3 check for forbidden headers (Connection, TE,
  Transfer-Encoding; RFC 9114 4.2) was silently dead.  h2/h3 treat
  `:authority` as Host when no Host header came.
- **Chunked bodies**: one decoder shared by client and server; chunk
  extensions and trailers skipped within a bound (4096 bytes in C); at
  least one hex digit; only a lone `chunked` Transfer-Encoding is
  accepted (anything else is 501).  An h1 request with neither
  Content-Length nor Transfer-Encoding has no body, whatever its method
  (RFC 9112 6.3; C since b851fb393, whose client now sends a body of
  unknown length chunked): what follows its head is the next request.
  Only an h2/h3 stream's body may run to the end of the stream.
- **Body bytes that arrive with the headers** must be kept before the
  handler runs: in C a status page reused the receive buffer and
  clobbered them.
- **Expect: 100-continue**: send 100 only if nothing has answered yet;
  other Expect values get 417.  A client must swallow any 1xx and keep
  waiting for the final status.
- **Range requests (RFC 7233)**: multipart delimiters must be real MIME
  (`--boundary`, close delimiter, `boundary=` in Content-Type); the
  boundary is random per response; END_STREAM follows the last byte of
  the range, not end of file; at most 16 ranges; a 416 carries
  `Content-Range: bytes */len`.
- **Multiplexed fairness walk**: rotating a serviced child to the tail
  while iterating with a cached next pointer made two children alternate
  forever in one pass.  Bound every fair-share walk by the child count
  taken at the start.
- **quic output accounting**: data sent but not yet acknowledged is not
  "pending output".  Treating it as such made h3 file responses go one
  fragment per round trip and spun the loop after a client vanished.  A
  stream waiting only on an ACK, congestion window or flow control must
  not ask to write; the event that lifts the limit wakes it.
- **Receive flow control is rx only**: a role that stopped servicing when
  rx was paused also stopped its tx, and wedged.
- **TLS client handshake may complete synchronously** on its first step
  (a resumed TLS 1.3 session on loopback).  The C path then skipped peer
  certificate verification on some backends and ran ALPN selection twice.
  One step function for every step; ALPN handled once, after the peer is
  confirmed.
- **h3 to h2 fallback**: when quic loses the race, the h2 stream's
  "closed" arrives a pass after its "completed".  A client driver that
  starts the next job on "completed" must ignore the previous job's late
  "closed".
- **SOCKS5 replies**: consume only the reply's length; bytes after it
  belong to the next protocol.
- **Socket address family is platform-dependent**: macOS reports an IPv4
  peer on a dual-stack socket as a plain IPv4 address and refuses to send
  to it on that socket; Linux does neither.  Normalise a received address
  to the socket's family before recording or comparing it.
- **Silent limits**: C's default connection budget quietly stopped
  accepting on listeners when reached, with no log.  Every limit the
  port has should be visible when hit.

From C's 2026-10 security audit (each `G-nnn` is in a C commit subject):

- **A check belongs where every path goes through it.**  C's refusal of
  control bytes in outgoing header values sat in wrappers that the h2/h3
  header adders and the h1 client's request line bypassed (G-156): put
  it in the encoder.  Likewise body checks live in the body's own state,
  not in whether the head's storage is still there: in C they silently
  stopped once the header table was released (G-016), and an h3 trailers
  block brought fresh storage back (G-022).  A body's completion is told
  once per request on every role.
- **HEAD**: the role drops the body bytes of a HEAD's answer, keeping its
  end, so no handler checks for HEAD itself (G-190).
- **A slow body has a deadline**: C requires a minimum request body rate
  on every role (500 B/s after 20 s, G-028), and every transfer renews
  its timeout per piece.  npro's h1 server renews per piece but has no
  minimum rate yet.  h2/h3 header budgets per connection leave out
  streams the peer has finished.
- **A Location built from a decoded path** must be re-encoded: `%5C`
  decodes to `\`, and browsers follow `/\host` as `//host` (G-173).  The
  proxy's onward request, made from the decoded URI, likewise.  A query
  passed on is re-encoded a name and a value at a time, so a decoded `&`
  or `=` cannot change its split (npro_ss::query).
- **CONNECT** is taken only where something tunnels it, never handed to
  a protocol that did not ask (G-002); npro refuses every CONNECT, 405,
  but the extended CONNECT that carries ws over h2.
- **A proxied request's end ends the proxying**: an onward leg lingering
  past its answer must not answer the client's next, pipelined, request
  (C 1f512a1ec; npro's Act::Over).
- **ws**: a received piece is not a message, and its UTF-8 may end
  mid-character until the final fragment; whatever stores or relays each
  piece as a TEXT message reassembles or validates it (G-379).
- **Vhost selection** by Host, `:authority` or SNI considers only the
  accepting listener's vhosts (G-329), a refused move is acted on (421 or
  drop), never served by the old vhost (G-330), and plaintext accepted on
  a tls listener stays on that listener's vhost (G-362).  npro has the
  first by construction, listeners owning their vhosts; keep it when SNI
  or shared listeners come.
- **Credentials across a client redirect** are decided in one place, and
  only follow to https with strict verification, to the same host or a
  subdomain of it (G-027).  npro-h1's `Client::redirect` says where a
  redirect goes, but nothing follows one yet: this is a requirement of
  the day something does.  Resolving any untrusted url needs
  the caller's own scheme policy: C's resolver passed `file://` through
  (G-088).  Headers the application added are credentials too: C sent
  them on to any redirect's target (G-614).  And a redirect, an auth
  retry or a fallback is a second connect for everything decided at the
  first, the vhost and the trust among them: a rule enforced only at
  connect is bypassed by a 302 (G-407).
- **Every gate a request passes, its upgrade passes too.**  C's mount
  basic auth was met by plain requests only, so a ws upgrade to a
  proxied mount reached the backend unauthenticated (G-489).  npro has
  no mount gates yet; whatever comes (auth, a filter) gates the ws
  upgrade, and a proxied one, where it gates the request.
- **Per-request state goes with the request.**  An h1 connection carried
  one request's interpreter and caching into the next keep-alive
  transaction (G-493); h2 and h3 streams are new each time, so tests
  there missed it.  npro-h1's server keeps such state in its `Txn`,
  which the next request replaces: keep it there.
- **Only a regular file is served**: C served whatever it had after
  looking for the default document, a device, a fifo, a directory named
  like the document; now it refuses them 403 (G-463), and on windows
  refuses device names before opening, since the open can act on the
  hardware.  npro-files does the same with `Opened::Other`.
- **A script's own timeout after its body**: while a request's body
  comes, the body's timeout stands in for the cgi's; once it is in, the
  cgi's own comes back, not the context's 15s, which killed a
  git-http-backend packing quietly (5f7e4e38d).  npro-h1's
  `answer_within()` allowance does the same.
- **ws liveness and relaying**: an unsolicited PONG counts as the peer
  being alive, so a peer that never reads but sends PONGs is never hung
  up by the validity timer: guarding a stalled tx is the protocol's own
  job (G-576).  A relay passes a message on as the type it came as:
  BINARY is never UTF-8 checked, and relayed as TEXT it breaks every
  receiver (G-450).
- **Budgets are per connection, not per pass or per frame**: h2 and h3
  now spend a reset budget per connection (G-646, G-647), and a quic
  ACK frame is one walk of the in-flight lists (G-648).
- **Numeric hosts**: glibc's `getaddrinfo()`, which Rust's
  `ToSocketAddrs` uses, takes inet_aton forms (`012.0.0.1` is 10.0.0.1;
  `10.1`, `167772161`, `0xa.0.0.1`).  A filter deciding on a host string
  the platform will resolve refuses ambiguous numeric forms first (G-197,
  G-212).  Per-host limits on IPv6 key on the /64, a host's whole
  allocation (G-094).
- **Varint length encoders** (hpack, qpack, quic) bound each piece just
  before writing it: "length plus a little slack" up front fails once
  both length varints go multi-byte (G-154).  qpack's Required Insert
  Count and Base are validated, and every dynamic reference goes through
  one bounded lookup (G-191, which C does not do yet).
- **Only authenticated input changes connection state**: C's quic
  decrypt-failure and key-phase counters let an injector kill
  connections (G-104); a server quic connection takes a tls slot only at
  address validation, so spoofed Initials cost nothing (G-361).
- **Where one parser checks a signed payload and another consumes it**,
  the consumer derives the identity again with its own parser and
  compares (G-117).
- **The same request means the same over every protocol.**  C kept the
  whitespace after an h1 header's value, which h2 cannot carry
  (b93883f89), lost a custom header on its second use from h2's dynamic
  table (82ef664d9), and failed an h2 connection for a query string an
  h1 one answers 431 (ac9c837ae).  Each is a way past a filter written
  against one protocol.  They were found by a fuzz target comparing the
  application's view of one request sent each way; npro's is `xproto`,
  and npro-h1 had the first.
- **A header that may come once is used only if it came once**:
  Retry-After and Date twice are not joined and parsed (6738fd500), and
  a repeated header handed to the application is handed whole
  (b78c2c966).
- **A mount gates every request for its path**: whatever the method
  (OPTIONS, 9cd7c7f11), however it arrived (an h2c upgrade, 2999c5b62)
  and whatever it asks to become (fe926b8ca, e697dc913).  A mount whose
  path ends in `/` covers what is below it.  An h2 or h3 request with an
  Upgrade field is refused (b17a91485).  npro-ss's routes follow the
  last two; it has no gates yet, and the day it does they belong where
  the route is chosen, so nothing reaches a route around them.
- **A peer cannot name his way onto the server's own vhosts**: a Host
  naming a vhost the listener does not serve gets the listener's first
  (d791922b3).  A strict Host check matches the whole name and port, on
  every protocol and for ws and WebTransport too (G-686, G-492, G-693).
- **An outside value substituted into an endpoint** cannot bring url
  structure with it, a `/`, `?`, `#`, `@` or `:` (G-600).  npro-ss has
  no such substitution yet.
- **Digest**: parameters the client does not know are ignored, `opaque`
  is given back, the credentials survive a reset, and the answer is sent
  on h2 and h3 as on h1 (6e694f232, 5dc88b092, d592a6673, 2495a2075).
  npro has no digest client.
- **A ws upgrade redirected by a 303 stays an upgrade** (616ebc124): 303
  makes a POST a GET, it does not make an upgrade a plain GET.
- **h2**: a frame refused at its header after GOAWAY is still skipped
  whole, so the next frame is found (b744c66d1); a stream closed inside
  a DATA frame does not lose the frame's remaining bytes (85f2e6b42);
  the peer's DATA shows the connection is alive, as a PING's ack does
  (1928f6339).
- **permessage-deflate rx**: the input token moves on only when
  something was consumed from it, a message's zero length final piece
  still points into a buffer, and draining what is inflated loses none
  of it (5781327e2, afb8ee141, 50df91394).  The ws-pmd target's seeds
  carry C's cases.
- **A response is bounded by its stall**, not by a time for the whole of
  it: C's `http_response_stall_secs` is renewed by every piece written,
  a partial write's remainder too (0fe57ac15, 0beb3aafd).  npro renews
  per piece pulled; the tail left after the last pull is on the
  keepalive and flush times, and there is no policy member for the
  stall: open.
- **A command line switch longer than one letter matches only exactly**
  (G-622), never as a prefix of another.
- **Files made as root** are given away only to the user the server is
  about to become (92c418ae9).

## Parsers

- Streaming parsers must be restartable at any byte boundary.  The oracle
  that found the most bugs in C's newer parsers compares a one-shot pass
  with a fragmented pass (input split at random, output sink deferring)
  and requires identical results.  Use the same idea in property tests
  and fuzz targets.
- A C JSON parser silently dropped elements 2..n of a scalar array when a
  broader wildcard pattern came later in its match list, truncating a
  retry-backoff table to its first entry for five years.  Whatever does
  JSON for the port, test arrays of scalars explicitly.
- A parse that returns "ok" having consumed less than its input is a held
  byte, not an error; callers loop while progress is made.
- Bound the total work per document or request, not per nesting level:
  k levels each allowed 4096 steps is 4096^k (G-080, G-082).
- A configuration parser writes a member only into the object that
  holds it: C's lejp matched a key containing `.` against a deeper
  member's pattern while that object was never opened, and wrote into
  whatever was current (G-395, G-399).  A policy whose document did not
  end is not installed (G-398).
- A structure parsed from the peer's JSON is not validated by being
  parsed: members the peer left out are absent, numbers unchecked
  (G-437, G-440..G-442).  Its consumer checks each member it uses.
- A number the member it is for cannot hold is refused, not truncated
  (C 731c9e28b; npro-cli's policy counts), and an object being ignored
  does not become the object being filled (e8fa63e5f).
- "Is under this directory" needs the `/` after the directory's name:
  `/www-private` begins with `/www`.

## Logging

npro logs to a sink the application gives it, and to nothing until it
does (docs/logging.md): `npro_core::log`, with `npro_io::log`'s sinks,
one of them the `log` crate's logger.  It is C's `lwsl_*` with the emit
function always the application's.  The rules:

- A log site is one of `npro_core`'s macros, which ask the sink before
  evaluating anything.  A log site may not do work, and nothing may
  depend on its having run.
- A protocol machine says what happens to its connection itself, where
  it happens, through the `Cx` it carries (C's `lws_log_cx`: the log
  and the connection's tag; `set_log`, `warn!(in self.cx, ..)`).  What
  it says is the one thing that happened, with what it was: never "a
  deadline passed, or it failed".  A closing path with no line is a bug.
- One event is one line at warn or above.  Whoever knows the detail
  says it: the protocol what was wrong with the request, the adapter
  the `io::Error`, the record layer what tls refused
  (`RecordLayer::failure`, which the host logs, the record layer having
  no `Cx`).  The layer above then says only that the connection is
  gone, at debug.
- What went wrong is `Warn` or `Error`; a connection coming and going
  in order is `Debug`.  A sink at `Warn` is silent while all is well.
- A peer's text reaches a log only through `npro_core::log::Masked`.
  The access log is still the one place a request is written, and:

- a request path is logged without its query, with control and non-ASCII
  bytes masked; a header value is logged as its length alone if it can
  carry credentials (Authorization, Cookie and the like), holds the
  urlargs, or has a name the library does not know; ws subprotocol offers
  show only the vhost's own names in clear; cookie values, keys, PEM and
  tokens are never logged or dumped at any level (G-345, G-349 to G-351,
  G-354).  `Masked` is the helper, and every log site goes through it;
  the header-value rules are for whoever first logs a header.
- The access log escapes as Apache's `mod_log_config` does, `\` as `\\`
  and DEL and above as `\xhh` (G-342), and one request is always one
  line with its quotes and newline, whatever the peer sent (G-332):
  npro_ss::access.

## DNS, DNSSEC and the DHT

- C's async DNS validates DNSSEC by walking the DS chain from the root.
  Not done in C: NSEC/NSEC3 (unsigned delegations fail closed) and
  Ed25519 (algorithm 15).
- Andy's production lws DHT network is **two nodes**.  Any quorum written
  as a fixed peer count (eg. "three peers agree on our external address")
  can never be met; derive thresholds from what the routing table can
  actually supply.

## Testing heritage to port

- C api-tests that are the most useful behavioural references:
  `api-test-http-transfer` (every body framing, h1/h2/h3, proxy,
  redirect, reuse and keep-warm cases), `api-test-http-ranges`,
  `api-test-keep-warm`, `api-test-ws-close`, `api-test-raw-close`,
  `api-test-sansio`, `api-test-sansio-split`, `api-test-dnssec-chain`,
  `api-test-ws-h2-txcredit`.  Each lives under
  `minimal-examples-lowlevel/api-tests/` in the C tree.
- C fuzz targets are in `fuzz/fuzz-<name>/` with committed seeds in
  `fuzz/fuzz-<name>/seeds/`; seeds named `regress-*` are past crashes.
  Targets relevant to the port: h1, h2, ws, ws-pmd, qpack, adns, jose,
  cose, lejp, lecp, tokenize.  Seed the matching cargo-fuzz targets from
  them.
- C has since grown targets that drive whole connections through the
  sansIO peer (`fuzz/sansio-peer.h`): a server with mounts, clients, and
  `fuzz-srv-xproto`, whose oracle is that one request means the same
  over h1 and h2.  Their inputs are programs of operations, or a request
  described, not bytes for a parser, so a seed has to be written in the
  target's own format: read the target before copying seeds.  `run.sh`
  minimizes a corpus that has doubled and gives those targets room
  (`-max_len`, `-len_control=0`); scripts/fuzz.sh follows it.
- Conformance: C lws is checked with h3spec against the minimal quic
  client-server example; autobahn (ws), h2spec and h3spec are the suites
  the Rust crates are expected to pass.

## Working from a cloud session

- Andy has no shell on the cloud machine and sees only what you report and
  what you commit.  Report failures with the command and its output.
- Results come back to Andy's own git server by fetching your branch and
  cherry-picking, so every commit must stand alone: builds, passes its
  tests, one purpose.
- Do not push anywhere, and do not add credentials, tokens or remotes to
  the repository or the environment.
