# npro: plan for the sansIO port

Status: agreed, 2026-10-03.  Phases 0 to 1g are done; phase 2, the h2
server, is proposed (2026-10-28).  npro is the Rust port of
libwebsockets' sansIO half (https://npro.rs).

This plan puts into practice the C tree's porting guide
(`READMEs/README.sans-io-port.md`), the split it rests on
(`README.sans-io-split.md`, `README.wsi-state-machines.md`), `AGENTS.md`
and `docs/agent-context.md`.  Where this plan and those documents disagree,
they win and this plan is wrong.  Each C reference below is to the C tree's
`main-dev` branch as of 2026-10-03 (`75b415f4`).

The work is split into phases.  Each phase is a series of commits, and each
commit builds, passes its tests and has one purpose.  A phase ends when its
exit check passes, not when its code has been written.

## 0. Decisions needed before any code

These are Andy's calls.  Each one has a recommendation and the reason for
it.

1. **Names (decided).**  The project is npro, at https://npro.rs.  The
   repository is https://libwebsockets.org/git/npro.  `lws-core` had been
   taken on crates.io by an unrelated project.  Andy has reserved these
   names: `npro`, `npro-core`, `npro-h1`, `npro-ws`, `npro-h2`, `npro-h3`,
   `npro-quic`, `npro-wt`, `npro-io`, `npro-mqtt` and `npro-http`.
2. **Random, for replay (agreed).**  The port draws lws' random exactly as
   C does.  Random is an injected source (a trait).  The
   test source is xoshiro256** seeded by C's splitmix64, each `get_random(len)`
   drawing `ceil(len/8)` u64s little-endian and discarding the leftover bytes
   of the last one (`lib/misc/prng.c`, `lws_fi_random()`).  Then the seeded
   `ws-client` transcript replays byte for byte: seed 1 gives the key
   `OvomtQpKCWUnZW7tMR6Gqw==` from two u64s and the mask `16739876` from the
   low half of the third, which has been checked by hand against the
   transcript.  This costs almost nothing: the ws client already draws
   16 bytes for the key and then 4 bytes per frame, in call order.

   C's `splitmix64()` (`lib/misc/prng.c`) mixes the state *before* adding
   the increment, where the reference splitmix64 mixes it after.  A port
   using the textbook version draws a different stream.  The phase 1a
   test pins it with the `api-test-random-prng` vector and the `ws-client`
   key.
3. **C behaviours that looked wrong (fixed in C).**  The port follows C as
   fixed on `main-dev`, whose transcripts pin the fixed behaviour:
   - **permessage-deflate** now uses the peer's RFC 7692 parameters for
     the inflater and its own for the deflater, chosen by role (`c85cd0c`).
     The server's extension response takes on only options it can carry
     (`2a90be2`).
   - **A ws upgrade not for version 13 is refused** (`9ede9b1`): 426 with
     `Sec-WebSocket-Version: 13`, or 400 when there is no version.  The
     other upgrade refusals answer 400 (`24ec5a6`), and `Connection: up`
     no longer passes as the upgrade token.
   - **RSV**: one rule for both roles.  RSV1 is allowed only on the first
     frame of a data message with pmd, and never RSV2 or RSV3.  The
     256 MiB frame cap applies on the client too (`16a68d7`).  Refused
     frames close with 1002 or 1009 and a reason (`e9a9f77`).
   - **h1**: a value past its token limit fails the request rather than
     being truncated, answered 414 in the request line and 431 elsewhere
     (`ff19d16`, `c701e9c`).  `/..?` and `/.?` decode correctly, and `+`
     is a space only in the args.

   Two items from the earlier list remain for the port to settle itself.
   Each gets a test in the port:
   - **Fragment-order violations on tx** are still only `assert()`s in C.
     In Rust they are unrepresentable: the message-in-progress state is an
     enum the write API consumes.
   - **Two request-line quirks** were not covered by the fixes: HTTP/0.9
     gets a 403 through the control-character check, and a block with no
     method is refused later with no status.  Both need checking against
     `main-dev` first.
4. **Dependencies (agreed).**  [dependencies.md](dependencies.md) is the
   register, and `deny.toml` admits crates only by name.
   - **SHA-1 and base64** (the ws accept): write them in-tree in the core
     crate, as C does in `lib/misc`, checked against the RFC 3174 and
     RFC 4648 vectors.  They are about 150 lines together and not worth a
     dependency.
   - **permessage-deflate** needs deflate and inflate.  The proposal is
     `miniz_oxide` (pure Rust, `no_std` + `alloc`), behind an opt-in `pmd`
     feature.  The commit adding it justifies it, including its unsafe
     posture and its MSRV.  Writing an inflater ourselves is the
     alternative; it is not recommended for a first pass.
   - **The transcript and test harness** reads the fixed
     `lws-transcript/1` format with a small in-tree reader in a
     `publish = false` test crate, not serde.
   - **No `rand`**: random is injected.
5. **Where buffers come from without `alloc`.**  This is the main API
   decision of phase 1, detailed in section 2.  The proposal: storage is
   the caller's, sized by config, and the connection is generic over it.

## 1. What the C tree gives us to check against

What exists today on `main-dev`:

- **23 transcripts**
  (`minimal-examples-lowlevel/api-tests/api-test-sansio/transcripts/`).
  22 are stage 1 and `h2-oversized-headers` is stage 2.  They cover:
  - an h1 GET with Content-Length, from either side;
  - a ws upgrade, and one masked frame each way;
  - the ws upgrade refusals: version 8, no version, `Connection: up`,
    and an unknown subprotocol;
  - the RSV and huge-frame refusals, on each side, with and without pmd;
  - h1 URI decoding at and past its limits, and a header past its limit.

  They still include no request or response body framing, no ws close
  started by the application, no ping, and no timers.
- **Fuzz seeds**: `fuzz-h1` (9), `fuzz-ws` (8) and `fuzz-ws-pmd` (11).
  None of these three has `regress-*` seeds.
- **The state tables in `lib/sansio/wsi-state.c`**: about 200 rows,
  recorded in `README.wsi-state-machines.md`.
- **`LWS_WITH_STATE_TRACE`**: an edge-set oracle over the whole ctest
  suite.

The port cannot be checked beyond what those cover.  So phase 1 includes
**adding transcripts in C first**, each a case in `api-test-sansio` with
its application written down in the transcripts README.  They are:

- POST with Content-Length;
- POST chunked, with extensions and trailers;
- `Expect: 100-continue` and a 417;
- a pipelined pair of requests;
- a keep-alive idle timeout, which exercises `deadline`;
- a 1xx before 200 on the client;
- a chunked response to the client;
- a ws close, initiated by each side;
- ping and pong;
- a fragmented ws message with a control frame interleaved;
- a ws message larger than one tx buffer, which exercises the pull state
  machine;
- the h1 403, 400, 413, 417 and 501 refusals.  The ws upgrade and URI
  refusals are already covered.

That is C work, committed to the C tree, and it lands before the Rust
equivalent is claimed done.

## 1a. C work before the C tree is a clean basis

First taken stock of on `main-dev` at `02a2f41`.  Re-checked at `7b01adf`,
2026-09-30, by reading the code and by building C lws (no tls; with and
without extensions; with `LWS_WITH_STATE_CHECK`) and running
`api-test-sansio` against its 39 transcripts.

### Resolved since the first look

Each item below is fixed on `main-dev` and pinned by a transcript or an
api-test:

- **The client reset kept the wrong state.**  The reset now keeps the
  pipelining guards, clears the multipart state, and clears
  `seen_zero_length_recv` in every build (`0cc229d`, `api-test-http-transfer`).
- **Stale `handling_404`** (`57f80c5`, `h1-404-keepalive`).
- **`did_stream_close`** is cleared per transaction, and a pipelined
  request waits for a relayed one (`f4198c4`).
- **The close's own bits became states.**  The CLOSE answer no longer
  shares the pong slot; RETURNED_CLOSE is its only marker (`3b25b79`).
  TXN_COMPLETING and CLOSE_STARTED are states, not bits in the word
  (`3ce1f08`, `781023c`, with new close phases CLOSING and
  CLOSE_WHEN_FLUSHED).
- **`sent_response_headers` during a deferred completion** (`c137d69`).
- **ws `inside_frame` is no longer written by IO.**  IO now tells the role
  its output has drained through a new `tx_drained` op (`98e06bd`).
- **A peer CLOSE during a partial send is answered** once the partial has
  gone, and neither role reads after answering
  (`ws-server-close-partial`, `ws-server-ping-close`, `ws-client-ping-close`).
- **`app_rx` boundaries are not behaviour.**  Only each message's or
  body's concatenation, and where it ends, is (transcripts README).
- **The tail of the read is parked before anything acts on the request**
  (`16c7339`).
- **rx results tell "freed" from "lives on in its close"**, as
  `LWS_HPI_RET_CLOSING` (`d3c2136`).
- **The request line is method, target and `HTTP/` digit `.` digit**
  (`8c8d260`, `7b01adf`).
  - A request line with no version (HTTP/0.9) or no method line gets 400.
  - An unknown method gets 501 and HTTP/2.0 gets 505.
  - HTTP/1.2 is served as 1.1.
  - Up to 8 leading empty lines are skipped (the `h1-reqline-*`
    transcripts).
- **The client's body framing is exact.**  Content-Length must be digits,
  and exactly one; Transfer-Encoding must be `chunked` alone (`f70a5be`,
  `h1-client-*`).
- **Changed on purpose:** `rx_policy` may apply the policy as it answers,
  including delivering what the ws extension holds.  This is now
  documented rather than removed.  The port keeps its query pure anyway.

### Resolved at `222ccba`

Re-checked on 2026-09-30, again by reading and by running
`api-test-sansio`.  With `LWS_WITH_STATE_CHECK` on:
- the build without extensions matches all 37 transcripts it runs;
- the build with extensions matches all 41.

The earlier open items are resolved as follows:

- **The seeded transcripts are self-contained.**  Each seeded connection
  reseeds (`a8c6450`).  All 8 draw their key from u64 index 0 of the
  seed-1 stream, checked against C's PRNG.
- **`lws_read_h1()` handles `LRS_TXN_COMPLETING`**, so an h2 or h3 stream
  answered early discards the rest of its body (`eb7f382`).
- **h2 streams hear `tx_drained`**, through `rops_tx_drained_h2`
  (`eb7f382`).
- **The mount redirect raises `REQ_HDRS_COMPLETE` first**, so its
  completion has a row (`70aacb1`).
- **The close phase only goes forwards**, enforced in one place, in
  `lws_wsi_event_x()` (`837431f`).
- **Neither ws role acts on anything after the peer's CLOSE** (`a492da6`).
- **User agents on the reject list are turned away before CONNECT**
  (`60f6e56`).
- **A leading bare LF gets a 400 on purpose.**  The h1 server takes only
  CRLF line ends (`parsers.c:1316`).
- **`multipart_issue_boundary` is removed** (`222ccba`).

### After the security audit, at `258ca9d`

Re-checked on 2026-09-30.  The audit added about 300 commits, of which 57
touch stage-1 paths.  With `LWS_WITH_STATE_CHECK` on:
- the build with extensions matches all 47 transcripts;
- the build without extensions matches the 43 it runs.

Run with `--log-spew-tail 2000`, or the log-spew limiter hides some of the
"matches" lines.  ctest goes by the exit code, so it is not affected.

**Resolved:**
- Ordered comparisons on the close phase are gone.  What remains are the
  `>= LCS_DEAD_SOCKET` tail guards and the forwards-only rule.
- A ws-over-h2 CLOSE answer waits for its window
  (`b430f7d`, `h2-ws-peer-close-skint`).
- `lws_read_h1()` handles the file states.  Body that arrives while the
  answer is going is discarded (`8660de5`).
- Roles, not IO, turn reading back on after a partial send (`f07fe32`).
- STARTTLS refuses buffered plaintext (`4382394`).
- `parent_pending_cb_on_writable` is removed.

**Behaviour the port must copy** (from the audit):
- **Close phases:**
  - ws stops reading while a close phase waits on our own tx.  Reading
    resumes for the ack once our CLOSE has gone (`727d921`).
  - It also stops reading while a pmd tx drain holds (`37b0f0a`).
  - A peer CLOSE is answered only in NONE, CLOSING or
    WAITING_TO_SEND_CLOSE.  In AWAITING_CLOSE_ACK it is the ack; later
    phases end the connection unanswered (`ccddd84`,
    `ws-server-close-when-flushed`).
  - No validity PING once a close has begun (`a9c1009`).
  - A close drops any pending rx inflate drain (`2bcc18c`, `258ca9d`).
- **h1 client:**
  - It reads nothing while sending its request (`41567ac`).
  - HEAD, 204 and 304 responses have no body, whatever CL and TE say
    (`97b0fec`, `h1-client-head-*`, `h1-client-304-cl`).
  - A 1xx before the 101 is skipped (`ce715a9`, `ws-client-interim`).
  - A chunked response that also has a CL is not empty (`aa4c119`).
- **h1 server:**
  - Body framing is decided as soon as the head completes.  An upgrade
    with a body gets 400 (`4e03b7e`).
  - BODY goes to DOING_TRANSACTION exactly once (`5081666`).
  - Every dispatch raises ACTION_BEGIN (`fd7bd0c`).
  - The request head has a hard deadline (`a4a785f`).
  - Only real h1 field names are taken from the lextable (`87b92aa`).
  - Urlargs out of fragments get 414 (`5fbb131`).
  - Known header names match whatever their case (`0cc4423`).

**Design rules the audit's bug classes add:**
- **Drain membership is one piece of state.**  It is never a flag kept
  beside a list (`df0fd03`).
- **A "hold" answer from the rx policy carries "stop reading" in its
  type.**  Only the role resumes reading, at the edge that ends the
  phase.
- **"This state parks rx" is an exhaustive `match`.**  C's list is
  `lws_wsi_state_parks_rx()`.
- **A parked segment's cursor is an offset into it** (`546eb3e`).
- **Walks over children snapshot ids and re-look each one up.**  A
  callback may close a sibling (`693a86a`).
- **Cross-owner references are ids, never borrowed pointers**
  (`fe3fc47`).
- **Close phases are tested with named predicates.**  Where forwards-only
  needs order, it is an explicit rank.

**Resolved by `75b415f4`** (re-checked on 2026-10-02):
- **An h1 request with neither CL nor TE has no body.**  lws clients send
  such a body chunked (`b851fb39`, `2d98d835`, `h1-post-no-length`).
- **Completing from `AWAITING_FILE_READ` has its rows** (`4c68c756`).
- **A raw completion on a closing connection keeps the close's deadline**
  (`5b5d5484`).
- **A partial dropped at a hangup goes to the role's `tx_drained`**, not
  IO's read re-arm (`48c7dc0f`).
- **The server's ws rx drain stops in WAITING_TO_SEND_CLOSE**, as the
  client's does (`b1840724`).
- **`README.sans-io-split.md` now says roles own their read interest**,
  and a hold never leaves reading armed (`0d99cc79`).
- **pmd**: Z_STREAM_END ends a message (`da17ce63`), and an empty message
  after a whole one is the single octet `00` (`462aaf55`).

With `LWS_WITH_STATE_CHECK` on:
- the build with extensions matches all 48 transcripts;
- the build without extensions matches the 44 it runs.

## 1b. Verdict at `75b415f4`: start the port

`main-dev` is a clean enough basis to start.  The parser and framing
rules are consistent, follow RFC 9112, and are pinned by transcripts.
The state table has no `ANY` rows left where the order matters.

Two small items should be fixed in C before phase 1b translates the
state tables.  Neither blocks phases 0, 1a or 1c:

1. **No `BODY_DISCARD` row from `AWAITING_FILE_READ`**, for any role.
   - ISSUING_FILE has one, but AWAITING_FILE_READ does not
     (`wsi-state.c:390-408`).
   - Scenario: a POST with a body is answered with a file.  The app
     completes the transaction while a worker read is out.  After the
     reap (`server.c:3563`), the discard event finds no row, and the
     connection stays in AWAITING_FILE_READ until a timeout.
   - `4c68c756` made this reachable.  Now that the harness can drive a
     worker read (`9130e5af`), it deserves an api-test.
2. **The response watchdog fix (`207455a9`) does not reach h1.**
   `sent_response_headers` is only set by `lws_http_response_started()`,
   which only h2 and h3 call (`ops-h2.c:556`, `ops-h3.c:2448`).  An h1
   answer started during the body still has its timeout cleared at body
   completion, and nothing re-arms it.  Either call it from the h1 write
   path, or record the difference on purpose.

Known divergences, tracked rather than blocked on.  Most are moot in
the port's shape:
- **A bare POLLHUP on an fd asking for nothing closes without reading
  what is pending.**  This is deliberate, and pinned by case 29.  It is
  IO's concern.
- **`tx_drained` does not say whether the output was delivered or
  dropped at a hangup** (`48c7dc0f`).  An h1 TXN_COMPLETING connection
  whose tail was dropped completes as a success.  In the port, the drain
  carries `Delivered` or `Dropped`.
- **Protocol-owned bytes are still pushed** ("Open before it is done"
  item 4).  The port pulls them.
- **Flags beside state**: `client_http_body_pending`, `sending_chunked`
  and the new `client_body_chunked`, `interpreting`, `http_carries_sse`
  and `pong_pending_flag`.  There are also two write-only fields.  The
  port makes them variants.
- **A `Host` under several vhosts' names goes to the first in C**
  (`lws_select_vhost_by_name()`, priority 2), so with `example.com`
  listed before `rtc.example.com`, `a.rtc.example.com` is served by
  `example.com`.  The port takes the nearest, `rtc.example.com`.
- **From the review, not re-checked here**:
  - the ws upgrade does not check that the method is GET (RFC 6455 4.1);
  - the reap in `4c68c756` waits on a running worker read on the service
    thread.

### What the port redesigns regardless

These do not need C changes first:
- callbacks become events, applied at event boundaries;
- the parse loops become resumable cursors;
- the port owns a bounded output FIFO for committed bytes, plus the
  POLLOUT slots in C's priority order: CLOSE, then PONG or the CLOSE
  echo, then PING, then the extension drain, then the application;
- rx payloads are owned or connection-buffered where C aliases
  `serv_buf`.

The web-server layer in `http/server/server.c` (4581 lines: mounts, file
serving, ranges, zip fops, interceptor, access log, basic auth,
rewrites) is an application over the h1 protocol.  It becomes a separate
crate, after stage 1.  The only parts of it stage 1 keeps are the status
page and the refusals the transcripts pin.

## 2. Shape of the Rust side

### Workspace

- **Layout**: one workspace, members under `crates/`.  A crate is added
  when the phase that gives it content starts, not before.
  - `npro-core`: time, random, ids, the connection machines, the
    substrate (sha1, base64, utf8).
  - `npro-h1`: the h1 parser, chunked coding, and the h1 client and server
    transaction.
  - `npro-ws`: framing, handshake, close, and optional pmd.
  - `npro-io`: the driver, `no_std`, and the adapters (threads, mio,
    tokio, embassy), each an additive feature, `std` among them.  It
    comes later, and tls later still ([io-model.md](io-model.md)).
  - `npro`: the facade.
  - `crates/npro-test` (`publish = false`): the transcript reader, the
    in-memory two-sided transport, the replay driver and the property-test
    helpers.
- **Crate roots**:
  - every one carries `#![forbid(unsafe_code)]` and `#![no_std]`,
    except `npro-test`, and `npro-io` when its `std` feature is on;
  - `alloc` only behind a feature;
  - `unexpected_cfgs` is denied in `[workspace.lints]`, along with
    `missing_docs` and the clippy set from AGENTS.md.
- **Toolchain**: MSRV 1.85, as the placeholder has, which is the edition
  2024 floor.  CI builds at 1.85 and at stable.
- **CI gates** from AGENTS.md, committed before any protocol code:
  - `cargo fmt --check`;
  - `clippy -D warnings` with the core lint set;
  - `cargo doc` with `missing_docs` denied;
  - `cargo deny` with a committed `deny.toml`;
  - `cargo audit`;
  - the MSRV build.

  `scripts/ci.sh` runs them all.  Cloud sessions install cargo-deny,
  cargo-audit, cargo-fuzz and cargo-semver-checks themselves.

### The interface, following the C contract

The C contract (`lws_io_ops_t`, ABI 1) becomes the following, in the
quinn-proto style: IO calls in, and sansIO returns what it wants done.

| C | Rust |
|---|---|
| `rx(bytes) -> consumed`, empty = peer closed | `conn.rx(now, &mut [u8]) -> Result<Rx<'_>, Error>`, with `rx.consumed` and `rx.event: Option<Event<'_>>`.  It takes `&mut` so that ws unmasks in place, and it returns at the first event, borrowing its payload from the input.  The caller loops while progress is made ("a parse that consumed less is a held byte").  `conn.rx_closed(now)` is the peer closing |
| `tx(buf, max) -> n, more` | `conn.tx(now, &mut [u8], &mut impl TxSource) -> Tx`, with `written` and `more`.  The connection's own frames (status lines, 101, CLOSE, PONG) come from its state.  The application's payload is pulled from `TxSource` into the buffer *behind* the frame header the connection has reserved.  That is C's `LWS_PRE` framing in place turned into a pull, with no copy and no parking.  This is "Open before it is done" item 4 |
| `deadline()` | `conn.deadline_passed(now)`.  `conn.next_deadline() -> Option<Instant>` is a query, not a request |
| `want_write`, `want_read(on/off)`, `close(phase)` | `conn.poll_request() -> Option<Request>`: `WantWrite`, `WantRead(bool)`, `Close(Phase)`.  Only the phases that exist for stage 1: quiesce, shutdown, stage, release |
| `transport(up/failed/gone)` | `conn.transport_up(now, TransportInfo)`, carrying alpn and tls-ness, which IO sets before up; `conn.transport_failed(now)` |
| callbacks (125 reasons) | `Event` variants returned from `rx` / `poll_event()`, and the application's calls made between them.  Stage 1 needs about 15: request headers, body chunk, body done, response headers, response body, ws established, ws message fragment, pong, peer close, closed, writeable |
| `lws_service_set_now()` | `now: Instant` is an argument of every entry point.  `Instant` is a newtype of µs `u64` and `WallTime` one of seconds.  Monotonicity is enforced (debug assert plus saturating) |
| `lws_get_random()` | a `Random` trait, handed in where drawn (`&mut dyn` or generic: to be settled in phase 1a) |

Buffers without `alloc`:

- **The header table.**  C's `ah` is a pool of `max_http_header_data`-byte
  tables with a fragment index.  The Rust `HeaderTable<S: AsMut<[u8]>>`
  has its capacity fixed by `S`: `[u8; 4096]` on a device, or
  `Box<[u8]>` with `alloc`.  The fragment index is a fixed array of
  `(offset, len)` newtypes per known token.  Header presence is explicit,
  as a `Present` variant, not a length.  Unknown headers are records in
  the same storage.
- **Rx.**  The ws rx buffer does not exist as such: payload is delivered
  from the input slice, in fragments, with `rx_buffer_size` as the
  fragment cap.
- **Tx.**  The tx side owns nothing but its position.

The **connection** is four machines, each its own enum, with the role,
the side and the socket's usability: `npro_core::state::Machines`.  As
built in phase 1b, which departs from the first form of this plan (per-role
enums carrying each state's data) for reasons given there:

- `Transport`, `Carrier`, `Live` (the transaction) and `Close`, each one
  enum shared by every role, as in C; all of C's transport phases are
  declared.  The fields are private, and only the event table writes them.
- `Role` (`None`, `H1`, `Ws`, `RawSkt` so far) and `Side`; a role or side
  change is a transition like any other.
- **Events**: C's `LWS_WSIEV_*` are the `Event` enum.  The transition
  function is one `match` on the event, exhaustive, so an event cannot be
  added without its rows; within it, the rows are C's, in C's order, with
  `_` for C's `"*"` and `ANY`.  An event with no row is refused, as C
  refuses it (and `LWS_WITH_STATE_CHECK` aborts).  The `ANY` rows are C's
  as they are: `RESTART`, `CONN_FAILED`, `RETARGET`, the close events.
- **Trace**: every change is an `Edge`, whose `Display` is the line C's
  `LWS_WITH_STATE_TRACE` writes, less the connection's tag:
  `LRS h1/S:HEADERS -> h1/S:H1_UPGRADE set_state ev=REQ_HDRS_COMPLETE`.
  It needs no feature: writing lines is the IO side's business.  That
  makes C's edge set diffable against the port's: README.sans-io-split.md
  rule 3, "the trace is the oracle".
- **Close invariants** are refusals, as C's check makes them aborts: no
  polite close phase entered with the socket unusable, no shutdown on a
  raw socket, the close never going backwards, no live state while a
  client restarts.  The rows themselves keep `RETURNED_CLOSE` to ws and
  `SHUTDOWN` to servers.

## 3. Phases

### Phase 0: scaffold and gates (done, 2026-10-03)

Three commits:
- **The workspace** (`crates/*`, with the `npro` facade), its
  `[workspace.lints]`, `clippy.toml`, `deny.toml`, the README, and
  `scripts/ci.sh`.  CI runs fmt, clippy (with all features and with the
  defaults), test, doc, the MSRV 1.85 check, the no_std build, cargo deny
  and cargo audit.
- **`npro-test`**: a strict reader for `lws-transcript/1`, and copies of
  the C transcripts with `C-COMMIT` and the C README beside them.
  `scripts/sync-c-oracle.sh` refreshes them from a C checkout.  C's fuzz
  seeds join `fuzz/seeds/` with the targets that use them.

**Exit check, met**: every gate passes at 1.85 and at stable, and the
reader takes all 48 transcripts.

### Phase 1a: substrate in the core crate (done, 2026-10-03)

- **Random**: the `Random` trait, one draw per `fill()`, failing as
  `Unavailable`.  `SeededRandom`, behind the additive `replay` feature, is
  C's stream; it is pinned by the `api-test-random-prng` vector and by the
  ws-client transcript's key and first mask.
- **`sha1` and `base64`** (encode only), with their RFC vectors and
  RFC 6455's accept value.
- **The incremental UTF-8 validator.**  It is checked exhaustively
  against `core::str::from_utf8`, and once, outside the tree, against C's
  own `lws_check_utf8()`: 134M cases, none differing.
- **`time::Instant`**, in microseconds, with `core::time::Duration` for
  intervals.  Wall time and deadlines come with their first users.
- **Ids and size newtypes** move to the crates that define them: a
  `StreamId` belongs to h2.

**Property tests** need no dependency.  The generators are written over
`SeededRandom`, so a failing case is reproduced from its seed.  Every
parser gets the one-shot vs fragmented oracle.

**Exit check, met**: the vectors pass, and clippy passes with
`indexing_slicing`, `arithmetic_side_effects` and `as_conversions`
denied.

### Fuzzing (done, 2026-10-03)

Ahead of the parsers, so that each is fuzzed from its first commit:
`crates/npro-fuzz` holds a harness per target with an oracle, smoke-tested
in `cargo test`; `fuzz/` holds the libFuzzer targets in a workspace of its
own; `scripts/fuzz.sh` runs them by hand and under sai, in CI and idle
time, with the corpora in a sai pool.  The first targets are the
substrate's: `utf8`, `sha1`, `base64`, and the transcript reader.
[fuzzing.md](fuzzing.md) has the details.

### Phase 1b: the connection machines (done, 2026-10-04)

- **`npro_core::state`**: the four machines, the role, side and socket,
  the `Event` enum and C's event table rows for the stage-1 roles: h1
  client and server, ws, and raw sockets.  The setters are C's
  (`lws_wsi_set_state_ev()`, `lws_wsi_role_transition_ev()`): a live state
  ends the transport phase, a handshake-named state is the carrier's until
  it is established, a restart leaves the old socket and close behind.
- **The oracles**, in `crates/npro-test/states/` (`scripts/sync-c-states.sh`
  refreshes them): C's table rows with their line in `wsi-state.c`, every
  distinct edge C's ctest suite takes and every table row it fires (C's
  `LRSROW` trace), over the three builds C measures coverage with, all with
  `LWS_WITH_STATE_TRACE` and `LWS_WITH_STATE_CHECK`, and C's README, which
  lists the rows no test fires and why.
- **The tests**, `crates/npro-test/tests/states.rs`:
  - a second model of C's machines, in C's terms, reading its rows from
    the copy of C's table.  Every state the port reaches from a birth
    (3,022 of them, walked exhaustively, which subsumes the property
    tests this plan asked for) is driven with every event, with and
    without each role a site can give, through both: 604,400 cases,
    agreeing on refusal, machines after, setter and trace line;
  - every one of C's 244 stage-1 edges is one the port takes;
  - the structural invariants hold in every reachable state.

  Each was checked by planting bugs: a wrong row, a missing row, a setter
  keeping the transport or the dead socket, the close going backwards, no
  unusable-socket rule, tracing every edge.  Every one fails the tests.

**Exit check, met.**  The port takes every edge C's suite takes, and none
C's table does not.  The plan's other direction, every edge the port can
take seen in C's trace, was the wrong measure: rows that fire from any
state multiply into thousands of edges whose code is one path.  It is
replaced by row coverage.  C's trace now names each table row as it fires,
C's suite was given tests for the rows it never fired (and fixes where
those found bugs), unreachable rows were dropped, and C's README lists
every row still unfired with why: 21 over its three builds.  npro's states
test requires each row npro's machines can fire to be one C's suite fires
or one of those.  That check needs the oracle measured where C measures
it: a host without IPv6 never connects to a second address, and h3
needs gnutls.

**The machines' shape, agreed (2026-10-04)**: one enum per machine,
shared by the roles, as C's are, rather than per-role enums carrying each
state's data.  The protocols share the machines' abstractions: the close
machine is one ordered sequence the ws phases sit inside, which a role
change carries (h1 to ws), and the carrier's names are reused per
transaction.  Keeping C's shape also lets the port be held to C's table
row by row.  Typed per-role views for the protocol crates (an `H1Server`
that can only be in its states) can sit on top when phase 1d has callers
for them.

### Phase 1c: h1 parsing (done, 2026-10-04)

The crate `npro-h1`, `no_std` with no dependencies, is C's
`lib/sansio/http/parsers.c`:

- **`token`**: C's `enum lws_token_indexes`, its 97 tokens with C's
  indices and spellings, with every header option on as C's default build
  has it.  Name matching is `lookup()` over the spellings: no spelling is
  the start of another, so a name is matched exactly when C's lextable
  reaches its terminal, and the trie itself is not ported.
- **`table`**: C's ah, `HeaderTable<S>` over caller-owned storage, at most
  32768 bytes.  Its layout is C's byte for byte in what it uses up (each
  value's NUL, each unknown header's eight byte record, the `?`'s unused
  byte, C's 97 fragment slots), so a head fills it at the same byte as C's.
  Presence is a `Slot::Present`, not a nonzero index.  A client's own
  request goes in with `create()`, and an interim response is dropped with
  `snapshot()` and `rewind()`.
- **`head`**: C's `lws_parse()` and `lws_parse_urldecode()`, byte for byte
  restartable.  C's `parser_state`, `ues`, `ups`, `post_literal_equal`,
  `lextable_pos` and `unk_pos` are enums.  A refusal is a `Cause`, one per
  way out of C's parser, and what a server answers for it (`LPR_REFUSED`'s
  400, 403, 414, 431, 501 or 505, or none for `LPR_FAIL`).  Limits are the
  table's size and per-token `Config::with_limit()`, C's `token_limits`.
- **`chunked`**: C's `lws_http_dechunk_framing()`, handing back the payload
  where it lies in the input; **`fields`**: C's Content-Length and
  lone-`chunked` Transfer-Encoding readers.

Porting it found three bugs in C, fixed there first (lws 3c8459075 and
the two before it), so npro follows C as it now is: C marked "no name
begun" by the name's record being at offset 0, which a server's first
name is, so it began that name twice, losing nine bytes of every
request's ah, and took a LF as a request's second byte as a bare LF; C's
strict server took a header line starting with a bare CR into an unknown
header's name; and a repeated header's value kept its leading spaces,
where RFC 9110's OWS is not part of a value.

**The tests**, in `crates/npro-test`:

- **The differential test against C**, `tests/h1_c.rs`.  The plan had it as
  a C harness in an optional CI job; it is instead an oracle vendored like
  the state machines': `scripts/sync-c-h1.sh` builds C static, compiles
  `h1/c-heads.c` against its private headers to call `lws_parse()` and the
  dechunker directly, and records what C makes of a corpus (C's fuzz-h1
  seeds and heads written to reach each branch, as a server and as a
  client, and chunked bodies), with twelve variations of each, in C's
  default configuration and a tight one: 7,007 cases.  npro must reach
  the same verdict and leave the same table, down to the bytes used.
- **The one-shot vs fragmented oracle** over the same heads, each split
  three ways, and over every transcript's first request split at each
  byte.
- **The transcripts**: the `h1-uri-*`, `h1-reqline-*` and
  `h1-header-past-limit` requests come to the path, urlargs or refusal C's
  `sansio-uri` app answered with, and the h1 client cases' heads and
  framing headers read as C read them (`tests/h1_heads.rs`).
- **Fuzz targets** `h1-request`, `h1-response` and `chunked`, seeded from
  C's `fuzz/fuzz-h1/seeds` and the corpus ([fuzzing.md](fuzzing.md)).

**Exit check, met.**  Every case of the vendored oracle agrees with C,
and planted bugs in the
parser and dechunker (a limit off by one, `+` left alone in the query, the
continuation's SP dropped) each fail it.

### Phase 1d: the h1 transaction, server and client (done, 2026-10-05)

- **Server** (`lws_http_action` rules, in C's order): CL with TE gives
  400; more than one Host gives 400; Expect gives 417 or a 100; TE other
  than a lone `chunked` gives 501; CL is parsed strictly with overflow
  checked, and over the maximum gives 413; plus Connection keep-alive
  rules by version, the body states, `DISCARD_BODY`, the pipelining limit
  of 64, and the TXN_COMPLETED / drained handling.
- **A request with neither CL nor TE has no body**, per RFC 9112 6.3
  rule 7.  C's server still reads a POST, PUT or PATCH body to the close,
  while its proxy path already treats it as zero-length.  See section 1a,
  open item 3: C decides, and a transcript pins it, before the port
  claims it.
- **Client**:
  - request composition in C's exact header order (the transcript pins
    it);
  - 1xx swallowed up to 8, with the header table rewound;
  - CL and chunked bodies, and read-to-EOF when there is neither;
  - the body pulled at the application's pace, never buffered;
  - the kept-warm `IDLING` state with its deadline.
- **Body bytes that arrived with the headers** are kept.  With the
  borrow-from-input rx this is structural: the rx simply does not consume
  them until the body event.

**Exit check**: `h1-client-get` and the first exchange of `h1-ws-server`
replay byte for byte, plus the new C transcripts of section 1 that cover
h1.

**The server half (done, 2026-10-05)**: `npro_h1::server::Server`, one
connection's transactions.  `rx` takes at most one thing per call, a
request's head, a piece of its body borrowed from the input, or the body's
end, and holds what it did not take, so pipelined requests wait and body
bytes that came with a head are never lost.  `respond` composes C's status
line and headers, `tx` writes what the connection owes and then pulls the
payload from a `TxSource`, and `complete` is C's
`lws_http_transaction_completed()`.  C's checks between head and app run
in C's order (400 for both framings or two Hosts, 417, 501, 400 for a bad
or second Content-Length, 413), a refusal is C's status page and a
shutdown, an answer short of its length or without one shuts down, and
keep-alive follows the version and `Connection`.  A request with neither
Content-Length nor Transfer-Encoding has no body, as C now has it
(`h1-post-no-length`).  `tests/h1_server_replay.rs` replays 19 of C's
server transcripts byte for byte with C's `sansio-uri` app: the `h1-uri-*`
and `h1-reqline-*` ones, `h1-header-past-limit`, `h1-post-no-length`,
`h1-short-answer` and `h1-body-done`.

**The client half (done, 2026-10-05)**: `npro_h1::client::Client`, one
connection's transaction.  `tx` writes the request head as C's
`lws_generate_client_handshake()` composes it, in C's order (request line,
`Pragma` and `Cache-Control`, `Host`, `Origin`, `connection: close`).
`rx` takes the response a thing at a time, as the server does, so the body
is pulled at the application's pace: a 1xx other than 101 is rewound out
of the table, up to 8; a HEAD's answer, a 204 or a 304 has no body; a
lone `chunked` wins over a Content-Length; a list of codings, or a second
or malformed Content-Length, fails the connection; with neither, the body
runs to the close, `rx_closed`.  The status is C's `atoi()` of the status
line.  `tests/h1_client_replay.rs` replays the seven h1 client transcripts
that need nothing more (not `h1-client-digest-retry`): the request byte
for byte, the body the app is given, and the release exactly where C
released, or else a complete transaction.

**Exit check, met**: `h1-client-get` and the first exchange of
`h1-ws-server` replay byte for byte, with the server and client
transcripts above.

Not yet, for later phases or when something needs them: the connection
machines of phase 1b drive neither side; no 100 Continue is sent; a
server's fallback role is a shutdown; a client does no digest auth;
and neither side has a fuzz target of its own.

For Secure Streams (2026-10-12): a client's request carries the
application's headers, checked so that none can end its line or reframe
the request, and a body, of a Content-Length or chunked, a chunk
declared at a time, pulled as a server's answer is.  C's transcripts
have no client request body; the tests send npro's bodies to npro's
server, written a byte at a time and in larger pieces, directly and
through the driver over tls.  A client says whether its final response
redirects, and where (`Client::redirect`, over `npro_h1::uri`, RFC 3986
resolution); following it, on a new connection, is Secure Streams'.  A
connection kept alive, whose response leaves it reusable, is kept warm
for C's 5s (`IDLING`, `CLIENT_CONN_IDLE`) and takes the next request
(`Client::next`); a done client waits for the server's close, as C.

### Phase 1e: ws

- **The handshake.**
  - **Server upgrade**:
    - the Connection token must include `upgrade`;
    - Sec-WebSocket-Key must be present and under 128 bytes;
    - the subprotocol is the first known one, or the default;
    - the 101 is written in C's order, with `Upgrade: WebSocket`
      capitalised as the transcript has it.
  - **Client**: 16 random bytes for the key, then the response is
    checked: status 101, Accept, Upgrade and Connection, and the offered
    protocol.
- **The frame parser.**
  - Server and client are one parser parameterised by side, not two as in
    C.
  - It checks opcodes, RSV, continuation and FIN ordering, masking by
    side, control-frame length and fragmentation, and the 64-bit length
    top bit.
  - The configured frame and message maxima apply on both sides.
  - UTF-8 is validated incrementally, with close codes 1002 and 1007 as
    C uses them.
- **Tx framing** as a pull, the mask drawn per frame.
- **The close machine**:
  - `WaitingToSendClose`, then `AwaitingCloseAck`;
  - `ReturnedClose`, where the peer's payload is echoed;
  - `FlushingBeforeClose`;
  - the received-code rewrite to 1002 per side;
  - 5 s CLOSE_SEND and CLOSE_ACK deadlines, 3 s on the client's reply;
  - the one-pending-pong rule, and the POLLOUT priority order: CLOSE,
    then PONG or the echoed CLOSE, then keepalive PING, then the
    application.
- **Keepalive**: 40 / 50 s by default, with the ping payload being the
  8-byte `now`.

**Exit check**: `ws-client` (seeded) and `h1-ws-server` replay byte for
byte, as do the new ws transcripts.  The fuzz target is seeded from
`fuzz/fuzz-ws/seeds`.

**The server half (done, 2026-10-05)**: the new crate `npro-ws`.
`handshake::server` is C's `lws_process_ws_upgrade()` over the h1
server's request: a GET, `upgrade` among the `Connection` tokens, a key
under 128 bytes and a Host, version 13 (none is a 400, another a 426
saying `sec-websocket-version: 13`), and the first subprotocol of the
request's list the server has, or its default for none; a refusal is
answered by the h1 server's new `refuse_upgrade`, with C's status page.
`response_101` is C's 101, header for header.  `conn::Ws` is the
connection after it, sans-IO as the h1 sides are: `rx` takes a thing at a
time and unmasks a payload where it lies, handing the application each
piece of a message as it arrives, with whether it starts and ends the
message, rather than C's whole frame up to its rx buffer; control frames
are gathered, a ping answered with C's one pending pong, the peer's close
answered with its own payload, its code made 1002 as C's
`answer_peer_close` makes it.  What C refuses is refused with C's close
code and reason, and nothing is read after either close.  `tx` writes in
C's order and pulls the application's payload, as the h1 server does;
`close_when_flushed` is C's close with no close frame once the last
message has gone.  `crates/npro-test/tests/ws_server_replay.rs` replays,
byte for byte, four bytes at a time, with C's echo app: all of
`h1-ws-server`; the refused upgrades `ws-server-version-8`, `-no-version`,
`-conn-no-upgrade`, `-no-subprotocol` and `-not-get`; and
`ws-server-ping-close`, `-close-partial`, `-close-when-flushed` and
`-huge-frame`.  The fuzz target `ws-server` is seeded from C's
`fuzz/fuzz-ws/seeds`.

**The client half (done, 2026-10-05)**: `handshake::ClientKey` is C's
`lws_generate_client_ws_handshake()` and `lws_client_ws_upgrade()`: a
key of 16 bytes drawn in one draw, the request's upgrade lines in C's
order, which the h1 client's request carries in place of `connection:
close` (`npro_h1::client::Connection::Upgrade`, after which the final
response is handed over unframed), and C's checks of the response in C's
order: a 101, an accept, `Upgrade: websocket`, `upgrade` among the
`Connection` tokens, a subprotocol, if named, that was offered, no
extension, and the key's accept.  `conn::Ws` is now one parser for both
ends, a client's `Ws::client` masking each frame with a mask drawn when
the frame is begun, and checking each end's rules in its C parser's order
("srv mask", "bad fin", the client taking 1012 to 1015 from a server).
After a refusal, as C, the rest of the read is dropped, and once our close
has gone, whatever comes ends the connection.
`crates/npro-test/tests/ws_client_replay.rs` replays, byte for byte, with
C's seeded random and C's `callback_client`, `ws-client`,
`ws-client-interim`, `ws-client-ping-close`, `ws-client-huge-frame`,
`ws-client-rsv1-no-ext` and `ws-client-rsv2`: the request, every masked
frame, the app's messages and where C closed.  The fuzz target `ws-client`
is seeded from those transcripts, C having no client corpus.

Porting it found one difference kept from C: C's client takes any
`Connection` token that starts `upgrade` (it compares only the token's
length of it), so `Connection: up` passes; npro takes only `upgrade`.

**Exit check, met**: `ws-client` (seeded) and `h1-ws-server` replay byte
for byte, as do the new ws transcripts but the pmd ones (phase 1f) and
`ws-client-digest-retry` (digest auth); the fuzz targets are seeded from
`fuzz/fuzz-ws/seeds` and the client transcripts.

Not yet: the application cannot begin a close of its own with a code,
only close once flushed; the frame maximum is C's fixed 256 MiB, not
configured, and there is no message maximum; the h1 server does not yet
answer an unknown `Upgrade` with C's 403, or an upgrade with a body with
its 400; a message's pieces are the application's to gather; and an
application's message goes as one final frame.  (Time, the close's
deadlines and the validity ping came with phase 1g.)

### Phase 1f: permessage-deflate (feature `pmd`)

- Negotiation, the parameters with their C ranges, the zip-bomb cap of
  256 MiB per message (configurable), and the drain budget.
- Parameters are chosen per direction by role, as C now does (`c85cd0c`).
- The fuzz target is seeded from `fuzz/fuzz-ws-pmd/seeds`, which includes
  `bomb-2mb-zeros`.

**Done (2026-10-05)**, behind npro-ws's `pmd` feature, with `miniz_oxide`
and `adler2` admitted as [dependencies.md](dependencies.md) has them.
`npro_ws::pmd` negotiates: a server takes the first `permessage-deflate`
offer it can keep to (`server_accept`), with `server_no_context_takeover`
and `client_no_context_takeover` as C takes them, and says so in its 101;
a client offers `permessage-deflate` and takes the server's answer if its
parameters are RFC 7692's, each once, in C's ranges (`client_accept`).
`Ws::with_pmd` then inflates a message whose first frame has RSV1, RSV1
being refused anywhere else as C refuses it: its payload is held, unmasked,
at most 1KiB at a time, inflated into at most 1KiB a call, the drain
budget, with `rx_pending` saying when there is more to give without input;
the trailer is put back at its end; data after a BFINAL that is not
padding, data that does not inflate, and a message past its limit (C's
256MiB, `Params::with_max_message`) drop the connection, as C marks its
socket unusable, what inflated before the failure given first.  What the
application sends is deflated into frames of at most 1KiB, RSV1 on the
first, the flush's trailer removed, an empty message after a flush C's
one octet.  Context is dropped per message as each side agreed: the
deflater for our own `*_no_context_takeover`, the inflater for the peer's,
or when its stream ended.

The tests: all four pmd transcripts replay (`ws-client-pmd-rsv2`,
`-rsv1-continuation`, `-rsv1-ping`, and `ws-server-pmd-rsv1-continuation`,
through the `sansio-pmd` vhost); RFC 7692 7.2.3's example frames inflate,
one piece at a time and in larger ones; messages of every size around the
1KiB bounds, compressible and not, go client to server and back, written
four bytes at a time and read a byte at a time, with and without context
takeover; and the fuzz target `ws-pmd`, seeded from C's
`fuzz/fuzz-ws-pmd/seeds`.  Fuzzing it found that a caller must be told to
come back for what inflates without more input (`rx_pending`), and that
what inflated before a failure must be given first, so the check of text
sees the stream in order.  What npro deflates was also inflated by zlib
(Python's), as C's peers would, by hand: that is how the window below was
found, and is not yet a test.

Differences from C, each where C does something RFC 7692 does not have:

- `miniz_oxide`'s smaller windows refer further back than they say (zlib
  finds distances too far back from a 9 bit window, and from any under
  14), so npro's deflater always uses 32KiB.  A server declines an offer
  asking for a smaller `server_max_window_bits`, and tries the next, as
  RFC 7692 7.1.2.1 has it; C takes the offer and leaves the parameter
  out, still deflating with 32KiB.  A client refuses a
  `client_max_window_bits` under 15, which it did not offer; C takes it.
- A client refuses the lws-private options C takes from a server
  (`rx_buf_size` and the like), and a parameter given twice.
- A server takes the first offer it can keep to; C takes the first
  `permessage-deflate`, and drops the connection if it is offered twice
  before an offer with parameters.

Not yet: the deflater's compression level and the 1KiB chunks are C's
defaults, not configurable; a client offers only `permessage-deflate`, with
no parameters; no permanent test inflates npro's output with zlib (the C
oracle's `sync-c-h1.sh` is where one would go); the `x-webkit-deflate-frame`
and other extensions are not ported.

### Phase 1g: minimal `npro-io`

[io-model.md](io-model.md) is how npro meets sockets, tls and schedulers,
agreed 2026-10-06.  For this phase:

- the driver, `no_std`, replaying the transcripts over the in-memory
  transport before any socket;
- the threads adapter (`std`), std TCP, no tls yet (**built
  2026-10-12**, carrying npro-ss' streams over TCP and unix domain
  sockets, [io-model.md](io-model.md)).  The first form of
  this plan said a poll-style loop, but std has no `poll()`; that is the
  `mio` adapter, which waits for its dependency decision.  There are no
  minimal examples as C has them: Secure Streams comes first, and the
  examples are one utility over it, client and server, in a
  workspace of its own ([ss-design.md](ss-design.md), Andy,
  2026-10-12).  Enough to run:
  - **autobahn**, both ways: `wstest -m fuzzingclient` against npro-io's
    ws echo server, and `-m fuzzingserver` against its echo client.  This
    is a conformance gate.  Where it runs is decided (2026-10-06): a sai
    task on the Debian 13 builder that already runs Docker (for qir),
    using upstream's `crossbario/autobahn-testsuite` image pinned by
    digest, since `wstest` is Python 2 only and that image is upstream's
    supported way to run it.  The task fails on any case not OK, but for
    exclusions written down with their reasons, starting from C's two
    (2.10, 2.11: several pings in flight, which neither keeps).  C's
    `scripts/autobahn-test-server.sh` and `-client.sh`, run by hand, had
    rotted from disuse, which is the reason for a builder.  The same
    harness against C's minimal ws echo examples gives a baseline to
    compare with;
  - **a differential run** of the port's client against C's
    `minimal-http-server` and ws echo, and the reverse.
- the tests against C run locally until they pass, then become sai
  tasks;
- tls: rustls inside the driver, behind a record-layer trait, an opt-in
  feature with no crypto provider; the application gives rustls its
  provider.  aws-lc-rs, the provider chosen, comes in where npro is
  consumed, never as npro's dependency (decided 2026-10-09,
  [io-model.md](io-model.md)); the same tests again over tls, from there.

**Time in the protocol crates (done, 2026-10-09)**, ahead of the driver,
which needs every role's deadlines.  Each role takes `now` where a timer
can start and has `next_deadline()` and `deadline_passed(now)`, with C's
timeouts, each kept in the state it belongs to:

- **h1 server** (`server::Timeouts`): the head, 10s from the connection
  or an idle connection's next byte, not renewed as bytes trickle
  (`HOLDING_AH`); content, 15s, renewed by body bytes, cleared at the
  body's end (`HTTP_CONTENT`); the answer, 30s from its head going,
  renewed as more goes (`HTTP_RESPONSE`); keep-alive idle, 5s
  (`KEEPALIVE_IDLE`).  Past idle the connection is shut down; past any
  other it asks for the new `Close::Release`, nothing more written.
- **h1 client**: the server's answer, 15s from when the request begins
  to go, again after each interim (`AWAITING_SERVER_RESPONSE`); past it,
  `Failure::TimedOut`.
- **ws**: 5s for each step of a close (`CLOSE_SEND`, `CLOSE_ACK`,
  `FLUSH_STORED_SEND_BEFORE_CLOSE`), then dropped; the validity check
  (`conn::Validity`, C's 40s and 50s), pinging a quiet peer with `now`
  and closing with 1000 if no pong comes.

C's transcripts have no case where a timeout falls due, so these are
held to C's source by unit tests, each checked by planting a bug; the
replays run at transcript time and require that nothing fell due.
Transcripts in which C's timeouts fire (a head that trickles, an idle
keep-alive, a ws close with no ack, a quiet ws peer) would hold them to
C's behaviour.

Where npro does not follow C, each in its commit: C renews a request's
content timeout on any rx, pipelined bytes included, npro on body bytes;
C gives an already buffered pipelined head the keep-alive time, npro the
head's; the ws ping's time is written little-endian, where C copies it
in host order; the ws validity check stops once a close begins.

Found in C, for C to decide: `lws_set_timeout(wsi, NO_PENDING_TIMEOUT, 0)`
removes the timer but leaves `wsi->pending_timeout`, and `rops_rx_h1()`
rearms whatever reason that holds on every rx from the transport.  So an
h1 client reading its body runs under a stale `AWAITING_SERVER_RESPONSE`
that each read renews, and a body that stalls for 15s is a timeout.  By
reading only; no C test shows it.  npro has no body timeout on the client.

**The driver (done, 2026-10-09)**: `npro-io`, `no_std`.  First the roles
were given what a driver needs of each: one `Close` in `npro-core`
(`Shutdown`, a server's staged close; `Release`, a client's; `Abort`,
dropping what is unwritten), the peer's close as an input on every role,
ws events borrowing only the caller's buffers, and the h1 roles giving
their header table's storage back.  Then `npro_io::conn::Conn`, one
connection whatever its role, with the h1 to ws changes, and
`npro_io::driver::Driver`, holding it and its buffers, its close stages
with C's deadlines, and saying what IO it wants.  All 46 transcripts the
roles replay also replay through the driver over an in-memory adapter
writing four bytes at a time.  Next, reordered (2026-10-12): Secure
Streams over the driver, the threads adapter under it, one utility over
it in place of the examples, then autobahn and the runs against C over
it ([ss-design.md](ss-design.md), "Phases").

Still not in the protocol crates: the staged shutdown's
`SHUTDOWN_FLUSH`, and the IO side's connect and tls timeouts, which are
the driver's.  (An h1 client's kept-warm `IDLING` came with Secure
Streams' needs, 2026-10-12.)

### Phase 2: the h2 server

Proposed 2026-10-28, for Andy to agree, phase by phase.  The client is
not in it: C has no h2 client transcript, and the port guide's rule
stands, a role is ported once there are transcripts to replay against it.
What C has for the server, as of C main-dev 648f841f:

- **Six transcripts**, all server side: `h2-oversized-headers` (prior
  knowledge, hpack's dynamic table past a full ah, 431, the connection
  kept), `h2c-upgrade` and `h2c-upgrade-with-body` (the h1 upgrade to
  h2c, and its refusal for a request with a body), and three ws over h2
  (RFC 8441: `h2-ws-peer-close`, `-skint`, `-close-crossed`).  Their
  app is C's `sansio-uri` http and the `echo` ws protocol, which
  `npro-test` already has.
- **`fuzz-h2`**: ten seeds, one of them `regress-artifact-1`, which
  under today's C prelude no longer reaches hpack (it was recorded with
  an 8-byte SETTINGS header); its case, an incremental insert into a
  table resized to 3, under 8, is written as a test of its own.
- **RFC 7541 Appendix C**: the sixteen hpack vectors, C.2 to C.6.  C has
  no test using them; the port does.
- **h2spec**, once the server is over sockets; `curl --http2-prior-knowledge`
  and `--http2` for h2c are a client oracle with nothing to install.

What C did not have then is an h2 client transcript, so 2c waited: it
has five since 2026-11-30, which phase 2c below lists.

The C sources, 11.2k lines: `lib/sansio/h2/http2.c` (frames, streams,
flow control), `hpack.c`, `minihuf.c` and `huftable.h`, `ops-h2.c` (the
role ops, the fairness walk, settings), `private-lib-roles-h2.h`.  The
notes below are from reading them at C 1b5bb484e (hpack at f3a0359fd):
the numbers are C's and each is pinned by a transcript, a fuzz seed, an
RFC vector or a unit test in the port.

#### The mux: decisions for Andy

These are the port's calls, each with a recommendation and the reason.
The sans-IO rules hold throughout: no alloc in the protocol crate, time
as a value, tx a pull, nothing parked on the heap.

1. **Where a stream lives (recommended: inside the connection, a bound
   of 8 held).**  C has a network wsi and a child wsi per stream, each
   with an ah from the pool; the port cannot point children at a parent
   without `Rc`, so the connection owns its streams: `npro_h2::server::
   Server<S>` holds a fixed array of `MAX_HELD = 8` stream slots, each
   `Option<Stream<S>>`.  Why 8: C's per-connection ah cap is 8 streams
   holding header storage at once (`max_http_header_pool_per_mux`,
   G-028), enforced with RST_STREAM REFUSED_STREAM, not counted against
   the reset budget, while the advertised `MAX_CONCURRENT_STREAMS` stays
   24 and a peer going past *that* is GOAWAY PROTOCOL_ERROR ("Another
   stream not allowed").  The port keeps both tiers exactly: 24 is config
   (`Config::max_concurrent_streams`, so the 36-byte SETTINGS replays), 8
   is the type.  A stream whose RST is queued needs no slot: the pps
   entry carries its sid, and a ring of 8 recently closed sids (C's
   `LWS_H2_RECENT_CLOSED`) is what late HEADERS for them are matched
   against.
   *Alternative*: `Server<S, P>` with `P` a caller-owned container of
   stream slots (`[Stream<S>; N]` or `Vec`), as `Buffers<B>` is.  It
   puts the bound in the caller's hands but adds a type parameter to
   `Conn`, `Driver`, `Ss`, `Slot` and npro-cli's `Streams` alias, for a
   bound C itself fixes at 8 in production.  Not recommended now; it can
   come later without changing behaviour.
2. **Whose storage a stream's headers are in (recommended: lent by the
   host, per stream).**  C attaches an ah to the stream at its HEADERS
   and detaches it after dispatch.  The port: when a HEADERS frame opens
   a new sid, `rx` takes the frame header and stops, giving `Event::
   StreamOpened(sid)`; the host adopts it with a `npro_h1::Storage<S>`
   (table and own-bytes buffer, as the h1 server has) or refuses it, and
   the block is decoded either way, into the table or into nothing, so
   the connection's dynamic table stays in step (C's `hpack_sink`).  A
   refused stream is RST REFUSED_STREAM.  When a stream closes its
   storage comes back through `take_closed() -> Option<(StreamId,
   Storage<S>)>`, since `Event` is `Copy`; the host polls it as it polls
   `take_settled()` on the h1 server.  In npro-ss each h2 stream is an
   accepted stream in a slot of its own, as ss-design.md says, whose
   `Link` becomes `Child { parent, sid }` and whose `ConnStorage.h1` is
   what is lent.  Known cost: that slot's `bufs` and `net` sit idle
   while lent; a lighter child storage is a later refinement.
   *Alternative*: tables owned by the stream slots, 8 × `Storage<S>`
   allocated with the connection.  Simpler, but 8 × 4 KiB per h2
   connection whether used or not, and it duplicates what the SS slots
   already carry.
3. **The hpack dynamic table is the connection's**, in one caller-owned
   byte buffer, its entries' records and their name and value text laid
   down in it as the ah lays down fragments, so a device sizes it once.
   Its declared size is what the connection advertises as
   `HEADER_TABLE_SIZE`: 65536 in npro-cli, as C's stock settings have
   it (the transcripts pin it), 4096 or less on a device, which then
   sends different SETTINGS bytes and does not replay.  Accounting is
   exact RFC 7541 4.1, 32 bytes plus name plus value per entry; C keeps
   a deliberate superset (no overhead, 1024 slack, size/8 slots, 7de4016d1)
   so that it never evicts what the peer holds, and exact accounting
   gives the same guarantee with index-for-index agreement.  Entries
   keep name and value text always, so a block decoded into nothing
   still leaves usable entries (C 37996c74b), and the transcript's sid 3
   serves with both `:authority` and `accept` from the table.
4. **No deferred action, no body stash.**  C defers the request's action
   to POLLOUT (`DEFERRING_ACTION`) and stashes up to 262144 bytes of
   body meanwhile; the port guide's "do not copy" list names mux parked
   rx.  The port gives `Request` at END_HEADERS and each `Body` piece as
   its DATA arrives, borrowed from the input, as the h1 server does.
   What the app does not take is held in the driver's rx buffer and
   holds the connection's read, as for h1 (see the open question on
   `Flow::Held` below).
5. **Who pulls what.**  The driver pulls one `TxSource` per offer, and
   for a mux the host names the stream it is for (`Driver::
   request_write_for(sid)`): `Server::tx` writes the pps queue (our
   SETTINGS and ACKs, PONG, WINDOW_UPDATEs, RST_STREAM, GOAWAY, oldest
   first), then every stream's own composed frames (its HEADERS block, a
   status page's DATA, a ws control frame), then pulls the named
   stream's payload into DATA frames bounded by `min(stream credit,
   connection credit)`, the peer's `MAX_FRAME_SIZE` and the room.
   Fairness among streams that asked is the host's: npro-ss's h2
   connection keeps the slot after the stream it last gave a `Tx`, and
   looks for the next from there, round the slots, which is C's walk
   (new at the head, serviced to the tail, bounded by the count at the
   start) in a different place.  Two gates:
   - no stream frame goes before our ACK of the peer's SETTINGS has
     been written (C's `H2_SETTINGS_ACKED`, the "third step"): every
     transcript shows SETTINGS, ACK, then the streams', and the h2c
     stream 1's answer follows the ACK;
   - every DATA frame is within credit.  C does not hold back a plain
     server write and lets `tx_cr` go negative (http2.c:1043-1048, a
     brace missing); only files and ws are gated.  The port gates all
     of it, which is the RFC, and the `-skint` transcript's parked close
     answer falls out of holding a stream's own bytes until credit comes.
6. **The shared http transaction (the twins trap).**  C's h2 stream runs
   the same `lws_http_action` as h1; the port's `npro_h1::server::Server`
   has the transaction (the request checks, `Response`, status pages,
   HEAD, content-length accounting, the response watchdog) with h1's
   framing inside it.  A second transaction in npro-h2 is G-036..G-044
   waiting to happen.  So 2b begins by lifting what both roles need out
   of `server.rs` into a module of npro-h1 that is framing-free (the
   checks on a parsed head, `Response` and its header checks, the status
   page's text and length, the transaction's body and reply states and
   deadlines), used by `Server<S>` through its h1 composer and by the h2
   stream through hpack.  npro-h2 depends on npro-h1, as npro-ws does.
   Moving that module and `table`, `head`, `token`, `uri` into the
   reserved `npro-http` crate is a later mechanical move behind
   re-exports, not part of this phase.

**Open, for Andy**: `Flow::Held` on a child stream.  Today `Held` stops
`poll_rx` on the connection, which is TCP back-pressure for h1.  On a mux
it would hold every stream on the connection.  The stream's own
back-pressure in h2 is its window, but the transcripts pin C's grant:
WINDOW_UPDATE(sid, 262144) and (0, 262144) queued at the HEADERS of a new
stream, and `n + 65536` on both when a stream's estimate falls to that.
Proposed for 2b: `Held` on a child stops replenishing that stream's
window and holds the connection's read only while a held stream's DATA
is in hand; granting the window as the application pulls is the later
fix, and would need a transcript.

**Taken (2026-10-28)**, Andy's answers: 1 to 6 as recommended.  On 1,
a stream has no life outside the logical connection it happens in; the
one exception is the end, where the socket may die while the logical
connection stays until its streams are drained, which 2b's close path
keeps in mind.  On 2, 32 KiB per connection is not affordable, so the
storage is lent; that the Rust Secure Streams API differs from C's here
is accepted.  On 4 and the open question, the rule for back-pressure:
when the application does not want rx it says no at its own API and
that refusal is felt through npro all the way to the peer, by leaving
the bytes unread kernel-side (POLLIN off) so the TCP window closes;
reading and parking what nobody wants is the wrong pattern, since the
read itself invites more.  `Flow::Held` follows C's situation to start
(a flow-controlled child caches on the network wsi, so the connection's
read stops, `lws_rxflow_cache` in http2.c) and is revisited later.
h2spec is approved for installation.

**Refined before building (2026-10-28)**, from reading C again and
measuring npro's types; these correct the text Andy approved, and the
report says so:

- *Decision 1's bound.*  C's 8 (`max_http_header_pool_per_mux`,
  `lws_mux_ah_cap_reached()` in parsers.c) is not a bound on streams
  holding header storage: it counts the streams that hold an ah *while
  still waiting on the peer* (a request whose body is to come), and a
  new such stream past it is RST REFUSED_STREAM.  A stream whose
  request arrived whole is bounded only by `MAX_CONCURRENT_STREAMS`
  (24) and the ah pool.  A bound of 8 on all streams would refuse the
  9th of a page's assets, which a browser retries on a new connection.
  So the stream table is `MAX_STREAMS = 24` slots, the stock
  `MAX_CONCURRENT_STREAMS`, which the config may not exceed; C's two
  tiers are kept exactly (past 24 GOAWAY PROTOCOL_ERROR "Another stream
  not allowed"; a 9th body-pending stream RST REFUSED_STREAM, not
  counted on the reset budget).  What a slot costs is small, since it
  holds the stream's h2 state and the handle of its lent storage, not a
  role: about 170 bytes, 4 KiB for 24, which only a build with h2
  pays (below).  Measured today: `Ws<AsServer>` 784 bytes, the h1
  server 1440, `Conn` 1440, an npro-ss `Slot` 2136.
- *What lending costs.*  npro gives a stream's storage back at
  `take_closed()`, where C releases the ah after dispatch: 24 concurrent
  GETs hold 24 npro-ss slots for the life of their answers, where C
  holds about none.  That is the price of decisions 1 and 2 together,
  and the slot count in the policy is sized for it.
- *ws over h2* streams carry a `Ws<AsServer>` each, 784 bytes, so they
  are not in the stream table: a separate array of `MAX_WS_STREAMS = 4`
  behind npro-h2's `ws` feature (which brings npro-ws in), and an
  extended CONNECT past it is RST REFUSED_STREAM, which RFC 8441 5
  allows and tells the client to retry elsewhere.
- *A feature for h2* in npro-io (`h2`, off by default, as AGENTS.md
  has default features the minimum that builds something useful) gates
  the `H2Server` role, so an h1-only build's `Conn` does not grow by the
  stream table; npro-ss forwards it, npro-cli turns it on.
- *The dynamic table's buffer* is a field of npro-ss's `ConnStorage`
  (`h2`), sized for the largest `HEADER_TABLE_SIZE` any h2 listener
  advertises and empty when none does: nothing else can own it under
  decision 3.
- *`Flow::Held` on a child*, following C: npro-ss stops polling the
  parent connection's driver while any of its children is held, so the
  rx buffer fills and the read stops, as C caches a flow-controlled
  child's bytes on the network wsi.  The h2 server itself knows nothing
  of it.
- *An Upgrade with a body* is 400 and a shutdown in C's h1 handshake
  for ws and h2c alike (server.c, "upgrade with a body"), before any
  upgrade is confirmed; npro-h1's server gains that check, which the
  h2c-upgrade-with-body transcript pins and a ws case tests.
- *Response frames are composed whole* into the stream's lent `out`
  at respond time, HEADERS and any CONTINUATION, as C composes a frame
  whole before IO takes it; tx drains them at any split.  A status
  page's body text is kept after them and goes as DATA within credit:
  the one DATA the port composes itself, since C writes it past the
  window and the port does not.

#### Where the port follows C against the RFC, deliberately

So that they are choices and not inheritance.  h2spec accepts a
connection error where the RFC asks for a stream error in most cases;
each is a unit test in the port, and a C transcript when one exists:

- GOAWAY, not RST_STREAM, for: a frame the stream's state does not take
  ("invalid rx for state"; STREAM_CLOSED when the stream is closed or
  half-closed remote, else PROTOCOL_ERROR), DATA on a half-closed or
  closed stream, a stream past `MAX_CONCURRENT_STREAMS`, a PRIORITY
  not 5 bytes long, a zero WINDOW_UPDATE on a stream, DATA past the
  request's Content-Length, and the pseudo-header checks (empty
  `:path`, `:method` or `:scheme`, any `:status`, a `Connection`,
  `Transfer-Encoding`, a TE other than `trailers`).
- RST_STREAM for: Host disagreeing with `:authority` (PROTOCOL_ERROR),
  Content-Length still owed at END_STREAM (PROTOCOL_ERROR), trailers
  over the list size (ENHANCE_YOUR_CALM), a stream WINDOW_UPDATE past
  2^31-1 (FLOW_CONTROL_ERROR), a refused stream (REFUSED_STREAM), and
  the close path's NO_ERROR ("answered before the request ended"),
  CANCEL ("answer abandoned") and, for ws, REFUSED_STREAM when the
  upgrade was refused.
- **The GOAWAY latch**: only the first verdict's code and reason go;
  after it every frame is consumed and ignored, no stream is dispatched,
  and the connection closes politely once the GOAWAY's bytes have gone
  (`Close::Shutdown`, waiting for the peer's FIN so an RST from unread
  rx cannot destroy it).  The port keeps that, and the verdict stops
  the decoder at once (agent-context: a fatal verdict must stop parsing;
  C's c806afc76).
- **Closed with no GOAWAY**: a preface mismatch, RST_STREAM on sid 0, a
  peer's GOAWAY (closed at once, nothing drained), a bad Content-Length
  value.  C's deferred-body overflow is not among them: there is no
  stash to overflow.
- **No GOAWAY on an idle or graceful close**, ever: the keep-alive idle
  timeout just closes.
- The first frame need not be SETTINGS; frames are taken in
  `H2_AWAIT_SETTINGS`.  The peer's `MAX_CONCURRENT_STREAMS` is stored
  and not enforced on tx (the server pushes nothing and opens no
  stream).  Priority is parsed and dropped, but a dependency on its
  own sid is PROTOCOL_ERROR.  PUSH_PROMISE from a client is
  PROTOCOL_ERROR.  Trailers are decoded and never delivered, and never
  sent.
- The header list limit counts the block's encoded bytes against
  `MAX_HEADER_LIST_SIZE` (65536), not the RFC's decoded size plus 32 per
  field; over it a request is 431, trailers RST ENHANCE_YOUR_CALM.
- The SETTINGS ACK is queued at the frame header, before the payload is
  checked, so a bad entry's GOAWAY follows the ACK.
- hpack (C's, kept): a table size update larger than advertised is
  clamped, except 65537 against 65536, which is COMPRESSION_ERROR (an
  h2spec case; what h2spec makes of these rules is with 2b's "Built",
  below); size 0 clears the table and keeps its capacity; a size
  update only has to not be the block's last field line, not its first.
  An integer takes at most four continuation bytes (COMPRESSION_ERROR
  past 28 bits of extension).  Names are checked byte by byte (no
  controls, no DEL, no uppercase, `:` only first) and a pseudo-header
  after a regular field, a duplicate request pseudo-header, an unknown
  pseudo-header, a zero-length name and CR, LF or NUL in a value are
  PROTOCOL_ERROR.

Where the port departs from C, each in its commit with a test: DATA is
credit-gated (above); the h2c decoder table is sized from our setting,
not the peer's `HTTP2-Settings` (C server.c:4241 sizes it from the peer's
`HEADER_TABLE_SIZE`, which describes the peer's decoder, so a peer saying
0 breaks its own later references); the encoder bounds each varint and
each copy just before writing it (G-154, open in C), refuses control
bytes in the encoder itself (G-156, open in C) and drops exactly
`transfer-encoding`, not every prefix of it; an unknown `:foo` is refused
however it is encoded (C refuses it only when incrementally indexed);
repeated fields are joined one way (C puts a space after `;` for a
literal-named repeat and none for an indexed one).  Two more were
departures until C's fuzzer comparing h1 with h2 found them there: a
`:path` that fills the table while being normalised is 431 like any other
overflow (C closed the connection until ac9c837ae), and the dynamic table
keeps unknown names, so a field the peer indexed is still seen (C lost it
until 82ef664d9; a name too long for C's sink is still lost there, and a
request referring to it answered 431, where npro keeps it however long).

#### Phase 2a: `npro-h2`, the pieces with an oracle of their own

A new crate, `no_std`, no dependencies beyond npro-core and npro-h1,
added to the workspace, `deny.toml` and docs/dependencies.md.  Modules:

- **`frame`**: the 9-byte header (24-bit length, type, flags, 31-bit
  sid with R masked off on rx and not set on tx), the ten types and
  their flags, and the byte-at-a-time header and payload state machine
  C has (`frame_state` 0..9, `count` through the payload), with the
  checks C makes at the header, in C's order: an even non-zero sid,
  unknown types ignored, length over our `MAX_FRAME_SIZE` (16384,
  FRAME_SIZE_ERROR, even for an ignored frame), per-type length rules
  (PRIORITY 5, RST_STREAM 4, PING 8, WINDOW_UPDATE 4, SETTINGS a
  multiple of 6, SETTINGS ACK empty), padding (PADDED on DATA, HEADERS
  and PUSH_PROMISE only; over the length or non-zero pad bytes
  PROTOCOL_ERROR), the HEADERS PRIORITY preamble, CONTINUATION
  expected on one sid and at most 64 per block (ENHANCE_YOUR_CALM).
  Composition of every frame the server sends, each bounded just before
  it is written.
- **`settings`**: ids 1 to 8, C's defaults (RFC's) for the peer and
  stock values for us (`HEADER_TABLE_SIZE` 65536, `ENABLE_PUSH` 0,
  `MAX_CONCURRENT_STREAMS` 24, `INITIAL_WINDOW_SIZE` 0, `MAX_FRAME_SIZE`
  16384, `MAX_HEADER_LIST_SIZE` 65536, `ENABLE_CONNECT_PROTOCOL` 1),
  our SETTINGS carrying only what differs from the defaults in id order
  (36 bytes, pinned), the peer's applied an entry at a time as they
  arrive (`ENABLE_PUSH` over 1 PROTOCOL_ERROR; `MAX_FRAME_SIZE` under
  our own or over 2^24-1 PROTOCOL_ERROR; `INITIAL_WINDOW_SIZE` over
  2^31-1 FLOW_CONTROL_ERROR, its delta applied to every stream's credit
  in i64, overflow FLOW_CONTROL_ERROR; ids 0 and 9 up skipped, 7 kept),
  and the `HTTP2-Settings` base64url form for h2c (at most 128 decoded
  bytes).
- **`huffman`**: the RFC 7541 Appendix B code, 257 symbols, as a
  decoding trie built from the table at compile time (the port's own;
  C's `huftable.h` is generated the same way), decoding a bit at a
  time so a string may end at any byte; EOS is COMPRESSION_ERROR, as
  is padding over 7 bits or not all ones.  No encoder: C never sends
  huffman, and the transcripts pin that.
- **`hpack`**: the decoder, one per connection, C's states (`TYPE`,
  `IDX_EXT`, `HLEN`, `HLEN_EXT`, `DATA`), the static table of 61 with
  C's token mapping into `npro_h1::token::Token`, the dynamic table
  (decision 3), integers bounded as C bounds them, names fed through
  the h1 lextable so a known name lands in the stream's `HeaderTable`
  at the same byte as C's ah (the h2-oversized-headers transcript is
  that byte), `:path` through `npro_h1::uri`'s decoding with the query
  into `UriArgs`, repeats chained as fragments, unknown names kept as
  the table keeps them, and decoding into nothing for a block with no
  table.  The encoder: literal without indexing with a literal name,
  lowercased, no huffman, `:status` first, pseudo-headers at most once
  each, each piece bounded before it is written, split into HEADERS and
  CONTINUATION at the peer's `MAX_FRAME_SIZE`.
- **`StreamId`** in npro-core, as 1a reserved it.

**Exit check**: the sixteen Appendix C vectors decode to their header
lists with the dynamic table's entries and size as the RFC prints them,
one-shot and split at every byte; the encoder's output decodes back and
its bytes match the transcripts' blocks (`00 07 :status 03 431 ...`); a
`cargo-fuzz` target over the frame parser and decoder seeded from C's
ten seeds plus the zero-slot insert, with the one-shot-versus-fragmented
oracle; the trap tests named above (a verdict stops the decoder, an
integer past four continuation bytes, a name byte rule, the 65537 case,
a size update last in a block, a duplicate pseudo-header, an oversized
block leaving the table in step); and the lint, doc and MSRV gates.

**Built (2026-10-28)**, as above but for these: the fuzz target's
oracle is a model decoder in npro-fuzz, written from RFC 7541 over
`Vec`s with the rules C adds, rather than a one-shot-versus-fragmented
pass, since the decoder is a byte at a time by construction and the
model also checks what it decodes to; its seeds are C's ten, the
zero-slot insert as a HEADERS frame, the transcript's three blocks and
the RFC's Huffman examples.  npro-h1 gained what hpack writes with: the
table's byte-wise writers public, `alias` (C's `lws_hdr_alias()`), and
the request target's decoding as `head::Target`, which the h1 head now
uses too.  npro-core gained base64 decoding for `HTTP2-Settings`.  The
dynamic table's name and value text is kept for every entry, so a name
lws does not know is seen again by index.  The first fuzz runs found
three gaps in the model; a review found one in the decoder, a `:`
name too long for any token taken as a regular one.

Not in 2a, for 2b: the decoder table's size wired to our
`HEADER_TABLE_SIZE`; `Host` aliased to `:authority` and the method's
URI token to `:path` at the block's end; a `:status` in a request
refused; the 431 composed and sent.

#### Phase 2b: the server carrier and its streams

- **`npro_h2::server::Server<S>`**: the carrier (preface, our SETTINGS
  queued when the whole preface is in, the peer's SETTINGS acked at the
  frame header, established when our ACK has gone), the pps queue (at
  most 50; identical WINDOW_UPDATEs for one sid coalesced to 2^31-1;
  over the cap ENHANCE_YOUR_CALM "too many pending pps"), the stream
  table of decision 1 with C's h2 state per stream (IDLE, OPEN,
  HALF_CLOSED_REMOTE, HALF_CLOSED_LOCAL, CLOSED, with C's table of
  which frame types each state takes), the sid rules (odd, rising,
  `highest_sid_opened`, late DATA for a gone stream repairing only the
  connection window, HEADERS for a recently closed sid decoded into
  nothing), the request from the block (Host aliased to `:authority`,
  the method's URI token set from `:path`, Content-Length parsed
  strictly), the body as DATA (END_STREAM latched with the last body
  byte; short of its length RST PROTOCOL_ERROR; over it GOAWAY), rx
  flow control (our initial window 0; the 262144 grants at HEADERS; the
  `n + 65536` replenish; none for h2c's stream 1), tx credit per stream
  and connection with the connection's seeded 65535 at the preface, the
  reset budget as a leaky bucket (200 per 10 s, `now` passed in; spent
  by our non-NO_ERROR resets and by the peer's reset of a stream we had
  not answered), PING answered with its payload, GOAWAY as above, and
  the close path's RST choice.
- **The transaction on a stream** is the module lifted from npro-h1
  (decision 6): `respond`, `status`, `redirect`, `complete`, HEAD's
  bodiless answer, the 431 for an oversized block, a status page as
  HEADERS then DATA with END_STREAM then the stream closed.  Our
  END_STREAM moves the h2 state as C does, after the write.
- **ws over h2** (RFC 8441): an extended CONNECT with `:protocol
  websocket` on a vhost with `ENABLE_CONNECT_PROTOCOL` goes through
  npro-ws's handshake as the h1 upgrade does, answered `:status 200`
  with `sec-websocket-protocol` and no END_STREAM; the stream then
  carries a `Ws<AsServer>` whose rx is the DATA payload and whose tx is
  pulled into DATA frames within credit, chunked at 4096 as C drains
  parked frames; the stream is immortal (no keep-alive timeout on the
  connection while one lives); the close answer with the peer's status
  and END_STREAM, then RST NO_ERROR if the peer has not ended its side,
  none if it has, CANCEL if abandoned, REFUSED_STREAM if the upgrade
  was refused.  The three transcripts pin the crossed and skint cases.
- **h2c** in npro-h1's server: an `Upgrade: h2c` with `HTTP2-Settings`
  and no body is the h1 server's third upgrade outcome beside ws and
  raw; one with a body is 400 and a shutdown (`-with-body`).  `Conn::
  accept_h2c` makes the h2 server from the h1 one with the parsed
  request moved to stream 1, half-closed remote, no window grant, its
  answer after our SETTINGS ACK.  Prior knowledge: `Conn::h2_server`
  from the start, chosen by the listener (ALPN `h2` on tls, or a
  plaintext listener saying so).
- **Timeouts**, each in its state: keep-alive idle 5 s on the
  connection, renewed by every frame header and every DATA byte, not
  while a ws stream lives; a stream's response watchdog 30 s and body
  15 s as the h1 server has them; a ws stream's own; the validity
  check's PING carrying `now`.  Past the idle timeout the connection
  closes with no GOAWAY.
- **npro-io**: `Conn` gains `H2Server`, `Event` gains `H2Server { sid,
  event }`, `tx` carries the stream being pulled, `accept_h2c`.
- **npro-ss**: `Link::Child`, adoption from a free slot on
  `StreamOpened`, the storage back on close, `Txn` over either role,
  `MAX_CONCURRENT_STREAMS` from the policy's layer defaults (24), and
  the access log's line per stream.
- **npro-core**: C's h2 server rows, states and events
  (`H2_AWAIT_PREFACE`, `H2_AWAIT_SETTINGS`, `DEFERRING_ACTION` for the
  table's sake though the port never defers; `H2_SELECTED`,
  `H2_PREFACE_RX`, `H2_SETTINGS_ACKED`, `MUX_INSERTED`,
  `STREAM_OPENED`, `ACTION_DEFERRED_RUN`, `WS_UPGRADED` to side `Se`),
  so `states.rs` holds them to C's 34 fired h2 server rows and C's
  README's list of unfired ones.

**Exit check**: the six transcripts replay byte for byte through the
role and through the driver over the in-memory adapter writing four
bytes at a time, with C's `sansio-uri` and `echo` apps; `states.rs`
passes with the h2 rows; npro-cli serves npro-test's files over h2 to
`curl --http2-prior-knowledge` and over h2c to `curl --http2`, and over
tls with ALPN `h2`; h2spec against it, every case passing or its
exclusion written down with why (ask before installing h2spec); the
threads adapter's h1 and ws tests still pass unchanged.

**Built (2026-10-28)**, as above, in thirteen commits, with these
departures and additions, each in its commit with its tests:

- *npro-h1* gives `Fragments::none()`, the pieces of a value that is
  not there, for a request handle that may have lost its stream.
- *npro-io's driver* finds an event and holds it (`find_rx`, then
  `step` as often as asked, until the next find or `want` lets its
  bytes go), since npro-ss must look at every slot before it knows
  which stream it tells and cannot lend a step out of that search; and
  `tx_room()`, how much a pull now could write, since an h2 stream is
  not offered a chance that comes to nothing.  `Host::released` carries
  the time, as every other call of the adapter's does: an h2 connection
  released with streams on it ends them then.
- *npro-h2* gained `takes_payload(sid, room)`: whether a pull for the
  stream would reach the source now, which is C's writable callback
  coming only with tx credit; a stream waiting on the window keeps
  asking and is offered the chance when the window comes.  A pending
  h2c request is dropped when the connection closes, which the fuzz
  target found.
- *npro-ss* is as refined above: `Link::Child` with the h1 storage lent
  and the rest idle, the stream told its transaction's end and that it
  is gone as an h1 stream is when its connection goes, the connection
  released ending every stream.  An h2c upgrade with no free slot for
  stream 1 is served as h1 (RFC 7540 3.2 allows it; C makes the child
  wsi first and drops the connection if it cannot).  `Txn::version`
  is npro-ss's own `Version`, with `Http2` for the access log's
  `HTTP/2` as C writes it.  `Ss::close(now, id, code, reason)` is C's
  `lws_close_reason()`, which the h2ws transcripts' echo needs, and
  gives `Call` a lifetime.  `poll_event` asks `U: Default` to adopt
  streams.  Every h2 listener must advertise one `HEADER_TABLE_SIZE`,
  since a slot's h2 storage is one length.  `Link` grows to the h2
  server's size, about 5.5 KiB a slot, which boxing would need alloc
  to avoid.
- *npro-core* has the rows as listed; the h2 client's, and the ws it
  carries on `Ce`, wait for 2c, which the oracle test says where it
  lets C's edges onto the h2 client pass.  `Side` has `ServerEncap` and
  `ClientEncap` as variants, since C matches a side's name whole and a
  row for `S` is not one for `Se`; its `name()` replaces `letter()`.
- *npro-cli* takes `"h2": "off" | "on" | "prior-knowledge"` on a
  listener and offers `h2` by ALPN only where it is `on`.  It
  advertises a `HEADER_TABLE_SIZE` of 4096 (the RFC's default): C's
  stock 65536 would be 64 KiB a slot for every slot of a process with
  an h2 listener, which is a decision to take with that cost in view,
  and a policy knob to add if it is wanted.
- *The crossed-close transcript* through a driver: "the transport took
  nothing" is modelled as the connection not asked what it wants, so
  nothing is pulled, and the next step's bytes put in before it is
  asked again.  A real adapter that pulls before it reads would send
  our 1001 close before it saw the peer's, which is legitimate, and not
  the transcript's conditions.

*h2spec* (v2.6.0, built from source under `~/.local` with a user-local
Go) against npro-cli's prior-knowledge listener serving a directory:
139 of 146 cases pass, 141 of 147 with `-S`.  The seven that do not are
each C's own rule, by C's code; C's example server was not run against
h2spec here, so "as C" is by reading, not by measurement:

| case | what h2spec expects | what npro does, as C |
|---|---|---|
| 5.1 closed 8, 11: DATA after the peer's RST_STREAM, DATA after END_STREAM both ways | STREAM_CLOSED | ignored, the connection window repaired: C's straggler rule for DATA on a sid at or below the highest opened with no stream (http2.c, "ignoring straggling DATA", RFC 9113 5.1's frames after our RST) |
| 5.1 closed 9, 12: HEADERS after the peer's RST_STREAM, after END_STREAM both ways | STREAM_CLOSED | decoded into nothing: C's `lws_h2_hpack_sink_start()` for a recently closed sid, trailers in flight when the stream went |
| 5.5 2: an unknown frame type inside a header block | PROTOCOL_ERROR | ignored: C sets an unknown type to `COUNT` before its continuation check, which skips ignored frames |
| 6.1 3: DATA with a pad length past the frame, on a POST the application answered at its head | PROTOCOL_ERROR | the stream was answered and reset (`NO_ERROR`, "answered before the request ended") before the DATA came, which is then a straggler, ignored before its padding is looked at, as C's `IGNORING FRAME` comes before its padding check; on a stream still open the check is there ("execssive padding"), and h2spec's HEADERS case of it passes |
| HPACK 6.3 1: a table size update one over the advertised size | COMPRESSION_ERROR | clamped, as C clamps it for browsers, except 65537 against 65536 (above): passes with the stock 65536 table, which npro-cli does not advertise |

Not done, for later: permessage-deflate on a ws stream over h2 at the
npro-ss level, which no transcript pins; the ALPN choice tested through
npro-cli's runner over rustls only, with no npro-ss test on a toy
record layer; a policy knob for the h2 table size; the h2 client.

#### Phase 2c: the h2 client

Agreed 2026-11-30 (Andy): the h2 client is wanted.  Not started:
nothing of it is in `npro-h2`, `npro-core`'s state rows, `npro-io` or
`npro-ss`.

**The transcripts are written**, in C's `api-test-sansio` as cases 56
to 60, on the lws branch `h2-client-transcripts` (four commits on
main-dev's f9f5bd8ff), which Andy puts on lws main-dev for sai.  They are vendored here
once that branch is on main-dev, so `transcripts/C-COMMIT` names a
commit that is there.  The client is h2 by prior knowledge
(`LCCSCF_H2_PRIOR_KNOWLEDGE`), since C has no tls over a test
transport; ALPN is the adapter's business and no transcript has it.

| transcript | what it is |
|---|---|
| `h2-client-get` | `GET /x`, the answer's HEADERS and DATA in two reads |
| `h2-client-post` | `POST /up`, 32 bytes in two DATA frames, the answer in one read |
| `h2-client-join` | `GET /x`, then 3s after its answer a second request with no transport of its own, which joins the kept-warm connection as stream 3 |
| `h2-client-redirect` | `GET /x` answered 301 `location: /y`, followed on the same connection as stream 3 |
| `h2-client-ws` | ws over h2 (RFC 8441): an extended CONNECT, the client's masked `Hello`, a text frame to it, the peer's close answered |

What they pin, byte for byte:

- The client's first write is the preface and a 36-byte SETTINGS, the
  six values the server's has: `HEADER_TABLE_SIZE` 65536, `ENABLE_PUSH`
  0, `MAX_CONCURRENT_STREAMS` 24, `INITIAL_WINDOW_SIZE` 0,
  `MAX_HEADER_LIST_SIZE` 65536, `ENABLE_CONNECT_PROTOCOL` 1.  Nothing
  else goes until the peer's SETTINGS has come.
- Then, in one write: the ack of the peer's SETTINGS, the request's
  HEADERS on stream 1, a WINDOW_UPDATE of 262144 for
  the stream and one of 262144 for the connection.  Each later stream
  brings its own pair of WINDOW_UPDATEs, the connection's too, as the
  server grants at a request's HEADERS.
- A request's header block is literals without indexing, with literal
  names, no huffman, in this order: `:method`, (`:protocol` for ws),
  `:scheme`, `:path`, `:authority`, then the rest (`content-length`;
  for ws `sec-websocket-version` and `sec-websocket-protocol`).  A
  request with no body ends the stream in its HEADERS; a POST's body is
  a DATA frame per write of the app's, the last with END_STREAM.
- At the end of a response the client sends RST_STREAM NO_ERROR for the
  stream, though both sides have ended it (decision 2).  A stream
  answered with a redirect it follows is not reset.
- A connection whose last stream has closed is kept for 5s
  (`keep_warm_secs`, C's default), counted from that close, then
  released with no GOAWAY.  A request for the same host and port in that
  time takes the next odd stream id on it.
- A redirect to the same place is followed on the same connection as
  the next stream, without the application hearing of the 301.
- ws over h2: frames are masked as on h1; the peer's close is answered
  with its own status in a DATA frame with END_STREAM, then RST_STREAM
  NO_ERROR, and the connection is kept warm as after any stream.

**Three fixes in C came with them**, each its own commit on the branch:

- A client connection over a transport (`lws_client_connect_info.
  transport`) left the connect machine before it registered as an active
  connection, so nothing could ever join it, and a redirect on it went
  to dns for a new one.  It registers now, and still joins nobody's
  itself.  This is a change at the sans-IO seam and wants Andy's eye.
- The stream the first request migrates to did not carry
  `keep_warm_secs`, so after a followed redirect the connection's
  keep-warm time became 0, which is no timeout: it idled until the
  validity check pinged it at 40s and hung it up at 50s.
- The client acked the server's first SETTINGS twice, at its frame
  header and again when the request moved to stream 1, unless
  `LCCSCF_H2_QUIRK_NGHTTP2_END_STREAM`.  It acks once (Andy,
  2026-11-30), and the transcripts were recorded after that.

##### Decisions

1. **RST_STREAM NO_ERROR after a response that ended: the port follows
   C** (Andy, 2026-11-30), listed with the server's deliberate
   departures.  C sends it from three places in http2.c ("client
   done"), on purpose: a request whose HEADERS did not end the stream
   would otherwise never close.  On a stream both sides ended it says
   nothing a peer needs, and peers take it.
2. **Where the client lives: `npro_h2::client::Client<S>`, beside
   `server`, both over one frame engine** (Andy, 2026-11-30: "unify the
   frame engine properly between client and server", h3 needing the
   same thought later).  C has one `lws_h2_parser()` with the role asked
   where the ends differ, and the port has `npro_h2::conn::Conn<S, R>`
   (private): the frames, SETTINGS, header blocks and CONTINUATIONs,
   flow control, the queued sends, each stream's h2 state and the ws a
   stream carries, with `R` the end it is.  A role is two traits:
   `Role`, what it keeps of the connection and of a stream, and
   `Hooks<S>`, a function for each point where C asks
   `lwsi_role_client()`: a HEADERS on a stream or none, a whole block,
   a piece of body, either side's END_STREAM, what a stream owes and
   writes, when the connection is idle.  `Server<S>` is a facade over
   `Conn<S, AsServer>` and its public API did not change; `Client<S>` is
   the same over the client's role.  *Built for the server
   (2026-11-30)*: the split changed no behaviour, the server's unit
   tests, its six transcripts and the driver and ss replays passing
   untouched; only the log target of what the frames have to say moved,
   `npro_h2::server` to `npro_h2::conn`.  The encoder already writes any
   pseudo-header, so a request's block needs nothing new; a response's
   decoding into the stream's table is the role's.
3. **A join and a redirect belong to npro-ss (proposed).**  npro-h2's
   client only opens the next stream when asked; that a request is for
   the same place as a kept-warm connection, and that a 301 is followed,
   are npro-ss's `Joining { conn }` and `Restarting { conn }`
   (docs/ss-design.md), with npro's own rule that a joiner is connected
   when the peer answers.  The two transcripts then replay through
   npro-ss, and through npro-h2 with the test opening stream 3 itself.
4. **Steps with nothing arriving.**  These are the first transcripts
   where lws acts on the clock alone: the second request's `tx` 3s on,
   and each `close` 5s after the last stream.  C's README now says the
   time is moved to such a step's `t` and what falls due is run;
   `npro-test`'s replay has to do the same, and the application's own
   act (the second request) is the test's, at the `tx` step's time.

##### ws proxied, and what it needs of this

ws through the proxy is wanted (Andy, 2026-11-30), and `npro-proxy`
does not pass it yet.  It does not wait for the h2 client.  C's proxy
takes a ws upgrade from h1, from h2 (the extended CONNECT,
`rops_callback_on_writable`'s `lws_process_ws_upgrade()` in ops-h2.c)
and from h3, runs the mount's gates and the protocol's
`FILTER_PROTOCOL_CONNECTION`, and opens the onward connection as ws
over **h1** always (`lws_http_proxy_start()` sets `alpn` to
`http/1.1`), both ends bound to `lws-ws-proxy`, which passes messages
across.  So the port needs what it has, an h1 ws client and ws served
on h1 and h2, and the proxy's own part: the upgrade asked onward, the
101 or its refusal brought back, then frames both ways under the
proxy's flow control.  An onward ws over h2 is something C does not do;
`h2-client-ws` pins the client for when it is wanted.

##### Not pinned by any transcript yet

Each wants a C case first, or is decided here as the port's own and
unit tested: a response body past the window, so the client's
replenishing WINDOW_UPDATEs; the server's GOAWAY, and its RST_STREAM,
mid-response; a request waiting behind the peer's
`MAX_CONCURRENT_STREAMS` (C queues it on the connection); a later
SETTINGS from the server changing the window; trailers; a PUSH_PROMISE,
which `ENABLE_PUSH` 0 forbids; ws over h2 to a server that did not say
`ENABLE_CONNECT_PROTOCOL`; permessage-deflate on a ws stream over h2;
a redirect to another place; a kept-warm connection the peer closed
before the joiner's request reached it.

##### Then, in order

1. `npro-test`: the five transcripts vendored, and the replay's clock
   as decision 4.
2. `npro-h2`: the request encoder and the client carrier, replaying
   get, post and ws through the role; a fuzz target beside the
   server's.
3. `npro-core`: the h2 client's state rows and events, and ws on `Ce`,
   so the state oracle stops letting C's client edges pass unchecked.
4. `npro-io`: `Conn` and `Event` for the h2 client, and `h2` offered by
   ALPN on a connection out.
5. `npro-ss`: a request on an h2 connection, the kept-warm wait, the
   join and the redirect, replaying all five.
6. `npro-cli`: the proxy's onward connection over h2, tested over real
   sockets against an h2 origin; the docs.

### Later stages

quic and h3 (stage 3) and mqtt (stage 4) follow the port guide's order
and wait for their C transcripts.  The guide's "Do not copy" list stays
in force: a quic frame in flight is not pending output; mux parked rx;
the kept-warm joiner's status.

## 4. Checks at a glance

| check | from | where it runs |
|---|---|---|
| transcripts byte for byte | C `api-test-sansio` | `cargo test`, every commit |
| state edge set vs C trace | C `LWS_WITH_STATE_TRACE` | `cargo test`, vendored edge file |
| one-shot vs fragmented parse | agent-context "Parsers" | proptest, every parser |
| fuzz, with an oracle per target | C's `fuzz/fuzz-*/seeds`, copied into `fuzz/seeds/` | smoke tests in `cargo test` everywhere; libFuzzer in sai CI and idle time ([fuzzing.md](fuzzing.md)) |
| differential parse vs C | C's `lws_parse()` and dechunker over a corpus, `scripts/sync-c-h1.sh` | `cargo test`, vendored `c-heads.txt` |
| autobahn / h2spec / h3spec | conformance suites | per phase, once `npro-io` exists |
| lints, docs, deny, audit, MSRV | AGENTS.md | CI, every commit |

## 5. Not settled by this plan

- The core crate's name (decision 0.1).
- The mapping from each of C's callback reasons to an `Event`.  This plan
  lists the stage-1 set only.
- Whether `Random` is `&mut dyn` or a generic parameter.  Generic avoids
  the vtable, but spreads a type parameter through every connection.
- tls on esp32, and where the aws-lc binding that tests tls against C
  lives ([io-model.md](io-model.md), "Open").
- Where autobahn runs in CI, and whether the C oracles are measured there (`sync-c-states.sh` and `sync-c-h1.sh` are run by hand).
