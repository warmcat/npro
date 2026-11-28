# Fuzz seeds

One directory per fuzz target, named as the target is (`npro_fuzz::Target`).
Every file in it is one input libFuzzer starts its corpus from, and one the
smoke tests in `crates/npro-fuzz/tests/smoke.rs` run on every `cargo test`.
Files named `*.md` are left out of both.

Where a target splits its input to feed it in pieces, as `utf8` and `sha1`
do, the **first byte chooses the split** and the bytes under test follow it.
A seed for those targets starts with that byte; any value will do.

The `transcript` target also starts from every transcript in
`crates/npro-test/transcripts/`.

Seeds are small and readable on purpose: each is a case worth starting from,
named for what it is.  What the fuzzer finds goes in its corpus, which is
kept between runs, not here ([docs/fuzzing.md](../../docs/fuzzing.md)).
The protocol crates' targets start from the C library's corpora
(`fuzz/fuzz-*/seeds` in the C tree), copied with where they came from:

- `h1-request`: C's `fuzz/fuzz-h1/seeds`, each behind a control byte of
  0, named as there (`absuri.http`, `get.http`...), and some of
  `crates/npro-test/h1/requests/`, named as there;
- `h1-response` and `chunked`: some of `crates/npro-test/h1/responses/`
  and `chunked/`;
- `uri`: written for it, a control byte first, its top bit set for a
  reference resolved rather than a URL parsed: RFC 3986's examples, an
  IPv6 literal with a port, and some it refuses;
- `json`: C's `fuzz/fuzz-lejp/seeds`, each behind a control byte of 0,
  named as there, and some written for it: names twice, surrogates,
  noncharacters, numbers and escapes RFC 8259 has and has not, a lone
  number, a policy like npro.rs', and `tight-*` ones reaching the small
  storage's limits;
- `jwk`: C's `fuzz/fuzz-jose/seeds/jwk-*`, as `c-jwk-*`, each with
  npro's control byte of 0 in place of C's two, which choose the api
  and a key (`jwk-roundtrip-rsa` is then `jwk-rsa`, and is left out); the keys of
  `crates/npro-jose/tests/keys/`, which are RFC 7517's and 7638's, whole
  and each key of a set by itself, each behind a control byte of 0; and
  some written for it: private keys on a curve
  and of the octet kind, members to ignore, sets with what is no key in
  them, keys to refuse, `tight-*` ones with the control byte's
  small scratch and store, and `regress-*`, which are what the target
  found: one key and no set, given with the white space after it;
- `jws`: the tokens of `crates/npro-jose/tests/jws/`, which are RFC
  7515's worked examples, RFC 8037's, and what C's `lws-crypto-jws`
  signed (`c-*`), each behind the control byte that says what it is; and
  some written for it: flattened JSON in another order, with a `header`,
  and to refuse; headers' JSON, with a key in one, `crit`, `none`, a
  JWE's, and `alg` twice; claims, RFC 7519's, C's test's, several
  audiences, and to refuse; and `tight-*` ones with the control byte's
  small scratch and store; C's `fuzz/fuzz-jose/seeds` for JWS, as `c-jws-*`
  and `c-jose-hdr-jws`, each with npro's control byte in place of C's
  two, which choose the api and a key: 0 for its compact ones, 1 for
  its JSON, 2 for its header; and `regress-*`, which are what the
  target found: a compact JWS with a NUL in its payload, which as JSON
  would not be read back, and is now not written;
- `login`: `Cookie` headers, written for it: a session among others,
  several, quoted, with white space, none, and a JWT that is not a
  session (RFC 7515 A.1's); and payloads (`claims-*`): the lws auth
  server's claims, a device's, each kind of grant, and what is refused
  (another `pur`, none, grants that are a list, a level that is a
  string, a member twice); answers to a token request (`answer-*`):
  the lws auth server's, an error's, and what has no token to take;
  logins come back (`back-*`): a cookie on a line and the
  callback's arguments, as the auth server sends them and as it does
  not; and what a page asks of its guard (`asks-*`): each of the
  guard's names, and a logout from the site's own page and from
  another's, by `Sec-Fetch-Site` and by `Origin`; with `tight-*` ones
  of each in less room;
- `jwe`: the JWEs of `crates/npro-jose/tests/jwe/`, which are RFC
  7516's and RFC 7520's worked examples, node-jose's from C's test, and
  what C's `lws-crypto-jwe` encrypted (`c-*`), each behind the control
  byte that says what it is; `header-*`, the JSON of some of their
  headers and of others written for it: RFC 7518 C's, every member
  npro reads and some it does not, `crit`, `zip`, `alg` twice, no
  `enc`, a JWS's algorithm, and a sender's key that is off its curve,
  short, on Curve25519, a string, and with more inside it; JSON with no
  encrypted key and with a number for a part; `tight-*` ones with the
  control byte's small scratch and store; and C's `fuzz/fuzz-jose/seeds`
  for JWE, as `c-jwe-*`, `c-jose-hdr-jwe` and `c-regress-jwe-no-jose`,
  each with npro's control byte in place of C's two;
- `ws-server`: C's `fuzz/fuzz-ws/seeds`, each behind a control byte of 0,
  named as there;
- `ws-pmd`: C's `fuzz/fuzz-ws-pmd/seeds`, each behind a control byte of
  0, named as there, `bomb-2mb-zeros.ws` among them; and the cases of
  two of C's `fuzz/fuzz-srv-h1/seeds`, which are programs for C's
  connection harness and not frames: the two frames of
  `regress-ws-pmd-drain-null-token` as they are (lws 5781327e2), and
  `empty-fin-after-compressed.ws`, written for what
  `regress-ws-pmd-empty-fin-null-in` found, a compressed message whose
  last piece is an empty FIN (lws afb8ee141);
- `ws-client`: C has no client corpus, so what the server sent after the
  101 in each of the `ws-client-*` transcripts but the pmd ones, behind a
  control byte of 0, named for the transcript;
- `h2-server`: C's `fuzz/fuzz-h2/seeds`, each behind a control byte of
  0, named as there: the frames C's `fuzz-h2` feeds its server after an
  h2c upgrade and the preface, which the target feeds after the same.
  Some written for it use the control byte's other choices
  (`crates/npro-fuzz/src/h2_server.rs`), with the peer's streams from 3,
  since 1 is the upgrade's: `room-headers-s3`, a GET answered 80 bytes
  at a time; `timed-stalled-s3`, a request that never ends while PINGs
  come and time passes; `timed-held-s3`, a request held unanswered as
  the peer goes quiet; `timed-idle`, PINGs and then quiet; and
  `held-window-two`, two GETs answered a piece late under a window of
  2, then the WINDOW_UPDATEs.
- `ss-server`: written for it, a control byte first, then the operations
  `crates/npro-fuzz/src/ss.rs` reads: a GET answered, two pipelined and a
  hangup, a POST's body, a stream destroyed, a head that times out, a ws
  echo and close, ws with permessage-deflate, an upgrade refused, the
  slots running out, a stream connecting out with a GET and with a
  POST's body, a connect that fails, and a GET with a referrer and a
  user agent holding what the access log line must sanitize;
  `regress-pipelined-end` is two POSTs whose bodies arrive together,
  so the bytes that end the first transaction bring the second
  request, which the harness once saw told before the first's end;
  `regress-ws-not-upgraded` is a ws connect the server answers with
  200, which was once told as the server's refusal, an event a
  transaction's end follows.
  The `h2-*` seeds accept on the listener taking h2 from the first byte
  (an accept's `arg` 16) and `h2c-upgrade` on the one taking it by the
  h2c upgrade (24), the frames fed in pieces of at most 47 bytes: a GET
  answered; a POST's body in two DATA frames; two streams at once and a
  third refused for want of a slot; a stream the peer resets, and one
  the application destroys; an initial window of 1, the answer waiting
  on WINDOW_UPDATEs; a request never finished, with time passing; a
  GOAWAY with a stream open, then the FIN; ws over h2 (RFC 8441), a
  message echoed and a close; and an h1 connection and an h2 one
  sharing the slots.
- `files`: written for it, a control byte then the request: a file, a
  directory's default document, a route asked for without its `/`, a
  HEAD with a matching `if-none-match`, a large file, a path reaching
  outside the mount, one reaching for a directory beside the mount
  whose name the mount's begins (C's `www-private`, lws c0b24695a), a
  request for what is not there followed by one for the 404 document,
  and a request for the application's route.
- `proxy`: written for it, a control byte (the split between the
  client's bytes and the origin's, in sixteenths; whether the connect
  fails; the client's write pace), a second (the origin's pace, how
  many turns its connect waits, whether the client waits for its
  answer: 0 for none of it) then both: a GET with arguments and a
  cookie answered with a length, a POST's body passed on to a client
  that waits for its answer, an answer with no length, a connect
  that fails, an origin gone mid-head, a chunked upload refused, and
  a HEAD answered with cookies and a location; `regress-http10` is an HTTP/1.0 request, whose answer the
  harness once expected in HTTP/1.1; `regress-head-fills-tx` is a POST
  whose request onward, head alone, fills the origin connection's tx
  buffer exactly, with a GET pipelined behind it, so the client stays:
  asked for the body with no room for it, the origin's stream once lost
  its asking to write and the request was never answered;
  `regress-head-too-long-for-client` is a GET, with another pipelined
  behind it, answered with more cookies than the client connection's
  storage holds and a body more than the proxy buffers, so the origin
  is held by the client: once left unanswered, where the proxy now
  answers 502; `regress-tx-let-go` is the fuzzer's own input, minimized:
  a POST whose origin goes away, 502, then a GET whose origin's head the
  client cannot make, 502 again while the first page is still going out
  and the client has more to say, so the second page is written with
  the stream never asked for payload, and its asking to write stood:
  with nothing more to say the front dropped each Tx unfilled and was
  offered the next at once, until a Tx let go took the asking with it.
  `slow-origin-chunked` is an origin connected three turns late
  answering chunked five bytes a turn, and `slow-origin-post` an upload
  it takes five bytes a turn, each to a client that waits for its
  answer; `regress-patient-short-upload` is the latter cut short, the
  client sending only some of its upload and waiting, then closing,
  which the harness once stopped looking at before the close let the
  client go, and took for a request left unanswered.
- `cgi-head`: written for it, a control byte then what a script wrote:
  git's `info/refs` head, a `Location` alone, LF-only lines with a
  length, a head saying `chunked`, and an NPH script's status line,
  which is no header; `regress-crlf-count` is a head of CRLF lines
  near the limit, which takes more input than it keeps, as the
  harness once did not allow for.
- `certdist-update`: written for it, a control byte then the
  distribution server's message: a chain and key, an unchanged pair,
  one side alone, a chain that is no PEM, and members the client does
  not know, nested.
- `h2-hpack`: C's `fuzz/fuzz-h2/seeds`, each behind a control byte of
  0, named as there, among them `regress-artifact-1`, which under C's
  present prelude no longer reaches hpack, so its case is
  `regress-zero-slot-table`: an insert into a table resized to 3;
  `oversized-headers` is the three header blocks of C's
  `h2-oversized-headers` transcript; `rfc7541-c4-c6` is RFC 7541's
  Huffman-coded examples as HEADERS frames, behind a control byte
  choosing the small tables; `regress-path-unterminated-escape` is a
  `:path` ending in a `%`, which the model once took, and
  `regress-path-in-oversized-block` a bad `:path` in a block past the
  list size, which the model once refused where the decoder, with no
  table left to decode it into, does not look;
  `regress-sink-list-size` is a HEADERS frame on stream 0 past the list
  size, a block decoded into nothing which the decoder refuses for the
  connection, as C does, and the model once took.
- `xproto`: C's `fuzz/fuzz-srv-xproto/seeds` as they are, named as
  there: the target's input is C's (`crates/npro-fuzz/src/xproto.rs`),
  a request described, not written out.  Their paths are of C's
  harness' mounts, some of which the target's routes are named for;
  `gate-*` ask for mounts C gates, and are plain requests here.

A `tight-*` seed's control byte has its top bit set, choosing the small
table with token limits.  A seed named `regress-*` is an input the fuzzer
once failed on, kept so it is tried every run, as in C.
