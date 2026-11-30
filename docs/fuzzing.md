# Fuzzing npro

Everything in npro that reads bytes from outside is fuzzed, and each fuzz
target checks the code under test against an **oracle**: another way of
getting the same answer, or a property the answer must have.  A target that
only waits for a panic finds out little about code that cannot panic; one
with an oracle finds wrong answers too.

Fuzzing runs in three places:

| where | what | when |
|---|---|---|
| `cargo test` | the smoke tests: every target over its seeds and 4000 inputs from a fixed seed | every build, every builder, Miri included |
| sai `fuzz` | the known bugs replayed, then libFuzzer for a minute on each target | every push |
| sai idle tasks | libFuzzer, the targets taking turns | builders' idle time, on the latest completed push |

## The targets

| target | the code under test | the oracle |
|---|---|---|
| `utf8` | `npro_core::utf8::Utf8Validator`, which checks ws text as it arrives | `core::str::from_utf8` over the whole text.  Fed a byte at a time, the validator must refuse at exactly the first byte no well-formed text could have next; fed in pieces of 0 to 16 bytes, it must refuse in the piece holding that byte, and go on refusing |
| `sha1` | `npro_core::sha1::Sha1`, for the ws accept | the digest of the message fed in pieces equals the digest of it in one go |
| `base64` | `npro_core::base64::encode`, and `base64::url` both ways | a strict decoder in the harness gets the input back; exactly `encoded_len` bytes are used and no more written; a buffer one byte short, or empty, is refused with nothing written.  base64url: the input encodes to what decodes to it, and the input as text is refused or is the one spelling of what it decodes to |
| `transcript` | npro-test's transcript reader | whatever it accepts keeps its limits, and step times never go backwards |
| `h1-request` | `npro_h1::head` as a server | the head in one piece and in pieces comes to the same verdict and leaves the same table; a refused head stays refused; no value holds a CR, LF or NUL; a complete request's path from `/` has no `//`, `/./` or `/../` step and no `/.` or `/..` at its end.  The top bit of the first byte picks a 256 byte table with token limits, so limits are within reach |
| `h1-response` | `npro_h1::head` as a client | as `h1-request` |
| `chunked` | `npro_h1::chunked::Dechunk` | a second reading of RFC 9112 7.1 with C's bounds, written apart from the decoder: the same data, ending at the same byte, or refused, in one piece and in pieces |
| `uri` | `npro_h1::uri`, a URL parsed or, with the first byte's top bit, a reference resolved against one of three bases | what is kept has a host of unreserved characters or an IPv6 literal, a port that is not 0, and a target from `/` with no dot segments in its path and only RFC 3986's characters, each `%` followed by two hex digits; written out again it parses to itself; resolving the empty reference against it gives it back; storage one byte short of it is refused |
| `json` | `npro_json::Parser`; the first byte's top bit picks 24 bytes for a token, 48 for names and a depth of 4, so the limits are within reach | in one piece and in pieces, the same events and the same verdict, refused at the same byte, and every call takes or gives something.  An accepted document is checked apart from the parser: one value, every container closed, no deeper than allowed, no object with a name twice, no string with U+0000 or a noncharacter, every number one `f64` reads; written out again compactly, it parses to the same events |
| `jwk` | `npro_jose::jwk`: `Jwk::from_json` and `Keys`; the first byte's top bit picks 40 bytes for a string and the next a store of 48, so the limits are within reach | a key that is read is written, and what was written reads back as the same key; its public part written is its public key written; one that is refused leaves nothing of itself in the store; the scratch is wiped either way.  As a set: each key given is the text of one object of the input, and is read as a key |
| `jwe` | `npro_jose::jwe`, with no crypto library: the first byte's low two bits say what the rest is, a compact JWE, flattened JSON, or a header's JSON (made a JWE's header, so that the fuzzer need not find base64); its top bit picks 40 bytes for a string and the next a store of 16 | a compact JWE is its own five parts, and written as flattened JSON reads back as itself; flattened JSON makes a JWE shorter than it; what is read of a header is within its limits, and a sender's key in it is a whole point of its curve; a header is read the same whatever room there is; with no library nothing decrypts, by a key of 16, 32 or 64 bytes, and nothing is left where the plaintext would have been |
| `login` | `npro_login`, with no crypto library: the first byte's low three bits say what the rest is, a `Cookie` header, the JSON of a session token's payload, the JSON a token request is answered with, a login come back (its cookie on a line, then its callback's arguments), what a request asks of its guard (a line each: its path, its `Sec-Fetch-Site`, its `Origin`, its `Host`), or a provider's ID token (the login's nonce on a line, then the token, or its payload's JSON); its top bit gives the work less room | each cookie found is a part of its header, with no `;` in it; no cookie is a session, so a route that asks for one refuses and one that lets anyone look passes them as nobody, the header whole or in two; claims are read the same whatever room the parser has, or refused, and the level for a service is its own grant's or `*`'s; an answer's access token, and its ID token, are each the same whatever room there is, or refused, and never empty; no callback is a login come back, nothing having been sealed, none is begun, and nothing is left of one in the room it was worked on in; a path asks the guard only by one of its names as the last segment, a request is the site's own only as its browser said, and nobody's status is written or does not fit; an ID token's key is named no longer than the token is, what its claims say is read the same whatever room the parser has, or refused, and an address is one a header can carry, in lower case |
| `jws` | `npro_jose::jws` and `npro_jose::jwt`, with no crypto library: the first byte's low two bits say what the rest is, a compact JWS, flattened JSON, a header's JSON (made a token's header, so that the fuzzer need not find base64) or a payload's claims; its top bit picks 40 bytes for a string and the next a store of 16 | a compact JWS is its own three parts, and written as flattened JSON reads back as itself; flattened JSON makes a JWS shorter than it; what is read of a header or of claims is within its limits; a header is read the same whatever room there is; claims read are written, and read back the same, and whether they are good is always answered; with no library nothing verifies and nothing validates |
| `ws-server` | `npro_ws::conn::Ws` as a server, after the upgrade, as C's `fuzz-ws` | in one piece and in pieces, the same messages, pongs and peer's close handed to the application, the same frames written and the same close; where text turns out not to be UTF-8, how much of its good start was handed over may differ with the split, the one only starting the other.  Every call takes something; a message's pieces say where it starts; nothing follows the peer's close; a whole text message is UTF-8 by `core::str`; what is written is whole, final, unmasked frames, a close last |
| `ws-client` | `npro_ws::conn::Ws` as a client, after the upgrade | as `ws-server`, from the client's side: what it writes is masked, with a fixed mask from the harness |
| `ws-pmd` | `npro_ws::conn::Ws` as a server with permessage-deflate, as C's `fuzz-ws-pmd` | as `ws-server`, and while it says it has more to give without input (`rx_pending`), it gives it.  Messages that end must agree exactly; how far the inflater gets with the input it has depends on where that stops, so a message left unfinished need only start the other run's, and where a message does not inflate, text in it that is not UTF-8 may be refused first, or not, both runs failing.  A message may inflate to 1MiB, so the zip bomb seed reaches the limit |
| `ss-server` | `npro_ss::ss::Ss`'s server streams, on an h1 listener with two vhosts (one serving everything with a route under it, one serving a single exact path), a ws listener whose route takes ws with permessage-deflate, and two listeners taking h2, from the first byte and by the h2c upgrade, with all three vhosts, so ws is taken over h2 too, in three slots with 96 byte buffers; the input is a script of operations: accepts, streams connecting out and their connects made or failed, a peer's bytes, the application's answers and calls, short writes, hangups, FINs and time passing | a model of the streams beside it: no look at them goes on without end; a stream is told nothing once destroyed or told it is gone, and its id is refused from then; a released connection's id is refused; an accept is refused only when the slots may all be in use, which once h2 is in play is not known, since a stream the peer opens holds a slot before it is told anything; a request is routed to a route whose path leads its own, with the rest of the path given, and on the vhost serving everything none goes unrouted; every request told is followed by one transaction end, before the stream is told it is gone, and no second request before that; the access log line made from each request is one whole line, its six quotes and no control byte, however long or strange the peer's fields.  At the end, every connection hung up and released, each stream accepted, and with h2 each the peer opened that was told anything, was destroyed or told it is gone, once, and every slot takes a connection again |
| `files` | `npro_files::serve` on a stream with three routes and a 404 document: two mounts served from a tree in memory, and the application's own; the input is the peer's bytes, requests or not | every path the service opens is under its mount's root, with no `..` component and no `\`, as it promises its file system; every answer written; nothing panics |
| `proxy` | `npro-proxy` between a client and an origin the harness plays, on streams with 256 byte buffers: the input is the client's bytes then the origin's, split where the control byte says, the origin's connect failed when it says so, the client's output written a few bytes at a time so the holds come; a second control byte paces the origin, how much it takes and gives a turn, how many turns its connect waits, and whether the client waits for its answer rather than closing once it has sent all it had | a request taken on is answered; for the first request, not a HEAD, the origin's body reaches the client in order as far as the client's answer goes, and whole when the client is told it is whole, judged where both responses read plainly by a second reading of RFC 9112 in the harness and the status is the origin's, not a 502 or 503 the proxy makes; the buffers' bounds hold (their types see to it); nothing panics |
| `cgi-head` | `npro_cgi::Head`, a script's answer's head: the input, behind a control byte choosing the pieces, is what the script wrote, fed whole and in pieces | both come to the same: taken or refused alike, the head's end at the same byte, no more than 2K taken, the same status, length, type and headers; the payload's start left exactly where the blank line ended |
| `certdist-update` | `npro_certdist::Update`, the distribution server's message: the input, behind a control byte choosing the pieces, fed whole and in pieces into small storage, so the caps are reached | both come to the same: taken or refused alike, the message's end at the same byte, the same chain, key and name held, each plausible PEM, a pair with neither side empty; reset, nothing is kept |
| `h2-hpack` | `npro_h2`'s frames, settings and hpack: the input, behind a control byte choosing the pieces and the table sizes, is h2 frames as C's `fuzz-h2` seeds are, taken a byte at a time; HEADERS and CONTINUATION payloads go to the decoder with a header table per block, the rest through their fixed payloads and the peer's settings | a model hpack decoder, written from RFC 7541 over `Vec`s with the rules C adds, must agree: refusing a block alike, and for a block both take, the same header table (built by the model with the table's public writers) and the same dynamic table entries and size.  Not judged, since the two decode at a different grain: a refusal mid-field until the model has the field; a bad `:path` once a block is oversized; the header table of a block one side took oversized, whose dynamic table alone is compared |
| `h2-server` | `npro_h2::server::Server`, the h2 server connection past an h2c upgrade as C's `fuzz-h2` starts it, the input the frames after the preface, arriving in pieces, every stream the peer opens adopted with small storage and every request answered with a short body, its payload going as the stream's window allows.  The control byte's top bits choose the room each write gets, 16K down to 80 bytes; bit 5 whether time passes, 3s at each empty read and, once the input is in, the peer quiet until the connection closes, each deadline told as it falls due; bit 4 whether answers wait for the next piece, and with the peer quiet, for ever | nothing panics; a look at the connection with no new input comes to an end; what it writes fits the room; a deadline told is no longer due; a quiet peer's connection closes within two minutes; every storage lent comes back, by the end if not before, its stream saying it was told its request exactly when it was, and answered with the host's status when it was; a closed connection tells nothing of what comes |
| `xproto` | `npro_ss::ss::Ss` taking one request four ways, as C's `fuzz-srv-xproto` does: as h1, its names' case, the whitespace around its values and the pieces it arrives in chosen by the input; as h2 on a prior-knowledge listener with the same vhost, each field's hpack representation chosen by the input; as h2 with every field entered in the dynamic table; and on that connection again, every field, the pseudo-headers too, a reference to its entry.  The input is C's description of a request, a method, a path, up to six headers known or `x-` custom, and a body, each byte taken into what both protocols can carry | what the application is told each way, its method, path, arguments, vhost, route and rest, each of twenty headers a request may carry and six it may not, its custom ones and its body, and the status it is answered, are the same; a request refused before the application hears of it is refused each way; 413, 414 and 431 are left out, the room running out at different places.  A body the application was not given all of need only be the start of the same one |

A target that splits its input to feed it in pieces takes the split from
the input's first byte, so libFuzzer explores the split like the rest of
the input.

What the h1 targets cannot see, a verdict that is wrong the same way
whole and in pieces, is what `crates/npro-test/tests/h1_c.rs` checks:
npro's parser against C's over thousands of heads
([its README](../crates/npro-test/h1/README.md)).

`xproto` is for what none of the others can see either, since none of it
panics: two ways of saying one request that do not arrive as one
request, which is where request smuggling and path bypasses live.  In C
it found, within seconds, the whitespace after an h1 header's value that
h2 cannot carry, a custom header lost on its second use from h2's
dynamic table, and a query string that ended an h2 connection (lws
b93883f89, 82ef664d9, ac9c837ae); with npro-h1's parser as it was before
the first of those, C's own `get-sub-chunked` seed fails here at once.

## Guiding the fuzzer

Mutating a byte at a time, libFuzzer has to hit on `transfer-encoding:`, a
whole h2 frame header or the path a route serves by chance before it can
explore what they lead to.  These shorten that, and keep it short:

- **Dictionaries.**  Each target whose format has tokens gets one, the
  tokens libFuzzer splices in whole: `Target::dictionary` in
  `crates/npro-fuzz/src/dict.rs`.  Where the code under test knows them,
  they come from it: npro-h1's token table for the header names (as it
  spells them, and capitalised as peers send them), npro-h2's frame types
  and settings ids, and the vhosts, routes, files and upstream the
  `ss-server`, `files` and `proxy` harnesses configure.  The rest are the
  format's syntax and edge values: ws frame heads and close codes, hpack
  representations, JSON escapes and numbers, PEM armour, CGI's fields,
  and a JWK's member names, types, curves, operations and algorithms as
  npro-jose's enums spell them.
  `scripts/fuzz.sh` writes them afresh every run, with the
  `npro-fuzz-dicts` bin, so they cannot fall behind what they are for.
  The hashes, base64, UTF-8 and transcript targets have none.
- **Value profiling** (`-use_value_profile=1`).  cargo-fuzz builds with
  comparisons traced, and with this a comparison's operands coming
  closer counts as progress the fuzzer keeps: a length check, a limit, a
  magic value.

The smoke tests check every dictionary reads back as libFuzzer reads it,
and run each target over its seeds with the dictionary's entries spliced
in.

- **Room for a session.**  The targets whose input is a session
  (`ss-server`, `h2-server`, `proxy`, `files` and the three ws ones) run
  with `-max_len=16384 -len_control=0`: libFuzzer otherwise starts with
  inputs no longer than the corpus' longest and lets them grow only
  after a long time finding nothing new, which a slice of minutes never
  reaches.  As C's connection targets, since its 023f8eb49.
- **Corpus minimizing.**  With value profiling libFuzzer keeps a great
  many inputs, and each run begins by replaying them all.  Before a
  target fuzzes, a corpus grown to more than twice what it was last
  minimized to (or to 1000 inputs, the first time) is minimized with
  `-merge=1`, under value profiling so the progress it counted is kept:
  the inputs that add no coverage are deleted, those that arrived
  meanwhile are left, and a merge cut short by the end of an idle slice
  changes nothing and carries on next time from its control file.  With
  a pool, sai is told to replace the shared corpus, so every builder
  gets the smaller one.  `FUZZ_MINIMIZE=off` stops it;
  `FUZZ_MINIMIZE=only` minimizes every target's corpus, however big,
  and does not fuzz.  As C's `fuzz/run.sh` since e6780e2b9.

## Where things are

- `crates/npro-fuzz`: the harnesses, one safe `fn(&[u8])` per target, and
  `Target`, which names them.  Part of the main workspace, with no
  dependencies outside it.  Its `tests/smoke.rs` is the smoke tests.
- `fuzz/`: the libFuzzer targets, one line each, which hand libFuzzer's
  input to a harness.  A **workspace of its own**, with its own
  `Cargo.lock` and `deny.toml`, so what fuzzing needs to build
  (`libfuzzer-sys` and the crates that compile libFuzzer, see
  [dependencies.md](dependencies.md)) never enters the main workspace.
- `fuzz/seeds/<target>/`: the hand-made seeds each corpus starts from
  (its [README](../fuzz/seeds/README.md)).  `transcript` also starts from
  the vendored transcripts.
- `crates/npro-fuzz/src/dict.rs` and `src/bin/npro-fuzz-dicts.rs`: the
  dictionaries, and what writes them as `<target>.dict` files.
- `scripts/fuzz.sh`: builds the targets, writes the dictionaries, and
  runs libFuzzer over them, by hand or under sai.  It follows the C
  tree's `fuzz/run.sh`.

## Running it by hand

It needs nightly, cargo-fuzz, cargo-deny, a C++ compiler for libFuzzer's
runtime, and ideally `llvm-symbolizer` for readable reports:

```sh
rustup toolchain install nightly --profile minimal
cargo install --locked cargo-fuzz cargo-deny
```

Then:

```sh
scripts/fuzz.sh                 # 60s on every target
scripts/fuzz.sh 600 utf8        # 10 minutes on utf8
CORPUS=~/npro-corpus scripts/fuzz.sh 3600
```

It checks the fuzz workspace with `cargo deny` before building anything,
and builds with AddressSanitizer and debug assertions.  The dictionaries
go to `<build>/dicts/`; to give one to a target run by hand, write them
with `cargo run -p npro-fuzz --bin npro-fuzz-dicts -- <dir>` and pass
`-dict=<dir>/<target>.dict`.  `FUZZ_OPTS` passes
more flags to libFuzzer: `FUZZ_OPTS=-verbosity=0` leaves out its line for
every new unit and its periodic status, keeping the setup, the final
stats and any report.  Builds and corpora
go under `target/fuzz/` (or `$CARGO_TARGET_DIR/fuzz/`) unless `BUILD` and
`CORPUS` say otherwise.

### When it finds something

A finding is an input that made a target panic: the code under test
panicked, or disagreed with the oracle.  libFuzzer keeps it as
`target/fuzz/artifacts/crash-<sha1>`, and the run ends listing it.  To
replay it under the fuzz build:

```sh
target/fuzz/x86_64-unknown-linux-gnu/release/utf8 target/fuzz/artifacts/crash-...
```

The panic message says what disagreed, eg,
`utf8: fed a byte at a time it ends Complete, core says InvalidAt(1)`.
The same input reproduces it in a plain test too, which is where the fix's
regression test belongs: `npro_fuzz::Target::Utf8.run(&input)`.

## Under sai

The `fuzz` configuration in `.sai.json` runs `scripts/sai.sh fuzz 60` on
the C tree's fuzz builder, `fuzz-linux-debian13/x86_64-amd/gcc`, with
`"idle": 2` and `"pool": "fuzz"`.  As in C's fuzz job, libFuzzer runs
there with `-verbosity=0`, so the log stays a few lines per target; a
`FUZZ_OPTS` set on the builder replaces it.  [sai.md](sai.md) says what that builder
needs.  sai gives the script:

- **`SAI_POOL_DIR`**, the `fuzz` pool, which sai keeps synced between
  every builder fuzzing npro.  The corpora live there as
  `corpus-<target>/`, named by SHA-1 as sai expects, so coverage keeps
  advancing across jobs and builders.  Pools belong to a repo: npro's
  `fuzz` pool is not the C tree's.
- **`SAI_POOL_KNOWN`**, the reproducers of every bug found so far.  The CI
  run replays them before fuzzing, and fails while any still crashes.  For
  one that no longer does, it tells sai-server, which notes at which
  commit.
- **`SAI_POOL_FINDINGS`**, where findings go: the input and libFuzzer's
  report, which sai-server groups into bugs and shows **only to admins**.
  A finding can be an unfixed security bug, and job logs are public, so
  under sai the log gets only how each run went.
- **`SAI_IDLE_SECS`**, in an idle task: the slice's length, build
  included.  The time after the build is shared by as many targets as can
  each have two minutes, taking turns across slices.  An idle slice
  reports what it finds, but does not fail.

## Adding a target

1. A harness in `crates/npro-fuzz/src/targets.rs`: what it drives, and
   the oracle it checks against, reporting a disagreement with
   `finding()`.  It must not panic for any other reason.
2. A `Target` variant, its name, and its arm in `Target::run`.
3. A smoke test in `crates/npro-fuzz/tests/smoke.rs`, drawing inputs
   that reach the code, which random bytes often do not.
4. Its arm in `Target::dictionary`: the tokens of its format, taken
   from the code under test or the harness where they are there.
5. Its seeds in `fuzz/seeds/<name>/`: for a protocol parser, C's corpus
   for it, copied with where it came from.
6. A `[[bin]]` in `fuzz/Cargo.toml` and its one-line
   `fuzz/fuzz_targets/<name>.rs`.

`scripts/fuzz.sh` and sai pick it up from `cargo fuzz list`.  A target
that needs a new crate is a dependency decision like any other
([dependencies.md](dependencies.md)).

## Not done yet

- **sai-server's grouping of Rust findings.**  sai-server tells bugs
  apart by the first three frames of the report's stack that are in the
  code under test.  It skips C's runtime and libFuzzer's frames, but not
  Rust's: every panic's stack starts with `pthread_kill`,
  `std::sys::pal::unix::abort_internal` and `std::process::abort`, so
  every finding in a target is grouped as one bug.  The frames that tell
  findings apart come after `core::panicking::panic_fmt`.  sai-server
  needs to skip frames in `std::`, `core::`, `alloc::` (and `<std::`,
  `<core::`, `<alloc::` impls), `libfuzzer_sys::`, `pthread_kill`, and
  `npro_fuzz::targets::finding`, and to stop at `rust_fuzzer_test_input`.
- **Coverage reports** (`cargo fuzz coverage`) are not wired up.
