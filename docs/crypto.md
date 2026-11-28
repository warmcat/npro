# Generic crypto and JOSE

**Decided (2026-11-28)**, as proposed the day before and settled with
Andy; built in the stages below, all of which are done:
`npro-gencrypto`, the aws-lc backend with the suite that holds it to
vectors, `npro-jose`'s keys, signatures, tokens and encryption, and
the tools.  What is still open is at the end.
They come before the login and oauth2 work (ss-design.md, "Login and
oauth2"), which is built on them.

## Why

npro links no crypto: tls is rustls with a provider the application
binds (io-model.md, "tls").  The first plan for JWTs was to verify
ES256 through rustls' provider, because that is the one thing the
deployed key needs.  That does not go far:

| JOSE needs | through rustls' `CryptoProvider` |
|---|---|
| verify ECDSA, RSA PKCS#1 and PSS, Ed25519 | yes, webpki's algorithms |
| sign | only with a key loaded from PKCS#8 |
| a hash, an HMAC | not as such: inside a cipher suite |
| AES-GCM with the caller's iv and aad | no: tls records only |
| AES-CBC, AES key wrap, RSA-OAEP, static ECDH, key generation | no |

A tls provider is shaped like tls.  C has the same problem with each
tls library and answers it with gencrypto: one api over whichever
library is there, so nobody asks "which algorithm did I want today".
npro does the same.

## What it is in C

- **gencrypto** (`include/libwebsockets/lws-gen*.h`, `lib/tls/<lib>/`):
  `genhash` (MD5, SHA-1, SHA-256/384/512, HMAC, HKDF), `genaes` (CBC,
  CFB128, CFB8, CTR, ECB, OFB, XTS, GCM, KW), `genrsa` (PKCS#1 v1.5 and
  OAEP/PSS, key generation, DER), `genec` (ECDH, ECDSA, EdDSA on P-256,
  P-384, P-521, Ed25519, Ed448), `genchacha` (ChaCha20-Poly1305 and the
  raw stream), `genkem` (ML-KEM), `gendtls`.  A key is an array of
  `lws_gencrypto_keyelem` indexed by an enum per key type.  What a tls
  library cannot do returns an error at run time (no OAEP on GnuTLS, no
  EdDSA on mbedTLS, no key wrap on BoringSSL), and where none can, lws
  carries its own (`chacha.c`, `poly1305.c`, `mlkem.c`).
- **JOSE** (`lib/jose/`, `lws-jwk.h`, `lws-jws.h`, `lws-jwe.h`,
  `lws-jose.h`): JWK import, export, generation and thumbprint; JWS
  and JWE in compact and flattened JSON form; JWT signing, validation
  and the claims' sanity; and `lws_jwt_auth`, the session a cookie
  holds, which is login's and not described here.
- **Tests**: `api-test-gencrypto` and `api-test-jose`, 5.1k lines of
  the RFCs' examples and regression cases, each built per tls library.
- **Tools**: `lws-crypto-jwk`, `-jws`, `-jwe`, `-x509`.

## What it is here

```
npro-jose        JWK, JWS, JWE, JWT        no_std, sans-IO
    |
npro-gencrypto   the traits and key types  no_std, zeroize alone
    ^
    | implemented by
npro-aws-lc      aws-lc-rs                 its own workspace, as now
```

npro's own graph still holds no crypto library.  A backend is a crate
outside it that implements the traits; the first is in the `npro-aws-lc`
workspace, on aws-lc-rs, which that workspace already admits as rustls'
provider.  It becomes a direct dependency there, at the version rustls
resolves; nothing new enters any graph.

### npro-gencrypto

`no_std`, `forbid(unsafe_code)`, and one dependency, `zeroize`, for
wiping secrets (dependencies.md).  *Built (2026-11-28).*  It holds:

- **The traits**, one per family, and `Crypto`, all of them together,
  which is what the code above is generic over (`fn verify<C: Crypto>`),
  as the driver is over its tls:

  | trait | what | C |
  |---|---|---|
  | `Digest` | SHA-1, SHA-256/384/512, MD5; one-shot over parts, and streaming | `lws_genhash_*` |
  | `Mac` | HMAC over those | `lws_genhmac_*` |
  | `Kdf` | HKDF extract, expand, and the tls 1.3 label; PBKDF2; the concat KDF | `lws_genhkdf_*`, `lws_jwa_concat_kdf` |
  | `Aes` | CBC with and without PKCS#7, CTR, CFB128, CFB8, ECB, OFB, XTS, key wrap | `lws_genaes_*` |
  | `Aead` | AES-GCM, ChaCha20-Poly1305: iv, aad and tag the caller's | `lws_genaes_*` GCM, `lws_genchacha_crypt` |
  | `Rsa` | sign and verify, PKCS#1 v1.5 and PSS; OAEP and PKCS#1 v1.5 encryption; generation | `lws_genrsa_*` |
  | `Ec` | ECDSA sign and verify, signatures as R and S; ECDH; generation | `lws_genecdsa_*`, `lws_genecdh_*` |
  | `Okp` | EdDSA, and X25519's key agreement | `lws_geneddsa_*` |
  | `Kem` | ML-KEM-512, -768, -1024 | `lws_genkem_*` |
  | `Random` | bytes for keys, ivs and nonces | `lws_get_random()` |

- **Keys as values**, not an array indexed by an enum: `RsaPublic { n,
  e }`, `RsaPrivate { public, d, crt: Option<RsaCrt> }`, `EcPublic {
  curve, x, y }`, `EcPrivate { public, d }`, `OkpPublic { curve, x }`,
  `OkpPrivate`, `Oct`, the numbers big-endian bytes the caller owns.  A
  key that cannot exist (CRT terms without `d`, C's import check) cannot
  be written.  A backend makes its own prepared key from one, once
  (an associated type), since a guard verifies a token on every request
  and must not parse the key each time.
- **Algorithms as enums** (`HashAlg`, `Curve`, `AesMode`, `RsaSig`):
  no strings below JOSE.
- **`Error`**: `Unsupported(what)`, `Key(why)`, `Failed` (a signature or
  tag that does not verify, with no more said), `BufferTooSmall`,
  `Length`.
- **What a backend lacks is `Unsupported`**, as C returns an error.
  `Crypto::supports(Op) -> bool` says so without trying, so that
  a tool can list it, and a test declares it (below).
- **What needs no library**, written once, tested against the RFCs'
  vectors, and constant-time where it compares:
  - a signature's R and S to and from DER;
  - a key's parts as PKCS#8, SPKI, `RSAPrivateKey`, `ECPrivateKey`
    (C's `lws_genrsa_render_pkey_asn1`), which is how a backend that
    only takes DER is given a key;
  - the concat KDF over `Digest`, HKDF's extract and label over `Mac`
    and expand;
  - AES key wrap (RFC 3394) over the backend's ECB, as a default a
    backend overrides when it has its own;
  - `ct_eq`.
- **`NoCrypto`**, the backend whose every operation is `Unsupported`,
  as `NoTls` is: what parsing tests and fuzzing are built with.

Output goes into the caller's buffers, with the size each needs a
`const fn` of the key.  Nothing allocates.

Not here: **dtls** (rustls has none); **x.509** (C's `lws_x509_*`: a
certificate's key as a JWK, its verification), which is a DER reader
and comes with whatever first needs it; and **ciphers of npro's own**,
as C carries ChaCha, Poly1305 and ML-KEM for libraries without them.
A backend in Rust alone, for where aws-lc cannot be built, is a
dependency decision of its own.

### The aws-lc backend

`npro_aws_lc::crypto::AwsLc`, in the existing crate, `std` as aws-lc-rs
is.  *Built (2026-11-28).*  What it has of aws-lc-rs 1.18, and has not:

| family | has | `Unsupported` |
|---|---|---|
| digest, HMAC | SHA-1, SHA-256/384/512, streaming | MD5 |
| KDF | npro's own HKDF, PBKDF2 and concat KDF, over its HMAC and hash | |
| AES | CBC, CTR, CFB128, ECB, at 128/192/256 | CFB8, OFB, XTS |
| key wrap | 128 and 256 of its own; 192 npro's, over its ECB | |
| AEAD | AES-128/192/256-GCM, ChaCha20-Poly1305, the tag apart | a nonce not of 12 bytes, a tag not of 16; the raw ChaCha20 stream |
| RSA | 2048 to 8192 bits; PKCS#1 v1.5 and PSS with SHA-256/384/512, and verifying PKCS#1 v1.5 with SHA-1; OAEP with SHA-1/256/384/512; PKCS#1 v1.5 encryption; generation at 2048, 3072, 4096, 8192 | under 2048 bits; a private key with no CRT terms; signing with SHA-1; MD5 |
| ECDSA | P-256 with SHA-256, P-384 with SHA-384, P-521 with SHA-512, R and S form, which are JOSE's three | a curve with a hash not its own |
| ECDH | P-256, P-384, P-521, X25519 | X448 |
| EdDSA | Ed25519 | Ed448 |
| KEM | ML-KEM-512, -768, -1024 | |

aws-lc-rs has HKDF, PBKDF2 and the concat KDF (its SSKDF), and they are
not used: its HKDF and PBKDF2 are behind calls that panic on what they
will not do (a PRK over a limit, a derivation that fails), and nothing
of npro's may panic on what it is given.  npro's own over its HMAC give
the RFCs' vectors.  Its hash and HMAC panic only if AWS-LC itself
fails.

The crate depends on aws-lc-rs by name now, to call it: the one rustls
already brings, with rustls' features, so nothing more is built.

Two of these change what C's tests can be held to:

- **An RSA private key without its CRT terms** (`p`, `q`, `dp`, `dq`,
  `qi`): aws-lc-rs wants them all, where C signs from `n`, `e`, `d`
  (`test_jws_RS256_no_crt`).  Finding `p` and `q` from `d` is bignum
  arithmetic npro would have to carry, on secret values; it is refused
  instead.
- **RSA under 2048 bits** is refused by aws-lc-rs, which C leaves to
  its library (its table's `keybits_min` is read by nothing).

### npro-jose

`no_std`, sans-IO, on npro-core (base64url), npro-json and
npro-gencrypto.  JSON is parsed by npro-json, so a member named twice
is refused everywhere, and a claim is found by structure, where C's
`lws_jwt_token_sanity()` takes the first place the text `"exp":`
appears.

- **`jwk`**, *built (2026-11-28)*: a key in (`Jwk::from_json`), each of
  `oct`, `RSA`, `EC` (P-256, P-384, P-521) and `OKP` (Ed25519, Ed448,
  X25519, X448, as npro-gencrypto names them: whether a backend has
  the last three is its own answer); a set's keys, each as its own
  text (`Keys`), so that one npro has not is refused by itself; out as
  public or private (`Jwk::write`), its members in the order of their
  names, which is C's output byte for byte and RFC 7638's input; the
  thumbprint, by any hash; generation; and what the key says it is
  for, `kid`, `use`, `key_ops` and `alg`, with C's caps (a `kid` of
  256 bytes, an element of 512, so RSA to 4096 bits).  `x5c` is not
  read: nothing here reads a certificate yet, and a key carrying one
  needs scratch for its longest string.  The algorithms' names are
  enums (`jwa`), which the next stages use.
- **`jws`**, *built (2026-11-28)*: compact and flattened JSON, signed
  and verified.  General JSON (`signatures[]`) is refused, as in C.

  A key is made ready once, as a `Verifier` or a `Signer`, which is
  where it is held to what it says it is for and where the library
  takes it: a guard verifies a token on every request.  A token is
  taken apart (`Compact::parse`), its header read for the algorithm
  and the `kid` a key is found by (`Compact::header`), and believed
  when `Compact::verify` has checked it against a verifier that
  accepts that algorithm.  The header's JSON is parsed as it is
  decoded and held nowhere; the payload is decoded into the caller's
  buffer, where the signature was while it was checked.  Flattened
  JSON is the same three texts, so it is read by making the compact
  form of it (`Compact::from_flattened`) and written from one.
  Signing (`jws::sign`) writes the header as `{"alg":"…"}` and what
  else it is given (`cty`, `kid`, `typ`, in the order of their names),
  which with nothing else is C's header and RFC 7515's, so that the
  RFC's deterministic examples come out byte for byte.

  | alg | here | C |
  |---|---|---|
  | HS256, HS384, HS512 | yes | yes |
  | RS256, RS384, RS512 | yes | yes |
  | ES256, ES384, ES512 | yes | yes |
  | EdDSA | Ed25519 | Ed25519, Ed448 where its library has them |
  | PS256, PS384, PS512 | yes | no (`#if 0`, though `genrsa` does PSS) |
  | none | refused when the header is read | parsed, never verified, and signed if asked |

- **`jwe`**, *built (2026-11-28)*: compact and flattened JSON, one
  recipient, as C.  A key is made ready once, as a `Decrypter` with
  the `alg`s and the `enc`s it accepts, each a set, or as an
  `Encrypter` for one of each; a JWE is taken apart as a `Compact`,
  its header read (`Compact::header`: the two algorithms, `kid`,
  `typ`, `cty`, and for an agreement `epk`, `apu`, `apv`), and
  decrypted where its ciphertext is decoded (`Compact::decrypt`),
  which is C's `lws_jwe_auth_and_decrypt()`.  `jwe::encrypt` is
  `lws_jwe_encrypt()` with `lws_jwe_render_compact()`: it makes the
  content key, the iv and for an agreement the sender's key from the
  library's random source, each time, and writes the header.
  `jwe::open` is the content decryption by itself, as C's
  `lws_jwe_auth_and_decrypt_cbc_hs()` is public.

  | | here | C |
  |---|---|---|
  | alg RSA-OAEP, RSA-OAEP-256 | yes | yes |
  | alg A128KW, A192KW, A256KW | yes | yes |
  | alg ECDH-ES, ECDH-ES+A128KW, +A192KW, +A256KW | yes, on the P curves | yes |
  | alg dir | yes | named in its table, done by nothing |
  | alg RSA1_5 | refused | refused |
  | alg A*GCMKW, PBES2-* | no | no |
  | enc A128CBC-HS256, A192CBC-HS384, A256CBC-HS512 | yes | yes |
  | enc A128GCM, A192GCM, A256GCM | yes, with every alg | with RSA-OAEP only |

  The key management and the content encryption are two steps with the
  content key between them, so every alg goes with every enc; C ties
  key wrap and ECDH-ES to CBC-HS.  The suite does all sixty.
- **`jwt`**, *built (2026-11-28)*: a token signed from claims
  (`jwt::sign`); validated against a verifier (`jwt::validate`, which
  is `lws_jwt_signed_validate()` then `lws_jwt_token_sanity()`); the
  registered claims read by structure (`Claims::read`: `iss`, `sub`,
  `aud` as one or as several, `exp`, `nbf`, `iat`, `jti`) and held to
  (`Claims::check`), with the time passed in.  What else a payload
  says (C's `pur`, `csrf`, `ext`) is its application's, which has the
  verified payload to read.  The `__Host-` cookie C keeps a token in,
  and the session (`lws_jwt_auth`: grants, `sec`, `did`), are
  npro-login's: a cookie is http's, and nothing here knows http.

Storage is the caller's, as C's `temp`: what a parse needs at most is
a `const`, and past it the input is refused.  A key's bytes are put in
a store the caller gives and borrowed from it; the JSON parser works
in scratch the caller gives (`npro_json::Storage`), which is wiped of
the key text that went through it.

#### Where it differs from C, on purpose

- **The algorithm is the key's.**  A verification names the algorithms
  it accepts as a set (an enum, not a comma-separated list), the
  token's must be one of them, and the key's type and curve must be
  that algorithm's, as C's `lws_jws_sig_confirm()`.  A key that says
  its `alg`, `use` or `key_ops` is held to it (`Jwk::permits`); C
  stores them as text and enforces none.  A `use` or `alg` npro has no
  name for is refused when the key is read, since the key is then for
  something npro cannot do; a `key_ops` entry npro has no name for is
  dropped, which leaves the key for less.
- **A key is checked when it is read**: its curve's name, a
  coordinate's length against it, and that an RSA private key has all
  five CRT terms or none (RFC 7518 6.3.2).  C checks the first two at
  first use, takes `d`, `p`, `q` without the rest, and refuses `d`
  alone, which the RFC allows and npro's types hold (a backend may
  still refuse to sign with it, as aws-lc does).  `oth`, a third
  prime, is refused.
- **`key_ops` is the RFC's array.**  C reads an array as its last
  element alone, and takes a string of names with spaces, which only
  it writes; so C does not read back the `key_ops` it writes.
- **base64url is JOSE's** (`npro_core::base64::url`): no padding, the
  url alphabet, one spelling.  C takes either alphabet, white space and
  padding.
- **A set is read a key at a time.**  C's import gives up on a set at
  its first key of an unknown type; RFC 7517 5 says to pass over it.
- **`crit` is refused**, as C; **`zip` is refused**, where C parses it
  and does nothing, so hands back what is still compressed; a `b64`
  that is false (RFC 7797) is refused, where C passes it over when
  `crit` does not name it, and reads the payload as what it is not.
- **`none` is no algorithm**: a header that says it is refused when it
  is read, and a JWS with no signature is not one.  C reads both,
  refuses to verify them, and signs with `none` when asked.
- **A token is three parts and no more.**  C's
  `lws_jws_sig_confirm_compact_b64_map()` takes `h.p.s.` and
  `h.p.s..`, counting only the parts that are not empty.
- **A signature's text has one spelling**, as all base64url here: in C
  padding, the other alphabet, white space and spare bits all verify,
  so one signature has many texts.
- **Flattened JSON has its three strings.**  C takes a missing
  `payload` as an empty one, and a number where a string must be as
  text.  The unprotected `header` is not read, as in C: nothing signed
  it.
- **RSA from 2048 bits.**
- **A token's time** is RFC 7519's: good from `nbf`, if it has one,
  until just before `exp`, which it must have.  C asks for both, and
  takes a token through the second its `exp` names.  A leeway for the
  issuer's clock can be asked for; none is the default, as C.  A time
  that is not a number is refused, where C's `atol()` reads `"soon"`
  as 0.
- **`aud` may be several** (RFC 7519 4.1.3), to eight; C compares the
  text of the member, so takes one only.
- **A claim is the payload's own member.**  C finds `"exp":` wherever
  the text first has it, an object inside the payload included.
- **A public export keeps `verify`, `encrypt` and `wrapKey`** among
  `key_ops` and drops the rest; C drops `sign` and `encrypt` and keeps
  `decrypt`.  It keeps `use`, which C drops from every public key.
- **A secret is wiped when dropped**, with `zeroize`: what npro holds
  of one while it works, and a key it keeps.  What is written to a
  caller's buffer is the caller's to wipe.

And of a JWE:

- **Five parts and no other number.**  C's
  `lws_jws_compact_decode()` takes up to six and leaves its callers to
  count.
- **What is authenticated is the header's text as it was sent**, for
  every algorithm.  C's ECDH-ES decodes the header and encodes it
  again, which is the same text only when it was sent as it should
  be; its other paths use what was sent.
- **A key that is shared or agreed is not also sent**: with `dir` and
  `ECDH-ES` the encrypted key is empty, or the JWE is refused (RFC
  7516 5.2).  C never looks, and its tool sends one of random bytes
  with `ECDH-ES`; so what `lws-crypto-jwe -e "ECDH-ES ..."` makes is
  refused here until C stops (tests/jwe/c/README.md).
- **A key wraps by its own length.**  `A128KW` is done with a key of
  16 bytes; C takes the wrap from the key's length whatever the header
  says, so that `A128KW` with 32 bytes is AES-256.  An encrypted key
  is the length its algorithms make it, as C's F-029.
- **Why a JWE did not decrypt is not said**: a key that does not
  unwrap, a tag that does not match and a padding that is wrong are
  one error.  Under CBC the tag is compared first, in constant time,
  as C; what was in the buffer is wiped on every failure, where C
  leaves the decrypted blocks after a padding that is wrong.  The
  time an RSA-OAEP failure takes is the library's.
- **`alg` and `enc` are each said once**: a second is refused with
  any other duplicate member; C takes the last.
- **`zip` is refused**, as of a JWS.
- **`aad` is refused** in flattened JSON.  C does not read it, and so
  takes for authenticated what was not: a compact JWE has no place for
  it, and no one has asked for it yet.  What is not protected
  (`unprotected`, `header`) is not read, as in C, so the algorithms
  are the protected header's or there are none.  RFC 7520 5.10 to 5.12
  are the tests of these.
- **The sender's key is a point on a P curve**, each coordinate the
  curve's length (C's F-040), on the recipient's curve; whether it is
  on the curve is the library's to say.  An agreement on X25519 (RFC
  8037) is not done, as in C.
- **`apu` and `apv` are 64 bytes at most**, decoded.
- **The content key is npro's to make.**  C has the caller bring it
  with RSA-OAEP and key wrap, unchecked for length.
- **A key that is the content key may name the content encryption as
  its `alg`** (RFC 7520 5.6), and is then for `dir` with that alone.
  An RSA key that says `encrypt` and `decrypt`, as WebCrypto's do, is
  taken for RSA-OAEP as one that says `wrapKey` and `unwrapKey` is.  A
  public key to agree with is held to its `use` and `alg`: it has no
  operation of its own for `key_ops` to name.
- **A JWE's header is written in the order of its names**, with no
  white space.  C writes what its caller gave, and for an agreement
  its own text, with spaces and a new line.

## Tests

A test in Rust is not a program anyone ships: `cargo test` builds each
crate's harness, runs it, and installs nothing.  So where the sources
live is the only question, and there are three places:

- **In each crate's `tests/`**, with `NoCrypto` or a stub: everything
  that needs no library.  The key types' rules, the DER, key wrap over
  a table-driven ECB, base64url's strictness, compact and JSON forms,
  every refusal (`none`, `crit`, `zip`, a member twice, four parts,
  an empty signature, an alg the key is not for, an oversize `kid` or
  element, C's F-026, F-029, F-030, F-031, F-040, C-633, C-634).  These
  run in the main gates and under miri.
- **In `npro-test`**, as library modules a backend is passed to:
  `npro_test::gencrypto::run(&backend, &lacks)`, and
  `npro_test::jose::run(&backend, &lacks)`.  Of keys: RFC 7638's
  thumbprint, RFC 8037 A.3's and C's of its `oct` key; RFC 7517 A.2's
  private keys signing what A.1's public keys verify; RFC 8037 A.4's
  signature; and a key of each kind made, written, read back and used.
  Of signatures, for each of the thirteen algorithms: the RFC's worked
  example verified where there is one (RFC 7515 A.1 to A.4, RFC 8037
  A.4), a token signed and verified, compact and through flattened
  JSON, the RFC's token signed again byte for byte where the algorithm
  is deterministic (A.2, and RFC 8037 A.4), and a changed payload, a
  changed, shortened or lengthened signature, and a verifier that
  accepts every other algorithm, all refused; A.2's signature by its
  key as `d` alone; a forged HMAC by an RSA public key's bytes
  refused, whatever is accepted; what C signed verified; and a JWT
  signed, validated, and refused at its end, before its time, from
  another issuer, for another audience, changed, and with no end.  They are C's two api tests, by
  vector.  *The first is built (2026-11-28)*: every operation `Op`
  names is tried, 106 of them, over `src/gencrypto/vectors.rs`, which
  `gencrypto/make.py` makes with OpenSSL's command and Python and
  nothing of npro's: the standards' inputs, and their printed answers
  asserted before anything is written (FIPS 180-4, RFC 4231, 5869,
  6070, 7914, 7518 C, 8448, SP 800-38A, RFC 3394, IEEE 1619, the GCM
  specification, RFC 8439, 8032, 7748), with OpenSSL's keys,
  signatures, encryptions and ML-KEM ciphertexts.  Each good vector is
  tried again changed, and each call into too little room.  C's HKDF
  and ChaCha tests are compiled and never called from its `main.c`;
  these are run.  For JOSE: RFC 7515 A.1 to A.5, RFC 7516 A.1 to A.4,
  RFC 7517 A to C, RFC 7518 B and C, RFC 7520, RFC 7638, RFC 8037.
- **In a backend's workspace**, a short file that hands its backend to
  those: `npro-aws-lc/tests/crypto.rs` and `tests/jose.rs`, run by
  `scripts/aws-lc.sh` and sai's `aws-lc-test`.  It runs the suite
  twice: on the backend, and on `gencrypto::Defaults(&backend)`, which
  is the backend but for what npro builds by default, so that npro's
  key wrap is held to RFC 3394 over a real AES where the backend has
  its own.

`lacks` is the list of what the backend cannot do, written out in its
test.  An operation on it must answer `Unsupported`, naming itself or
something else on the list it needs first; one not on it must give its
vectors; and `supports()` must agree with the list either way.  So
nothing is skipped quietly, a backend that stops doing something fails,
and so does one that starts.  `npro-test`'s own test runs the suite on
`NoCrypto` with everything on the list.

- **Against C**: tokens, keys and JWEs made by the C tools
  (`lws-crypto-jwk`, `-jws`, `-jwe`), kept beside npro-jose's tests
  with how they were made, and what the C tools make of npro's.  This
  is what says npro reads the tokens the lws auth server signs.  *The
  keys and the signatures are there (2026-11-28)*:
  `crates/npro-jose/tests/keys/c/` has keys `lws-crypto-jwk` made,
  which npro reads and writes back as the same bytes, and
  `tests/jws/c/` what `lws-crypto-jws` signed with them, compact by
  HS256, RS256, RS512, ES256, ES384 and ES512 and as flattened JSON,
  which the suite verifies on a backend.  `tests/jwe/c/` has what
  `lws-crypto-jwe` encrypted, by RSA-OAEP and RSA-OAEP-256, each key
  wrap, and ECDH-ES with and without one on P-256, P-384 and P-521,
  compact and as flattened JSON, which the suite decrypts; it was made
  over OpenSSL, C having no RSA-OAEP over GnuTLS.

  The other way was done by hand, 2026-11-28, with `npro jwk`, `jws`
  and `jwe` and the C tools of that tree over OpenSSL, C's not being
  there to run in CI:

  - keys `npro jwk` made (RSA, EC on the three curves, Ed25519, and
    symmetric of 128, 192, 256 and 512 bits) are read by C's three
    tools, private and public;
  - what `npro jws` signed, C's `lws-crypto-jws` verifies, compact and
    flattened, and refuses with a character changed: by HS256, HS384,
    HS512, RS256, RS384, RS512, ES256, ES384, ES512 and EdDSA.  PS256
    C has not.  What C signed with npro's keys npro verifies, by the
    same ten;
  - what `npro jwe` encrypted, `lws-crypto-jwe` decrypts, compact and
    flattened, for every pair C does: RSA-OAEP and RSA-OAEP-256 with
    all six encs, and each key wrap and ECDH-ES, alone and with each
    key wrap, with the three AES-CBC-HMACs: 33 pairs.  The other 27
    are GCM where C has it with RSA-OAEP alone, and `dir`.  What C
    encrypted to npro's keys npro decrypts, for 30 of them: not the
    three of ECDH-ES alone, for the encrypted key C puts there.
- **Fuzzing**, with `NoCrypto`, so the fuzz workspace gains no library:
  JWK import, the JOSE header, compact decoding, JWS and JWE JSON, and
  the DER writers against a reader; seeded from C's jose corpus.

## The tools

Subcommands of `npro`, not programs of their own, with C's options;
they are also the worked examples.  *Built (2026-11-28)*:
`npro-cli/src/jose.rs`, with npro-cli/README.md saying how they are
used and `tests/jose.rs` running them.

| | does | C |
|---|---|---|
| `npro jwk` | makes a key (`-t RSA\|OCT\|EC\|OKP`, `-b`, `--curve`, `--kid`, `--use`, `--alg`, `--key-ops`, `--public FILE`) | `lws-crypto-jwk` |
| `npro jws` | signs stdin (`-s ALG`) or verifies it, with `-k KEY`, flattened with `-f` | `lws-crypto-jws` |
| `npro jwe` | encrypts stdin (`-e "ALG ENC"`) or decrypts it, with `-k KEY`, `-f` | `lws-crypto-jwe` |

`lws-crypto-x509` waits for x.509.  Not C's: `-c`, a key or a JWE as
a C string; and C's `-d`, its log level.  Not as C: they exit 1 when
they fail, where `lws-crypto-jwe` exits 0; and a key is held to what
it says.

## In stages

Each a commit or a few, building and passing alone:

1. `npro-gencrypto`: the types, traits, `NoCrypto` and what needs no
   library, with its tests.  *Done.*
2. `npro-test`: the gencrypto suite.  `npro-aws-lc`: the backend, and
   the suite run on it.  *Done.*
3. `npro-jose`: `jwk`, with its tests and fuzz target, and the suite's
   part.  *Done.*
4. `jws` and `jwt`, the same, and the suite's part.  *Done.*
5. `jwe`, the same.  *Done.*
6. The fixtures from C.  *Done: keys, signatures and JWEs with the
   stages they test, and npro's own given to C's tools with 7.*
7. `npro jwk`, `jws`, `jwe`, their `--help`, README and tests.
   *Done.*

Login needs 1 to 4.

## Decided

- 2026-11-28: JOSE in full, on a generic crypto layer, not ES256 alone
  through rustls: "we have gencrypto so we don't get questions like
  should I just support ES256 because that's what I wanted today".
- 2026-11-28: npro is not held back by what C does not do yet:
  PS256/384/512, `dir`, and GCM content encryption with every alg are
  in.  A*GCMKW and PBES2 are not asked for yet.
- 2026-11-28: AES key wrap is written once over the backend's ECB, the
  default a backend may replace, so A192KW works on aws-lc.
- 2026-11-28: `zeroize` is admitted, and its `unsafe` accepted: an
  overwrite that may be optimised away is much the less safe.
- 2026-11-28: stricter than C where a key says what it is for: its
  `alg`, `use` and `key_ops` are held to.
- 2026-11-28: the tests are not programs of their own: each crate's
  `tests/`, suites in `npro-test` a backend is passed to, and fixtures
  from the C tools; the tools are subcommands of `npro`.

## Open

1. **An RSA key without CRT terms** is refused on aws-lc, where C
   takes it.
2. **X.509 to JWK** (`lws-crypto-x509`) is left for later, with dtls
   and ciphers of npro's own.
3. **Streaming ciphers.**  `Aes::aes` and `Aead` take a whole message,
   which is all JOSE needs; C's `lws_genaes_crypt()` may be called
   again and again.  A hash and an HMAC do stream.
4. **Seen in C on the way**, for the C tree, not changed by this:
   `test_genhkdf` and `test_genchacha` are never called;
   `keybits_min` is read by nothing, so RS256 verifies with a key of
   any size its library takes; `dir` is in the table with no code
   behind it; a public export drops `encrypt` from `key_ops`; and
   `lws_jwt_token_sanity()` finds `exp`, `nbf` and `sub` by the first
   textual match in the claims.  And of JWE: `lws-crypto-jwe` sends a
   random encrypted key with `ECDH-ES`, and exits 0 when it fails to
   encrypt or decrypt; `lws_jwe_encrypt_rsa_aes_gcm()` reserves the
   content key's length for the encrypted key and writes the
   modulus's; ECDH-ES authenticates the header encoded again, not as
   sent; `zip` is parsed as base64 and then nothing is done with it;
   `aad` is written by the flattened renderer and never authenticated;
   and the encrypt and decrypt paths return a length or 0 by which
   algorithm it was.  `lws-crypto-jws`, verifying a compact JWS, says
   VALID and writes no payload, where given `-f` it writes it.
5. **JWE not done**, none of it asked for: the general serialization
   (several recipients), `aad`, the unprotected headers, `zip`,
   A*GCMKW, PBES2, and ECDH-ES on X25519.  C has none of them either.
