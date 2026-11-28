# Tokens

The JWSs npro-jose's tests read, and the keys that signed them.

The worked examples are the texts of C's
`minimal-examples-lowlevel/api-tests/api-test-jose/jws.c`, taken out of
its string literals:

| file | what |
|---|---|
| `rfc7515-a1.jws`, `.key.json` | RFC 7515 A.1: HS256 |
| `rfc7515-a2.jws`, `.key.json` | RFC 7515 A.2: RS256 |
| `rfc7515-a2.key-no-crt.json` | A.2's key as C's `test_jws_RS256_no_crt` has it: `d`, `p` and `q`, which npro does not read |
| `rfc7515-a2.key-d-alone.json` | that key without `p` and `q`: its private exponent alone |
| `rfc7515-a3.jws`, `.key.json` | RFC 7515 A.3: ES256 |
| `rfc7515-a4.jws`, `.key.json` | RFC 7515 A.4: ES512 |
| `rfc7515-a5.jws` | RFC 7515 A.5: `none`, with the dot it ends in, which C's test leaves off |
| `rfc8037-a4.jws` | RFC 8037 A.4: EdDSA, by A.1's key |

`c/` has what C's `lws-crypto-jws` signed, made 2026-11-28 with the
tool as built on 2026-11-21 and the keys of `../keys/c/`, whose README
names the C tree.  Each is

    printf '%s' '{"iss":"c","exp":4102444800,"sub":"signed by lws-crypto-jws"}' |
        lws-crypto-jws -s ALG -k ../keys/c/KEY.private.json

| file | ALG | KEY |
|---|---|---|
| `hs256.jws` | HS256 | `oct-256` |
| `rs256.jws` | RS256 | `rsa-2048` |
| `rs512.jws` | RS512 | `rsa-4096` |
| `es256.jws` | ES256 | `ec-p256` |
| `es384.jws` | ES384 | `ec-p384`, which says it is for encryption: C signs with it, and npro holds it to what it says |
| `es512.jws` | ES512 | `ec-p521` |
| `es256.flattened.json` | ES256, with `-f` | `ec-p256` |

`npro_test::jose` reads the same files for the suite a crypto backend's
tests run, which is where a signature is verified, and the `jws` fuzz
target is seeded from them (`fuzz/seeds/README.md`).
