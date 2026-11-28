# Keys

The JWKs npro-jose's tests read, as JSON.  They are the texts of C's
`minimal-examples-lowlevel/api-tests/api-test-jose/jwk.c`, taken out of
its string literals, and so the RFCs' own:

| file | what |
|---|---|
| `rfc7517-a1.json` | RFC 7517 A.1: a set of two public keys, P-256 and RSA |
| `rfc7517-a2.json` | RFC 7517 A.2: the same two, private |
| `rfc7517-a3.json` | RFC 7517 A.3: a set of two symmetric keys |
| `rfc7517-b.json` | RFC 7517 B: an RSA public key with its certificate (`x5c`) |
| `rfc7517-c1.json` | RFC 7517 C.1: an RSA private key |
| `rfc7638-3.1.json` | RFC 7638 3.1: the key whose thumbprint the RFC works out |
| `c-oct.json` | C's own, of `test_jwk_oct_public_and_thumbprint()` |

`npro_test::jose::keys` reads the same files, for the suite a crypto
backend's tests run, and the `jwk` fuzz target is seeded from them
(`fuzz/seeds/README.md`).
