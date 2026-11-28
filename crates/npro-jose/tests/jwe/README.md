# JWEs

The JWEs npro-jose's tests read, and the keys that decrypt them.

From C's `minimal-examples-lowlevel/api-tests/api-test-jose/jwe.c`,
taken out of its string literals:

| file | what |
|---|---|
| `rfc7516-a1.jwe`, `.key.json` | RFC 7516 A.1: RSA-OAEP with A256GCM |
| `rfc7516-a2.jwe` | RFC 7516 A.2: RSA1_5, which C refuses and npro does |
| `rfc7516-a3.jwe`, `.key.json` | RFC 7516 A.3: A128KW with A128CBC-HS256 |
| `rfc7516-a4.7.json` | RFC 7516 A.4.7: the general serialization, to two recipients, without the stray quote C's test has after it |
| `node-jose-aNNNkw.ENC.jwe`, `node-jose-aNNNkw.key.json` | what node-jose made for C's `test_akw_decrypt`: each key wrap with each AES-CBC-HMAC, the plaintext `plaintext0123456` |
| `c-test-p256.private.json`, `-p384`, `-p521` | the keys of C's `test_ecdhes_t1` |

From the RFCs themselves, which C's test has not:

| file | what |
|---|---|
| `rfc7518-c.key.json` | RFC 7518 C: the recipient's key, Bob's.  The sender's is in the test, with the key the RFC derives |
| `rfc7520-plaintext.txt` | RFC 7520 5's plaintext, with the two dashes that are U+2013 |
| `rfc7520-5.1.jwe` | RSA1_5: refused |
| `rfc7520-5.2.jwe`, `.flattened.json`, `.key.json` | RSA-OAEP with A256GCM, a key of 4096 bits |
| `rfc7520-5.3.jwe` | PBES2-HS512+A256KW: not done |
| `rfc7520-5.4.jwe`, `.flattened.json`, `.key.json` | ECDH-ES+A128KW with A128GCM, on P-384 |
| `rfc7520-5.5.jwe`, `.key.json` | ECDH-ES with A128CBC-HS256, on P-256 |
| `rfc7520-5.6.jwe`, `.key.json` | dir with A128GCM; the key's `alg` is `A128GCM` |
| `rfc7520-5.7.jwe` | A256GCMKW: not done |
| `rfc7520-5.8.jwe`, `.flattened.json`, `.key.json` | A128KW with A128GCM |
| `rfc7520-5.9.jwe` | `zip`: refused |
| `rfc7520-5.10.flattened.json` | with `aad`: refused |
| `rfc7520-5.11.flattened.json` | `alg` in the unprotected header, which is not read |
| `rfc7520-5.12.flattened.json` | nothing protected |

They were cut from the RFC's text (rfc-editor.org, 2026-11-28) by its
figure numbers, each figure's lines joined; the JSON was parsed and
the compact ones counted to five parts.  That each decrypts to the
plaintext is the suite's check.

`c/` has what C's `lws-crypto-jwe` encrypted; its README says how.

`npro_test::jose` reads the same files for the suite a crypto backend's
tests run, which is where a JWE is decrypted, and the `jwe` fuzz target
is seeded from them (`fuzz/seeds/README.md`).
