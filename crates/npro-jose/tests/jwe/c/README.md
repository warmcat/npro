# JWEs C made

What C's `lws-crypto-jwe` encrypted, 2026-11-28, from the C tree at
`4ceb3415f3f3090d52b9bf1ce1a85bb8f8d7c280` built that day over OpenSSL
3.5 (`-DLWS_WITH_JOSE=1 -DLWS_WITH_GNUTLS=0 -DLWS_WITH_HTTP3=0`): over
GnuTLS, which the keys and signatures of `../../keys/c/` and
`../../jws/c/` were made with, C has no RSA-OAEP.  Each is

    printf '%s' 'encrypted by lws-crypto-jwe, for npro to decrypt' |
        lws-crypto-jwe -k KEY -e "ALG ENC"

with `-f` for the two that are flattened JSON.

| file | KEY |
|---|---|
| `rsa-oaep.*`, `rsa-oaep-256.*` | `../../keys/c/rsa-4096.public.json` |
| `a128kw.a128cbc-hs256.jwe` | `oct-128.key.json` |
| `a192kw.a256cbc-hs512.jwe` | `oct-192.key.json` |
| `a256kw.a192cbc-hs384.jwe` | `oct-256.key.json` |
| `ecdh-es.p256.*`, `ecdh-es-a128kw.p256.*` | `ec-p256.public.json` |
| `ecdh-es-a192kw.p384.*` | `../../keys/c/ec-p384.public.json` |
| `ecdh-es.p521.*`, `ecdh-es-a256kw.p521.*` | `ec-p521.public.json` |
| `ecdh-es.signing-key.jwe` | `../../keys/c/ec-p256.public.json`, which says it is for ES256 |

The keys here were made for this by `lws-crypto-jwk`, the private key
on its stdout and the public one in the file `--public` names:

| files | made with |
|---|---|
| `oct-128.key.json` | `-t OCT -b 128 --use enc --alg A128KW` |
| `oct-192.key.json` | `-t OCT -b 192 --key-ops "wrapKey unwrapKey"` |
| `oct-256.key.json` | `-t OCT -b 256 --use enc` |
| `ec-p256` | `-t EC --curve P-256 --use enc` |
| `ec-p521` | `-t EC --curve P-521 --key-ops "deriveKey"` |

They are the differential test of npro-jose's decryption against C.
Two things in them are C's and not the RFC's, and the tests say so:

- **`ecdh-es.p256.*` and `ecdh-es.p521.*` have an encrypted key**, of
  random bytes, where the key agreed is the content key and RFC 7516
  5.1 has none (and 5.2 has the recipient check that there is none).
  The tool fills one in for every algorithm and the library does not
  take it out again.  npro refuses these as they are, and decrypts
  them with that part emptied, which is all that is wrong with them.
- **`ecdh-es.signing-key.jwe` is encrypted to a key that says it
  signs**: C holds a key to nothing it says.  npro will not decrypt
  with it.

C's headers for an agreement have white space in them and a new line,
and are read as any JSON is.

The keys are of no use to anyone: they were made for this.
