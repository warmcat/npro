# Keys C made

Each is what C's `lws-crypto-jwk` wrote: the private key on its
stdout, and the public key in the file `--public` names.  Made
2026-11-28 with the tool as built on 2026-11-21 from the C tree, whose
head when these were made was `4ceb3415f3f3090d52b9bf1ce1a85bb8f8d7c280`.

| files | made with |
|---|---|
| `rsa-2048` | `-t RSA -b 2048 --kid "c rsa" --alg RS256 --use sig` |
| `rsa-4096` | `-t RSA -b 4096` |
| `ec-p256` | `-t EC --curve P-256 --kid ec1 --alg ES256 --key-ops "sign verify"` |
| `ec-p384` | `-t EC --curve P-384 --use enc` |
| `ec-p521` | `-t EC --curve P-521 --key-ops "sign verify encrypt decrypt"` |
| `oct-256` | `-t OCT -b 256 --kid 'quote " and \ back' --alg HS256`; the tool writes no public file for one |

They are the differential test of npro-jose's keys against C: npro
reads each private key and writes it back as the same bytes; its
public half is the key in C's public file; and where the public file
npro writes differs from C's, it is by what docs/crypto.md says npro
does differently on purpose (`use` kept; of `key_ops`, `encrypt`
kept and `decrypt` dropped), which the test spells out.

The keys are of no use to anyone: they were made for this.
