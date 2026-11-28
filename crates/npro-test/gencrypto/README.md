# What a crypto backend is held to

`npro_test::gencrypto` runs npro-gencrypto's traits over the vectors in
`../src/gencrypto/vectors.rs`.  `make.py` here makes that file:

    python3 crates/npro-test/gencrypto/make.py > crates/npro-test/src/gencrypto/vectors.rs
    cargo fmt -p npro-test

It needs Python 3 and OpenSSL 3.5 or later (for ML-KEM), and nothing of
npro's or of any backend's: a vector a backend made would only say the
backend agrees with itself.

## Where the values come from

| what | whose |
|---|---|
| hashes, HMAC, HKDF, PBKDF2 | Python's `hashlib` and `hmac`, on the inputs of FIPS 180-4, RFC 1321, RFC 2202, RFC 4231, RFC 5869, RFC 6070 and RFC 7914 11 |
| the concatenation KDF, tls 1.3's label | written out in `make.py` over `hashlib`; RFC 7518 appendix C's and RFC 8448 3's inputs |
| AES in ECB, CBC, CFB128, CFB8, OFB, CTR; CBC padded | `openssl enc`, on SP 800-38A appendix F's keys and plaintext |
| AES key wrap, XTS, GCM | written out in `make.py` over `openssl enc`'s AES-ECB, which does none of the three itself; RFC 3394 4's, IEEE 1619's and the GCM specification's inputs |
| ChaCha20, ChaCha20-Poly1305 | written out in `make.py`; RFC 8439's inputs |
| RSA and EC keys, ECDSA, ECDH, OAEP and PKCS#1 v1.5 encryption | `openssl genpkey` and `pkeyutl` |
| RSA signatures | PKCS#1 v1.5 written out in `make.py` (a private key raised to a power), and `pkeyutl`'s wherever this OpenSSL will sign with the hash, which must be the same bytes; PSS `pkeyutl`'s, or `make.py`'s where OpenSSL will not (MD5, and SHA-1 where a distribution has turned it off), its PSS first accepted by `pkeyutl -verify` |
| Ed25519, Ed448, X25519, X448 | `openssl pkeyutl`, with RFC 8032 7.1's and RFC 7748 6.1's secrets among the keys |
| ML-KEM | `openssl genpkey`, and `pkeyutl -encap` for a ciphertext and its secret |

Wherever a standard prints the answer, `make.py` asserts it before it
writes anything: SHA-256 of "abc", RFC 4231's first HMAC, RFC 5869
A.1, RFC 6070, RFC 7914, RFC 7518 appendix C, RFC 8448's handshake key,
SP 800-38A's first block, RFC 3394 4.1 and 4.6, IEEE 1619's first
vector, the GCM specification's test cases 2, 3, 4 and 5, RFC 8439
2.4.2 and 2.8.2, RFC 8032's second and third signatures, and RFC 7748
6.1's shared secret.  So a slip in a construction written out here
stops the script.

The keys are made new on each run, and are in the file with their
secrets: they are for these tests and nothing else.

## What is not here

- An empty message signed with Ed25519, RFC 8032's first vector:
  `openssl pkeyutl` will not sign nothing.
- A known answer for making a key, or for encapsulating: both draw
  random numbers.  Made keys are used, and must work.
- AES-192 in XTS, which IEEE 1619 does not have.
