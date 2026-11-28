# Keys for the DER tests

Made once with OpenSSL 3.5.8's command, for these tests and nothing
else: they protect nothing.  `tests/der.rs` reads each key's numbers
from one form and must write every form byte for byte as OpenSSL did.

```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
	-outform DER -out rsa.private.der
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
	-outform DER -out p256.private.der    # and secp384r1, secp521r1

# for each
openssl pkcs8 -topk8 -nocrypt -inform DER -in K.private.der \
	-outform DER -out K.pkcs8.der
openssl pkey -inform DER -in K.private.der -pubout \
	-outform DER -out K.spki.der

openssl rsa -inform DER -in rsa.private.der -RSAPublicKey_out \
	-outform DER -out rsa.public.der
```

| file | what |
|---|---|
| `K.private.der` | `RSAPrivateKey` (RFC 8017), `ECPrivateKey` (RFC 5915) |
| `K.pkcs8.der` | PKCS#8 `PrivateKeyInfo` |
| `K.spki.der` | `SubjectPublicKeyInfo` |
| `rsa.public.der` | `RSAPublicKey` (RFC 8017) |
