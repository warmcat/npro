#!/usr/bin/env python3
"""Makes src/gencrypto/vectors.rs: what npro_test::gencrypto holds a
crypto backend to.

    python3 crates/npro-test/gencrypto/make.py > crates/npro-test/src/gencrypto/vectors.rs
    cargo fmt -p npro-test

Nothing here is npro's or a backend's.  Each value is made by OpenSSL's
command, by Python's hashlib and hmac, or, where neither will (GCM, key
wrap, XTS, ChaCha20-Poly1305: `openssl enc` does none of them), by the
construction written out below as its standard has it, over OpenSSL's
AES.  Where a standard publishes the answer, the inputs are the
standard's and its answer is asserted before anything is written, so a
slip in a construction here stops the script and does not become a
vector.

The keys are made new each run: throwaway, and the secrets printed.
Needs Python 3 and OpenSSL 3.5 or later (ML-KEM).
"""

import atexit
import base64
import hashlib
import hmac
import os
import shutil
import struct
import subprocess
import sys
import tempfile

# openssl's files, which go when this does
TMP = tempfile.mkdtemp(prefix="npro-gencrypto-")
atexit.register(shutil.rmtree, TMP, ignore_errors=True)


def path(name):
    return os.path.join(TMP, name)


def put(name, data):
    with open(path(name), "wb") as f:
        f.write(data)
    return path(name)


def ossl(*args, data=None, ok=True):
    """OpenSSL's output, or None if it will not and `ok` is False."""
    r = subprocess.run(("openssl",) + args, input=data, capture_output=True)
    if r.returncode != 0:
        if ok:
            sys.exit("openssl %s: %s" % (" ".join(args), r.stderr.decode()))
        return None
    return r.stdout


def h(s):
    return bytes.fromhex(s.replace(" ", ""))


def seq(a, b):
    return bytes(range(a, b))


# ---------------------------------------------------------------- DER


def tlvs(der):
    """The tag and contents of each element of `der`, one after another."""
    out = []
    i = 0
    while i < len(der):
        tag = der[i]
        n = der[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7F
            n = int.from_bytes(der[i : i + k], "big")
            i += k
        out.append((tag, der[i : i + n]))
        i += n
    assert i == len(der)
    return out


def primitives(der):
    """Every primitive in `der`, in order, looking inside what is
    constructed and inside an octet or bit string that holds DER."""
    out = []
    for tag, body in tlvs(der):
        inner = body[1:] if tag == 0x03 else body
        if tag & 0x20:
            out += primitives(body)
        elif tag in (0x03, 0x04) and inner[:1] == b"\x30":
            try:
                out += primitives(inner)
            except (AssertionError, IndexError):
                out.append((tag, body))
        else:
            out.append((tag, body))
    return out


def number(body, size=None):
    n = int.from_bytes(body, "big")
    return n.to_bytes(size if size else max(1, (n.bit_length() + 7) // 8), "big")


# ------------------------------------------------- hashes, HMAC, KDFs

HASHES = [
    ("Md5", "md5"),
    ("Sha1", "sha1"),
    ("Sha256", "sha256"),
    ("Sha384", "sha384"),
    ("Sha512", "sha512"),
]
PY = dict(HASHES)


def hkdf_extract(alg, salt, ikm):
    salt = salt or bytes(hashlib.new(alg).digest_size)
    return hmac.new(salt, ikm, alg).digest()


def hkdf_expand(alg, prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), alg).digest()
        out += t
        i += 1
    return out[:n]


def tls13_label(alg, secret, label, context, n):
    full = b"tls13 " + label
    info = struct.pack(">H", n) + bytes([len(full)]) + full + bytes([len(context)]) + context
    return hkdf_expand(alg, secret, info, n)


def concat_kdf(alg, z, other, n):
    out, i = b"", 1
    while len(out) < n:
        out += hashlib.new(alg, struct.pack(">I", i) + z + other).digest()
        i += 1
    return out[:n]


# ------------------------------------------------------------- AES


def aes(mode, key, iv, data, decrypt=False):
    """OpenSSL's AES over `data`, with no padding."""
    args = ["enc", "-aes-%d-%s" % (len(key) * 8, mode), "-nopad", "-K", key.hex()]
    if iv is not None:
        args += ["-iv", iv.hex()]
    if decrypt:
        args.append("-d")
    return ossl(*args, data=data)


def ecb(key, block):
    return aes("ecb", key, None, block)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def kw(kek, key):
    """RFC 3394 2.2.1."""
    n = len(key) // 8
    a = b"\xa6" * 8
    r = [key[i * 8 : i * 8 + 8] for i in range(n)]
    for j in range(6):
        for i in range(n):
            b = ecb(kek, a + r[i])
            a = xor(b[:8], struct.pack(">Q", n * j + i + 1))
            r[i] = b[8:]
    return a + b"".join(r)


def xts(key, tweak, data):
    """IEEE 1619, whole blocks only."""
    k1, k2 = key[: len(key) // 2], key[len(key) // 2 :]
    t = int.from_bytes(ecb(k2, tweak), "little")
    out = b""
    for i in range(0, len(data), 16):
        tb = t.to_bytes(16, "little")
        out += xor(ecb(k1, xor(data[i : i + 16], tb)), tb)
        t <<= 1
        if t >> 128:
            t = (t & ((1 << 128) - 1)) ^ 0x87
    return out


def gf_mult(x, y):
    """GCM's field (SP 800-38D 6.3)."""
    z, v = 0, x
    for i in range(127, -1, -1):
        if (y >> i) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
    return z


def ghash(hkey, data):
    y = 0
    for i in range(0, len(data), 16):
        y = gf_mult(y ^ int.from_bytes(data[i : i + 16], "big"), hkey)
    return y.to_bytes(16, "big")


def pad16(b):
    return b + bytes(-len(b) % 16)


def gcm(key, nonce, aad, plain):
    """SP 800-38D 7.1: the ciphertext and the tag."""
    hkey = int.from_bytes(ecb(key, bytes(16)), "big")
    if len(nonce) == 12:
        j0 = nonce + b"\x00\x00\x00\x01"
    else:
        j0 = ghash(hkey, pad16(nonce) + struct.pack(">QQ", 0, len(nonce) * 8))
    counter = int.from_bytes(j0, "big")
    blocks = b"".join(
        ((counter & ~0xFFFFFFFF) | ((counter + 1 + i) & 0xFFFFFFFF)).to_bytes(16, "big")
        for i in range((len(plain) + 15) // 16)
    )
    cipher = xor(plain, ecb(key, blocks)) if plain else b""
    s = ghash(hkey, pad16(aad) + pad16(cipher) + struct.pack(">QQ", len(aad) * 8, len(cipher) * 8))
    return cipher, xor(s, ecb(key, j0))


# ------------------------------------------------- ChaCha20, Poly1305


def rotl(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = rotl(s[b] ^ s[c], 7)


def chacha_block(key, counter, nonce):
    """RFC 8439 2.3."""
    init = list(struct.unpack("<4I", b"expand 32-byte k")) + list(struct.unpack("<8I", key))
    init += [counter] + list(struct.unpack("<3I", nonce))
    s = list(init)
    for _ in range(10):
        quarter(s, 0, 4, 8, 12)
        quarter(s, 1, 5, 9, 13)
        quarter(s, 2, 6, 10, 14)
        quarter(s, 3, 7, 11, 15)
        quarter(s, 0, 5, 10, 15)
        quarter(s, 1, 6, 11, 12)
        quarter(s, 2, 7, 8, 13)
        quarter(s, 3, 4, 9, 14)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(s, init)))


def chacha20(key, nonce, counter, data):
    stream = b"".join(
        chacha_block(key, counter + i, nonce) for i in range((len(data) + 63) // 64)
    )
    return xor(data, stream)


def poly1305(key, msg):
    """RFC 8439 2.5."""
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i : i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % ((1 << 130) - 5)
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def chacha20_poly1305(key, nonce, aad, plain):
    """RFC 8439 2.8."""
    otk = chacha_block(key, 0, nonce)[:32]
    cipher = chacha20(key, nonce, 1, plain)
    mac = pad16(aad) + pad16(cipher) + struct.pack("<QQ", len(aad), len(cipher))
    return cipher, poly1305(otk, mac)


# ---------------------------------------------------------- output

OUT = []


def emit(line=""):
    OUT.append(line)


def lit(v):
    if isinstance(v, bytes):
        return '"%s"' % v.hex()
    if isinstance(v, int):
        return str(v)
    return v


def table(name, kind, doc, rows):
    """A `const` slice of `kind`, each row a list of (field, value)."""
    emit("/// %s" % doc)
    emit("pub(super) const %s: &[%s] = &[" % (name, kind))
    for row in rows:
        emit("    %s { %s }," % (kind, ", ".join("%s: %s" % (k, lit(v)) for k, v in row)))
    emit("];")
    emit()


HEADER = '''//! What a backend is held to: made by `gencrypto/make.py`, which says
//! where each value comes from.  Not edited by hand.
//!
//! Bytes are hex.  The keys are throwaway, made for these tests.

use npro_gencrypto::{AeadAlg, AesMode, Curve, HashAlg, KemAlg, OkpCurve, RsaEnc, RsaSig};

/// A message and its hash.
pub(super) struct Hash {
    pub alg: HashAlg,
    pub message: &'static str,
    pub digest: &'static str,
}

/// A message and its HMAC.
pub(super) struct Mac {
    pub alg: HashAlg,
    pub key: &'static str,
    pub message: &'static str,
    pub tag: &'static str,
}

/// HKDF, extract then expand.
pub(super) struct Hkdf {
    pub alg: HashAlg,
    pub ikm: &'static str,
    pub salt: &'static str,
    pub info: &'static str,
    pub prk: &'static str,
    pub okm: &'static str,
}

/// PBKDF2.
pub(super) struct Pbkdf2 {
    pub alg: HashAlg,
    pub password: &'static str,
    pub salt: &'static str,
    pub iterations: u32,
    pub out: &'static str,
}

/// The concatenation KDF.
pub(super) struct Concat {
    pub alg: HashAlg,
    pub z: &'static str,
    pub other_info: &'static str,
    pub out: &'static str,
}

/// tls 1.3's HKDF-Expand-Label.
pub(super) struct Label {
    pub alg: HashAlg,
    pub secret: &'static str,
    pub name: &'static str,
    pub context: &'static str,
    pub out: &'static str,
}

/// AES in a mode, whole blocks where the mode has blocks.
pub(super) struct Block {
    pub mode: AesMode,
    pub key: &'static str,
    pub iv: &'static str,
    pub plain: &'static str,
    pub cipher: &'static str,
}

/// AES-CBC with PKCS#7 padding.
pub(super) struct Padded {
    pub key: &'static str,
    pub iv: &'static str,
    pub plain: &'static str,
    pub cipher: &'static str,
}

/// A key, wrapped (RFC 3394).
pub(super) struct Wrap {
    pub kek: &'static str,
    pub key: &'static str,
    pub wrapped: &'static str,
}

/// An AEAD's sealing.
pub(super) struct Sealed {
    pub alg: AeadAlg,
    pub key: &'static str,
    pub nonce: &'static str,
    pub aad: &'static str,
    pub plain: &'static str,
    pub cipher: &'static str,
    pub tag: &'static str,
}

/// `ChaCha20` as a keystream.
pub(super) struct Stream {
    pub key: &'static str,
    pub nonce: &'static str,
    pub counter: u32,
    pub plain: &'static str,
    pub cipher: &'static str,
}

/// [`MESSAGE`]'s hash.
pub(super) struct Digested {
    pub alg: HashAlg,
    pub digest: &'static str,
}

/// An RSA key.
pub(super) struct RsaKey {
    pub bits: u32,
    pub n: &'static str,
    pub e: &'static str,
    pub d: &'static str,
    pub p: &'static str,
    pub q: &'static str,
    pub dp: &'static str,
    pub dq: &'static str,
    pub qi: &'static str,
}

/// A signature over [`MESSAGE`] by the [`RSA`] key of `bits`.
pub(super) struct RsaSigned {
    pub bits: u32,
    pub padding: RsaSig,
    pub alg: HashAlg,
    pub signature: &'static str,
}

/// Something encrypted to the 2048 bit [`RSA`] key.
pub(super) struct RsaSealed {
    pub padding: RsaEnc,
    pub plain: &'static str,
    pub cipher: &'static str,
}

/// A key on a NIST curve.
pub(super) struct EcKey {
    pub d: &'static str,
    pub x: &'static str,
    pub y: &'static str,
}

/// Two keys on a curve, the secret they share, and a point with `a`'s
/// x that is not on the curve.
pub(super) struct EcPair {
    pub curve: Curve,
    pub a: EcKey,
    pub b: EcKey,
    pub shared: &'static str,
    pub off_curve_y: &'static str,
}

/// A signature (R then S) over [`MESSAGE`] by the curve's `a` key.
pub(super) struct EcSigned {
    pub curve: Curve,
    pub alg: HashAlg,
    pub signature: &'static str,
}

/// An `EdDSA` key, a message and its signature, which is the only one
/// the key makes of it.
pub(super) struct EdSigned {
    pub curve: OkpCurve,
    pub d: &'static str,
    pub x: &'static str,
    pub message: &'static str,
    pub signature: &'static str,
}

/// Two keys on a Montgomery curve and the secret they share.
pub(super) struct Agreed {
    pub curve: OkpCurve,
    pub a_d: &'static str,
    pub a_x: &'static str,
    pub b_d: &'static str,
    pub b_x: &'static str,
    pub shared: &'static str,
}

/// An ML-KEM key pair, a ciphertext made to it and the secret that
/// carries.
pub(super) struct Encapsulated {
    pub alg: KemAlg,
    pub ek: &'static str,
    pub dk: &'static str,
    pub ciphertext: &'static str,
    pub shared: &'static str,
}
'''


def alg(name):
    return "HashAlg::" + name


# ------------------------------------------------------------ hashes


def hashes():
    rows = []
    messages = [
        b"",
        b"abc",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        b"a" * 1000,
    ]
    assert hashlib.sha256(b"abc").hexdigest().startswith("ba7816bf8f01cfea")
    for name, py in HASHES:
        for m in messages:
            rows.append([("alg", alg(name)), ("message", m), ("digest", hashlib.new(py, m).digest())])
    table("HASH", "Hash", "FIPS 180-4's and RFC 1321's examples, and a longer one.", rows)

    rows = []
    cases = [
        (b"\x0b" * 20, b"Hi There"),
        (b"Jefe", b"what do ya want for nothing?"),
        (b"\xaa" * 20, b"\xdd" * 50),
        (b"\xaa" * 131, b"Test Using Larger Than Block-Size Key - Hash Key First"),
        (b"", b""),
    ]
    assert (
        hmac.new(cases[0][0], cases[0][1], "sha256").hexdigest()
        == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    )
    for name, py in HASHES:
        for key, m in cases:
            rows.append(
                [("alg", alg(name)), ("key", key), ("message", m), ("tag", hmac.new(key, m, py).digest())]
            )
    table("HMAC", "Mac", "RFC 2202's and RFC 4231's cases, each with every hash.", rows)

    rows = []
    cases = [
        ("Sha256", b"\x0b" * 22, seq(0, 13), seq(0xF0, 0xFA), 42),
        ("Sha256", seq(0, 0x50), seq(0x60, 0xB0), seq(0xB0, 0x100), 82),
        ("Sha256", b"\x0b" * 22, b"", b"", 42),
        ("Sha1", b"\x0b" * 11, seq(0, 13), seq(0xF0, 0xFA), 42),
        ("Sha384", b"\x0b" * 22, seq(0, 13), seq(0xF0, 0xFA), 100),
        ("Sha512", b"\x0b" * 22, b"", seq(0xF0, 0xFA), 64),
        ("Md5", b"\x0b" * 22, seq(0, 13), seq(0xF0, 0xFA), 20),
    ]
    for name, ikm, salt, info, n in cases:
        prk = hkdf_extract(PY[name], salt, ikm)
        okm = hkdf_expand(PY[name], prk, info, n)
        rows.append(
            [("alg", alg(name)), ("ikm", ikm), ("salt", salt), ("info", info), ("prk", prk), ("okm", okm)]
        )
    assert rows[0][5][1].hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )
    table("HKDF", "Hkdf", "RFC 5869's A.1 to A.4, and the same with the other hashes.", rows)

    rows = []
    cases = [
        ("Sha1", b"password", b"salt", 1, 20),
        ("Sha1", b"password", b"salt", 4096, 20),
        ("Sha1", b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 25),
        ("Sha256", b"passwd", b"salt", 1, 64),
        ("Sha256", b"Password", b"NaCl", 80000, 64),
        ("Sha384", b"password", b"salt", 2, 50),
        ("Sha512", b"password", b"salt", 2, 70),
        ("Md5", b"password", b"salt", 2, 20),
    ]
    for name, password, salt, c, n in cases:
        out = hashlib.pbkdf2_hmac(PY[name], password, salt, c, n)
        rows.append(
            [("alg", alg(name)), ("password", password), ("salt", salt), ("iterations", c), ("out", out)]
        )
    assert rows[1][4][1].hex() == "4b007901b765489abead49d926f721d065a429c1"
    assert rows[3][4][1].hex().startswith("55ac046e56e3089fec1691c22544b605")
    table("PBKDF2", "Pbkdf2", "RFC 6070's, RFC 7914 11's, and the other hashes.", rows)

    def counted(*parts):
        return b"".join(struct.pack(">I", len(p)) + p for p in parts)

    rows = []
    z = bytes(
        [158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156]
        + [251, 49, 110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196]
    )
    other = counted(b"A128GCM", b"Alice", b"Bob") + struct.pack(">I", 128)
    jose = concat_kdf("sha256", z, other, 16)
    assert base64.urlsafe_b64encode(jose).rstrip(b"=") == b"VqqN6vgjbSBcIijNcacQGg"
    rows.append([("alg", alg("Sha256")), ("z", z), ("other_info", other), ("out", jose)])
    for name, n in (("Sha256", 80), ("Sha1", 45), ("Sha384", 32), ("Sha512", 100), ("Md5", 24)):
        other = counted(b"A256CBC-HS512", b"", b"") + struct.pack(">I", n * 8)
        rows.append(
            [
                ("alg", alg(name)),
                ("z", seq(0, 66)),
                ("other_info", other),
                ("out", concat_kdf(PY[name], seq(0, 66), other, n)),
            ]
        )
    table("CONCAT", "Concat", "RFC 7518 appendix C's, and the other hashes and lengths.", rows)

    rows = []
    secret = h("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    key = tls13_label("sha256", secret, b"key", b"", 16)
    assert key.hex() == "3fce516009c21727d0f2e4e86ee403bc"
    rows.append([("alg", alg("Sha256")), ("secret", secret), ("name", b"key"), ("context", b""), ("out", key)])
    rows.append(
        [
            ("alg", alg("Sha256")),
            ("secret", secret),
            ("name", b"iv"),
            ("context", b""),
            ("out", tls13_label("sha256", secret, b"iv", b"", 12)),
        ]
    )
    rows.append(
        [
            ("alg", alg("Sha384")),
            ("secret", seq(0, 48)),
            ("name", b"derived"),
            ("context", hashlib.sha384(b"").digest()),
            ("out", tls13_label("sha384", seq(0, 48), b"derived", hashlib.sha384(b"").digest(), 48)),
        ]
    )
    table("TLS13_LABEL", "Label", "RFC 8448 3's server handshake key and iv, and one with a context.", rows)


# ----------------------------------------------------------- ciphers

KEYS = [
    h("2b7e151628aed2a6abf7158809cf4f3c"),
    h("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"),
    h("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"),
]
PLAIN = h(
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
)


def ciphers():
    rows = []
    iv = seq(0, 16)
    counter = seq(0xF0, 0x100)
    assert ecb(KEYS[0], PLAIN[:16]).hex() == "3ad77bb40d7a3660a89ecaf32466ef97"
    for key in KEYS:
        for mode, name, v, plain in (
            ("ecb", "Ecb", None, PLAIN),
            ("cbc", "Cbc", iv, PLAIN),
            ("cfb", "Cfb128", iv, PLAIN),
            ("cfb", "Cfb128", iv, PLAIN[:23]),
            ("cfb8", "Cfb8", iv, PLAIN[:18]),
            ("ofb", "Ofb", iv, PLAIN[:37]),
            ("ctr", "Ctr", counter, PLAIN),
            ("ctr", "Ctr", counter, PLAIN[:5]),
        ):
            rows.append(
                [
                    ("mode", "AesMode::" + name),
                    ("key", key),
                    ("iv", v or b""),
                    ("plain", plain),
                    ("cipher", aes(mode, key, v, plain)),
                ]
            )
    # IEEE 1619's first vector, then the others' keys doubled up
    zeros = xts(bytes(32), bytes(16), bytes(32))
    assert zeros.hex() == "917cf69ebd68b2ec9b9fe9a3eadda692cd43d2f59598ed858c02c2652fbf922e"
    rows.append(
        [("mode", "AesMode::Xts"), ("key", bytes(32)), ("iv", bytes(16)), ("plain", bytes(32)), ("cipher", zeros)]
    )
    for key in (KEYS[0] + KEYS[2][:16], KEYS[2] + seq(0, 32)):
        rows.append(
            [
                ("mode", "AesMode::Xts"),
                ("key", key),
                ("iv", iv),
                ("plain", PLAIN),
                ("cipher", xts(key, iv, PLAIN)),
            ]
        )
    table("AES", "Block", "SP 800-38A appendix F's keys and plaintext in each mode; IEEE 1619's for XTS.", rows)

    rows = []
    for key in KEYS:
        for n in (0, 1, 15, 16, 17, 64):
            cipher = ossl("enc", "-aes-%d-cbc" % (len(key) * 8), "-K", key.hex(), "-iv", iv.hex(), data=PLAIN[:n])
            rows.append([("key", key), ("iv", iv), ("plain", PLAIN[:n]), ("cipher", cipher)])
    table("CBC_PADDED", "Padded", "The same in CBC as OpenSSL pads it, which is PKCS#7.", rows)

    rows = []
    data = h("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")
    kek = seq(0, 32)
    assert kw(kek[:16], data[:16]).hex() == "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"
    assert kw(kek, data).hex().startswith("28c9f404c4b810f4cbccb35cfb87f826")
    for kn, dn in ((16, 16), (24, 16), (32, 16), (24, 24), (32, 24), (32, 32), (16, 40), (24, 64)):
        rows.append([("kek", kek[:kn]), ("key", (data + data)[:dn]), ("wrapped", kw(kek[:kn], (data + data)[:dn]))])
    table("KW", "Wrap", "RFC 3394 4's six, and two longer.", rows)

    rows = []
    k = h("feffe9928665731c6d6a8f9467308308")
    nonce = h("cafebabefacedbaddecaf888")
    plain = h(
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255"
    )
    aad = h("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    assert gcm(bytes(16), bytes(12), b"", bytes(16))[1].hex() == "ab6e47d42cec13bdf53a67b21257bddf"
    assert gcm(k, nonce, b"", plain)[1].hex() == "4d5c2af327cd64a62cf35abd2ba6fab4"
    assert gcm(k, nonce, aad, plain[:60])[1].hex() == "5bc94fbc3221a5db94fae95ae7121a47"

    def sealed(name, key, n, a, p, seal):
        cipher, tag = seal(key, n, a, p)
        return [
            ("alg", "AeadAlg::" + name),
            ("key", key),
            ("nonce", n),
            ("aad", a),
            ("plain", p),
            ("cipher", cipher),
            ("tag", tag),
        ]

    for key in (k, k + k[:8], k + k):
        rows.append(sealed("AesGcm", bytes(len(key)), bytes(12), b"", b"", gcm))
        rows.append(sealed("AesGcm", bytes(len(key)), bytes(12), b"", bytes(16), gcm))
        rows.append(sealed("AesGcm", key, nonce, b"", plain, gcm))
        rows.append(sealed("AesGcm", key, nonce, aad, plain[:60], gcm))
    ck = seq(0x80, 0xA0)
    cn = h("070000004041424344454647")
    ca = h("50515253c0c1c2c3c4c5c6c7")
    sunscreen = (
        b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
        b"the future, sunscreen would be it."
    )
    assert chacha20_poly1305(ck, cn, ca, sunscreen)[1].hex() == "1ae10b594f09e26a7e902ecbd0600691"
    rows.append(sealed("ChaCha20Poly1305", ck, cn, ca, sunscreen, chacha20_poly1305))
    rows.append(sealed("ChaCha20Poly1305", ck, cn, b"", b"", chacha20_poly1305))
    rows.append(sealed("ChaCha20Poly1305", ck, cn, b"", sunscreen[:64], chacha20_poly1305))
    table("AEAD", "Sealed", "The GCM specification's test cases 1 to 4 at each key size; RFC 8439 2.8.2.", rows)

    rows = []
    for key in (k, k + k):
        rows.append(sealed("AesGcm", key, nonce[:8], aad, plain[:60], gcm))
        rows.append(sealed("AesGcm", key, plain[:60], aad, plain[:60], gcm))
    assert rows[0][6][1].hex() == "3612d2e79e3b0785561be14aaca2fccb"
    table("AEAD_ODD_NONCE", "Sealed", "Its test cases 5 and 6: nonces of 8 and 60 bytes.", rows)

    stream_key = seq(0, 32)
    stream_nonce = h("000000000000004a00000000")
    cipher = chacha20(stream_key, stream_nonce, 1, sunscreen)
    assert cipher.hex().startswith("6e2e359a2568f98041ba0728dd0d6981")
    table(
        "CHACHA20",
        "Stream",
        "RFC 8439 2.4.2.",
        [
            [
                ("key", stream_key),
                ("nonce", stream_nonce),
                ("counter", 1),
                ("plain", sunscreen),
                ("cipher", cipher),
            ]
        ],
    )


# ----------------------------------------------------- signatures

MESSAGE = b"npro-test gencrypto: the message every signature here is over\n"


def digests():
    emit("/// What the signatures here are over, but for `EdDSA`'s.")
    emit("pub(super) const MESSAGE: &str = %s;" % lit(MESSAGE))
    emit()
    table(
        "DIGESTS",
        "Digested",
        "Its hashes, so that a signature's test needs no hash of the backend's.",
        [[("alg", alg(name)), ("digest", hashlib.new(py, MESSAGE).digest())] for name, py in HASHES],
    )


# DigestInfo's DER before the hash itself (RFC 8017 9.2, note 1)
DIGEST_INFO = {
    "md5": "3020300c06082a864886f70d020505000410",
    "sha1": "3021300906052b0e03021a05000414",
    "sha256": "3031300d060960864801650304020105000420",
    "sha384": "3041300d060960864801650304020205000430",
    "sha512": "3051300d060960864801650304020305000440",
}


def rsa_private(n, d, em):
    """RSASP1: what a private key does to an encoded message."""
    size = (n.bit_length() + 7) // 8
    return pow(int.from_bytes(em, "big"), d, n).to_bytes(size, "big")


def pkcs1_sign(n, d, py, digest):
    """RSASSA-PKCS1-v1_5 (RFC 8017 8.2.1)."""
    size = (n.bit_length() + 7) // 8
    t = h(DIGEST_INFO[py]) + digest
    return rsa_private(n, d, b"\x00\x01" + b"\xff" * (size - len(t) - 3) + b"\x00" + t)


def mgf1(py, seed, n):
    out = b""
    for i in range((n + hashlib.new(py).digest_size - 1) // hashlib.new(py).digest_size):
        out += hashlib.new(py, seed + struct.pack(">I", i)).digest()
    return out[:n]


def pss_sign(n, d, py, digest):
    """RSASSA-PSS (RFC 8017 8.1.1), MGF1 with the same hash, a salt of
    the hash's length."""
    bits = n.bit_length() - 1
    size = (bits + 7) // 8
    salt = os.urandom(len(digest))
    hashed = hashlib.new(py, bytes(8) + digest + salt).digest()
    db = bytes(size - len(salt) - len(hashed) - 2) + b"\x01" + salt
    masked = bytearray(xor(db, mgf1(py, hashed, len(db))))
    masked[0] &= 0xFF >> (8 * size - bits)
    return rsa_private(n, d, bytes(masked) + hashed + b"\xbc")


def rsa():
    keys, signed, made_by_both = [], [], []
    for bits in (1024, 2048, 4096):
        key = path("rsa%d.der" % bits)
        ossl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:%d" % bits, "-outform", "DER", "-out", key)
        ints = [number(body) for tag, body in primitives(open(key, "rb").read()) if tag == 0x02][-8:]
        names = ("n", "e", "d", "p", "q", "dp", "dq", "qi")
        keys.append([("bits", bits)] + list(zip(names, ints)))
        for pad_name, pad in (("Pkcs1", "pkcs1"), ("Pss", "pss")):
            for name, py in HASHES:
                if bits != 2048 and (pad, name) != ("pkcs1", "Sha256"):
                    continue
                n, d = int.from_bytes(ints[0], "big"), int.from_bytes(ints[2], "big")
                digest = hashlib.new(py, MESSAGE).digest()
                opts = ["-pkeyopt", "digest:" + py, "-pkeyopt", "rsa_padding_mode:" + pad]
                if pad == "pss":
                    opts += ["-pkeyopt", "rsa_pss_saltlen:digest"]
                theirs = ossl("pkeyutl", "-sign", "-inkey", key, "-keyform", "DER", *opts, data=digest, ok=False)
                if pad == "pkcs1":
                    # the one signature there is: OpenSSL's, where this
                    # OpenSSL will sign with the hash at all
                    signature = pkcs1_sign(n, d, py, digest)
                    assert theirs in (None, signature), (bits, name)
                    if theirs is not None:
                        made_by_both.append(name)
                elif theirs is not None:
                    signature = theirs
                    # and OpenSSL takes the one made here, so that the
                    # ones it will not make are made as it would
                    ours = put("pss.sig", pss_sign(n, d, py, digest))
                    said = ossl(
                        "pkeyutl", "-verify", "-inkey", key, "-keyform", "DER", *opts,
                        "-sigfile", ours, data=digest,
                    )  # fmt: skip
                    assert b"Verified Successfully" in said, said
                else:
                    signature = pss_sign(n, d, py, digest)
                signed.append(
                    [
                        ("bits", bits),
                        ("padding", "RsaSig::" + pad_name),
                        ("alg", alg(name)),
                        ("signature", signature),
                    ]
                )
    table("RSA", "RsaKey", "RSA keys, the first smaller than is safe.", keys)
    table(
        "RSA_SIGNED",
        "RsaSigned",
        "PKCS#1 v1.5, which is the only signature a key makes of a message, and PSS "
        "with a salt of the hash's length: OpenSSL's, or as RFC 8017 has it where "
        "OpenSSL will not sign with the hash.",
        signed,
    )
    assert "Sha256" in made_by_both

    key = path("rsa2048.der")
    public = path("rsa2048.pub.der")
    ossl("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER", "-out", public)
    rows = []
    plain = seq(0x40, 0x60)
    for name, py in HASHES:
        cipher = ossl(
            "pkeyutl", "-encrypt", "-pubin", "-inkey", public, "-keyform", "DER",
            "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:" + py,
            "-pkeyopt", "rsa_mgf1_md:" + py, data=plain,
        )  # fmt: skip
        rows.append([("padding", "RsaEnc::Oaep(%s)" % alg(name)), ("plain", plain), ("cipher", cipher)])
    cipher = ossl(
        "pkeyutl", "-encrypt", "-pubin", "-inkey", public, "-keyform", "DER",
        "-pkeyopt", "rsa_padding_mode:pkcs1", data=plain,
    )  # fmt: skip
    rows.append([("padding", "RsaEnc::Pkcs1"), ("plain", plain), ("cipher", cipher)])
    table("RSA_SEALED", "RsaSealed", "OpenSSL's encryptions to the 2048 bit key, the mask's hash the label's.", rows)


# P, a, b of y^2 = x^3 + ax + b, to tell a point that is not on a curve
CURVES = {
    "P256": (
        "prime256v1",
        32,
        2**256 - 2**224 + 2**192 + 2**96 - 1,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    ),
    "P384": (
        "secp384r1",
        48,
        2**384 - 2**128 - 2**96 + 2**32 - 1,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
    ),
    "P521": (
        "secp521r1",
        66,
        2**521 - 1,
        0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00,
    ),
}


def on_curve(curve, x, y):
    _, _, p, b = CURVES[curve]
    x, y = int.from_bytes(x, "big"), int.from_bytes(y, "big")
    return (y * y - (x * x * x - 3 * x + b)) % p == 0


def ec():
    pairs, signed = [], []
    for curve, (ossl_name, size, _, _) in CURVES.items():
        made = []
        for who in "ab":
            key = path("%s.%s.der" % (curve, who))
            ossl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + ossl_name, "-outform", "DER", "-out", key)
            public = path("%s.%s.pub.der" % (curve, who))
            ossl("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER", "-out", public)
            parts = primitives(open(key, "rb").read())
            d = [body for tag, body in parts if tag == 0x04 and len(body) == size][0]
            point = [body for tag, body in parts if tag == 0x03 and len(body) == 2 * size + 2][0]
            assert point[:2] == b"\x00\x04"
            x, y = point[2 : 2 + size], point[2 + size :]
            assert on_curve(curve, x, y)
            made.append((key, public, d, x, y))
        (a_key, a_pub, a_d, a_x, a_y), (b_key, b_pub, b_d, b_x, b_y) = made
        shared = ossl("pkeyutl", "-derive", "-inkey", a_key, "-keyform", "DER", "-peerkey", b_pub, "-peerform", "DER")
        assert shared == ossl("pkeyutl", "-derive", "-inkey", b_key, "-keyform", "DER", "-peerkey", a_pub, "-peerform", "DER")
        assert len(shared) == size
        off = bytes(a_y[:-1]) + bytes([a_y[-1] ^ 1])
        assert not on_curve(curve, a_x, off)

        def key_of(d, x, y):
            return "EcKey { d: %s, x: %s, y: %s }" % (lit(d), lit(x), lit(y))

        pairs.append(
            [
                ("curve", "Curve::" + curve),
                ("a", key_of(a_d, a_x, a_y)),
                ("b", key_of(b_d, b_x, b_y)),
                ("shared", shared),
                ("off_curve_y", off),
            ]
        )
        for name, py in HASHES:
            der = ossl("pkeyutl", "-sign", "-inkey", a_key, "-keyform", "DER", data=hashlib.new(py, MESSAGE).digest())
            r, s = [number(body, size) for tag, body in primitives(der)]
            signed.append([("curve", "Curve::" + curve), ("alg", alg(name)), ("signature", r + s)])
    table("EC", "EcPair", "Keys on the NIST curves, and what OpenSSL derives from each pair.", pairs)
    table("EC_SIGNED", "EcSigned", "OpenSSL's ECDSA signatures, R then S.", signed)


def raw_pair(algorithm, size):
    """A key of an octet kind: its file, its public key's, and both raw."""
    n = len(os.listdir(TMP))
    key = path("okp%d.der" % n)
    ossl("genpkey", "-algorithm", algorithm, "-outform", "DER", "-out", key)
    public = path("okp%d.pub.der" % n)
    ossl("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER", "-out", public)
    return key, public, open(key, "rb").read()[-size:], open(public, "rb").read()[-size:]


def from_seed(prefix, seed, name):
    return put(name, h(prefix) + seed)


def okp():
    rows = []
    # RFC 8032 7.1's second and third (OpenSSL's command signs no empty
    # message, which is the first): OpenSSL makes the public key and the
    # signature from the secret, and they must be the RFC's
    ed25519 = "302e020100300506032b657004220420"
    for seed, public, message, start in (
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            b"\x72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            b"\xaf\x82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac",
        ),
    ):
        key = from_seed(ed25519, h(seed), "rfc8032.%d.der" % len(rows))
        x = ossl("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER")[-32:]
        assert x.hex() == public
        signature = ossl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-keyform", "DER", "-in", put("m", message))
        assert signature.hex().startswith(start), signature.hex()
        rows.append(
            [("curve", "OkpCurve::Ed25519"), ("d", h(seed)), ("x", x), ("message", message), ("signature", signature)]
        )
    for curve, algorithm, size in (("Ed25519", "ed25519", 32), ("Ed448", "ed448", 57)):
        key, _, d, x = raw_pair(algorithm, size)
        for message in (MESSAGE, seq(0, 200)):
            signature = ossl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-keyform", "DER", "-in", put("m", message))
            rows.append(
                [("curve", "OkpCurve::" + curve), ("d", d), ("x", x), ("message", message), ("signature", signature)]
            )
    table("ED_SIGNED", "EdSigned", "RFC 8032 7.1's second and third, and OpenSSL's keys and signatures.", rows)

    rows = []
    # RFC 7748 6.1: OpenSSL derives it from the RFC's two secrets
    x25519 = "302e020100300506032b656e04220420"
    a_d = h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_d = h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    a_key, b_key = from_seed(x25519, a_d, "rfc7748.a.der"), from_seed(x25519, b_d, "rfc7748.b.der")
    a_pub, b_pub = path("rfc7748.a.pub.der"), path("rfc7748.b.pub.der")
    ossl("pkey", "-inform", "DER", "-in", a_key, "-pubout", "-outform", "DER", "-out", a_pub)
    ossl("pkey", "-inform", "DER", "-in", b_key, "-pubout", "-outform", "DER", "-out", b_pub)
    a_x, b_x = open(a_pub, "rb").read()[-32:], open(b_pub, "rb").read()[-32:]
    assert b_x.hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    shared = ossl("pkeyutl", "-derive", "-inkey", a_key, "-keyform", "DER", "-peerkey", b_pub, "-peerform", "DER")
    assert shared.hex() == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    rows.append(
        [("curve", "OkpCurve::X25519"), ("a_d", a_d), ("a_x", a_x), ("b_d", b_d), ("b_x", b_x), ("shared", shared)]
    )
    for curve, algorithm, size in (("X25519", "x25519", 32), ("X448", "x448", 56)):
        a_key, a_pub, a_d, a_x = raw_pair(algorithm, size)
        b_key, b_pub, b_d, b_x = raw_pair(algorithm, size)
        shared = ossl("pkeyutl", "-derive", "-inkey", a_key, "-keyform", "DER", "-peerkey", b_pub, "-peerform", "DER")
        assert shared == ossl("pkeyutl", "-derive", "-inkey", b_key, "-keyform", "DER", "-peerkey", a_pub, "-peerform", "DER")
        rows.append(
            [("curve", "OkpCurve::" + curve), ("a_d", a_d), ("a_x", a_x), ("b_d", b_d), ("b_x", b_x), ("shared", shared)]
        )
    table("AGREED", "Agreed", "RFC 7748 6.1's, and OpenSSL's keys and what it derives.", rows)


def kem():
    rows = []
    for name, algorithm, ek_len, dk_len in (
        ("MlKem512", "ML-KEM-512", 800, 1632),
        ("MlKem768", "ML-KEM-768", 1184, 2400),
        ("MlKem1024", "ML-KEM-1024", 1568, 3168),
    ):
        key, public, ct, ss = path(name + ".der"), path(name + ".pub.der"), path(name + ".ct"), path(name + ".ss")
        ossl(
            "genpkey", "-algorithm", algorithm, "-provparam", "ml-kem.output_formats=priv-only",
            "-outform", "DER", "-out", key,
        )  # fmt: skip
        ossl("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER", "-out", public)
        ossl("pkeyutl", "-encap", "-inkey", public, "-pubin", "-keyform", "DER", "-out", ct, "-secret", ss)
        again = path(name + ".ss2")
        ossl("pkeyutl", "-decap", "-inkey", key, "-keyform", "DER", "-in", ct, "-secret", again)
        shared = open(ss, "rb").read()
        assert shared == open(again, "rb").read() and len(shared) == 32
        dk = open(key, "rb").read()[-dk_len:]
        ek = open(public, "rb").read()[-ek_len:]
        # FIPS 203: the decapsulation key carries the encapsulation key
        assert ek in dk
        rows.append(
            [
                ("alg", "KemAlg::" + name),
                ("ek", ek),
                ("dk", dk),
                ("ciphertext", open(ct, "rb").read()),
                ("shared", shared),
            ]
        )
    table("KEM", "Encapsulated", "OpenSSL's ML-KEM keys, a ciphertext it made to each, and the secret.", rows)


emit(HEADER)
hashes()
ciphers()
digests()
rsa()
ec()
okp()
kem()
sys.stdout.write("\n".join(OUT).rstrip("\n") + "\n")
