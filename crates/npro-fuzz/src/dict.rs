//! libFuzzer dictionaries: the whole tokens of each target's format.
//!
//! Mutating a byte at a time, the fuzzer has to hit on `transfer-encoding:`
//! or a whole h2 frame header by chance before it can explore what follows
//! from it.  A dictionary gives it those tokens to splice in.  They are
//! made here, not written out by hand, from what the code under test
//! itself knows where it can say: the h1 header names are npro-h1's token
//! table, the h2 frame types and settings ids npro-h2's, and the vhosts,
//! routes, paths and hosts are the ones the harnesses configure.  So a
//! dictionary cannot fall behind what it is for: `scripts/fuzz.sh` writes
//! them afresh, with `npro-fuzz-dicts`, every run.

use npro_h1::token::Token;
use npro_h2::frame::{FrameType, HEADER_LEN};
use npro_h2::settings::Id;
use npro_ss::policy::Vhost;

use crate::Target;

/// The longest entry libFuzzer takes into a dictionary.
pub const MAX_ENTRY: usize = 64;

/// A target's dictionary: the tokens, each once, in the order they were
/// added.
///
/// ```
/// use npro_fuzz::Target;
///
/// let d = Target::H1Request.dictionary().unwrap_or_default();
/// assert!(d.entries().any(|e| e == b"Transfer-Encoding:"));
/// assert!(Target::Sha1.dictionary().is_none());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dictionary {
    entries: Vec<Vec<u8>>,
}

impl Dictionary {
    /// Adds `w`, unless it is empty, too long for libFuzzer, or already
    /// there.
    fn add(&mut self, w: impl AsRef<[u8]>) {
        let w = w.as_ref();
        if !w.is_empty() && w.len() <= MAX_ENTRY && !self.entries.iter().any(|e| e == w) {
            self.entries.push(w.to_vec());
        }
    }

    fn add_all<W: AsRef<[u8]>>(&mut self, ws: impl IntoIterator<Item = W>) {
        for w in ws {
            self.add(w);
        }
    }

    /// The tokens.
    pub fn entries(&self) -> impl Iterator<Item = &[u8]> {
        self.entries.iter().map(Vec::as_slice)
    }

    /// The dictionary as libFuzzer reads it from `-dict=`: a comment
    /// naming `t`, then one quoted entry a line, with `"`, `\` and every
    /// byte that is not printable ASCII written `\xhh`.
    ///
    /// ```
    /// use npro_fuzz::Target;
    ///
    /// let d = Target::H2Server.dictionary().unwrap_or_default();
    /// let file = d.to_file(Target::H2Server);
    /// assert!(file.starts_with("# libFuzzer dictionary for h2-server"));
    /// assert!(file.lines().any(|l| l == r#""\x00\x00\x00\x04\x01\x00\x00\x00\x00""#));
    /// ```
    #[must_use]
    pub fn to_file(&self, t: Target) -> String {
        let mut f = format!(
            "# libFuzzer dictionary for {}, made by npro-fuzz-dicts\n\n",
            t.name()
        );
        for e in &self.entries {
            f.push('"');
            for b in e {
                if (0x20..0x7f).contains(b) && *b != b'"' && *b != b'\\' {
                    f.push(char::from(*b));
                } else {
                    f.push_str("\\x");
                    f.extend(
                        [b >> 4, b & 15].map(|n| char::from_digit(u32::from(n), 16).unwrap_or('0')),
                    );
                }
            }
            f.push_str("\"\n");
        }
        f
    }
}

/// What steers an h1 parser besides the header names: line ends, versions,
/// the values that change how a head or a body is read, the upgrades, and
/// paths that test normalising.
const H1_WORDS: &[&str] = &[
    "\r\n",
    "\r\n\r\n",
    " HTTP/1.1\r\n",
    " HTTP/1.0\r\n",
    "HTTP/1.1 ",
    "HTTP/1.0 ",
    "HTTP/1.1 200 OK\r\n",
    "HTTP/1.1 101 Switching Protocols\r\n",
    "HTTP/1.1 304 Not Modified\r\n",
    "HTTP/2.0",
    "chunked",
    "keep-alive",
    "close",
    "Upgrade",
    "websocket",
    "h2c",
    "100-continue",
    "gzip",
    "deflate",
    "identity",
    "bytes=",
    "bytes=0-",
    "permessage-deflate",
    "client_max_window_bits",
    "server_max_window_bits",
    "client_no_context_takeover",
    "server_no_context_takeover",
    "13",
    "dGhlIHNhbXBsZSBub25jZQ==",
    "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    "application/x-www-form-urlencoded",
    "multipart/form-data; boundary=",
    "text/plain",
    "Basic ",
    "Content-Length: 0\r\n",
    "Transfer-Encoding: chunked\r\n",
    "Connection: close\r\n",
    "Connection: Upgrade\r\n",
    "Upgrade: websocket\r\n",
    "Sec-WebSocket-Version: 13\r\n",
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
    "0\r\n\r\n",
    "/",
    "//",
    "/..",
    "/./",
    "/../",
    "%2e%2e",
    "%2f",
    "%00",
    "%",
    "?",
    "&",
    "=",
    "#",
    "*",
    ",",
    ";",
    "http://",
    "https://",
];

/// The chunked coding's tokens.
const CHUNKED_WORDS: &[&str] = &[
    "\r\n",
    "0\r\n\r\n",
    "0\r\n",
    ";",
    ";ext=",
    ";ext=\"q\"",
    "=",
    "ffffffff",
    "fffffffffffffffff",
    "00000000000000001",
    "Trailer: x\r\n",
    "\t",
    " ",
];

/// URL syntax: schemes, authorities and the paths and escapes resolving
/// works on.
const URI_WORDS: &[&str] = &[
    "http://",
    "https://",
    "ws://",
    "wss://",
    "//",
    "[::1]",
    "[fe80::1%25eth0]",
    "[v1.x]",
    "@",
    ":0",
    ":80",
    ":65535",
    ":65536",
    "/",
    "/..",
    "/.",
    "/../",
    "/./",
    "..",
    "%2e",
    "%2e%2e",
    "%2f",
    "%00",
    "%",
    "?",
    "#",
    "localhost",
];

/// JSON syntax, escapes and the numbers at the edges.
const JSON_WORDS: &[&str] = &[
    "{",
    "}",
    "[",
    "]",
    ":",
    ",",
    "\"",
    "\"\"",
    "{}",
    "[]",
    "true",
    "false",
    "null",
    "-0",
    "0.0",
    "1e308",
    "-1e-308",
    "1E+2",
    "9223372036854775807",
    "18446744073709551616",
    "\\u0000",
    "\\ud800",
    "\\udc00",
    "\\ud83d\\ude00",
    "\\uffff",
    "\\ufdd0",
    "\\\\",
    "\\/",
    "\\\"",
    "\\n",
    "\\u",
];

/// The members of certdist's message, and PEM's armour.
const CERTDIST_WORDS: &[&str] = &[
    "\"subdomain\"",
    "\"fullchain\"",
    "\"privkey\"",
    "\"version\"",
    "-----BEGIN CERTIFICATE-----\n",
    "-----END CERTIFICATE-----\n",
    "-----BEGIN PRIVATE KEY-----\n",
    "-----END PRIVATE KEY-----\n",
    "-----BEGIN EC PRIVATE KEY-----\n",
    "-----END EC PRIVATE KEY-----\n",
    "\\n",
];

/// What a script's head says, CGI's own fields and HTTP's.
const CGI_WORDS: &[&str] = &[
    "Status: ",
    "Status: 200 OK\r\n",
    "Status: 302 Found\n",
    "Location: ",
    "Location: /x\r\n",
    "Content-Type: ",
    "Content-Type: text/html\r\n",
    "Content-Length: ",
    "Transfer-Encoding: chunked\r\n",
    "HTTP/1.1 200 OK\r\n",
    "Set-Cookie: ",
    "\r\n",
    "\r\n\r\n",
    "\n",
    "\n\n",
    ": ",
    " ",
];

/// h1's tokens: every header name npro-h1 knows, as it spells it and
/// capitalised as peers usually send it, the methods in capitals, and the
/// words that steer the parser.
fn h1(d: &mut Dictionary) {
    for t in Token::ALL {
        let s = t.spelling();
        if s == b"\r\n" || t.is_pseudo() {
            continue;
        }
        d.add(s);
        if let Some(name) = s.strip_suffix(b":") {
            let mut c = capitalised(name);
            c.push(b':');
            d.add(&c);
            c.push(b' ');
            d.add(&c);
        }
        if t.is_method() {
            d.add(s.to_ascii_uppercase());
        }
    }
    d.add_all(H1_WORDS);
}

/// `content-length` as `Content-Length`.
fn capitalised(name: &[u8]) -> Vec<u8> {
    let mut up = true;
    name.iter()
        .map(|b| {
            let c = if up { b.to_ascii_uppercase() } else { *b };
            up = *b == b'-';
            c
        })
        .collect()
}

/// An h2 frame header: 9 bytes, length 0, on stream `sid`.
const fn frame_header(t: u8, flags: u8, sid: u8) -> [u8; HEADER_LEN] {
    [0, 0, 0, t, flags, 0, 0, 0, sid]
}

/// h2's tokens: the client preface, a frame header of each type npro-h2
/// knows, and one past them, with the flags that matter, on the
/// connection and on stream 1; the settings ids, and the extreme values
/// of windows and sizes; then hpack: indexed static entries, table size
/// updates, the pseudo-headers, and npro-h1's header names, which are
/// the ones the decoder matches, as literals.
fn h2(d: &mut Dictionary) {
    d.add(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let types = (0..=u8::MAX)
        .map_while(FrameType::from_byte)
        .map(FrameType::byte);
    for t in types.chain([10]) {
        for flags in [0x00, 0x01, 0x04, 0x05, 0x08, 0x20, 0x24, 0x25, 0x2d] {
            d.add(frame_header(t, flags, 1));
        }
        d.add(frame_header(t, 0, 0));
        d.add(frame_header(t, 0, 2));
    }
    // a SETTINGS ACK, a PING and a WINDOW_UPDATE whole, as their length
    // makes them
    d.add(b"\x00\x00\x00\x04\x01\x00\x00\x00\x00");
    d.add(b"\x00\x00\x08\x06\x00\x00\x00\x00\x00");
    d.add(b"\x00\x00\x04\x08\x00\x00\x00\x00\x00");
    for id in Id::ALL {
        d.add(id.to_u16().to_be_bytes());
    }
    d.add_all([
        &b"\x7f\xff\xff\xff"[..],
        b"\x80\x00\x00\x00",
        b"\xff\xff\xff\xff",
        b"\x00\x00\xff\xff",
        b"\x00\x01\x00\x00",
        b"\x00\x00\x40\x00",
        b"\x00\xff\xff\xff",
        b"\x00\x00\x00\x00",
    ]);
    // hpack: :method GET, POST, :path /, :scheme http, https; a table
    // size update to 0 and to 4096; a literal with an indexed name
    d.add_all([
        &b"\x82"[..],
        b"\x83",
        b"\x84",
        b"\x86",
        b"\x87",
        b"\x20",
        b"\x3f\xe1\x1f",
        b"\x41",
        b"\x44",
        b"\x7f\x00",
    ]);
    for t in Token::ALL {
        let name = t.spelling();
        let name = name.strip_suffix(b":").unwrap_or(name);
        if name.is_empty() || name.contains(&b' ') || name == b"\r\n" {
            continue;
        }
        let Ok(len) = u8::try_from(name.len()) else {
            continue;
        };
        d.add(name);
        // literal with incremental indexing, and never indexed, new name
        d.add([&[0x40, len][..], name].concat());
        d.add([&[0x10, len][..], name].concat());
    }
    d.add_all([
        "GET",
        "POST",
        "CONNECT",
        "HEAD",
        "websocket",
        "http",
        "https",
        "trailers",
        "/",
    ]);
}

/// npro-login's words: the session's cookie and what parts a `Cookie`
/// header, the lws auth server's claims with numbers at a `u32`'s end,
/// the members and arguments the flow reads, and the names a page asks
/// its guard by.
fn login(d: &mut Dictionary) {
    d.add_all(["auth_session=", "auth_session", "; ", ";", "=", "\"", " "]);
    d.add_all(["\"pur\":", "\"sso\"", "\"sub\":", "\"uid\":", "\"sec\":"]);
    d.add_all(["\"grants\":{", "\"sai\":", "\"*\":", "\"exp\":", "\"did\":"]);
    // `{"alg":"` as a header's text, and a token's dots
    d.add_all(["eyJhbGciOiJ", ".", "4294967295", "4294967296", "-1"]);
    // a token request's answer, and a login come back
    d.add_all(["\"access_token\":", "\"token_type\":", "\"Bearer\""]);
    d.add_all(["code=", "state=", "error=", "&", "\n"]);
    d.add_all(["iss=https://auth.example"]);
    // what a page asks of its guard, and how a browser says whose it is
    d.add_all([
        "/.lws-login-status",
        "/.lws-login-start",
        "/.lws-login-logout",
    ]);
    d.add_all([
        "/lws-login.js",
        "/lws-login.css",
        "same-origin",
        "cross-site",
    ]);
    d.add_all(["https://", "http://"]);
}

/// ws frame heads: each opcode, final and not, masked as a client sends
/// and not, with the three length forms; RSV1, which permessage-deflate
/// sets; close codes; and the empty deflate block's tail.
fn ws(d: &mut Dictionary) {
    for op in [0x0, 0x1, 0x2, 0x3, 0x8, 0x9, 0xa, 0xb] {
        for fin in [0x80, 0x00] {
            for len in [0x00, 0x02, 0x7d, 0x7e, 0x7f] {
                d.add([fin | op, len]);
                d.add([fin | op, 0x80 | len]);
            }
        }
    }
    d.add_all([
        &b"\xc1"[..],
        b"\xc2",
        b"\x41",
        b"\xff\xff",
        b"\x00\x00\x00\x00\x00\x00\xff\xff",
        b"\x7f\xff\xff\xff\xff\xff\xff\xff",
        b"\x03\xe8",
        b"\x03\xe9",
        b"\x03\xea",
        b"\x03\xed",
        b"\x03\xee",
        b"\x03\xef",
        b"\x03\xf3",
        b"\x0b\xb8",
        b"\x13\x88",
        b"\x00\x00\xff\xff",
        b"\x02\x00",
        b"\xed\xa0\x80",
        b"\xf4\x90\x80\x80",
        b"\xef\xbf\xbf",
    ]);
}

/// The names in a set of vhosts: their own and their routes' paths, each
/// as a request line would carry it and as `Host:` would.
fn vhosts(d: &mut Dictionary, vs: &[Vhost<'_>]) {
    for v in vs {
        d.add(v.name);
        d.add(format!("Host: {}\r\n", v.name));
        if let Some(nf) = v.not_found {
            d.add(nf);
        }
        for r in v.routes {
            d.add(r.path);
            d.add(format!("GET {} HTTP/1.1\r\n", r.path));
            d.add(format!("{}/", r.path.trim_end_matches('/')));
        }
    }
}

impl Target {
    /// The target's dictionary, if its format has tokens worth one: the
    /// hashes and the plain bytes do not.
    ///
    /// ```
    /// use npro_fuzz::Target;
    ///
    /// for t in Target::ALL {
    ///     for e in t.dictionary().unwrap_or_default().entries() {
    ///         assert!(!e.is_empty() && e.len() <= npro_fuzz::MAX_ENTRY);
    ///     }
    /// }
    /// ```
    #[must_use]
    pub fn dictionary(self) -> Option<Dictionary> {
        let mut d = Dictionary::default();
        match self {
            Self::Utf8 | Self::Sha1 | Self::Base64 | Self::Transcript => return None,
            Self::H1Request | Self::H1Response => h1(&mut d),
            Self::Chunked => d.add_all(CHUNKED_WORDS),
            Self::Uri => d.add_all(URI_WORDS),
            Self::Json => d.add_all(JSON_WORDS),
            Self::Jwk => {
                use npro_jose::jwa::{Encryption, KeyManagement, Signing};
                use npro_jose::jwk::{KeyOp, Kty, Use};
                // a member's name as it is written, and each thing one
                // may say, as npro-jose spells them
                for m in npro_jose::Member::ALL {
                    d.add(format!("\"{m}\":"));
                }
                d.add_all([Kty::Oct, Kty::Rsa, Kty::Ec, Kty::Okp].map(Kty::name));
                d.add_all([Use::Sig, Use::Enc].map(Use::name));
                d.add_all(KeyOp::ALL.map(KeyOp::name));
                d.add_all(Signing::ALL.map(Signing::name));
                d.add_all(KeyManagement::ALL.map(KeyManagement::name));
                d.add_all(Encryption::ALL.map(Encryption::name));
                d.add_all([
                    "P-256", "P-384", "P-521", "Ed25519", "X25519", "Ed448", "X448",
                ]);
                // an exponent, a key of nothing, and padding to refuse
                d.add_all(["\"AQAB\"", "\"\"", "=", "\"keys\":[", "x5c"]);
                d.add_all(JSON_WORDS);
            }
            Self::Jws => {
                use npro_jose::jwa::{KeyManagement, Signing};
                for m in npro_jose::Member::ALL {
                    d.add(format!("\"{m}\":"));
                }
                d.add_all(Signing::ALL.map(Signing::name));
                // what is refused: no algorithm, a JWE's, an extension
                d.add_all(KeyManagement::ALL.map(KeyManagement::name));
                d.add_all(["none", "JWT", "\"header\":{", "[\"b64\"]", "false"]);
                // `{"alg":"` and `{}` as a header's text, a dot, padding
                d.add_all(["eyJhbGciOiJ", "e30", ".", "=", "1300819380", "1e9", "-1"]);
                d.add_all(JSON_WORDS);
            }
            Self::Jwe => {
                use npro_jose::jwa::{Encryption, KeyManagement, Signing};
                for m in npro_jose::Member::ALL {
                    d.add(format!("\"{m}\":"));
                }
                d.add_all(KeyManagement::ALL.map(KeyManagement::name));
                d.add_all(Encryption::ALL.map(Encryption::name));
                // what is refused: a JWS's algorithm, those npro has not,
                // compression, an extension
                d.add_all(Signing::ALL.map(Signing::name));
                d.add_all(["RSA1_5", "A128GCMKW", "PBES2-HS256+A128KW", "DEF"]);
                d.add_all(["\"epk\":{\"kty\":\"EC\",\"crv\":\"", "EC", "OKP"]);
                d.add_all(["P-256", "P-384", "P-521", "X25519"]);
                // `{"alg":"` and `{}` as a header's text, a dot, padding
                d.add_all(["eyJhbGciOiJ", "e30", ".", "..", "=", "\"\""]);
                d.add_all(JSON_WORDS);
            }
            Self::Login => {
                login(&mut d);
                d.add_all(JSON_WORDS);
            }
            Self::CertdistUpdate => {
                d.add_all(CERTDIST_WORDS);
                d.add_all(JSON_WORDS);
            }
            Self::CgiHead => d.add_all(CGI_WORDS),
            Self::WsServer | Self::WsClient | Self::WsPmd => ws(&mut d),
            Self::H2Hpack | Self::H2Server => h2(&mut d),
            Self::SsServer => {
                vhosts(&mut d, &crate::ss::H1_VHOSTS);
                vhosts(&mut d, &crate::ss::WS_VHOSTS);
                d.add_all(crate::ss::PROTOCOLS);
                h1(&mut d);
                ws(&mut d);
                h2(&mut d);
            }
            Self::Files => {
                use crate::files::{DOCS, FILES, VHOSTS, WWW};
                vhosts(&mut d, &VHOSTS);
                // each file as a request names it, under its route
                for (path, _) in FILES {
                    if let Some(p) = path.strip_prefix(DOCS.root) {
                        d.add(format!("/docs/{p}"));
                    } else if let Some(p) = path.strip_prefix(WWW.root) {
                        d.add(p);
                    }
                    d.add(path.rsplit('/').next().unwrap_or_default());
                }
                d.add(WWW.default);
                h1(&mut d);
            }
            Self::Xproto => {
                // the request is described, not written out: what helps
                // is what goes in its path and values
                vhosts(&mut d, &crate::xproto::VHOSTS);
                d.add_all(URI_WORDS);
            }
            Self::Proxy => {
                use crate::proxy::{UP, VHOSTS};
                vhosts(&mut d, &VHOSTS);
                d.add(UP.path);
                d.add(UP.host);
                h1(&mut d);
            }
        }
        Some(d)
    }
}
