//! Fuzz harnesses for npro, not published.
//!
//! Each target is a function taking the fuzzer's bytes.  It drives the code
//! under test with them and checks the result against an oracle: another
//! way of getting the same answer, or a property the answer must have.  A
//! disagreement is reported as a panic, which is how libFuzzer learns of a
//! finding; so is any panic in the code under test, since nothing reachable
//! from network data may panic.
//!
//! The same functions run in two places:
//!
//! - the libFuzzer targets in the separate `fuzz/` workspace, one per
//!   [`Target`], for coverage-guided campaigns (`scripts/fuzz.sh`);
//! - this crate's smoke tests, part of every `cargo test`, which run each
//!   target over its seeds and inputs from a fixed seed on every platform.
//!
//! Where a target needs to choose something beyond the bytes under test,
//! such as where to split them, the choice is taken from the input's first
//! byte, so libFuzzer explores it like any other part of the input.

#![forbid(unsafe_code)]

mod certdist;
mod cgi;
mod dict;
mod files;
mod h1;
mod h2;
mod h2_server;
mod json;
mod jwe;
mod jwk;
mod jws;
mod login;
mod proxy;
mod ss;
mod targets;
mod ws;
mod xproto;

pub use certdist::certdist_update;
pub use cgi::cgi_head;
pub use dict::{Dictionary, MAX_ENTRY};
pub use files::files;
pub use h1::{chunked, h1_request, h1_response, uri};
pub use h2::h2_hpack;
pub use h2_server::h2_server;
pub use json::json;
pub use jwe::jwe;
pub use jwk::jwk;
pub use jws::jws;
pub use login::login;
pub use proxy::proxy;
pub use ss::ss_server;
pub use targets::{base64, sha1, transcript, utf8};
pub use ws::{ws_client, ws_pmd, ws_server};
pub use xproto::xproto;

/// A fuzz target: its name is the libFuzzer target's, the seed directory's
/// under `fuzz/seeds/`, and the corpus's under `corpus-<name>`.
///
/// ```
/// use npro_fuzz::Target;
///
/// for t in Target::ALL {
///     t.run(b"");
/// }
/// assert_eq!(Target::Utf8.name(), "utf8");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// [`utf8`]: incremental UTF-8 validation against `core::str`.
    Utf8,
    /// [`sha1`]: SHA-1 fed in pieces against SHA-1 in one go.
    Sha1,
    /// [`base64`]: encoding against decoding, and buffers of every size;
    /// and base64url both ways.
    Base64,
    /// [`transcript`]: npro-test's transcript reader.
    Transcript,
    /// [`h1_request`]: the h1 head parser, as a server.
    H1Request,
    /// [`h1_response`]: the h1 head parser, as a client.
    H1Response,
    /// [`chunked`]: the chunked transfer coding's decoder.
    Chunked,
    /// [`uri`]: a URL parsed, or a reference resolved.
    Uri,
    /// [`json`]: a JSON document, as npro-json parses it.
    Json,
    /// [`jwk`]: a JSON Web Key, and a set of them, as npro-jose reads them.
    Jwk,
    /// [`jws`]: a JWS, compact and as JSON, its header and a JWT's claims,
    /// as npro-jose reads them.
    Jws,
    /// [`jwe`]: a JWE, compact and as JSON, and its header, as npro-jose
    /// reads them.
    Jwe,
    /// [`login`]: a request's cookies, a session's claims, a token
    /// request's answer and a login come back, as npro-login reads
    /// them, and its guard with nothing to verify by.
    Login,
    /// [`ws_server`]: the ws frame parser, as a server.
    WsServer,
    /// [`ws_client`]: the ws frame parser, as a client.
    WsClient,
    /// [`ws_pmd`]: the ws frame parser with permessage-deflate, as a
    /// server.
    WsPmd,
    /// [`ss_server`]: npro-ss's server streams, driven every which way.
    SsServer,
    /// [`files`]: npro-files serving requests from a tree in memory.
    Files,
    /// [`proxy`]: npro-proxy between a client and an origin both played.
    Proxy,
    /// [`cgi_head`]: a script's answer's head, as npro-cgi parses it.
    CgiHead,
    /// [`certdist_update`]: the distribution server's message, as
    /// npro-certdist parses it.
    CertdistUpdate,
    /// [`h2_hpack`]: h2 frames carrying hpack blocks, against a model
    /// decoder.
    H2Hpack,
    /// [`h2_server`]: the h2 server connection, its streams adopted and
    /// answered, driven by frames.
    H2Server,
    /// [`xproto`]: one request over h1 and over h2, which must mean the
    /// same.
    Xproto,
}

impl Target {
    /// Every target.
    pub const ALL: [Self; 24] = [
        Self::Utf8,
        Self::Sha1,
        Self::Base64,
        Self::Transcript,
        Self::H1Request,
        Self::H1Response,
        Self::Chunked,
        Self::Uri,
        Self::Json,
        Self::Jwk,
        Self::Jws,
        Self::Jwe,
        Self::Login,
        Self::WsServer,
        Self::WsClient,
        Self::WsPmd,
        Self::SsServer,
        Self::Files,
        Self::Proxy,
        Self::CgiHead,
        Self::CertdistUpdate,
        Self::H2Hpack,
        Self::H2Server,
        Self::Xproto,
    ];

    /// The target's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Utf8 => "utf8",
            Self::Sha1 => "sha1",
            Self::Base64 => "base64",
            Self::Transcript => "transcript",
            Self::H1Request => "h1-request",
            Self::H1Response => "h1-response",
            Self::Chunked => "chunked",
            Self::Uri => "uri",
            Self::Json => "json",
            Self::Jwk => "jwk",
            Self::Jws => "jws",
            Self::Jwe => "jwe",
            Self::Login => "login",
            Self::WsServer => "ws-server",
            Self::WsClient => "ws-client",
            Self::WsPmd => "ws-pmd",
            Self::SsServer => "ss-server",
            Self::Files => "files",
            Self::Proxy => "proxy",
            Self::CgiHead => "cgi-head",
            Self::CertdistUpdate => "certdist-update",
            Self::H2Hpack => "h2-hpack",
            Self::H2Server => "h2-server",
            Self::Xproto => "xproto",
        }
    }

    /// Runs the target over one input.
    ///
    /// # Panics
    ///
    /// On a finding: the code under test panicked, or disagreed with the
    /// target's oracle.
    pub fn run(self, data: &[u8]) {
        match self {
            Self::Utf8 => utf8(data),
            Self::Sha1 => sha1(data),
            Self::Base64 => base64(data),
            Self::Transcript => transcript(data),
            Self::H1Request => h1_request(data),
            Self::H1Response => h1_response(data),
            Self::Chunked => chunked(data),
            Self::Uri => uri(data),
            Self::Json => json(data),
            Self::Jwk => jwk(data),
            Self::Jws => jws(data),
            Self::Jwe => jwe(data),
            Self::Login => login(data),
            Self::WsServer => ws_server(data),
            Self::WsClient => ws_client(data),
            Self::WsPmd => ws_pmd(data),
            Self::SsServer => ss_server(data),
            Self::Files => files(data),
            Self::Proxy => proxy(data),
            Self::CgiHead => cgi_head(data),
            Self::CertdistUpdate => certdist_update(data),
            Self::H2Hpack => h2_hpack(data),
            Self::H2Server => h2_server(data),
            Self::Xproto => xproto(data),
        }
    }
}
