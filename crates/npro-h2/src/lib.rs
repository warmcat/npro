//! npro-h2: HTTP/2 for npro, sans-IO.
//!
//! The port of C libwebsockets' h2 role (`lib/sansio/h2`), as
//! docs/port-plan.md's phase 2 lays it out:
//!
//! - [`frame`]: the frames (RFC 9113 4): their header, types, flags and
//!   error codes, and the fixed-size payloads, read from and written into
//!   the caller's bytes;
//! - [`settings`]: the SETTINGS parameters, ours and the peer's, with C's
//!   stock values and its checks on what the peer sends, and the
//!   `HTTP2-Settings` of an h2c upgrade;
//! - [`huffman`]: hpack's Huffman decoding (RFC 7541 Appendix B);
//! - [`hpack`]: the decoder into a stream's header table, its dynamic
//!   table in the caller's storage, and the encoder;
//! - [`server`]: a server connection and its streams.
//!
//! The connection itself, the frames, SETTINGS, header blocks, flow
//! control and each stream's h2 state, is one implementation for either
//! end (the private `conn`), as C's parser is; `server` is what a server
//! makes of it.
//!
//! Nothing here owns a socket or reads a clock: bytes come in as the
//! caller's slices, output goes into the caller's buffer, and time is a
//! value passed in.

#![no_std]
#![forbid(unsafe_code)]

mod conn;
pub mod frame;
pub mod hpack;
pub mod huffman;
pub mod server;
pub mod settings;

/// A connection error: the GOAWAY's code and the reason C sends as its
/// debug data, which the protocol's verdicts carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnError {
    /// The code.
    pub code: frame::ErrorCode,
    /// The reason.
    pub reason: &'static str,
}

impl core::fmt::Display for ConnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl core::error::Error for ConnError {}
