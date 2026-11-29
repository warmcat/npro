//! Test support for npro, not published.
//!
//! C lws records connections driven through its sansIO half as
//! transcripts: the bytes in and out, what the application was given, and
//! when (`minimal-examples-lowlevel/api-tests/api-test-sansio` in the C
//! tree).  They are the byte-exact specification npro is checked against.
//! This crate reads them; copies of them, with where they came from, are in
//! this crate's `transcripts/` directory.
//!
//! Its tests hold npro to C's other oracles too, each in a directory with a
//! README saying where it came from: `states/`, C's connection state table
//! and what its test suite fired of it, and `h1/`, what C's h1 parser makes
//! of a corpus of heads and chunked bodies.
//!
//! And it holds a crypto backend to npro-gencrypto's traits:
//! [`gencrypto`], which a backend's own tests call, since no backend is
//! in npro's graph; npro-jose over that backend to the RFCs: [`jose`];
//! and npro-login's guard over it to what a session is: [`login`].
//!
//! And what any test needing files has them in: [`Scratch`], a directory
//! of its own that goes when the test does.

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    expect(
        unused_crate_dependencies,
        reason = "npro-core, npro-h1, npro-ws and npro-io are dev-dependencies for the tests in tests/, which the unit tests do not use"
    )
)]

pub mod gencrypto;
pub mod jose;
pub mod login;
mod scratch;
mod transcript;

pub use scratch::Scratch;
pub use transcript::{Error, MAX_BYTES, MAX_STEPS, Side, Step, StepKind, Transcript, vendored};
