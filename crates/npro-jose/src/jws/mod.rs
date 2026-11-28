//! JSON Web Signatures (RFC 7515): C's `lws_jws_*`.
//!
//! A key is made ready once, as a [`Verifier`] or a [`Signer`], and
//! says there which algorithms it is for.  A token is taken apart as a
//! [`Compact`], whose header says which key and which algorithm; it is
//! believed when [`Compact::verify`] has checked it against a verifier
//! that accepts that algorithm, and not before.

mod compact;
mod flattened;
pub(crate) mod header;
mod key;

pub use compact::{Compact, compact_len, sign};
pub use header::{Header, PROTECTED_MAX, TYPE_MAX};
pub use key::{Algs, Signer, Verifier, algs_of};
