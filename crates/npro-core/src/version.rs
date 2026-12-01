//! What version of npro this is.
//!
//! Every crate of npro comes from the one repository and carries the one
//! version, so what is said here is said of all of them.  The git commit
//! a program was built from is the program's to find, as `npro
//! --version` does (C's library has it as `LWS_BUILD_HASH`): npro's
//! crates have no build script to find it with.

/// npro's version, as its Cargo.toml has it.
///
/// ```
/// assert!(npro_core::version::VERSION.split('.').count() >= 3);
/// ```
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
