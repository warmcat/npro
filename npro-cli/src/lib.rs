//! npro-cli: npro's utility, `npro`, and its runner.
//!
//! The utility is one program, server and client, whose server is
//! npro.rs' (docs/ss-design.md).  What it does is applications and
//! services, which know nothing of what carries them; this crate is what
//! carries them:
//!
//! - [`runner`]: the policy's listeners bound, the process' privileges
//!   dropped, and the streams carried by npro-io's threads adapter, with
//!   rustls over aws-lc for tls listeners;
//! - [`front`]: the server's application, answering each request from the
//!   service its route names: files, the proxy, a redirect, or a script;
//! - [`counter`]: a ws service whose every stream has a task, a thread
//!   that lives with it: the example of one, and what tests them;
//! - [`certdist`]: the certificate distribution client, its links kept
//!   up from the front, and what the server sends installed;
//! - [`policy`]: the policy from JSON, its layers merged, made into the
//!   types the runner and the front take;
//! - [`tls`]: a listener's certificate and key, by path, made into a
//!   config again when they change on disk;
//! - [`jose`]: the `jwk`, `jws` and `jwe` tools, which make keys, sign
//!   and verify, encrypt and decrypt, as C's `lws-crypto-*` do;
//! - [`login`]: a route's guard, which asks who is asking before the
//!   route's service sees a request, over npro-login;
//! - [`privileges`]: every capability dropped once the listeners are bound;
//! - [`random`]: npro's random from the tls provider's.
//!
//! The command, `npro`, is `src/main.rs`: `npro serve` serves everything
//! its policy says, and `npro jwk`, `jws` and `jwe` are the tools.

#![forbid(unsafe_code)]

pub mod certdist;
pub mod counter;
pub mod front;
pub mod jose;
pub mod login;
pub mod policy;
pub mod privileges;
pub mod random;
pub mod runner;
pub mod tls;
