//! Why npro-login refused.

use core::fmt;

/// A claim of a session's token that npro-login reads itself: the
/// registered ones are [`npro_jose::jwt::Claims`]'.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Claim {
    /// `pur`: what the token is for.
    Pur,
    /// `sub`: who it is.
    Sub,
    /// `uid`: their number at the auth server.
    Uid,
    /// `sec`: the epoch of their sessions there.
    Sec,
    /// `grants`: what they may use, a level by each service's name.
    Grants,
}

impl Claim {
    /// Its name in the token.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pur => "pur",
            Self::Sub => "sub",
            Self::Uid => "uid",
            Self::Sec => "sec",
            Self::Grants => "grants",
        }
    }
}

impl fmt::Display for Claim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why npro-login refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A cookie's name is not one: 1 to 63 characters of a token.
    Cookie,
    /// A service's name is not one: 1 to [`crate::SERVICE_MAX`]
    /// printable characters, and not `*`, which is every service.
    Service,
    /// The key is not one to verify sessions with.
    Key(npro_jose::Error),
    /// The payload is not JSON as npro-json takes it.
    Json(npro_json::ErrorKind),
    /// The scratch storage is one the parser cannot use.
    Scratch,
    /// The payload is JSON and not an object.
    Shape,
    /// The claim is not the JSON type it must be, or not in its range.
    Type(Claim),
    /// The claim is not there.
    Missing(Claim),
    /// The claim is longer than npro takes, or has what a header may
    /// not.
    Unusable(Claim),
    /// The token is for something else: its `pur` is not
    /// [`crate::PURPOSE`].
    Purpose,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cookie => f.write_str("not a cookie's name"),
            Self::Service => f.write_str("not a service's name"),
            Self::Key(e) => write!(f, "the key: {e}"),
            Self::Json(kind) => write!(f, "not JSON: {kind}"),
            Self::Scratch => f.write_str("the scratch storage cannot be used"),
            Self::Shape => f.write_str("not one JSON object"),
            Self::Type(c) => write!(f, "\"{c}\" is not what it must be"),
            Self::Missing(c) => write!(f, "\"{c}\" is missing"),
            Self::Unusable(c) => write!(f, "\"{c}\" cannot be used"),
            Self::Purpose => f.write_str("the token is for something else"),
        }
    }
}

impl core::error::Error for Error {}

impl From<npro_json::Error> for Error {
    fn from(e: npro_json::Error) -> Self {
        Self::Json(e.kind())
    }
}
