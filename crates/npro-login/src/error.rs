//! Why npro-login refused.

use core::fmt;

/// A claim of a session's token, or of an `OpenID` provider's ID token,
/// that npro-login reads itself or holds the token to: the registered
/// ones are read by [`npro_jose::jwt::Claims`].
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
    /// `iat`: when an ID token was made.
    Iat,
    /// `nonce`: the login an ID token is of.
    Nonce,
    /// `azp`: the client an ID token was made for, where it has more
    /// audiences than that.
    Azp,
    /// `email`: their address.
    Email,
    /// `email_verified`: whether the provider knows the address is
    /// theirs.
    EmailVerified,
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
            Self::Iat => "iat",
            Self::Nonce => "nonce",
            Self::Azp => "azp",
            Self::Email => "email",
            Self::EmailVerified => "email_verified",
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
    /// The crypto library would not, or has not what was asked of it.
    Crypto(npro_gencrypto::Error),
    /// What is written does not fit where it is to go.
    TooLong,
    /// An oauth2 client's own details are not ones to send: its urls,
    /// its id.
    Client,
    /// Where a login is to return is not a path on this site.
    Back,
    /// What came back from the auth server is not its callback: no
    /// code, no state, or an argument twice.
    Callback,
    /// The auth server sent an error in place of a code: the login
    /// was refused, or given up.
    Denied,
    /// The callback's `iss` is not the auth server.
    Issuer,
    /// The callback is for no login begun here by this browser, or
    /// for one that took too long.
    State,
    /// The auth server's answer has no token to take.
    Token,
    /// An ID token is not of the login that came back: its `nonce` is
    /// another's, or it has none.
    Nonce,
    /// A session made here grants more services than
    /// [`crate::GRANTS_MAX`].
    Grants,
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
            Self::Crypto(e) => write!(f, "the crypto library: {e}"),
            Self::TooLong => f.write_str("it does not fit"),
            Self::Client => f.write_str("not an oauth2 client's details"),
            Self::Back => f.write_str("not a path on this site to return to"),
            Self::Callback => f.write_str("not the auth server's callback"),
            Self::Denied => f.write_str("the auth server refused the login"),
            Self::Issuer => f.write_str("the callback is not from the auth server"),
            Self::State => f.write_str("no login begun here, or one that took too long"),
            Self::Token => f.write_str("the auth server's answer has no token"),
            Self::Nonce => f.write_str("the ID token is of another login"),
            Self::Grants => f.write_str("more grants than a session made here has"),
        }
    }
}

impl core::error::Error for Error {}

impl From<npro_json::Error> for Error {
    fn from(e: npro_json::Error) -> Self {
        Self::Json(e.kind())
    }
}
