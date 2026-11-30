//! Who an `OpenID` Connect provider says logged in: its ID token,
//! checked (`OpenID` Connect Core 3.1.3.7).
//!
//! The lws auth server's token is the session itself, and says what its
//! user is granted.  Another's provider (Google's, a Keycloak) knows
//! nothing of this site's services: what comes of a login there is an
//! *ID token*, a JWT the provider signs saying who logged in, for this
//! client and this login only.  It is read once, when the login comes
//! back ([`check`]), and what it says is who the session then made
//! here is for ([`crate::Minter`]).
//!
//! A provider signs with keys it changes when it likes, published as a
//! JWK Set, and a token's header names the one that signed it
//! ([`kid`]): finding the set, and the key in it, is the caller's, who
//! has the network; [`verifier`] makes a key ready.

use npro_gencrypto::Crypto;
use npro_jose::jwa::Signing;
use npro_jose::jwk::Jwk;
use npro_jose::jws::{Algs, Compact, Verifier};
use npro_jose::jwt::{self, Expect, NumericDate};
use npro_json::{Config, Event, Parser, Storage};

use crate::guard::{Sub, Work};
use crate::{Claim, Error};

/// The algorithms an ID token is taken by: those with a public key.
/// One signed by HMAC, with the client's secret as the key (which
/// `OpenID` Connect allows a provider), is not taken: the secret would
/// then be something that could forge a login.
pub const ALGS: Algs = Algs::of(&[
    Signing::Rs256,
    Signing::Rs384,
    Signing::Rs512,
    Signing::Es256,
    Signing::Es384,
    Signing::Es512,
    Signing::Ps256,
    Signing::Ps384,
    Signing::Ps512,
    Signing::EdDsa,
]);

/// The algorithms no ID token is taken by, whatever key is offered.
const HMACS: Algs = Algs::of(&[Signing::Hs256, Signing::Hs384, Signing::Hs512]);

/// Which of an ID token's claims is the name someone is known by here:
/// what a session is made for, what the policy grants to, and what goes
/// onward in `x-lws-login-sub`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Names {
    /// `sub`: the provider's own name for them, which never changes
    /// and is often only a number.
    Sub,
    /// `email`, in lower case, and only if the provider says it has
    /// verified it (`email_verified`): an address anyone may claim is
    /// nobody's name.  It needs `email` in the client's scope.
    Email,
}

/// The provider, as an ID token must show it, and this site as its
/// client.
///
/// ```
/// use npro_login::openid::{Names, Provider};
///
/// let google = Provider::new("https://accounts.google.com", "an-id.apps.example")?
///     .with_names(Names::Email)
///     .with_leeway(5);
/// # let _ = google;
/// # Ok::<(), npro_login::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Provider<'p> {
    issuer: &'p str,
    client_id: &'p str,
    names: Names,
    leeway: u32,
}

impl<'p> Provider<'p> {
    /// The provider whose tokens' `iss` is `issuer`, exactly, of which
    /// this site is the client `client_id`.  People are named by their
    /// `sub`.
    ///
    /// # Errors
    ///
    /// [`Error::Client`] unless both are visible ASCII.
    pub fn new(issuer: &'p str, client_id: &'p str) -> Result<Self, Error> {
        let visible =
            |text: &str| !text.is_empty() && text.bytes().all(|b| matches!(b, 0x21..=0x7e));
        if !visible(issuer) || !visible(client_id) {
            return Err(Error::Client);
        }
        Ok(Self {
            issuer,
            client_id,
            names: Names::Sub,
            leeway: 0,
        })
    }

    /// People are named by this claim.
    #[must_use]
    pub const fn with_names(mut self, names: Names) -> Self {
        self.names = names;
        self
    }

    /// A token is taken this many seconds past its end, for the
    /// provider's clock.
    #[must_use]
    pub const fn with_leeway(mut self, secs: u32) -> Self {
        self.leeway = secs;
        self
    }

    /// Its issuer.
    #[must_use]
    pub const fn issuer(&self) -> &'p str {
        self.issuer
    }
}

/// Someone a provider says logged in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Identified {
    name: Sub,
    exp: NumericDate,
}

impl Identified {
    /// Who: the claim the provider's [`Names`] chose.
    #[must_use]
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    /// When the ID token ends.  It is not when a session must: that is
    /// this site's to say.
    #[must_use]
    pub const fn exp(&self) -> NumericDate {
        self.exp
    }
}

/// Which of the provider's keys signed `id_token`: its header's `kid`,
/// kept in `store`, or `None` if it names none, which a provider with
/// one key may leave out.  Nothing is verified by this: it is what says
/// which key to verify with.
///
/// # Errors
///
/// [`Error::Key`] with why, if it is not a compact JWS with a header
/// npro takes.
pub fn kid<'s>(
    id_token: &[u8],
    store: &'s mut [u8],
    scratch: Storage<&mut [u8]>,
) -> Result<Option<&'s str>, Error> {
    let jws = Compact::parse(id_token).map_err(Error::Key)?;
    let (_, header) = jws.header(store, scratch).map_err(Error::Key)?;
    Ok(header.kid())
}

/// `key`, one of a provider's, made ready to verify its ID tokens by:
/// only by an algorithm of [`ALGS`] that the key's type does.
///
/// # Errors
///
/// [`Error::Key`]: a symmetric key, or one the library will not have,
/// or whose `use` is not signatures.
pub fn verifier<'k, C: Crypto>(c: &C, key: &Jwk<'k>) -> Result<Verifier<'k, C>, Error> {
    Verifier::new(c, key, ALGS).map_err(Error::Key)
}

/// Where in the payload the parse is.
#[derive(Clone, Copy)]
enum State {
    Start,
    Members,
    Value(Claim),
    Skip { nesting: u8 },
    Done,
}

/// Whether the provider says the address is theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Verified {
    Unsaid,
    No,
    Yes,
}

/// Whether a claim that must be a given text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Presented {
    /// The token has not the claim.
    Absent,
    /// It has, and it is something else.
    Other,
    /// It is what it must be.
    Same,
}

impl Presented {
    fn of(got: &str, want: &str) -> Self {
        if got == want { Self::Same } else { Self::Other }
    }
}

/// What an ID token says besides the registered claims, of what
/// [`check`] holds it to: whether it is of a given login and for a
/// given client, and the address it gives.  [`check`] reads it of a
/// token it has verified; read of anything else, it is what somebody
/// wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Said {
    nonce: Presented,
    azp: Presented,
    email: Option<Sub>,
    verified: Verified,
}

impl Said {
    /// What `payload`, an ID token's, says: whether its `nonce` is
    /// `nonce` and its `azp` is `client_id`, its `email` in lower
    /// case, and its `email_verified`.  Members not read here are
    /// passed over, whatever they are.  `scratch` is the JSON
    /// parser's, its `token` to hold the payload's longest string.
    ///
    /// ```
    /// use npro_login::openid::{Presented, Said};
    ///
    /// let payload = br#"{"iss":"https://accounts.example","azp":"an-id","aud":"an-id",
    ///     "sub":"1101","email":"Andy@Example.com","email_verified":true,
    ///     "nonce":"n-0S6_WzA2Mj","iat":1800000000,"exp":1800003600}"#;
    /// let (mut token, mut names) = ([0u8; 64], [0u8; 128]);
    /// let scratch = npro_json::Storage { token: &mut token[..], names: &mut names[..] };
    /// let said = Said::read(payload, "n-0S6_WzA2Mj", "another-id", scratch)?;
    /// assert_eq!(said.nonce(), Presented::Same);
    /// assert_eq!(said.azp(), Presented::Other);
    /// assert_eq!(said.email(), Some("andy@example.com"));
    /// assert_eq!(said.email_verified(), Some(true));
    /// # Ok::<(), npro_login::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
    /// object; [`Error::Type`] with the claim that is not what it must
    /// be; [`Error::Unusable`] with [`Claim::Email`] for an address no
    /// header can carry.
    pub fn read(
        payload: &[u8],
        nonce: &str,
        client_id: &str,
        scratch: Storage<&mut [u8]>,
    ) -> Result<Self, Error> {
        read(payload, nonce, client_id, scratch)
    }

    /// Whether its `nonce` is the login's.
    #[must_use]
    pub const fn nonce(&self) -> Presented {
        self.nonce
    }

    /// Whether its `azp`, the client it was made for, is this one.
    #[must_use]
    pub const fn azp(&self) -> Presented {
        self.azp
    }

    /// Its `email`, in lower case.
    #[must_use]
    pub fn email(&self) -> Option<&str> {
        self.email.as_ref().map(Sub::as_str)
    }

    /// Its `email_verified`, if it says.
    #[must_use]
    pub const fn email_verified(&self) -> Option<bool> {
        match self.verified {
            Verified::Unsaid => None,
            Verified::No => Some(false),
            Verified::Yes => Some(true),
        }
    }
}

fn read(
    payload: &[u8],
    nonce: &str,
    client_id: &str,
    scratch: Storage<&mut [u8]>,
) -> Result<Said, Error> {
    let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
    let mut state = State::Start;
    let mut said = Said {
        nonce: Presented::Absent,
        azp: Presented::Absent,
        email: None,
        verified: Verified::Unsaid,
    };
    let mut input = payload;
    loop {
        let step = parser.next(input)?;
        input = input.get(step.consumed..).unwrap_or_default();
        let event = match step.event {
            Some(event) => event,
            None if step.consumed == 0 || input.is_empty() => match parser.end()? {
                Some(event) => event,
                None => break,
            },
            None => continue,
        };
        state = match (state, event) {
            (State::Start, Event::ObjectStart) => State::Members,
            (State::Members, Event::Name(name)) => {
                [Claim::Nonce, Claim::Azp, Claim::Email, Claim::EmailVerified]
                    .into_iter()
                    .find(|c| c.name() == name)
                    .map_or(State::Skip { nesting: 0 }, State::Value)
            }
            (State::Members, Event::ObjectEnd) => State::Done,
            (State::Start | State::Members | State::Done, _) => return Err(Error::Shape),
            (State::Value(Claim::Nonce), Event::String(text)) => {
                said.nonce = Presented::of(text, nonce);
                State::Members
            }
            (State::Value(Claim::Azp), Event::String(text)) => {
                said.azp = Presented::of(text, client_id);
                State::Members
            }
            (State::Value(Claim::Email), Event::String(text)) => {
                said.email = Some(Sub::lowered(text).ok_or(Error::Unusable(Claim::Email))?);
                State::Members
            }
            (State::Value(Claim::EmailVerified), Event::Bool(is)) => {
                said.verified = if is { Verified::Yes } else { Verified::No };
                State::Members
            }
            (State::Value(claim), _) => return Err(Error::Type(claim)),
            (State::Skip { nesting }, Event::ObjectStart | Event::ArrayStart) => State::Skip {
                nesting: nesting.checked_add(1).ok_or(Error::Shape)?,
            },
            (State::Skip { nesting }, Event::ObjectEnd | Event::ArrayEnd) => {
                match nesting.checked_sub(1).ok_or(Error::Shape)? {
                    0 => State::Members,
                    nesting => State::Skip { nesting },
                }
            }
            (State::Skip { nesting: 0 }, _) => State::Members,
            (State::Skip { nesting }, _) => State::Skip { nesting },
        };
    }
    match state {
        State::Done => Ok(said),
        State::Start | State::Members | State::Value(_) | State::Skip { .. } => {
            Err(Error::Json(npro_json::ErrorKind::Incomplete))
        }
    }
}

/// Whether `id_token` is `provider`'s word that someone logged in, by
/// the login whose authorize request carried `nonce`
/// ([`crate::flow::Returned::nonce`]), at `now`: who, if it is.
/// `verifier` is the key the token's [`kid`] names, by [`verifier`].
///
/// It is held to `OpenID` Connect Core 3.1.3.7: signed by the key, by
/// an algorithm of [`ALGS`]; its `iss` the provider's, exactly; this
/// client among its `aud`, and its `azp`, which it must have if there
/// are other audiences, this client too; not ended (`exp`), and saying
/// when it was made (`iat`); and its `nonce` the login's.  Then it must
/// name someone: a `sub`, always, and for [`Names::Email`] an `email`
/// with `email_verified` true.  A name is one a header can carry, as
/// [`crate::SUB_MAX`] has it.
///
/// # Errors
///
/// [`Error::Key`] with why the token does not verify, or is not for
/// here and now; [`Error::Nonce`] if it is another login's;
/// [`Error::Missing`], [`Error::Type`] and [`Error::Unusable`] with
/// the claim at fault; [`Error::Json`], [`Error::Shape`].
pub fn check<C: Crypto>(
    c: &C,
    verifier: &Verifier<'_, C>,
    provider: &Provider<'_>,
    id_token: &[u8],
    nonce: &str,
    now: NumericDate,
    work: &mut Work<'_>,
) -> Result<Identified, Error> {
    if !verifier.accepts().and(HMACS).is_empty() {
        return Err(Error::Key(npro_jose::Error::Algorithm));
    }
    let expect = Expect::at(now)
        .with_iss(provider.issuer)
        .with_aud(provider.client_id)
        .with_leeway(provider.leeway);
    let scratch = Storage {
        token: &mut *work.json.token,
        names: &mut *work.json.names,
    };
    let token = jwt::validate(c, verifier, id_token, &expect, &mut *work.out, scratch)
        .map_err(Error::Key)?;
    let claims = token.claims;
    // validated, so it has one
    let exp = claims.exp().ok_or(Error::Shape)?;
    claims.iat().ok_or(Error::Missing(Claim::Iat))?;
    let sub = claims.sub().ok_or(Error::Missing(Claim::Sub))?;
    let others = claims.aud().any(|aud| aud != provider.client_id);
    let said = read(
        token.payload,
        nonce,
        provider.client_id,
        Storage {
            token: &mut *work.json.token,
            names: &mut *work.json.names,
        },
    )?;
    match said.nonce {
        Presented::Same => {}
        Presented::Absent | Presented::Other => return Err(Error::Nonce),
    }
    match said.azp {
        Presented::Same => {}
        Presented::Absent if !others => {}
        Presented::Absent => return Err(Error::Missing(Claim::Azp)),
        Presented::Other => return Err(Error::Unusable(Claim::Azp)),
    }
    let name = match provider.names {
        Names::Sub => Sub::new(sub).ok_or(Error::Unusable(Claim::Sub))?,
        Names::Email => match (said.email, said.verified) {
            (Some(email), Verified::Yes) => email,
            (None, _) => return Err(Error::Missing(Claim::Email)),
            (Some(_), Verified::Unsaid) => return Err(Error::Missing(Claim::EmailVerified)),
            (Some(_), Verified::No) => return Err(Error::Unusable(Claim::EmailVerified)),
        },
    };
    Ok(Identified { name, exp })
}
