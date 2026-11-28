//! What a session's token says besides the registered claims: the lws
//! auth server's `pur`, `uid`, `sec` and `grants`.

use npro_json::{Config, Event, Parser, Storage};

use crate::{Claim, Error};

/// What a session's token is for, its `pur`: C's
/// `LWS_JWT_AUTH_PURPOSE_SSO`.  The auth server signs other things with
/// the same key, and none of them is a session.
pub const PURPOSE: &str = "sso";

/// The longest `sub`, a user's name: C's.
pub const SUB_MAX: usize = 127;

/// How far a grant goes: for the lws auth server, 1 is a user of the
/// service and 2 its admin.
///
/// ```
/// use npro_login::Level;
///
/// assert!(Level::new(2) > Level::new(1));
/// assert_eq!(Level::new(2).get(), 2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Level(u32);

impl Level {
    /// The level `n`.
    #[must_use]
    pub const fn new(n: u32) -> Self {
        Self(n)
    }

    /// Its number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// What a token grants of one service: by the service's own name, and
/// by `*`, which is every service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Granted {
    named: Option<Level>,
    any: Option<Level>,
}

impl Granted {
    /// The grant by the service's name.
    #[must_use]
    pub const fn named(&self) -> Option<Level> {
        self.named
    }

    /// The grant by `*`.
    #[must_use]
    pub const fn any(&self) -> Option<Level> {
        self.any
    }

    /// The level for the service: its own grant's, else `*`'s, as C's
    /// `lws_jwt_auth_query_grant()`.
    #[must_use]
    pub const fn level(&self) -> Option<Level> {
        match self.named {
            Some(level) => Some(level),
            None => self.any,
        }
    }
}

/// What a session's token says of its user, for one service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Session {
    uid: Option<u32>,
    sec: Option<u32>,
    granted: Granted,
}

/// A grant being read: whose it is.
#[derive(Clone, Copy)]
enum Of {
    /// The service's own.
    Named,
    /// `*`'s.
    Any,
    /// Another service's.
    Other,
}

/// Where in the payload the parse is.
#[derive(Clone, Copy)]
enum State {
    /// Before it.
    Start,
    /// Among its members: a name or its end is next.
    Members,
    /// The value of a claim read here is next.
    Value(Claim),
    /// Among the grants: a service's name or their end is next.
    Grants,
    /// A grant's level is next.
    Grant(Of),
    /// In the value of a member not read here, this many containers
    /// down.
    Skip { nesting: u8 },
    /// After it.
    Done,
}

/// What the token has said it is for, so far.
#[derive(Clone, Copy)]
enum Purpose {
    /// Nothing.
    Unsaid,
    /// A session.
    Session,
}

struct Reader<'r> {
    service: &'r str,
    state: State,
    purpose: Purpose,
    session: Session,
}

/// A number that is a `u32`.
fn number(claim: Claim, n: npro_json::Number<'_>) -> Result<u32, Error> {
    n.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::Type(claim))
}

impl Reader<'_> {
    fn value(&mut self, claim: Claim, event: Event<'_>) -> Result<(), Error> {
        match (claim, event) {
            (Claim::Pur, Event::String(pur)) => {
                if pur != PURPOSE {
                    return Err(Error::Purpose);
                }
                self.purpose = Purpose::Session;
            }
            (Claim::Uid, Event::Number(n)) => self.session.uid = Some(number(claim, n)?),
            (Claim::Sec, Event::Number(n)) => self.session.sec = Some(number(claim, n)?),
            (Claim::Grants, Event::ObjectStart) => {
                self.state = State::Grants;
                return Ok(());
            }
            (Claim::Pur | Claim::Sub | Claim::Uid | Claim::Sec | Claim::Grants, _) => {
                return Err(Error::Type(claim));
            }
        }
        self.state = State::Members;
        Ok(())
    }

    fn take(&mut self, event: Event<'_>) -> Result<(), Error> {
        match (self.state, event) {
            (State::Start, Event::ObjectStart) | (State::Grants, Event::ObjectEnd) => {
                self.state = State::Members;
            }
            (State::Members, Event::Name(name)) => {
                // `sub` is a registered claim, read with those
                self.state = [Claim::Pur, Claim::Uid, Claim::Sec, Claim::Grants]
                    .into_iter()
                    .find(|c| c.name() == name)
                    .map_or(State::Skip { nesting: 0 }, State::Value);
            }
            (State::Members, Event::ObjectEnd) => self.state = State::Done,
            (State::Start | State::Done | State::Members, _) => return Err(Error::Shape),
            (State::Value(claim), event) => self.value(claim, event)?,
            (State::Grants, Event::Name(name)) => {
                self.state = State::Grant(if name == self.service {
                    Of::Named
                } else if name == "*" {
                    Of::Any
                } else {
                    Of::Other
                });
            }
            (State::Grant(of), Event::Number(n)) => {
                let level = Some(Level(number(Claim::Grants, n)?));
                match of {
                    Of::Named => self.session.granted.named = level,
                    Of::Any => self.session.granted.any = level,
                    Of::Other => {}
                }
                self.state = State::Grants;
            }
            (State::Grants | State::Grant(_), _) => return Err(Error::Type(Claim::Grants)),
            (State::Skip { nesting }, Event::ObjectStart | Event::ArrayStart) => {
                self.state = State::Skip {
                    nesting: nesting.checked_add(1).ok_or(Error::Shape)?,
                };
            }
            (State::Skip { nesting }, Event::ObjectEnd | Event::ArrayEnd) => {
                let nesting = nesting.checked_sub(1).ok_or(Error::Shape)?;
                self.state = if nesting == 0 {
                    State::Members
                } else {
                    State::Skip { nesting }
                };
            }
            (State::Skip { nesting: 0 }, _) => self.state = State::Members,
            (State::Skip { .. }, _) => {}
        }
        Ok(())
    }
}

impl Session {
    /// What `payload`, a session token's, verified, says for `service`:
    /// its `uid`, its `sec`, and what it grants of the service.
    /// `scratch` is the JSON parser's.
    ///
    /// The token must say it is a session (`pur`, [`PURPOSE`]).  The
    /// grants are an object, a level by each service's name; every one
    /// of them must be a level, those of other services too.  Members
    /// not read here are passed over, whatever they are.
    ///
    /// ```
    /// use npro_login::{Level, Session};
    ///
    /// // as the lws auth server signs one
    /// let payload = br#"{"iss":"warmcat.com","pur":"sso","sub":"andy","uid":1,
    ///     "sec":3,"iat":1800000000,"auth_time":1800000000,"exp":1800086400,
    ///     "grants":{"sai":1,"*":2}}"#;
    /// let (mut token, mut names) = ([0u8; 64], [0u8; 128]);
    /// let scratch = npro_json::Storage { token: &mut token[..], names: &mut names[..] };
    /// let session = Session::read(payload, "sai", scratch)?;
    /// assert_eq!(session.uid(), Some(1));
    /// assert_eq!(session.granted().named(), Some(Level::new(1)));
    /// assert_eq!(session.granted().any(), Some(Level::new(2)));
    /// assert_eq!(session.granted().level(), Some(Level::new(1)));
    /// # Ok::<(), npro_login::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
    /// object; [`Error::Missing`] with [`Claim::Pur`], and
    /// [`Error::Purpose`] for a token that is for something else;
    /// [`Error::Type`] with the claim at fault.
    pub fn read(payload: &[u8], service: &str, scratch: Storage<&mut [u8]>) -> Result<Self, Error> {
        let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
        let mut reader = Reader {
            service,
            state: State::Start,
            purpose: Purpose::Unsaid,
            session: Self {
                uid: None,
                sec: None,
                granted: Granted::default(),
            },
        };
        let mut input = payload;
        while !input.is_empty() {
            let step = parser.next(input)?;
            input = input.get(step.consumed..).unwrap_or_default();
            match step.event {
                Some(event) => reader.take(event)?,
                None if step.consumed == 0 => break,
                None => {}
            }
        }
        if let Some(event) = parser.end()? {
            reader.take(event)?;
        }
        match reader.state {
            State::Done => {}
            State::Start
            | State::Members
            | State::Value(_)
            | State::Grants
            | State::Grant(_)
            | State::Skip { .. } => return Err(Error::Json(npro_json::ErrorKind::Incomplete)),
        }
        match reader.purpose {
            Purpose::Session => Ok(reader.session),
            Purpose::Unsaid => Err(Error::Missing(Claim::Pur)),
        }
    }

    /// The user's number at the auth server, if the token has it.
    #[must_use]
    pub const fn uid(&self) -> Option<u32> {
        self.uid
    }

    /// The epoch of the user's sessions at the auth server, which it
    /// raises to end them all, if the token has it.
    #[must_use]
    pub const fn sec(&self) -> Option<u32> {
        self.sec
    }

    /// What the token grants of the service asked about.
    #[must_use]
    pub const fn granted(&self) -> Granted {
        self.granted
    }
}
