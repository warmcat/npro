//! A JWS's protected header (RFC 7515 4): C's `lws_jws_parse_jose()`.

use npro_core::base64::{DecodeError, url};
use npro_json::{Config, Event, Parser, Storage};

use crate::json::{feed, finish};
use crate::jwa::Signing;
use crate::jwk::KID_MAX;
use crate::out::{self, Sink};
use crate::{Error, Member};

/// The most text a protected header is read from: a header is small
/// unless it carries certificates, and one that does is for something
/// that reads them.
pub const PROTECTED_MAX: usize = 4096;

/// The longest `typ` or `cty` npro takes.
pub const TYPE_MAX: usize = 128;

/// What a JWS's header says besides its algorithm, of what npro reads:
/// which key (`kid`), what the whole is (`typ`) and what its payload is
/// (`cty`).
///
/// ```
/// use npro_jose::jws::Header;
///
/// let header = Header::new().with_typ("JWT").with_kid("2026-11");
/// assert_eq!((header.typ(), header.kid(), header.cty()), (Some("JWT"), Some("2026-11"), None));
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Header<'s> {
    kid: Option<&'s str>,
    typ: Option<&'s str>,
    cty: Option<&'s str>,
}

impl<'s> Header<'s> {
    /// One that says nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            kid: None,
            typ: None,
            cty: None,
        }
    }

    /// With `kid`: the name of the key that signs.
    #[must_use]
    pub const fn with_kid(mut self, kid: &'s str) -> Self {
        self.kid = Some(kid);
        self
    }

    /// With `typ`: `JWT`, of a token.
    #[must_use]
    pub const fn with_typ(mut self, typ: &'s str) -> Self {
        self.typ = Some(typ);
        self
    }

    /// With `cty`.
    #[must_use]
    pub const fn with_cty(mut self, cty: &'s str) -> Self {
        self.cty = Some(cty);
        self
    }

    /// `kid`: which key signed, as whoever signed names it.
    #[must_use]
    pub const fn kid(&self) -> Option<&'s str> {
        self.kid
    }

    /// `typ`.
    #[must_use]
    pub const fn typ(&self) -> Option<&'s str> {
        self.typ
    }

    /// `cty`.
    #[must_use]
    pub const fn cty(&self) -> Option<&'s str> {
        self.cty
    }

    /// The header's JSON, signed by `alg`: its members in the order of
    /// their names, as a key's are.
    pub(crate) fn write<S: Sink>(&self, alg: Signing, to: &mut S) -> Result<(), Error> {
        to.put(b"{\"alg\":")?;
        out::string(to, alg.name())?;
        for (name, value) in [
            (Member::Cty, self.cty),
            (Member::Kid, self.kid),
            (Member::Typ, self.typ),
        ] {
            if let Some(value) = value {
                to.put(b",")?;
                out::string(to, name.name())?;
                to.put(b":")?;
                out::string(to, value)?;
            }
        }
        to.put(b"}")
    }
}

/// Where in the store something read is.
#[derive(Clone, Copy)]
struct Span {
    at: usize,
    len: usize,
}

/// Where in the header the parse is.
#[derive(Clone, Copy)]
enum State {
    /// Before it.
    Start,
    /// Among its members: a name or its end is next.
    Members,
    /// The value of a member npro reads is next.
    Value(Member),
    /// In the value of a member npro does not read, this many containers
    /// down.
    Skip { nesting: u8 },
    /// After it.
    Done,
}

/// A header being read, its strings into `store`.
struct Reader<'r> {
    store: &'r mut [u8],
    used: usize,
    state: State,
    alg: Option<Signing>,
    kid: Option<Span>,
    typ: Option<Span>,
    cty: Option<Span>,
}

/// The member of a header that a name is, if npro reads it.
fn member(name: &str) -> Option<Member> {
    [
        Member::Alg,
        Member::Kid,
        Member::Typ,
        Member::Cty,
        Member::Crit,
        Member::B64,
        Member::Zip,
    ]
    .into_iter()
    .find(|m| m.name() == name)
}

impl Reader<'_> {
    /// Keeps `text` in the store.
    fn keep(&mut self, m: Member, text: &str, max: usize) -> Result<Span, Error> {
        if text.len() > max {
            return Err(Error::TooLong(m));
        }
        let at = self.used;
        let end = at.checked_add(text.len()).ok_or(Error::BufferTooSmall)?;
        self.store
            .get_mut(at..end)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(text.as_bytes());
        self.used = end;
        Ok(Span {
            at,
            len: text.len(),
        })
    }

    /// The value of a member npro reads.
    fn value(&mut self, m: Member, event: Event<'_>) -> Result<(), Error> {
        match (m, event) {
            // `none` among them: what is not signed is not taken
            (Member::Alg, Event::String(name)) => {
                self.alg = Some(Signing::from_name(name).ok_or(Error::Unsupported(m))?);
            }
            (Member::Kid, Event::String(text)) => self.kid = Some(self.keep(m, text, KID_MAX)?),
            (Member::Typ, Event::String(text)) => self.typ = Some(self.keep(m, text, TYPE_MAX)?),
            (Member::Cty, Event::String(text)) => self.cty = Some(self.keep(m, text, TYPE_MAX)?),
            // RFC 7797: the payload is encoded, which is how it is
            // without this
            (Member::B64, Event::Bool(true)) => {}
            // an extension that must be understood, and none is; a
            // payload that is not encoded; compression, which no JWS has
            (Member::Crit | Member::Zip, _) | (Member::B64, Event::Bool(false)) => {
                return Err(Error::Unsupported(m));
            }
            (
                Member::Alg | Member::Kid | Member::Typ | Member::Cty | Member::B64,
                Event::ObjectStart
                | Event::ObjectEnd
                | Event::ArrayStart
                | Event::ArrayEnd
                | Event::Name(_)
                | Event::String(_)
                | Event::Number(_)
                | Event::Bool(_)
                | Event::Null,
            ) => return Err(Error::Type(m)),
            // `member` gives none of the others
            (
                Member::Kty
                | Member::Use
                | Member::KeyOps
                | Member::Crv
                | Member::X
                | Member::Y
                | Member::D
                | Member::N
                | Member::E
                | Member::P
                | Member::Q
                | Member::Dp
                | Member::Dq
                | Member::Qi
                | Member::K
                | Member::Oth
                | Member::Keys
                | Member::Protected
                | Member::Payload
                | Member::Signature
                | Member::Signatures
                | Member::Iss
                | Member::Sub
                | Member::Aud
                | Member::Exp
                | Member::Nbf
                | Member::Iat
                | Member::Jti,
                _,
            ) => return Err(Error::Shape),
        }
        self.state = State::Members;
        Ok(())
    }

    fn take(&mut self, event: Event<'_>) -> Result<(), Error> {
        match (self.state, event) {
            (State::Start, Event::ObjectStart) => self.state = State::Members,
            (State::Members, Event::Name(name)) => {
                self.state = member(name).map_or(State::Skip { nesting: 0 }, State::Value);
            }
            (State::Members, Event::ObjectEnd) => self.state = State::Done,
            (State::Start | State::Done | State::Members, _) => return Err(Error::Shape),
            (State::Value(m), event) => self.value(m, event)?,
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

/// How much header text is decoded at a time: whole groups of four.
const PIECE: usize = 64;

/// A header that was read: its algorithm, and where in the store its
/// strings are.
#[derive(Clone, Copy)]
pub(crate) struct Scanned {
    pub(crate) alg: Signing,
    kid: Option<Span>,
    typ: Option<Span>,
    cty: Option<Span>,
    /// How much of the store they took, from its front.
    pub(crate) used: usize,
}

impl Scanned {
    /// The header, its strings out of `store`, which is what it was
    /// read into.
    pub(crate) fn header<'s>(&self, store: &'s [u8]) -> Result<Header<'s>, Error> {
        let text = |span: Option<Span>| -> Result<Option<&'s str>, Error> {
            let Some(Span { at, len }) = span else {
                return Ok(None);
            };
            let end = at.checked_add(len).ok_or(Error::BufferTooSmall)?;
            let bytes = store.get(at..end).ok_or(Error::BufferTooSmall)?;
            // it was a string when it was put there
            core::str::from_utf8(bytes)
                .map(Some)
                .map_err(|_| Error::Shape)
        };
        Ok(Header {
            kid: text(self.kid)?,
            typ: text(self.typ)?,
            cty: text(self.cty)?,
        })
    }
}

/// Reads the header that `protected` is the base64url of: its
/// algorithm, and what else npro reads, the strings kept in `store`.
///
/// The JSON is parsed as it is decoded, and held nowhere.
pub(crate) fn scan(
    protected: &[u8],
    store: &mut [u8],
    scratch: Storage<&mut [u8]>,
) -> Result<Scanned, Error> {
    const M: Member = Member::Protected;
    if protected.len() > PROTECTED_MAX {
        return Err(Error::TooLong(M));
    }
    let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
    let mut reader = Reader {
        store,
        used: 0,
        state: State::Start,
        alg: None,
        kid: None,
        typ: None,
        cty: None,
    };
    let mut take = |event: Event<'_>| reader.take(event);
    for piece in protected.chunks(PIECE) {
        let mut json = [0u8; 48];
        let n = match url::decode(piece, &mut json) {
            Ok(n) => n,
            Err(
                DecodeError::Symbol(_)
                | DecodeError::Length
                | DecodeError::Trailing
                | DecodeError::BufferTooSmall,
            ) => return Err(Error::Encoding(M)),
        };
        feed(&mut parser, json.get(..n).unwrap_or_default(), &mut take)?;
    }
    finish(&mut parser, &mut take)?;
    match reader.state {
        State::Done => {}
        State::Start | State::Members | State::Value(_) | State::Skip { .. } => {
            return Err(Error::Json(npro_json::ErrorKind::Incomplete));
        }
    }
    Ok(Scanned {
        alg: reader.alg.ok_or(Error::Missing(Member::Alg))?,
        kid: reader.kid,
        typ: reader.typ,
        cty: reader.cty,
        used: reader.used,
    })
}
