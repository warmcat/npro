//! A JWE's protected header (RFC 7516 4): C's `lws_jwe_parse_jose()`.

use npro_core::base64::{DecodeError, url};
use npro_gencrypto::{Curve, EcPublic};
use npro_json::{Config, Event, Parser, Storage};

use super::key::{Ephemeral, PARTY_MAX};
use crate::json::parse_b64;
use crate::jwa::{Encryption, KeyManagement};
use crate::jwk::{KID_MAX, Kty};
use crate::jws::{Header, PROTECTED_MAX, TYPE_MAX};
use crate::out::{self, Sink};
use crate::{Error, Member};

/// What a JWE's protected header says: how its content key is come by
/// (`alg`), what that encrypts the content with (`enc`), and the rest
/// that npro reads.  It is the JWE's own word, and nothing has vouched
/// for it until the JWE has decrypted.
///
/// It is had of [`super::Compact::header`]; see there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protected<'s> {
    alg: KeyManagement,
    enc: Encryption,
    header: Header<'s>,
    apu: &'s [u8],
    apv: &'s [u8],
    epk: Option<Ephemeral>,
}

impl<'s> Protected<'s> {
    /// `alg`: how the content key is come by.
    #[must_use]
    pub const fn alg(&self) -> KeyManagement {
        self.alg
    }

    /// `enc`: what the content is encrypted by.
    #[must_use]
    pub const fn enc(&self) -> Encryption {
        self.enc
    }

    /// `kid`, `typ` and `cty`: which key, and what is inside.
    #[must_use]
    pub const fn header(&self) -> Header<'s> {
        self.header
    }

    /// `apu`, decoded: what a key agreement knows of the sender.  Empty
    /// if there is none.
    #[must_use]
    pub const fn apu(&self) -> &'s [u8] {
        self.apu
    }

    /// `apv`, decoded: what a key agreement knows of the recipient.
    #[must_use]
    pub const fn apv(&self) -> &'s [u8] {
        self.apv
    }

    /// `epk`: the sender's key for a key agreement, if the header has
    /// one.
    #[must_use]
    pub fn epk(&self) -> Option<EcPublic<'_>> {
        self.epk.as_ref().and_then(|epk| epk.public().ok())
    }

    /// `epk`, as it was read.
    pub(super) const fn ephemeral(&self) -> Option<&Ephemeral> {
        self.epk.as_ref()
    }
}

/// The header's JSON: its members in the order of their names, as a
/// key's are.
pub(super) fn write<S: Sink>(
    header: &Header<'_>,
    alg: KeyManagement,
    enc: Encryption,
    (apu, apv): (&[u8], &[u8]),
    epk: Option<&Ephemeral>,
    to: &mut S,
) -> Result<(), Error> {
    /// A member after another, whose value is text.
    fn text<S: Sink>(to: &mut S, m: Member, value: Option<&str>) -> Result<(), Error> {
        let Some(value) = value else { return Ok(()) };
        to.put(b",")?;
        out::string(to, m.name())?;
        to.put(b":")?;
        out::string(to, value)
    }
    /// A member after another, whose value is base64url.
    fn bytes<S: Sink>(to: &mut S, m: Member, value: &[u8]) -> Result<(), Error> {
        to.put(b",")?;
        out::string(to, m.name())?;
        to.put(b":")?;
        out::b64(to, value)
    }
    to.put(b"{\"alg\":")?;
    out::string(to, alg.name())?;
    if !apu.is_empty() {
        bytes(to, Member::Apu, apu)?;
    }
    if !apv.is_empty() {
        bytes(to, Member::Apv, apv)?;
    }
    text(to, Member::Cty, header.cty())?;
    text(to, Member::Enc, Some(enc.name()))?;
    if let Some(epk) = epk {
        to.put(b",\"epk\":{\"crv\":")?;
        out::string(to, epk.curve().name())?;
        text(to, Member::Kty, Some(Kty::Ec.name()))?;
        bytes(to, Member::X, epk.x())?;
        bytes(to, Member::Y, epk.y())?;
        to.put(b"}")?;
    }
    text(to, Member::Kid, header.kid())?;
    text(to, Member::Typ, header.typ())?;
    to.put(b"}")
}

/// A member of the header that npro reads.
#[derive(Clone, Copy)]
enum Field {
    Alg,
    Enc,
    Kid,
    Typ,
    Cty,
    Apu,
    Apv,
    Epk,
    Crit,
    Zip,
}

impl Field {
    const ALL: [Self; 10] = [
        Self::Alg,
        Self::Enc,
        Self::Kid,
        Self::Typ,
        Self::Cty,
        Self::Apu,
        Self::Apv,
        Self::Epk,
        Self::Crit,
        Self::Zip,
    ];

    const fn member(self) -> Member {
        match self {
            Self::Alg => Member::Alg,
            Self::Enc => Member::Enc,
            Self::Kid => Member::Kid,
            Self::Typ => Member::Typ,
            Self::Cty => Member::Cty,
            Self::Apu => Member::Apu,
            Self::Apv => Member::Apv,
            Self::Epk => Member::Epk,
            Self::Crit => Member::Crit,
            Self::Zip => Member::Zip,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.member().name() == name)
    }
}

/// A member of `epk` that npro reads: a public key on a P curve.
#[derive(Clone, Copy)]
enum EpkField {
    Kty,
    Crv,
    X,
    Y,
}

impl EpkField {
    const ALL: [Self; 4] = [Self::Kty, Self::Crv, Self::X, Self::Y];

    const fn member(self) -> Member {
        match self {
            Self::Kty => Member::Kty,
            Self::Crv => Member::Crv,
            Self::X => Member::X,
            Self::Y => Member::Y,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.member().name() == name)
    }
}

/// Where in the store something read is.
#[derive(Clone, Copy)]
struct Span {
    at: usize,
    len: usize,
}

/// A coordinate of `epk`, as long as it came.
#[derive(Clone, Copy)]
struct Coordinate {
    bytes: [u8; Curve::MAX_LEN],
    len: usize,
}

impl Coordinate {
    fn as_slice(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// What has been read of `epk`.
#[derive(Clone, Copy)]
struct Epk {
    kty: Option<Kty>,
    crv: Option<Curve>,
    x: Option<Coordinate>,
    y: Option<Coordinate>,
}

impl Epk {
    /// The key it is, if it is all of one.
    fn key(&self) -> Result<Ephemeral, Error> {
        match self.kty.ok_or(Error::Missing(Member::Kty))? {
            Kty::Ec => {}
            // an agreement on Curve25519 is not one npro makes
            Kty::Oct | Kty::Rsa | Kty::Okp => return Err(Error::Unsupported(Member::Kty)),
        }
        let curve = self.crv.ok_or(Error::Missing(Member::Crv))?;
        let x = self.x.ok_or(Error::Missing(Member::X))?;
        let y = self.y.ok_or(Error::Missing(Member::Y))?;
        Ephemeral::new(curve, x.as_slice(), y.as_slice())
    }
}

/// Where in the header the parse is.
#[derive(Clone, Copy)]
enum State {
    /// Before it.
    Start,
    /// Among its members: a name or its end is next.
    Members,
    /// The value of a member npro reads is next.
    Value(Field),
    /// In the value of a member npro does not read, this many containers
    /// down.
    Skip { nesting: u8 },
    /// Among `epk`'s members.
    Epk,
    /// The value of one of `epk`'s is next.
    EpkValue(EpkField),
    /// In the value of one of `epk`'s that npro does not read.
    EpkSkip { nesting: u8 },
    /// After it.
    Done,
}

/// How far down a value that is not read still is after `event`, which
/// came `nesting` containers down in it: `None` when that ended it.
fn skip(nesting: u8, event: &Event<'_>) -> Result<Option<u8>, Error> {
    let left = match event {
        Event::ObjectStart | Event::ArrayStart => nesting.checked_add(1).ok_or(Error::Shape)?,
        Event::ObjectEnd | Event::ArrayEnd => nesting.checked_sub(1).ok_or(Error::Shape)?,
        Event::Name(_) | Event::String(_) | Event::Number(_) | Event::Bool(_) | Event::Null => {
            nesting
        }
    };
    Ok((left != 0).then_some(left))
}

/// What `text` is the base64url of, into `out`: how long it is.
fn decode(m: Member, text: &str, out: &mut [u8]) -> Result<usize, Error> {
    match url::decode(text.as_bytes(), out) {
        Ok(n) => Ok(n),
        Err(DecodeError::BufferTooSmall) => Err(Error::TooLong(m)),
        Err(DecodeError::Symbol(_) | DecodeError::Length | DecodeError::Trailing) => {
            Err(Error::Encoding(m))
        }
    }
}

/// A header being read, its strings into `store`.
struct Reader<'r> {
    store: &'r mut [u8],
    used: usize,
    state: State,
    alg: Option<KeyManagement>,
    enc: Option<Encryption>,
    kid: Option<Span>,
    typ: Option<Span>,
    cty: Option<Span>,
    apu: Option<Span>,
    apv: Option<Span>,
    epk: Option<Epk>,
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

    /// Keeps what `text` is the base64url of in the store.
    fn keep_decoded(&mut self, m: Member, text: &str) -> Result<Span, Error> {
        let mut bytes = [0u8; PARTY_MAX];
        let len = decode(m, text, &mut bytes)?;
        let at = self.used;
        let end = at.checked_add(len).ok_or(Error::BufferTooSmall)?;
        self.store
            .get_mut(at..end)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(bytes.get(..len).unwrap_or_default());
        self.used = end;
        Ok(Span { at, len })
    }

    /// The value of a member npro reads: where that leaves the parse.
    fn value(&mut self, f: Field, event: Event<'_>) -> Result<State, Error> {
        let m = f.member();
        match (f, event) {
            // an extension that must be understood, and none is; and
            // compression, which C does not undo either, and gives what
            // is compressed for the plaintext
            (Field::Crit | Field::Zip, _) => return Err(Error::Unsupported(m)),
            (Field::Epk, Event::ObjectStart) => {
                self.epk = Some(Epk {
                    kty: None,
                    crv: None,
                    x: None,
                    y: None,
                });
                return Ok(State::Epk);
            }
            // RSA1_5 among them, which C refuses as well, and what
            // derives a key from a password
            (Field::Alg, Event::String(name)) => {
                self.alg = Some(KeyManagement::from_name(name).ok_or(Error::Unsupported(m))?);
            }
            (Field::Enc, Event::String(name)) => {
                self.enc = Some(Encryption::from_name(name).ok_or(Error::Unsupported(m))?);
            }
            (Field::Kid, Event::String(text)) => self.kid = Some(self.keep(m, text, KID_MAX)?),
            (Field::Typ, Event::String(text)) => self.typ = Some(self.keep(m, text, TYPE_MAX)?),
            (Field::Cty, Event::String(text)) => self.cty = Some(self.keep(m, text, TYPE_MAX)?),
            (Field::Apu, Event::String(text)) => self.apu = Some(self.keep_decoded(m, text)?),
            (Field::Apv, Event::String(text)) => self.apv = Some(self.keep_decoded(m, text)?),
            (
                Field::Alg
                | Field::Enc
                | Field::Kid
                | Field::Typ
                | Field::Cty
                | Field::Apu
                | Field::Apv
                | Field::Epk,
                _,
            ) => return Err(Error::Type(m)),
        }
        Ok(State::Members)
    }

    /// The value of one of `epk`'s members.
    fn epk_value(&mut self, f: EpkField, event: Event<'_>) -> Result<(), Error> {
        let m = f.member();
        let Event::String(text) = event else {
            return Err(Error::Type(m));
        };
        let epk = self.epk.as_mut().ok_or(Error::Shape)?;
        let coordinate = || -> Result<Coordinate, Error> {
            let mut bytes = [0u8; Curve::MAX_LEN];
            let len = decode(m, text, &mut bytes)?;
            Ok(Coordinate { bytes, len })
        };
        match f {
            EpkField::Kty => epk.kty = Some(Kty::from_name(text).ok_or(Error::Unsupported(m))?),
            EpkField::Crv => epk.crv = Some(Curve::from_name(text).ok_or(Error::Unsupported(m))?),
            EpkField::X => epk.x = Some(coordinate()?),
            EpkField::Y => epk.y = Some(coordinate()?),
        }
        Ok(())
    }

    fn take(&mut self, event: Event<'_>) -> Result<(), Error> {
        self.state = match (self.state, event) {
            (State::Start, Event::ObjectStart) | (State::Epk, Event::ObjectEnd) => State::Members,
            (State::Members, Event::Name(name)) => {
                Field::from_name(name).map_or(State::Skip { nesting: 0 }, State::Value)
            }
            (State::Members, Event::ObjectEnd) => State::Done,
            (State::Epk, Event::Name(name)) => {
                EpkField::from_name(name).map_or(State::EpkSkip { nesting: 0 }, State::EpkValue)
            }
            (State::Start | State::Done | State::Members | State::Epk, _) => {
                return Err(Error::Shape);
            }
            (State::Value(f), event) => self.value(f, event)?,
            (State::EpkValue(f), event) => {
                self.epk_value(f, event)?;
                State::Epk
            }
            (State::Skip { nesting }, event) => {
                skip(nesting, &event)?.map_or(State::Members, |nesting| State::Skip { nesting })
            }
            (State::EpkSkip { nesting }, event) => {
                skip(nesting, &event)?.map_or(State::Epk, |nesting| State::EpkSkip { nesting })
            }
        };
        Ok(())
    }
}

/// Reads the header that `protected` is the base64url of, its strings
/// kept in `store`.
pub(super) fn read<'s>(
    protected: &[u8],
    store: &'s mut [u8],
    scratch: Storage<&mut [u8]>,
) -> Result<Protected<'s>, Error> {
    const M: Member = Member::Protected;
    if protected.len() > PROTECTED_MAX {
        return Err(Error::TooLong(M));
    }
    let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
    let mut reader = Reader {
        store: &mut *store,
        used: 0,
        state: State::Start,
        alg: None,
        enc: None,
        kid: None,
        typ: None,
        cty: None,
        apu: None,
        apv: None,
        epk: None,
    };
    parse_b64(&mut parser, protected, M, |event| reader.take(event))?;
    match reader.state {
        State::Done => {}
        State::Start
        | State::Members
        | State::Value(_)
        | State::Skip { .. }
        | State::Epk
        | State::EpkValue(_)
        | State::EpkSkip { .. } => {
            return Err(Error::Json(npro_json::ErrorKind::Incomplete));
        }
    }
    let alg = reader.alg.ok_or(Error::Missing(Member::Alg))?;
    let enc = reader.enc.ok_or(Error::Missing(Member::Enc))?;
    let epk = reader.epk.as_ref().map(Epk::key).transpose()?;
    let (kid, typ, cty, apu, apv) = (reader.kid, reader.typ, reader.cty, reader.apu, reader.apv);

    let store: &'s [u8] = store;
    let bytes = |span: Option<Span>| -> Result<Option<&'s [u8]>, Error> {
        let Some(Span { at, len }) = span else {
            return Ok(None);
        };
        let end = at.checked_add(len).ok_or(Error::BufferTooSmall)?;
        store.get(at..end).map(Some).ok_or(Error::BufferTooSmall)
    };
    // it was a string when it was put there
    let text = |span: Option<Span>| -> Result<Option<&'s str>, Error> {
        bytes(span)?
            .map(core::str::from_utf8)
            .transpose()
            .map_err(|_| Error::Shape)
    };
    let mut header = Header::new();
    if let Some(kid) = text(kid)? {
        header = header.with_kid(kid);
    }
    if let Some(typ) = text(typ)? {
        header = header.with_typ(typ);
    }
    if let Some(cty) = text(cty)? {
        header = header.with_cty(cty);
    }
    Ok(Protected {
        alg,
        enc,
        header,
        apu: bytes(apu)?.unwrap_or_default(),
        apv: bytes(apv)?.unwrap_or_default(),
        epk,
    })
}
