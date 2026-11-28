//! A key, read from its JSON: C's `lws_jwk_import()` of one key.

use npro_core::base64::{DecodeError, url};
use npro_gencrypto::{
    Curve, EcPrivate, EcPublic, OkpCurve, OkpPrivate, OkpPublic, RsaCrt, RsaPrivate, RsaPublic,
    Zeroize,
};
use npro_json::{Config, Event, Parser, Storage};

use super::{ELEMENT_MAX, Jwk, KID_MAX, Key, KeyOp, KeyOps, Kty, Oct, Use};
use crate::json::parse;
use crate::jwa::Alg;
use crate::{Error, Member};

/// A curve's name, of either kind: `crv` may come before `kty` says
/// which.
#[derive(Clone, Copy)]
enum Crv {
    Ec(Curve),
    Okp(OkpCurve),
}

impl Crv {
    fn from_name(name: &str) -> Option<Self> {
        Curve::from_name(name)
            .map(Self::Ec)
            .or_else(|| OkpCurve::from_name(name).map(Self::Okp))
    }
}

/// Where in the store something read is.
#[derive(Clone, Copy)]
struct Span {
    at: usize,
    len: usize,
}

/// The members a key is made of: which ones were there, and where.
#[derive(Clone, Copy, Default)]
struct Parts {
    n: Option<Span>,
    e: Option<Span>,
    d: Option<Span>,
    p: Option<Span>,
    q: Option<Span>,
    dp: Option<Span>,
    dq: Option<Span>,
    qi: Option<Span>,
    x: Option<Span>,
    y: Option<Span>,
    k: Option<Span>,
}

/// What the object said, once it has ended.
#[derive(Clone, Copy, Default)]
struct Found {
    kty: Option<Kty>,
    crv: Option<Crv>,
    usage: Option<Use>,
    ops: Option<KeyOps>,
    alg: Option<Alg>,
    kid: Option<Span>,
    parts: Parts,
}

/// Whether a member is one of a key's own.
const fn of_a_key(m: Member) -> bool {
    match m {
        Member::Kty
        | Member::Kid
        | Member::Use
        | Member::KeyOps
        | Member::Alg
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
        | Member::Oth => true,
        // a set's, a header's, a JWS's and a JWT's: nothing to a key
        Member::Keys
        | Member::Typ
        | Member::Cty
        | Member::Crit
        | Member::B64
        | Member::Zip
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
        | Member::Jti
        | Member::Enc
        | Member::Epk
        | Member::Apu
        | Member::Apv
        | Member::EncryptedKey
        | Member::Iv
        | Member::Ciphertext
        | Member::Tag
        | Member::Aad
        | Member::Unprotected
        | Member::Recipients => false,
    }
}

/// The member of a key that a name is, if npro reads it.
fn member(name: &str) -> Option<Member> {
    Member::ALL
        .into_iter()
        .filter(|m| of_a_key(*m))
        .find(|m| m.name() == name)
}

/// Where in the object the parse is.
#[derive(Clone, Copy)]
enum State {
    /// Before it.
    Start,
    /// Among its members: a name or its end is next.
    Members,
    /// The value of a member npro reads is next.
    Value(Member),
    /// In `key_ops`' array.
    Ops,
    /// In the value of a member npro does not read, this many containers
    /// down.
    Skip { nesting: u8 },
    /// After it.
    Done,
}

/// A key being read into `store`.
struct Reader<'s> {
    store: &'s mut [u8],
    used: usize,
    state: State,
    found: Found,
}

impl Reader<'_> {
    /// Keeps `len` bytes of the store, for `m`.
    fn room(&mut self, m: Member, len: usize, max: usize) -> Result<(Span, &mut [u8]), Error> {
        if len > max {
            return Err(Error::TooLong(m));
        }
        let at = self.used;
        let end = at.checked_add(len).ok_or(Error::BufferTooSmall)?;
        let room = self.store.get_mut(at..end).ok_or(Error::BufferTooSmall)?;
        self.used = end;
        Ok((Span { at, len }, room))
    }

    /// A member that is bytes in base64url.
    fn bytes(&mut self, m: Member, text: &str) -> Result<Span, Error> {
        let len = url::decoded_len(text.len()).ok_or(Error::Encoding(m))?;
        let (span, room) = self.room(m, len, ELEMENT_MAX)?;
        match url::decode(text.as_bytes(), room) {
            Ok(_) => Ok(span),
            Err(DecodeError::BufferTooSmall) => Err(Error::BufferTooSmall),
            Err(DecodeError::Symbol(_) | DecodeError::Length | DecodeError::Trailing) => {
                Err(Error::Encoding(m))
            }
        }
    }

    /// A member that is a string.
    fn string(&mut self, m: Member, text: &str) -> Result<(), Error> {
        let unsupported = Error::Unsupported(m);
        match m {
            Member::Kty => self.found.kty = Some(Kty::from_name(text).ok_or(unsupported)?),
            Member::Use => self.found.usage = Some(Use::from_name(text).ok_or(unsupported)?),
            Member::Alg => self.found.alg = Some(Alg::from_name(text).ok_or(unsupported)?),
            Member::Crv => self.found.crv = Some(Crv::from_name(text).ok_or(unsupported)?),
            Member::Kid => {
                let (span, room) = self.room(m, text.len(), KID_MAX)?;
                room.copy_from_slice(text.as_bytes());
                self.found.kid = Some(span);
            }
            Member::N => self.found.parts.n = Some(self.bytes(m, text)?),
            Member::E => self.found.parts.e = Some(self.bytes(m, text)?),
            Member::D => self.found.parts.d = Some(self.bytes(m, text)?),
            Member::P => self.found.parts.p = Some(self.bytes(m, text)?),
            Member::Q => self.found.parts.q = Some(self.bytes(m, text)?),
            Member::Dp => self.found.parts.dp = Some(self.bytes(m, text)?),
            Member::Dq => self.found.parts.dq = Some(self.bytes(m, text)?),
            Member::Qi => self.found.parts.qi = Some(self.bytes(m, text)?),
            Member::X => self.found.parts.x = Some(self.bytes(m, text)?),
            Member::Y => self.found.parts.y = Some(self.bytes(m, text)?),
            Member::K => self.found.parts.k = Some(self.bytes(m, text)?),
            // not strings, and what `member` gives none of: not a key's
            Member::KeyOps
            | Member::Oth
            | Member::Keys
            | Member::Typ
            | Member::Cty
            | Member::Crit
            | Member::B64
            | Member::Zip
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
            | Member::Jti
            | Member::Enc
            | Member::Epk
            | Member::Apu
            | Member::Apv
            | Member::EncryptedKey
            | Member::Iv
            | Member::Ciphertext
            | Member::Tag
            | Member::Aad
            | Member::Unprotected
            | Member::Recipients => return Err(Error::Type(m)),
        }
        Ok(())
    }

    /// One more of `key_ops`.  An operation npro has no name for is one
    /// it never does, so it is let go: the rest are still all the key is
    /// for.
    fn op(&mut self, name: &str) -> Result<(), Error> {
        let Some(op) = KeyOp::from_name(name) else {
            return Ok(());
        };
        let ops = self.found.ops.unwrap_or(KeyOps::NONE);
        if ops.has(op) {
            // RFC 7517 4.3: duplicates must not be there
            return Err(Error::Repeated(Member::KeyOps));
        }
        self.found.ops = Some(ops.with(op));
        Ok(())
    }

    /// One event of the parse.
    fn take(&mut self, event: Event<'_>) -> Result<(), Error> {
        self.state = match (self.state, event) {
            (State::Start, Event::ObjectStart) | (State::Ops, Event::ArrayEnd) => State::Members,
            (State::Members, Event::Name(name)) => match member(name) {
                // more than two primes: not a key npro can use
                Some(Member::Oth) => return Err(Error::Unsupported(Member::Oth)),
                Some(m) => State::Value(m),
                None => State::Skip { nesting: 0 },
            },
            (State::Members, Event::ObjectEnd) => State::Done,
            (State::Value(Member::KeyOps), Event::ArrayStart) => {
                self.found.ops = Some(KeyOps::NONE);
                State::Ops
            }
            (State::Value(m), Event::String(text)) => {
                self.string(m, text)?;
                State::Members
            }
            (State::Value(m), _) => return Err(Error::Type(m)),
            (State::Ops, Event::String(name)) => {
                self.op(name)?;
                State::Ops
            }
            (State::Ops, _) => return Err(Error::Type(Member::KeyOps)),
            (State::Skip { nesting }, Event::ObjectStart | Event::ArrayStart) => State::Skip {
                nesting: nesting
                    .checked_add(1)
                    .ok_or(Error::Json(npro_json::ErrorKind::TooDeep))?,
            },
            (State::Skip { nesting }, e) => {
                let left = match e {
                    Event::ObjectEnd | Event::ArrayEnd => nesting.saturating_sub(1),
                    Event::ObjectStart
                    | Event::ArrayStart
                    | Event::Name(_)
                    | Event::String(_)
                    | Event::Number(_)
                    | Event::Bool(_)
                    | Event::Null => nesting,
                };
                // a name inside is followed by its value
                if left == 0 && !matches!(e, Event::Name(_)) {
                    State::Members
                } else {
                    State::Skip { nesting: left }
                }
            }
            (State::Start | State::Members | State::Done, _) => return Err(Error::Shape),
        };
        Ok(())
    }
}

impl Found {
    /// The key and what it said of itself, its bytes those of `store`.
    fn build<'b>(&self, store: &'b [u8]) -> Result<Jwk<'b>, Error> {
        let at = |span: Option<Span>, m: Member| -> Result<&'b [u8], Error> {
            let span = span.ok_or(Error::Missing(m))?;
            let end = span.at.checked_add(span.len).ok_or(Error::Shape)?;
            store.get(span.at..end).ok_or(Error::Shape)
        };
        let parts = &self.parts;
        let key = match self.kty.ok_or(Error::Missing(Member::Kty))? {
            Kty::Oct => Key::Oct(Oct::new(at(parts.k, Member::K)?)?),
            Kty::Rsa => {
                let public = RsaPublic::new(at(parts.n, Member::N)?, at(parts.e, Member::E)?)?;
                let crt = [parts.p, parts.q, parts.dp, parts.dq, parts.qi];
                if parts.d.is_none() && crt.iter().all(Option::is_none) {
                    Key::RsaPublic(public)
                } else {
                    let d = at(parts.d, Member::D)?;
                    // RFC 7518 6.3.2: if any of the five is there, all are
                    let crt = if crt.iter().all(Option::is_none) {
                        None
                    } else {
                        Some(RsaCrt::new(
                            at(parts.p, Member::P)?,
                            at(parts.q, Member::Q)?,
                            at(parts.dp, Member::Dp)?,
                            at(parts.dq, Member::Dq)?,
                            at(parts.qi, Member::Qi)?,
                        )?)
                    };
                    Key::RsaPrivate(RsaPrivate::new(public, d, crt)?)
                }
            }
            Kty::Ec => {
                let curve = match self.crv.ok_or(Error::Missing(Member::Crv))? {
                    Crv::Ec(curve) => curve,
                    Crv::Okp(_) => return Err(Error::Unsupported(Member::Crv)),
                };
                let public =
                    EcPublic::new(curve, at(parts.x, Member::X)?, at(parts.y, Member::Y)?)?;
                match parts.d {
                    None => Key::EcPublic(public),
                    Some(_) => Key::EcPrivate(EcPrivate::new(public, at(parts.d, Member::D)?)?),
                }
            }
            Kty::Okp => {
                let curve = match self.crv.ok_or(Error::Missing(Member::Crv))? {
                    Crv::Okp(curve) => curve,
                    Crv::Ec(_) => return Err(Error::Unsupported(Member::Crv)),
                };
                let public = OkpPublic::new(curve, at(parts.x, Member::X)?)?;
                match parts.d {
                    None => Key::OkpPublic(public),
                    Some(_) => Key::OkpPrivate(OkpPrivate::new(public, at(parts.d, Member::D)?)?),
                }
            }
        };
        let kid = match self.kid {
            None => None,
            Some(_) => {
                Some(core::str::from_utf8(at(self.kid, Member::Kid)?).map_err(|_| Error::Shape)?)
            }
        };
        Ok(Jwk {
            key: key.checked()?,
            kid,
            usage: self.usage,
            ops: self.ops,
            alg: self.alg,
        })
    }
}

impl<'a> Jwk<'a> {
    /// The key that `json` is: C's `lws_jwk_import()` with no callback.
    /// One of a set is found with [`super::Keys`].
    ///
    /// The key's bytes, and its `kid`, are put in `store` and borrowed
    /// from it: [`super::STORE_MAX`] is enough for any key, and a public
    /// key on a curve needs under 200 bytes.  `scratch` is the parser's,
    /// of [`super::TOKEN_LEN`] and [`super::NAMES_LEN`] or what the keys
    /// expected need; its `token` is wiped before this returns.
    ///
    /// ```
    /// use npro_jose::jwk::{self, Jwk, Key, KeyOp, KeyOps};
    /// use npro_jose::{Error, Member};
    ///
    /// let (mut token, mut names) = ([0u8; jwk::TOKEN_LEN], [0u8; jwk::NAMES_LEN]);
    ///
    /// // RFC 8037 A.2's public key, saying what it is for
    /// let mut store = [0u8; 64];
    /// let key = Jwk::from_json(
    ///     br#"{"kty":"OKP","crv":"Ed25519","key_ops":["verify"],
    ///         "x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
    ///     &mut store,
    ///     npro_json::Storage { token: &mut token, names: &mut names },
    /// )?;
    /// assert!(matches!(key.key(), Key::OkpPublic(k) if k.x().len() == 32));
    /// assert_eq!(key.ops(), Some(KeyOps::NONE.with(KeyOp::Verify)));
    ///
    /// // a key with a part missing is no key
    /// let mut other = [0u8; 64];
    /// assert_eq!(
    ///     Jwk::from_json(
    ///         br#"{"kty":"EC","crv":"P-256","x":"AA"}"#,
    ///         &mut other,
    ///         npro_json::Storage { token: &mut token, names: &mut names },
    ///     ),
    ///     Err(Error::Missing(Member::Y))
    /// );
    /// # Ok::<(), Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
    /// object; [`Error::Type`], [`Error::Missing`], [`Error::Encoding`],
    /// [`Error::TooLong`], [`Error::Unsupported`] and [`Error::Repeated`]
    /// with the member at fault; [`Error::Key`] and [`Error::Weak`] for
    /// parts that are no key; [`Error::BufferTooSmall`] if `store` is.
    /// What was put in `store` is wiped then.
    pub fn from_json(
        json: &[u8],
        store: &'a mut [u8],
        scratch: Storage<&mut [u8]>,
    ) -> Result<Self, Error> {
        let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
        let mut reader = Reader {
            store: &mut *store,
            used: 0,
            state: State::Start,
            found: Found::default(),
        };
        let parsed = parse(&mut parser, json, |event| reader.take(event));
        // a private key's text went through the parser's token
        parser.into_storage().token.zeroize();

        let (found, used, ended) = (reader.found, reader.used, reader.state);
        let ended = match ended {
            State::Done => Ok(()),
            State::Start | State::Members | State::Value(_) | State::Ops | State::Skip { .. } => {
                Err(Error::Json(npro_json::ErrorKind::Incomplete))
            }
        };
        let checked = parsed
            .and(ended)
            // once to know that it is a key, while the store can still be
            // wiped if it is not
            .and_then(|()| found.build(store).map(|_| ()));
        if let Err(e) = checked {
            if let Some(held) = store.get_mut(..used) {
                held.zeroize();
            }
            return Err(e);
        }
        found.build(store)
    }
}
