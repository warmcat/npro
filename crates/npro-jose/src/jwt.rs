//! JSON Web Tokens (RFC 7519): a compact JWS whose payload is claims.
//! C's `lws_jwt_signed_validate()` with `lws_jwt_token_sanity()`, and
//! `lws_jwt_sign_compact()`.
//!
//! The registered claims are read by a JSON parser, where C looks for
//! their names in the text, and are held to: [`Claims::check`] is given
//! the time, since nothing here has a clock.

use npro_gencrypto::Crypto;
use npro_json::{Config, Event, Parser, Storage};

use crate::json::parse;
use crate::jws::header::scan;
use crate::jws::{self, Compact, Header, Signer, Verifier};
use crate::out::{self, Out, Sink};
use crate::{Error, Member};

/// The longest claim that is a string npro takes.
pub const CLAIM_MAX: usize = 256;

/// The most audiences a token may name.
pub const AUD_MAX: usize = 8;

/// A time as a JWT has it (RFC 7519 2): seconds since 1970-01-01 UTC.
///
/// ```
/// use npro_jose::jwt::NumericDate;
///
/// assert_eq!(NumericDate::new(1_300_819_380).secs(), 1_300_819_380);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NumericDate(u64);

impl NumericDate {
    /// `secs` seconds since 1970-01-01 UTC.
    #[must_use]
    pub const fn new(secs: u64) -> Self {
        Self(secs)
    }

    /// Seconds since 1970-01-01 UTC.
    #[must_use]
    pub const fn secs(self) -> u64 {
        self.0
    }

    /// `secs` seconds after it, or the last time there is.
    #[must_use]
    pub const fn after(self, secs: u64) -> Self {
        Self(self.0.saturating_add(secs))
    }
}

/// Whom a token is for.
#[derive(Clone, Copy, Debug)]
enum Aud<'s> {
    /// It does not say.
    None,
    /// One, as a token being made has.
    One(&'s str),
    /// Those a token read named, each after its length in two bytes.
    Listed(&'s [u8]),
}

/// The audiences of a token.
#[derive(Clone, Debug)]
pub struct Audiences<'s>(Aud<'s>);

impl<'s> Iterator for Audiences<'s> {
    type Item = &'s str;

    fn next(&mut self) -> Option<&'s str> {
        match self.0 {
            Aud::None => None,
            Aud::One(one) => {
                self.0 = Aud::None;
                Some(one)
            }
            Aud::Listed(listed) => {
                let (&[high, low], rest) = listed.split_first_chunk::<2>()?;
                let len = usize::from(u16::from_be_bytes([high, low]));
                let (text, more) = rest.split_at_checked(len)?;
                self.0 = Aud::Listed(more);
                core::str::from_utf8(text).ok()
            }
        }
    }
}

/// The registered claims of a JWT (RFC 7519 4.1).  What else a payload
/// says is its application's, which reads the payload for it.
///
/// ```
/// use npro_jose::jwt::{Claims, NumericDate};
///
/// let claims = Claims::new()
///     .with_iss("https://auth.example")
///     .with_aud("https://app.example")
///     .with_sub("alice")
///     .with_exp(NumericDate::new(1_800_000_600));
/// let mut out = [0u8; 128];
/// let n = claims.write(&mut out)?;
/// assert_eq!(
///     core::str::from_utf8(&out[..n]),
///     Ok(r#"{"aud":"https://app.example","exp":1800000600,"iss":"https://auth.example","sub":"alice"}"#),
/// );
/// # Ok::<(), npro_jose::Error>(())
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Claims<'s> {
    iss: Option<&'s str>,
    sub: Option<&'s str>,
    jti: Option<&'s str>,
    aud: Aud<'s>,
    exp: Option<NumericDate>,
    nbf: Option<NumericDate>,
    iat: Option<NumericDate>,
}

/// The same claims, however they are held: one audience that was read
/// is one that was given.
impl PartialEq for Claims<'_> {
    fn eq(&self, other: &Self) -> bool {
        (self.iss, self.sub, self.jti) == (other.iss, other.sub, other.jti)
            && (self.exp, self.nbf, self.iat) == (other.exp, other.nbf, other.iat)
            && self.aud().eq(other.aud())
    }
}

impl Eq for Claims<'_> {}

impl Default for Claims<'_> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'s> Claims<'s> {
    /// None.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            iss: None,
            sub: None,
            jti: None,
            aud: Aud::None,
            exp: None,
            nbf: None,
            iat: None,
        }
    }

    /// With `iss`: who issues it.
    #[must_use]
    pub const fn with_iss(mut self, iss: &'s str) -> Self {
        self.iss = Some(iss);
        self
    }

    /// With `sub`: whom it is about.
    #[must_use]
    pub const fn with_sub(mut self, sub: &'s str) -> Self {
        self.sub = Some(sub);
        self
    }

    /// With `jti`: its own name.
    #[must_use]
    pub const fn with_jti(mut self, jti: &'s str) -> Self {
        self.jti = Some(jti);
        self
    }

    /// With `aud`: whom it is for.
    #[must_use]
    pub const fn with_aud(mut self, aud: &'s str) -> Self {
        self.aud = Aud::One(aud);
        self
    }

    /// With `exp`: from when it is no longer good.
    #[must_use]
    pub const fn with_exp(mut self, exp: NumericDate) -> Self {
        self.exp = Some(exp);
        self
    }

    /// With `nbf`: before when it is not yet good.
    #[must_use]
    pub const fn with_nbf(mut self, nbf: NumericDate) -> Self {
        self.nbf = Some(nbf);
        self
    }

    /// With `iat`: when it was issued.
    #[must_use]
    pub const fn with_iat(mut self, iat: NumericDate) -> Self {
        self.iat = Some(iat);
        self
    }

    /// `iss`.
    #[must_use]
    pub const fn iss(&self) -> Option<&'s str> {
        self.iss
    }

    /// `sub`.
    #[must_use]
    pub const fn sub(&self) -> Option<&'s str> {
        self.sub
    }

    /// `jti`.
    #[must_use]
    pub const fn jti(&self) -> Option<&'s str> {
        self.jti
    }

    /// `aud`: each of them, which may be none.
    #[must_use]
    pub const fn aud(&self) -> Audiences<'s> {
        Audiences(self.aud)
    }

    /// `exp`.
    #[must_use]
    pub const fn exp(&self) -> Option<NumericDate> {
        self.exp
    }

    /// `nbf`.
    #[must_use]
    pub const fn nbf(&self) -> Option<NumericDate> {
        self.nbf
    }

    /// `iat`.
    #[must_use]
    pub const fn iat(&self) -> Option<NumericDate> {
        self.iat
    }

    /// The claims as a payload's JSON, to the front of `out`: how long
    /// it is.  The members are in the order of their names.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`].
    pub fn write(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut to = Out::new(out);
        self.compose(&mut to)?;
        Ok(to.len())
    }

    fn compose<S: Sink>(&self, to: &mut S) -> Result<(), Error> {
        /// A member's name, after what separates it from the last.
        fn name<S: Sink>(to: &mut S, any: &mut Any, m: Member) -> Result<(), Error> {
            to.put(match core::mem::replace(any, Any::Some) {
                Any::None => b"{",
                Any::Some => b",",
            })?;
            out::string(to, m.name())?;
            to.put(b":")
        }
        let mut any = Any::None;
        let mut auds = self.aud();
        match (auds.next(), auds.next()) {
            (None, _) => {}
            (Some(one), None) => {
                name(to, &mut any, Member::Aud)?;
                out::string(to, one)?;
            }
            (Some(first), Some(second)) => {
                name(to, &mut any, Member::Aud)?;
                to.put(b"[")?;
                out::string(to, first)?;
                for more in core::iter::once(second).chain(auds) {
                    to.put(b",")?;
                    out::string(to, more)?;
                }
                to.put(b"]")?;
            }
        }
        if let Some(exp) = self.exp {
            name(to, &mut any, Member::Exp)?;
            out::number(to, exp.secs())?;
        }
        if let Some(iat) = self.iat {
            name(to, &mut any, Member::Iat)?;
            out::number(to, iat.secs())?;
        }
        if let Some(iss) = self.iss {
            name(to, &mut any, Member::Iss)?;
            out::string(to, iss)?;
        }
        if let Some(jti) = self.jti {
            name(to, &mut any, Member::Jti)?;
            out::string(to, jti)?;
        }
        if let Some(nbf) = self.nbf {
            name(to, &mut any, Member::Nbf)?;
            out::number(to, nbf.secs())?;
        }
        if let Some(sub) = self.sub {
            name(to, &mut any, Member::Sub)?;
            out::string(to, sub)?;
        }
        match any {
            Any::None => to.put(b"{}"),
            Any::Some => to.put(b"}"),
        }
    }

    /// Whether the claims are what `expect` says a token must be: from
    /// its issuer, for its audience, and in its time.
    ///
    /// A token is good from `nbf`, if it has one, until just before
    /// `exp`, which it must have: one that never ends is not taken.  C
    /// asks for both, takes a token at its `exp`, and has no leeway.
    ///
    /// ```
    /// use npro_jose::jwt::{Claims, Expect, NumericDate};
    /// use npro_jose::{Error, Member};
    ///
    /// let claims = Claims::new()
    ///     .with_iss("https://auth.example")
    ///     .with_aud("https://app.example")
    ///     .with_exp(NumericDate::new(2_000));
    /// let expect = Expect::at(NumericDate::new(1_000)).with_iss("https://auth.example");
    /// assert_eq!(claims.check(&expect), Ok(()));
    /// assert_eq!(claims.check(&expect.with_aud("someone else")), Err(Error::Claim(Member::Aud)));
    /// assert_eq!(claims.check(&Expect::at(NumericDate::new(2_000))), Err(Error::Expired));
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] with [`Member::Exp`], or with a claim that is
    /// expected and not there; [`Error::Claim`] with one that is not
    /// what is expected; [`Error::Expired`]; [`Error::NotYet`].
    pub fn check(&self, expect: &Expect<'_>) -> Result<(), Error> {
        if let Some(iss) = expect.iss {
            if self.iss.ok_or(Error::Missing(Member::Iss))? != iss {
                return Err(Error::Claim(Member::Iss));
            }
        }
        if let Some(aud) = expect.aud {
            let mut auds = self.aud().peekable();
            if auds.peek().is_none() {
                return Err(Error::Missing(Member::Aud));
            }
            if !auds.any(|a| a == aud) {
                return Err(Error::Claim(Member::Aud));
            }
        }
        let exp = self.exp.ok_or(Error::Missing(Member::Exp))?;
        let leeway = u64::from(expect.leeway);
        if expect.now >= exp.after(leeway) {
            return Err(Error::Expired);
        }
        if self.nbf.is_some_and(|nbf| expect.now.after(leeway) < nbf) {
            return Err(Error::NotYet);
        }
        Ok(())
    }
}

/// Whether a member has been written yet.
#[derive(Clone, Copy)]
enum Any {
    None,
    Some,
}

/// What a token must be, to be taken: when it is, and who is asking.
///
/// ```
/// use npro_jose::jwt::{Expect, NumericDate};
///
/// let expect = Expect::at(NumericDate::new(1_800_000_000))
///     .with_iss("https://auth.example")
///     .with_aud("https://app.example")
///     .with_leeway(30);
/// assert_eq!(expect.now(), NumericDate::new(1_800_000_000));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Expect<'e> {
    now: NumericDate,
    leeway: u32,
    iss: Option<&'e str>,
    aud: Option<&'e str>,
}

impl<'e> Expect<'e> {
    /// A token good at `now`, whoever issued it and whomever for.
    #[must_use]
    pub const fn at(now: NumericDate) -> Self {
        Self {
            now,
            leeway: 0,
            iss: None,
            aud: None,
        }
    }

    /// And issued by `iss`.
    #[must_use]
    pub const fn with_iss(mut self, iss: &'e str) -> Self {
        self.iss = Some(iss);
        self
    }

    /// And for `aud`, among whomever else.
    #[must_use]
    pub const fn with_aud(mut self, aud: &'e str) -> Self {
        self.aud = Some(aud);
        self
    }

    /// With `secs` allowed for the issuer's clock being another clock.
    #[must_use]
    pub const fn with_leeway(mut self, secs: u32) -> Self {
        self.leeway = secs;
        self
    }

    /// The time it is.
    #[must_use]
    pub const fn now(&self) -> NumericDate {
        self.now
    }
}

/// Where in the store something read is.
#[derive(Clone, Copy)]
struct Span {
    at: usize,
    len: usize,
}

/// Where in the payload the parse is.
#[derive(Clone, Copy)]
enum State {
    /// Before it.
    Start,
    /// Among its members: a name or its end is next.
    Members,
    /// The value of a claim npro reads is next.
    Value(Member),
    /// In `aud`'s array, which has had this many.
    Auds { had: usize },
    /// In the value of a member npro does not read, this many containers
    /// down.
    Skip { nesting: u8 },
    /// After it.
    Done,
}

/// Claims being read, their strings into `store`.
struct Reader<'r> {
    store: &'r mut [u8],
    used: usize,
    state: State,
    iss: Option<Span>,
    sub: Option<Span>,
    jti: Option<Span>,
    aud: Option<Span>,
    exp: Option<NumericDate>,
    nbf: Option<NumericDate>,
    iat: Option<NumericDate>,
}

/// The claim that a name is, if npro reads it.
fn claim(name: &str) -> Option<Member> {
    [
        Member::Iss,
        Member::Sub,
        Member::Aud,
        Member::Exp,
        Member::Nbf,
        Member::Iat,
        Member::Jti,
    ]
    .into_iter()
    .find(|m| m.name() == name)
}

/// A time, of a number: whole seconds, the fraction of one let go.
fn date(m: Member, number: npro_json::Number<'_>) -> Result<NumericDate, Error> {
    let text = number.as_str();
    let whole = text.split_once('.').map_or(text, |(whole, _)| whole);
    // a `-`, or an exponent, is no time npro takes
    whole.parse().map(NumericDate).map_err(|_| Error::Type(m))
}

impl Reader<'_> {
    /// Keeps `bytes` in the store.
    fn put(&mut self, bytes: &[u8]) -> Result<Span, Error> {
        let at = self.used;
        let end = at.checked_add(bytes.len()).ok_or(Error::BufferTooSmall)?;
        self.store
            .get_mut(at..end)
            .ok_or(Error::BufferTooSmall)?
            .copy_from_slice(bytes);
        self.used = end;
        Ok(Span {
            at,
            len: bytes.len(),
        })
    }

    /// Keeps a claim that is a string.
    fn keep(&mut self, m: Member, text: &str) -> Result<Span, Error> {
        if text.len() > CLAIM_MAX {
            return Err(Error::TooLong(m));
        }
        self.put(text.as_bytes())
    }

    /// One more audience: its length, and it.
    fn audience(&mut self, text: &str) -> Result<(), Error> {
        const M: Member = Member::Aud;
        if text.len() > CLAIM_MAX {
            return Err(Error::TooLong(M));
        }
        let len = u16::try_from(text.len()).map_err(|_| Error::TooLong(M))?;
        let head = self.put(&len.to_be_bytes())?;
        let body = self.put(text.as_bytes())?;
        let all = self.aud.unwrap_or(Span {
            at: head.at,
            len: 0,
        });
        self.aud = Some(Span {
            at: all.at,
            len: all
                .len
                .checked_add(head.len)
                .and_then(|n| n.checked_add(body.len))
                .ok_or(Error::BufferTooSmall)?,
        });
        Ok(())
    }

    fn value(&mut self, m: Member, event: Event<'_>) -> Result<(), Error> {
        match (m, event) {
            (Member::Iss, Event::String(text)) => self.iss = Some(self.keep(m, text)?),
            (Member::Sub, Event::String(text)) => self.sub = Some(self.keep(m, text)?),
            (Member::Jti, Event::String(text)) => self.jti = Some(self.keep(m, text)?),
            (Member::Aud, Event::String(text)) => self.audience(text)?,
            (Member::Aud, Event::ArrayStart) => {
                self.state = State::Auds { had: 0 };
                return Ok(());
            }
            (Member::Exp, Event::Number(n)) => self.exp = Some(date(m, n)?),
            (Member::Nbf, Event::Number(n)) => self.nbf = Some(date(m, n)?),
            (Member::Iat, Event::Number(n)) => self.iat = Some(date(m, n)?),
            (_, _) => return Err(Error::Type(m)),
        }
        self.state = State::Members;
        Ok(())
    }

    fn take(&mut self, event: Event<'_>) -> Result<(), Error> {
        match (self.state, event) {
            (State::Start, Event::ObjectStart) | (State::Auds { .. }, Event::ArrayEnd) => {
                self.state = State::Members;
            }
            (State::Members, Event::Name(name)) => {
                self.state = claim(name).map_or(State::Skip { nesting: 0 }, State::Value);
            }
            (State::Members, Event::ObjectEnd) => self.state = State::Done,
            (State::Start | State::Done | State::Members, _) => return Err(Error::Shape),
            (State::Value(m), event) => self.value(m, event)?,
            (State::Auds { had }, Event::String(text)) => {
                if had >= AUD_MAX {
                    return Err(Error::TooLong(Member::Aud));
                }
                self.audience(text)?;
                self.state = State::Auds {
                    had: had.saturating_add(1),
                };
            }
            (State::Auds { .. }, _) => return Err(Error::Type(Member::Aud)),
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

impl<'s> Claims<'s> {
    /// The registered claims of `payload`, which is a JWT's, verified:
    /// their strings are kept in `store`, and `scratch` is the JSON
    /// parser's.  Members that are not registered claims are passed
    /// over, whatever they are.
    ///
    /// ```
    /// use npro_jose::jwt::{Claims, NumericDate};
    ///
    /// // RFC 7519 3.1's
    /// let payload = br#"{"iss":"joe",
    ///     "exp":1300819380,
    ///     "http://example.com/is_root":true}"#;
    /// let (mut store, mut token, mut names) = ([0u8; 64], [0u8; 64], [0u8; 64]);
    /// let claims = Claims::read(
    ///     payload,
    ///     &mut store,
    ///     npro_json::Storage { token: &mut token, names: &mut names },
    /// )?;
    /// assert_eq!(claims.iss(), Some("joe"));
    /// assert_eq!(claims.exp(), Some(NumericDate::new(1_300_819_380)));
    /// assert_eq!(claims.aud().count(), 0);
    /// # Ok::<(), npro_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
    /// object; [`Error::Type`] and [`Error::TooLong`] with the claim at
    /// fault; [`Error::BufferTooSmall`] if `store` is.
    pub fn read(
        payload: &[u8],
        store: &'s mut [u8],
        scratch: Storage<&mut [u8]>,
    ) -> Result<Self, Error> {
        let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
        let mut reader = Reader {
            store: &mut *store,
            used: 0,
            state: State::Start,
            iss: None,
            sub: None,
            jti: None,
            aud: None,
            exp: None,
            nbf: None,
            iat: None,
        };
        parse(&mut parser, payload, |event| reader.take(event))?;
        match reader.state {
            State::Done => {}
            State::Start
            | State::Members
            | State::Value(_)
            | State::Auds { .. }
            | State::Skip { .. } => {
                return Err(Error::Json(npro_json::ErrorKind::Incomplete));
            }
        }
        let (iss, sub, jti, aud) = (reader.iss, reader.sub, reader.jti, reader.aud);
        let (exp, nbf, iat) = (reader.exp, reader.nbf, reader.iat);

        let store: &'s [u8] = store;
        let bytes = |span: Span| -> Result<&'s [u8], Error> {
            let end = span.at.checked_add(span.len).ok_or(Error::BufferTooSmall)?;
            store.get(span.at..end).ok_or(Error::BufferTooSmall)
        };
        let text = |span: Option<Span>| -> Result<Option<&'s str>, Error> {
            span.map(|span| {
                // it was a string when it was put there
                core::str::from_utf8(bytes(span)?).map_err(|_| Error::Shape)
            })
            .transpose()
        };
        Ok(Self {
            iss: text(iss)?,
            sub: text(sub)?,
            jti: text(jti)?,
            aud: match aud {
                None => Aud::None,
                Some(span) => Aud::Listed(bytes(span)?),
            },
            exp,
            nbf,
            iat,
        })
    }
}

/// A token that was verified: what its header said, its claims, and
/// the payload they are of, for what else is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token<'o> {
    /// What the header said, besides the algorithm.
    pub header: Header<'o>,
    /// The registered claims, which were checked.
    pub claims: Claims<'o>,
    /// The payload's JSON.
    pub payload: &'o [u8],
}

/// Whether `token` is a JWT signed by `verifier`'s key and good by
/// `expect`: C's `lws_jwt_signed_validate()`, whose list of algorithms
/// is the verifier's, then `lws_jwt_token_sanity()`.
///
/// Everything is put in `out`: what is kept of the header, the payload,
/// and the claims' strings.  As long as the token is always enough, if
/// the signature is no longer than the payload.
///
/// # Errors
///
/// What [`Compact::parse`], [`Compact::header`], [`Compact::verify`],
/// [`Claims::read`] and [`Claims::check`] give.
pub fn validate<'o, C: Crypto>(
    c: &C,
    verifier: &Verifier<'_, C>,
    token: &[u8],
    expect: &Expect<'_>,
    out: &'o mut [u8],
    scratch: Storage<&mut [u8]>,
) -> Result<Token<'o>, Error> {
    let jws = Compact::parse(token)?;
    let scanned = scan(
        jws.protected(),
        out,
        Storage {
            token: &mut *scratch.token,
            names: &mut *scratch.names,
        },
    )?;
    let (kept, rest) = out
        .split_at_mut_checked(scanned.used)
        .ok_or(Error::BufferTooSmall)?;
    let len = jws.verify(c, verifier, scanned.alg, rest)?.len();
    let (payload, store) = rest
        .split_at_mut_checked(len)
        .ok_or(Error::BufferTooSmall)?;
    let payload: &'o [u8] = payload;
    let claims = Claims::read(payload, store, scratch)?;
    claims.check(expect)?;
    Ok(Token {
        header: scanned.header(kept)?,
        claims,
        payload,
    })
}

/// Signs `claims` as a JWT, written to the front of `out`: how long it
/// is.  C's `lws_jwt_sign_compact()`, with the claims as their members
/// where C has a format string.
///
/// `out` holds the claims' JSON while it is signed, after where the
/// token goes: it is to be the token's length and the JSON's.  A payload
/// with more than the registered claims is the caller's JSON, signed
/// with [`jws::sign`].
///
/// # Errors
///
/// [`Error::BufferTooSmall`]; [`Error::Crypto`].
pub fn sign<C: Crypto>(
    c: &C,
    signer: &Signer<'_, C>,
    header: &Header<'_>,
    claims: &Claims<'_>,
    out: &mut [u8],
) -> Result<usize, Error> {
    /// Counts what is written.
    struct Count(usize);
    impl Sink for Count {
        fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
            self.0 = self.0.saturating_add(bytes.len());
            Ok(())
        }
    }
    let mut json = Count(0);
    claims.compose(&mut json)?;
    let at = out.len().checked_sub(json.0).ok_or(Error::BufferTooSmall)?;
    let (front, payload) = out.split_at_mut_checked(at).ok_or(Error::BufferTooSmall)?;
    claims.write(payload)?;
    jws::sign(c, signer, header, payload, front)
}
