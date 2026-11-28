//! The flattened JSON serialization (RFC 7515 7.2.2): the three parts
//! of a compact JWS as members of an object.  C's
//! `lws_jws_sig_confirm_json()` and `lws_jws_write_flattened_json()`.
//!
//! It is the same three texts, so it is read by making the compact form
//! of it, and written from one.

use npro_json::{Config, Event, Parser, Storage};

use super::Compact;
use crate::json::parse;
use crate::out::{self, Out, Sink};
use crate::{Error, Member};

/// Where in `out` a part is, with the dot before it.
#[derive(Clone, Copy)]
struct Span {
    at: usize,
    len: usize,
}

/// Where in the object the parse is.
#[derive(Clone, Copy)]
enum State {
    /// Before it.
    Start,
    /// Among its members: a name or its end is next.
    Members,
    /// The value of one of the three parts is next.
    Value(Part),
    /// In the value of a member npro does not read, this many containers
    /// down.
    Skip { nesting: u8 },
    /// After it.
    Done,
}

/// One of the three parts.
#[derive(Clone, Copy)]
enum Part {
    Protected,
    Payload,
    Signature,
}

impl Part {
    const fn member(self) -> Member {
        match self {
            Self::Protected => Member::Protected,
            Self::Payload => Member::Payload,
            Self::Signature => Member::Signature,
        }
    }
}

/// The parts being gathered into `out`, each after a dot, in the order
/// they come.
struct Reader<'r> {
    out: &'r mut [u8],
    used: usize,
    state: State,
    protected: Option<Span>,
    payload: Option<Span>,
    signature: Option<Span>,
}

impl Reader<'_> {
    fn keep(&mut self, text: &str) -> Result<Span, Error> {
        let at = self.used;
        let len = text.len().checked_add(1).ok_or(Error::BufferTooSmall)?;
        let end = at.checked_add(len).ok_or(Error::BufferTooSmall)?;
        let room = self.out.get_mut(at..end).ok_or(Error::BufferTooSmall)?;
        let (dot, rest) = room.split_first_mut().ok_or(Error::BufferTooSmall)?;
        *dot = b'.';
        rest.copy_from_slice(text.as_bytes());
        self.used = end;
        Ok(Span { at, len })
    }

    fn take(&mut self, event: Event<'_>) -> Result<(), Error> {
        match (self.state, event) {
            (State::Start, Event::ObjectStart) => self.state = State::Members,
            (State::Members, Event::Name(name)) => {
                self.state = match name {
                    "protected" => State::Value(Part::Protected),
                    "payload" => State::Value(Part::Payload),
                    "signature" => State::Value(Part::Signature),
                    // the general serialization: one payload under
                    // several signatures, which C has not either
                    "signatures" => return Err(Error::Unsupported(Member::Signatures)),
                    // `header` among them: what is not signed says
                    // nothing that is believed, so it is not read
                    _ => State::Skip { nesting: 0 },
                };
            }
            (State::Members, Event::ObjectEnd) => self.state = State::Done,
            (State::Start | State::Done | State::Members, _) => return Err(Error::Shape),
            (State::Value(part), Event::String(text)) => {
                let span = Some(self.keep(text)?);
                match part {
                    Part::Protected => self.protected = span,
                    Part::Payload => self.payload = span,
                    Part::Signature => self.signature = span,
                }
                self.state = State::Members;
            }
            (State::Value(part), _) => return Err(Error::Type(part.member())),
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

/// Puts the parts, which are in `out` in the order they came, in the
/// order they were asked for: each is moved to behind those before it.
fn arrange(out: &mut [u8], order: &mut [Span]) -> Result<(), Error> {
    let mut done = 0usize;
    let mut rest = order;
    while let Some((first, later)) = rest.split_first_mut() {
        let end = first.at.checked_add(first.len).ok_or(Error::Shape)?;
        out.get_mut(done..end)
            .ok_or(Error::Shape)?
            .rotate_right(first.len);
        // what was before it is now after it
        for other in later.iter_mut() {
            if other.at < first.at {
                other.at = other.at.checked_add(first.len).ok_or(Error::Shape)?;
            }
        }
        done = done.checked_add(first.len).ok_or(Error::Shape)?;
        rest = later;
    }
    Ok(())
}

impl<'t> Compact<'t> {
    /// The JWS that the flattened JSON `json` is, made compact in `out`,
    /// which is to be as long as `json`: C's
    /// `lws_jws_sig_confirm_json()` goes on to verify it, which here is
    /// [`Compact::verify`] as of any other.
    ///
    /// `scratch` is the JSON parser's, and its `token` is to hold the
    /// longest of the parts, the payload as it is encoded, and no less
    /// than a member's name.  An
    /// unprotected `header` is not read: nothing has signed it.
    ///
    /// ```
    /// use npro_jose::jws::Compact;
    ///
    /// let json = br#"{"payload":"UGF5bG9hZA","header":{"kid":"not signed"},
    ///     "signature":"c2ln","protected":"eyJhbGciOiJFUzI1NiJ9"}"#;
    /// let (mut out, mut token, mut names) = ([0u8; 128], [0u8; 64], [0u8; 64]);
    /// let jws = Compact::from_flattened(
    ///     json,
    ///     &mut out,
    ///     npro_json::Storage { token: &mut token, names: &mut names },
    /// )?;
    /// assert_eq!(jws.as_bytes(), b"eyJhbGciOiJFUzI1NiJ9.UGF5bG9hZA.c2ln");
    /// # Ok::<(), npro_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
    /// object; [`Error::Type`] and [`Error::Missing`] with the part at
    /// fault; [`Error::Unsupported`] with [`Member::Signatures`] for the
    /// general serialization; [`Error::BufferTooSmall`] if `out` is.
    pub fn from_flattened(
        json: &[u8],
        out: &'t mut [u8],
        scratch: Storage<&mut [u8]>,
    ) -> Result<Self, Error> {
        let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
        let mut reader = Reader {
            out: &mut *out,
            used: 0,
            state: State::Start,
            protected: None,
            payload: None,
            signature: None,
        };
        parse(&mut parser, json, |event| reader.take(event))?;
        match reader.state {
            State::Done => {}
            State::Start | State::Members | State::Value(_) | State::Skip { .. } => {
                return Err(Error::Json(npro_json::ErrorKind::Incomplete));
            }
        }
        let used = reader.used;
        let mut order = [
            reader.protected.ok_or(Error::Missing(Member::Protected))?,
            reader.payload.ok_or(Error::Missing(Member::Payload))?,
            reader.signature.ok_or(Error::Missing(Member::Signature))?,
        ];
        arrange(out, &mut order)?;
        // all but the first part's dot
        let out: &'t [u8] = out;
        Self::parse(out.get(1..used).ok_or(Error::Shape)?)
    }

    /// The JWS as flattened JSON, to the front of `out`: how long it is.
    /// The members are in the order of their names, as a key's are; C's
    /// `lws_jws_write_flattened_json()` has the same order, with white
    /// space between them.
    ///
    /// ```
    /// use npro_jose::jws::Compact;
    ///
    /// let jws = Compact::parse(b"eyJhbGciOiJFUzI1NiJ9.UGF5bG9hZA.c2ln")?;
    /// let mut out = [0u8; 128];
    /// let n = jws.write_flattened(&mut out)?;
    /// assert_eq!(
    ///     out.get(..n),
    ///     Some(&br#"{"payload":"UGF5bG9hZA","protected":"eyJhbGciOiJFUzI1NiJ9","signature":"c2ln"}"#[..]),
    /// );
    /// # Ok::<(), npro_jose::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`]; [`Error::Encoding`] with a part that
    /// has what base64url has not: it is no JWS's, and would not be read
    /// back.
    pub fn write_flattened(&self, out: &mut [u8]) -> Result<usize, Error> {
        let mut to = Out::new(out);
        let written = self.flattened(&mut to);
        if written.is_err() {
            to.wipe();
        }
        written.map(|()| to.len())
    }

    fn flattened(&self, to: &mut Out<'_>) -> Result<(), Error> {
        for (before, m, part) in [
            (&b"{"[..], Member::Payload, self.payload_text()),
            (b",", Member::Protected, self.protected()),
            (b",", Member::Signature, self.signature_text()),
        ] {
            to.put(before)?;
            out::string(to, m.name())?;
            to.put(b":")?;
            // base64url's alphabet, which needs no escaping
            if !part
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(Error::Encoding(m));
            }
            to.put(b"\"")?;
            to.put(part)?;
            to.put(b"\"")?;
        }
        to.put(b"}")
    }
}
