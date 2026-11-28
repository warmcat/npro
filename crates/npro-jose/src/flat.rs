//! The flattened JSON serializations (RFC 7515 7.2.2, RFC 7516 7.2.2):
//! the parts of a compact form as members of an object.  They are the
//! same texts, so one is read by making the compact form of it.

use npro_json::{Config, Event, Parser, Storage};

use crate::json::parse;
use crate::{Error, Member};

/// The most parts a compact form has: a JWE's five.
pub(crate) const PARTS_MAX: usize = 5;

/// One part of a compact form, as the JSON has it.
#[derive(Clone, Copy)]
pub(crate) struct Part {
    /// The member it is.
    pub(crate) member: Member,
    /// Whether the JSON may leave it out, for a part that is then empty.
    pub(crate) needed: Needed,
}

/// Whether a part must be there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Needed {
    Yes,
    /// Left out, it is an empty part.
    No,
}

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
    /// The value of this one of the parts is next.
    Value(usize),
    /// In the value of a member npro does not read, this many containers
    /// down.
    Skip { nesting: u8 },
    /// After it.
    Done,
}

/// The parts being gathered into `out`, each after a dot, in the order
/// they come.
struct Reader<'r> {
    out: &'r mut [u8],
    used: usize,
    state: State,
    parts: &'r [Part],
    refused: &'r [Member],
    found: [Option<Span>; PARTS_MAX],
}

impl Reader<'_> {
    fn keep(&mut self, text: &[u8]) -> Result<Span, Error> {
        let at = self.used;
        let len = text.len().checked_add(1).ok_or(Error::BufferTooSmall)?;
        let end = at.checked_add(len).ok_or(Error::BufferTooSmall)?;
        let room = self.out.get_mut(at..end).ok_or(Error::BufferTooSmall)?;
        let (dot, rest) = room.split_first_mut().ok_or(Error::BufferTooSmall)?;
        *dot = b'.';
        rest.copy_from_slice(text);
        self.used = end;
        Ok(Span { at, len })
    }

    fn take(&mut self, event: Event<'_>) -> Result<(), Error> {
        match (self.state, event) {
            (State::Start, Event::ObjectStart) => self.state = State::Members,
            (State::Members, Event::Name(name)) => {
                if let Some(m) = self.refused.iter().find(|m| m.name() == name) {
                    return Err(Error::Unsupported(*m));
                }
                self.state = self
                    .parts
                    .iter()
                    .position(|p| p.member.name() == name)
                    // an unprotected header among them: what nothing
                    // vouches for says nothing that is believed, so it is
                    // not read
                    .map_or(State::Skip { nesting: 0 }, State::Value);
            }
            (State::Members, Event::ObjectEnd) => self.state = State::Done,
            (State::Start | State::Done | State::Members, _) => return Err(Error::Shape),
            (State::Value(which), Event::String(text)) => {
                let span = self.keep(text.as_bytes())?;
                *self.found.get_mut(which).ok_or(Error::Shape)? = Some(span);
                self.state = State::Members;
            }
            (State::Value(which), _) => {
                let part = self.parts.get(which).ok_or(Error::Shape)?;
                return Err(Error::Type(part.member));
            }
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

/// Makes the compact form of the flattened `json` at the front of
/// `out`: how long it is.  `parts` are its members in the compact
/// form's order, and `refused` those that make it something npro does
/// not read.
pub(crate) fn compact(
    json: &[u8],
    out: &mut [u8],
    scratch: Storage<&mut [u8]>,
    parts: &[Part],
    refused: &[Member],
) -> Result<usize, Error> {
    let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
    let mut reader = Reader {
        out: &mut *out,
        used: 0,
        state: State::Start,
        parts,
        refused,
        found: [None; PARTS_MAX],
    };
    parse(&mut parser, json, |event| reader.take(event))?;
    match reader.state {
        State::Done => {}
        State::Start | State::Members | State::Value(_) | State::Skip { .. } => {
            return Err(Error::Json(npro_json::ErrorKind::Incomplete));
        }
    }
    // a part left out that may be is its dot and nothing after
    let mut order = [Span { at: 0, len: 0 }; PARTS_MAX];
    let mut count = 0usize;
    for ((slot, part), found) in order.iter_mut().zip(parts).zip(reader.found) {
        *slot = match (found, part.needed) {
            (Some(span), _) => span,
            (None, Needed::No) => reader.keep(b"")?,
            (None, Needed::Yes) => return Err(Error::Missing(part.member)),
        };
        count = count.saturating_add(1);
    }
    let used = reader.used;
    arrange(out, order.get_mut(..count).ok_or(Error::Shape)?)?;
    // all but the first part's dot
    out.copy_within(1..used, 0);
    Ok(used.saturating_sub(1))
}

/// Whether `part` is base64url's alphabet and nothing else: what needs
/// no escaping in JSON, and what a part of a compact form is.
pub(crate) fn is_base64url(part: &[u8]) -> bool {
    part.iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}
