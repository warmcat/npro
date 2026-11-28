//! A JWK Set (RFC 7517 5): the keys of one, each as its own text.

use npro_gencrypto::Zeroize;
use npro_json::{Config, Event, Parser, Storage};

use crate::json::parse;
use crate::{Error, Member};

/// Where in a set the walk is.
#[derive(Clone, Copy)]
enum Walk {
    /// The text is one key, not a set, and has not been given yet.
    Single,
    /// Before the object.
    Start,
    /// Among the set's members.
    Members,
    /// `keys` was named: its array is next.
    KeysNext,
    /// In the array, between keys.
    Array,
    /// In a key that began at `start`, this many containers down.
    Key { start: usize, nesting: u8 },
    /// In a member that is not `keys`, this many containers down.
    Skip { nesting: u8 },
    /// Nothing more.
    Done,
}

/// One more container open.
fn deeper(nesting: u8) -> Result<u8, Error> {
    nesting
        .checked_add(1)
        .ok_or(Error::Json(npro_json::ErrorKind::TooDeep))
}

/// The keys of a JWK Set, each the text of its own object, to be read
/// with [`super::Jwk::from_json`]: one that is not a key npro takes is
/// then refused by itself, and the rest are still there, as RFC 7517 5
/// asks.  C's `lws_jwk_import()` with a callback gives up on the set at
/// the first such.
///
/// Text that is one key and no set is a set of that key, so that what
/// is configured may be either: it is given without the white space
/// around it.
///
/// ```
/// use npro_jose::jwk::{self, Jwk, Keys};
///
/// let set = br#"{"keys":[
///     {"kty":"oct","kid":"a","k":"GawgguFyGrWKav7AX4VKUg"},
///     {"kty":"future","kid":"b"},
///     {"kty":"oct","kid":"c","k":"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"}
/// ]}"#;
/// let (mut token, mut names) = ([0u8; jwk::TOKEN_LEN], [0u8; jwk::NAMES_LEN]);
/// let mut store = [0u8; 128];
///
/// let mut texts = [&b""[..]; 3];
/// let keys = Keys::new(set, npro_json::Storage { token: &mut token, names: &mut names })?;
/// for (text, slot) in keys.zip(&mut texts) {
///     *slot = text?;
/// }
/// // the one named "c": the second is no key to npro, and in nobody's way
/// let mut found = None;
/// for text in texts {
///     let scratch = npro_json::Storage { token: &mut token[..], names: &mut names[..] };
///     if let Ok(key) = Jwk::from_json(text, &mut store, scratch) {
///         if key.kid() == Some("c") {
///             found = Some(text);
///         }
///     }
/// }
/// assert!(found.is_some_and(|text| text.starts_with(br#"{"kty":"oct","kid":"c""#)));
/// # Ok::<(), npro_jose::Error>(())
/// ```
#[derive(Debug)]
pub struct Keys<'j, 's> {
    json: &'j [u8],
    /// How much of `json` the parser has taken.
    taken: usize,
    parser: Parser<&'s mut [u8]>,
    state: Walk,
}

impl core::fmt::Debug for Walk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Single => "Single",
            Self::Start => "Start",
            Self::Members => "Members",
            Self::KeysNext => "KeysNext",
            Self::Array => "Array",
            Self::Key { .. } => "Key",
            Self::Skip { .. } => "Skip",
            Self::Done => "Done",
        })
    }
}

impl<'j, 's> Keys<'j, 's> {
    /// The keys of `json`, which is read through once here: it is one
    /// JSON object, or this fails.  `scratch` is as for
    /// [`super::Jwk::from_json`], and its `token` is wiped when this is
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Json`], or [`Error::Shape`] if it is not an object.
    pub fn new(json: &'j [u8], scratch: Storage<&'s mut [u8]>) -> Result<Self, Error> {
        let mut parser = Parser::new(scratch, Config::new()).map_err(|_| Error::Scratch)?;
        // a set is an object with `keys`, wherever among its members
        let (mut depth, mut set, mut object) = (0u8, false, false);
        let looked = parse(&mut parser, json, |event| {
            match event {
                Event::ObjectStart | Event::ArrayStart => {
                    object |= depth == 0 && event == Event::ObjectStart;
                    depth = deeper(depth)?;
                }
                Event::ObjectEnd | Event::ArrayEnd => depth = depth.saturating_sub(1),
                Event::Name(name) => set |= depth == 1 && name == Member::Keys.name(),
                Event::String(_) | Event::Number(_) | Event::Bool(_) | Event::Null => {}
            }
            Ok(())
        });
        parser.reset();
        let mut keys = Self {
            json,
            taken: 0,
            parser,
            state: if set { Walk::Start } else { Walk::Single },
        };
        match looked {
            Ok(()) if object => Ok(keys),
            Ok(()) => Err(Error::Shape),
            Err(e) => {
                keys.state = Walk::Done;
                Err(e)
            }
        }
    }

    /// Parses on to the end of the next key.
    fn walk(&mut self) -> Result<Option<&'j [u8]>, Error> {
        loop {
            let rest = self.json.get(self.taken..).unwrap_or_default();
            let step = self.parser.next(rest)?;
            self.taken = self.taken.saturating_add(step.consumed);
            let Some(event) = step.event else {
                if step.consumed == 0 {
                    // `new` read it all: it ends where it ended then
                    return Err(Error::Json(npro_json::ErrorKind::Incomplete));
                }
                continue;
            };
            self.state = match (self.state, event) {
                (Walk::Start, Event::ObjectStart) => Walk::Members,
                (Walk::Members, Event::Name(name)) if name == Member::Keys.name() => Walk::KeysNext,
                (Walk::Members, Event::Name(_)) => Walk::Skip { nesting: 0 },
                (Walk::Members, Event::ObjectEnd) => return Ok(None),
                (Walk::KeysNext, Event::ArrayStart) | (Walk::Array, Event::ArrayEnd) => {
                    match self.state {
                        Walk::KeysNext => Walk::Array,
                        Walk::Single
                        | Walk::Start
                        | Walk::Members
                        | Walk::Array
                        | Walk::Key { .. }
                        | Walk::Skip { .. }
                        | Walk::Done => Walk::Members,
                    }
                }
                (Walk::Array, Event::ObjectStart) => Walk::Key {
                    // the brace is the last byte taken
                    start: self.taken.saturating_sub(1),
                    nesting: 0,
                },
                (Walk::KeysNext | Walk::Array, _) => return Err(Error::Type(Member::Keys)),
                (Walk::Key { start, nesting: 0 }, Event::ObjectEnd) => {
                    self.state = Walk::Array;
                    let key = self.json.get(start..self.taken).ok_or(Error::Shape)?;
                    return match key {
                        [b'{', .., b'}'] => Ok(Some(key)),
                        _ => Err(Error::Shape),
                    };
                }
                (Walk::Key { start, nesting }, e) => Walk::Key {
                    start,
                    nesting: match e {
                        Event::ObjectStart | Event::ArrayStart => deeper(nesting)?,
                        Event::ObjectEnd | Event::ArrayEnd => nesting.saturating_sub(1),
                        Event::Name(_)
                        | Event::String(_)
                        | Event::Number(_)
                        | Event::Bool(_)
                        | Event::Null => nesting,
                    },
                },
                (Walk::Skip { nesting }, e) => {
                    let left = match e {
                        Event::ObjectStart | Event::ArrayStart => deeper(nesting)?,
                        Event::ObjectEnd | Event::ArrayEnd => nesting.saturating_sub(1),
                        Event::Name(_)
                        | Event::String(_)
                        | Event::Number(_)
                        | Event::Bool(_)
                        | Event::Null => nesting,
                    };
                    if left == 0 && !matches!(e, Event::Name(_)) {
                        Walk::Members
                    } else {
                        Walk::Skip { nesting: left }
                    }
                }
                (Walk::Single | Walk::Start | Walk::Members | Walk::Done, _) => {
                    return Err(Error::Shape);
                }
            };
        }
    }
}

impl<'j> Iterator for Keys<'j, '_> {
    type Item = Result<&'j [u8], Error>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.state {
            Walk::Done => None,
            Walk::Single => {
                self.state = Walk::Done;
                // the object alone, as a set's keys are given: JSON's
                // white space may be around it, and nothing else is
                Some(Ok(self.json.trim_ascii()))
            }
            Walk::Start
            | Walk::Members
            | Walk::KeysNext
            | Walk::Array
            | Walk::Key { .. }
            | Walk::Skip { .. } => match self.walk() {
                Ok(Some(key)) => Some(Ok(key)),
                Ok(None) => {
                    self.state = Walk::Done;
                    None
                }
                Err(e) => {
                    self.state = Walk::Done;
                    Some(Err(e))
                }
            },
        }
    }
}

impl Drop for Keys<'_, '_> {
    fn drop(&mut self) {
        // a private key's text went through the parser's token: swap the
        // parser for one with nothing, to have its storage back
        let nothing = Storage {
            token: &mut [][..],
            names: &mut [][..],
        };
        if let Ok(empty) = Parser::new(nothing, Config::new()) {
            core::mem::replace(&mut self.parser, empty)
                .into_storage()
                .token
                .zeroize();
        }
    }
}
