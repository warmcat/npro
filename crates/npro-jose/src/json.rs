//! npro-json, driven: a document in one piece, or as it comes.

use npro_core::base64::{DecodeError, url};
use npro_json::{Event, Parser};

use crate::{Error, Member};

/// Hands `parser` the next of a document's bytes, all of them, each
/// event to `take`.
pub(crate) fn feed<S: AsRef<[u8]> + AsMut<[u8]>>(
    parser: &mut Parser<S>,
    mut input: &[u8],
    take: &mut impl FnMut(Event<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    while !input.is_empty() {
        let step = parser.next(input)?;
        input = input.get(step.consumed..).unwrap_or_default();
        match step.event {
            Some(event) => take(event)?,
            None if step.consumed == 0 => break,
            None => {}
        }
    }
    Ok(())
}

/// The document's bytes are over: what that ends goes to `take`.
pub(crate) fn finish<S: AsRef<[u8]> + AsMut<[u8]>>(
    parser: &mut Parser<S>,
    take: &mut impl FnMut(Event<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    if let Some(event) = parser.end()? {
        take(event)?;
    }
    Ok(())
}

/// Parses all of `input` as one document, each event to `take`.
pub(crate) fn parse<S: AsRef<[u8]> + AsMut<[u8]>>(
    parser: &mut Parser<S>,
    input: &[u8],
    mut take: impl FnMut(Event<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    feed(parser, input, &mut take)?;
    finish(parser, &mut take)
}

/// How much encoded text is decoded at a time: whole groups of four.
const PIECE: usize = 64;

/// Parses the JSON that `text` is the base64url of, which is `member`:
/// a JOSE header.  It is parsed as it is decoded, and held nowhere.
pub(crate) fn parse_b64<S: AsRef<[u8]> + AsMut<[u8]>>(
    parser: &mut Parser<S>,
    text: &[u8],
    member: Member,
    mut take: impl FnMut(Event<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    for piece in text.chunks(PIECE) {
        let mut json = [0u8; 48];
        let n = match url::decode(piece, &mut json) {
            Ok(n) => n,
            Err(
                DecodeError::Symbol(_)
                | DecodeError::Length
                | DecodeError::Trailing
                | DecodeError::BufferTooSmall,
            ) => return Err(Error::Encoding(member)),
        };
        feed(parser, json.get(..n).unwrap_or_default(), &mut take)?;
    }
    finish(parser, &mut take)
}
