//! npro-json, driven: a document in one piece, or as it comes.

use npro_json::{Event, Parser};

use crate::Error;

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
