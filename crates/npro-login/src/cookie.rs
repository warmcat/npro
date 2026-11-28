//! A request's cookies, by name (RFC 6265 5.4's `Cookie` header).

/// The values a `Cookie` header gives the cookie `name`, in the order
/// they come: a browser sends each cookie it has of a name, the one
/// with the longest path first, so there may be several.
///
/// A value is what is after the first `=`, without the white space
/// around it, and without the quotes it may be in.  Names are compared
/// exactly.
///
/// ```
/// use npro_login::cookie;
///
/// let header = b"theme=dark; auth_session=aaa.bbb.ccc ;auth_session=\"old\"; x";
/// let mut sessions = cookie::named(header, "auth_session");
/// assert_eq!(sessions.next(), Some(&b"aaa.bbb.ccc"[..]));
/// assert_eq!(sessions.next(), Some(&b"old"[..]));
/// assert_eq!(sessions.next(), None);
/// ```
#[must_use]
pub const fn named<'h>(header: &'h [u8], name: &'h str) -> Named<'h> {
    Named {
        rest: header,
        name: name.as_bytes(),
    }
}

/// The values of one name in a `Cookie` header: [`named`].
#[derive(Clone, Debug)]
pub struct Named<'h> {
    rest: &'h [u8],
    name: &'h [u8],
}

/// `bytes` without the spaces and tabs around it.
fn trimmed(bytes: &[u8]) -> &[u8] {
    let blank = |b: &u8| matches!(b, b' ' | b'\t');
    let start = bytes.iter().position(|b| !blank(b)).unwrap_or(bytes.len());
    let rest = bytes.get(start..).unwrap_or_default();
    let end = rest
        .iter()
        .rposition(|b| !blank(b))
        .map_or(0, |at| at.saturating_add(1));
    rest.get(..end).unwrap_or_default()
}

impl<'h> Iterator for Named<'h> {
    type Item = &'h [u8];

    fn next(&mut self) -> Option<&'h [u8]> {
        while !self.rest.is_empty() {
            let (pair, rest) = match self.rest.iter().position(|b| *b == b';') {
                Some(at) => (
                    self.rest.get(..at).unwrap_or_default(),
                    self.rest.get(at.saturating_add(1)..).unwrap_or_default(),
                ),
                None => (self.rest, &[][..]),
            };
            self.rest = rest;
            let Some(eq) = pair.iter().position(|b| *b == b'=') else {
                continue;
            };
            if trimmed(pair.get(..eq).unwrap_or_default()) != self.name {
                continue;
            }
            let value = trimmed(pair.get(eq.saturating_add(1)..).unwrap_or_default());
            let unquoted = value
                .strip_prefix(b"\"")
                .and_then(|v| v.strip_suffix(b"\""))
                .unwrap_or(value);
            return Some(unquoted);
        }
        None
    }
}
