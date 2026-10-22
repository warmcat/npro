//! A request's query, put back together for repeating it to somebody
//! else: the origin a proxy passes the request to, or a redirect's
//! `Location`.  C's `lws_http_requery()`.
//!
//! The parser split the query at every `&` and decoded each piece; it is
//! joined again one `name=value` at a time, the name and the value each
//! encoded on its own, so a decoded `=` or `&` inside either cannot
//! change the split whoever reads it next sees.

/// What is left as it is in an argument's name or value: the unreserved
/// characters alone, so `=`, `&` and `/` are encoded.
const fn keep(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~')
}

/// The query does not fit the room given it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong;

/// Writes the arguments `args`, each `name=value` or `name` as the parser
/// split them, as a query, `?a=1&b=2`, into `out`: how long it is, 0 for
/// no arguments.
///
/// ```
/// use npro_ss::query::requery;
///
/// let mut out = [0u8; 64];
/// let n = requery([&b"a=1"[..], b"b=x&y", b"flag"].into_iter(), &mut out).unwrap();
/// assert_eq!(&out[..n], b"?a=1&b=x%26y&flag");
/// ```
///
/// # Errors
///
/// [`TooLong`]: it does not fit `out`, which is then not to be used.
pub fn requery<'a>(args: impl Iterator<Item = &'a [u8]>, out: &mut [u8]) -> Result<usize, TooLong> {
    let mut w = Writer { out, len: 0 };
    for (i, arg) in args.enumerate() {
        w.push(if i == 0 { b"?" } else { b"&" })?;
        match arg.iter().position(|c| *c == b'=') {
            Some(eq) => {
                w.push_encoded(arg.get(..eq).unwrap_or_default())?;
                w.push(b"=")?;
                w.push_encoded(arg.get(eq.saturating_add(1)..).unwrap_or_default())?;
            }
            None => w.push_encoded(arg)?,
        }
    }
    Ok(w.len)
}

/// Where the query is being written.
struct Writer<'o> {
    out: &'o mut [u8],
    len: usize,
}

impl Writer<'_> {
    fn push(&mut self, more: &[u8]) -> Result<(), TooLong> {
        let end = self.len.checked_add(more.len()).ok_or(TooLong)?;
        self.out
            .get_mut(self.len..end)
            .ok_or(TooLong)?
            .copy_from_slice(more);
        self.len = end;
        Ok(())
    }

    fn push_encoded(&mut self, bytes: &[u8]) -> Result<(), TooLong> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for c in bytes {
            if keep(*c) {
                self.push(&[*c])?;
            } else {
                let hi = HEX.get(usize::from(*c >> 4)).copied().unwrap_or(b'0');
                let lo = HEX.get(usize::from(*c & 0xf)).copied().unwrap_or(b'0');
                self.push(&[b'%', hi, lo])?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(args: &[&[u8]], room: usize) -> Result<([u8; 64], usize), TooLong> {
        let mut out = [0u8; 64];
        let n = requery(args.iter().copied(), out.get_mut(..room).unwrap())?;
        Ok((out, n))
    }

    #[test]
    fn each_name_and_value_is_encoded_apart() {
        let (out, n) = query(&[b"a=1", b"b=x&y=2", b"flag", b"c=d=e", b"a b=c/d"], 64).unwrap();
        assert_eq!(&out[..n], b"?a=1&b=x%26y%3D2&flag&c=d%3De&a%20b=c%2Fd");
        assert_eq!(query(&[], 0).unwrap().1, 0);
    }

    #[test]
    fn what_does_not_fit_is_refused() {
        assert_eq!(query(&[b"ab"], 3).unwrap().1, 3);
        assert_eq!(query(&[b"ab"], 2).err(), Some(TooLong));
        assert_eq!(query(&[b"a b"], 5).err(), Some(TooLong));
    }
}
