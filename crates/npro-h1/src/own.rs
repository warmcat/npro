//! Bytes a connection writes itself, a status line and headers, held until
//! they have gone.

use crate::transaction::{RespondError, check_header, decimal};

/// The storage an h1 connection works in, the caller's: where the peer's
/// head is parsed, and where the head the connection writes is composed.
///
/// Each is as large as the caller makes it, and the longest head either
/// way is its size: a request's or response's headers, or C's status page.
/// C composes its heads in the service thread's buffer,
/// `pt_serv_buf_size`, 4096 bytes by default; a vhost with many security
/// headers needs more than a few hundred.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Storage<S> {
    /// The header table's: the peer's head, and a client's own request
    /// line and host.
    pub table: S,
    /// The head the connection writes, held until it has gone.
    pub out: S,
}

/// Bytes the connection writes itself, in the caller's storage, and how
/// many of them have gone.
#[derive(Clone, Debug)]
pub(crate) struct Own<S> {
    buf: S,
    len: usize,
    sent: usize,
}

impl<S> Own<S> {
    pub(crate) const fn new(buf: S) -> Self {
        Self {
            buf,
            len: 0,
            sent: 0,
        }
    }

    pub(crate) fn into_storage(self) -> S {
        self.buf
    }

    /// Drops what is held, gone or not.
    pub(crate) const fn clear(&mut self) {
        self.len = 0;
        self.sent = 0;
    }

    pub(crate) const fn pending(&self) -> bool {
        self.sent < self.len
    }
}

impl<S: AsRef<[u8]> + AsMut<[u8]>> Own<S> {
    /// Composes a head by `f` in place of what was held: all of it, or,
    /// if it does not fit, nothing.
    pub(crate) fn compose(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<(), RespondError>,
    ) -> Result<(), RespondError> {
        self.clear();
        let r = f(self);
        if r.is_err() {
            self.clear();
        }
        r
    }

    pub(crate) fn push(&mut self, b: &[u8]) -> Result<(), RespondError> {
        let end = self.len.checked_add(b.len()).ok_or(RespondError::TooLong)?;
        let dst = self
            .buf
            .as_mut()
            .get_mut(self.len..end)
            .ok_or(RespondError::TooLong)?;
        dst.copy_from_slice(b);
        self.len = end;
        Ok(())
    }

    pub(crate) fn push_u64(&mut self, v: u64) -> Result<(), RespondError> {
        let mut d = [0u8; 20];
        self.push(decimal(v, &mut d))
    }

    /// Writes the application's headers, each checked against
    /// `reserved` first.
    pub(crate) fn push_headers(
        &mut self,
        headers: &[(&[u8], &[u8])],
        reserved: &[&[u8]],
    ) -> Result<(), RespondError> {
        for (name, value) in headers {
            check_header(name, value, reserved).map_err(RespondError::Header)?;
            self.push(name)?;
            self.push(b": ")?;
            self.push(value)?;
            self.push(b"\r\n")?;
        }
        Ok(())
    }

    /// Writes what is left into `out`, returning how much.
    pub(crate) fn drain(&mut self, out: &mut [u8]) -> usize {
        let rest = self
            .buf
            .as_ref()
            .get(self.sent..self.len)
            .unwrap_or_default();
        let n = rest.len().min(out.len());
        if let (Some(d), Some(s)) = (out.get_mut(..n), rest.get(..n)) {
            d.copy_from_slice(s);
        }
        self.sent = self.sent.saturating_add(n);
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_head_that_does_not_fit_leaves_nothing() {
        let mut o = Own::new([0u8; 8]);
        assert_eq!(o.compose(|o| o.push(b"abcd")), Ok(()));
        assert!(o.pending());
        assert_eq!(
            o.compose(|o| {
                o.push(b"abcdef")?;
                o.push(b"ghi")
            }),
            Err(RespondError::TooLong)
        );
        assert!(!o.pending());
        let mut out = [0u8; 8];
        assert_eq!(o.drain(&mut out), 0);
    }
}
