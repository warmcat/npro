//! The flow that gets someone a session: oauth2's authorization code
//! grant (RFC 6749 4.1) with PKCE (RFC 7636), as the lws auth server
//! has it, and as an `OpenID` Connect provider has it (`OpenID` Connect
//! Core 3.1).
//!
//! Someone with no session is sent to the auth server ([`begin`]),
//! which sends them back with a code ([`Callback`]); the code is
//! exchanged for a token ([`finish`] makes the request, with
//! [`basic`] for a client that has a secret).  Of the lws auth server
//! the answer's access token ([`access_token`]) is the session, once
//! the [`crate::Guard`] has verified it; of an `OpenID` provider the
//! answer's ID token ([`id_token`]) says who logged in, once
//! [`crate::openid`] has verified that, and the session is made here.
//! Sending and receiving are the caller's: this is given what came,
//! and says what goes.
//!
//! What a login begun must remember until it comes back, the PKCE
//! verifier and where the browser was going, is kept by the browser
//! and not by the server: sealed (AES-256-GCM) under a key made when
//! the process starts ([`Sealing`]), in the cookie [`STATE_COOKIE`],
//! bound to the `state` the auth server hands back.  So nothing is
//! held for a login that never returns, and there is no table for
//! anyone to fill; C's lws-oauth2-client keeps a nonce in the cookie
//! and the rest in a JWT in `state`.

use core::fmt;

use npro_core::base64::url;
use npro_gencrypto::{AeadAlg, Crypto, HashAlg, Zeroize, Zeroizing};
use npro_jose::jwt::NumericDate;
use npro_json::{Config as JsonConfig, Event, Parser, Storage};

use crate::Error;

/// How long a login begun has to come back, in seconds: C's.
pub const PENDING_SECS: u64 = 300;

/// The longest path, with its query, a login returns to.
pub const BACK_MAX: usize = 512;

/// The longest authorization code taken.
pub const CODE_MAX: usize = 512;

/// The cookie a login begun is kept in: C's name.  `__Host-` has the
/// browser hold it to this host alone, over tls, whatever set it.
pub const STATE_COOKIE: &str = "__Host-auth_oauth_state";

/// How [`STATE_COOKIE`] is kept: by this host alone, for
/// [`PENDING_SECS`], out of scripts' reach, over tls, and sent with the
/// navigation the auth server sends back, which `Lax` allows.
const STATE_KEPT: &str = "; Path=/; Max-Age=300; HttpOnly; Secure; SameSite=Lax";

/// The `Set-Cookie` that has the browser forget [`STATE_COOKIE`]: sent
/// with the session, once a login come back has one.
pub const STATE_FORGOTTEN: &str =
    "__Host-auth_oauth_state=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax";

/// 32 random bytes as base64url: a `state`, and a PKCE verifier (RFC
/// 7636 4.1 asks for 43 to 128 characters).
const WORD: usize = 43;

/// What is sealed before where to go back to: the verifier, the
/// login's own nonce, and when it ends.
const SEALED_PLAIN: usize = WORD + WORD + 8;

/// What is sealed besides where to go back to: the cipher's nonce, the
/// verifier, the login's own nonce, when it ends, and the tag.
const SEALED_FIXED: usize = AeadAlg::NONCE_LEN + WORD + WORD + 8 + AeadAlg::TAG_LEN;

/// The longest scope a client asks for.
pub const SCOPE_MAX: usize = 255;

/// The longest secret a client has.
pub const SECRET_MAX: usize = 255;

/// The longest value of [`STATE_COOKIE`].
pub const SEALED_MAX: usize = (SEALED_FIXED + BACK_MAX).div_ceil(3) * 4;

/// Room enough for [`begin`] to write in, for a client whose urls, id,
/// service and scope come to 1024 bytes or less once percent-encoded.
pub const BEGUN_MAX: usize = 2560;

// the cookie's value; and its name and how it is kept, the words of
// the url that are not the client's, and the three made here, which
// come to 328
const _: () = assert!(SEALED_MAX + 400 <= BEGUN_MAX - 1024);

/// The key logins begun are sealed under: made once, when the process
/// starts, and never written anywhere.  A login begun before a restart
/// does not come back after it; it is begun again.
pub struct Sealing(Zeroizing<[u8; 32]>);

impl fmt::Debug for Sealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sealing(..)")
    }
}

impl Sealing {
    /// A key, from the library's random.
    ///
    /// ```
    /// use npro_gencrypto::NoCrypto;
    /// use npro_login::flow::Sealing;
    ///
    /// // with no library there is no random, and so no key
    /// assert!(Sealing::new(&NoCrypto).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Crypto`] if the library has no random to give.
    pub fn new<C: Crypto>(c: &C) -> Result<Self, Error> {
        let mut key = Zeroizing::new([0u8; 32]);
        c.random(&mut key[..]).map_err(Error::Crypto)?;
        Ok(Self(key))
    }

    /// A key that is given: one that several processes serving a site
    /// share, so a login begun at one may come back to another.  It is
    /// to be 32 random bytes, kept as any secret is.
    ///
    /// ```
    /// use npro_login::flow::Sealing;
    ///
    /// // from wherever the site's processes all get it
    /// let shared = [0x5a; 32];
    /// let key = Sealing::from_key(shared);
    /// assert_eq!(format!("{key:?}"), "Sealing(..)");
    /// ```
    #[must_use]
    pub fn from_key(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }
}

/// This site as the auth server knows it: an oauth2 client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Client<'p> {
    authorize: &'p str,
    id: &'p str,
    redirect_uri: &'p str,
    service: Option<&'p str>,
    issuer: Option<&'p str>,
    scope: Option<&'p str>,
    nonce: Nonce,
}

/// Whether a login's authorize request carries a nonce of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Nonce {
    /// It does not: oauth2 has none.
    Unsent,
    /// It does, and the ID token that comes of the login is to repeat
    /// it: `OpenID` Connect's.
    Sent,
}

/// Whether `text` can be part of a url written into a header: visible
/// ASCII, not empty.
fn is_visible(text: &[u8]) -> bool {
    !text.is_empty() && text.iter().all(|b| matches!(b, 0x21..=0x7e))
}

impl<'p> Client<'p> {
    /// The client `client_id`, whose logins begin at the auth server's
    /// `authorize` (`https://auth.example/api/authorize`) and come back
    /// to `redirect_uri`, which is to be, byte for byte, one the auth
    /// server has registered for the client.
    ///
    /// ```
    /// use npro_login::flow::Client;
    ///
    /// let client = Client::new(
    ///     "https://auth.example/api/authorize",
    ///     "npro-rs",
    ///     "https://npro.rs/oauth/callback",
    /// )?
    /// .with_service("sai")?
    /// .with_issuer("https://auth.example")?;
    /// # let _ = client;
    /// # Ok::<(), npro_login::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Client`] unless each is visible ASCII, `authorize` is an
    /// `https://` url with no query or fragment, and `redirect_uri` an
    /// `https://` one with no fragment.
    pub fn new(
        authorize: &'p str,
        client_id: &'p str,
        redirect_uri: &'p str,
    ) -> Result<Self, Error> {
        let https = |url: &str| url.starts_with("https://") && url.len() > "https://".len();
        if !is_visible(authorize.as_bytes())
            || !is_visible(client_id.as_bytes())
            || !is_visible(redirect_uri.as_bytes())
            || !https(authorize)
            || !https(redirect_uri)
            || authorize.contains(['?', '#'])
            || redirect_uri.contains('#')
        {
            return Err(Error::Client);
        }
        Ok(Self {
            authorize,
            id: client_id,
            redirect_uri,
            service: None,
            issuer: None,
            scope: None,
            nonce: Nonce::Unsent,
        })
    }

    /// What a login asks leave for, its `scope` (RFC 6749 3.3): names
    /// with a space between, as `openid email` asks an `OpenID` provider
    /// who it is and for their address.  The lws auth server has none.
    ///
    /// ```
    /// use npro_login::flow::Client;
    ///
    /// let client = Client::new(
    ///     "https://accounts.example/authorize",
    ///     "an-id",
    ///     "https://npro.rs/oauth/callback",
    /// )?;
    /// assert!(client.with_scope("openid email").is_ok());
    /// assert!(client.with_scope("open\"id").is_err());
    /// # Ok::<(), npro_login::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Client`] unless it is names of RFC 6749 3.3's
    /// characters, one space between each, [`SCOPE_MAX`] at most.
    pub fn with_scope(mut self, scope: &'p str) -> Result<Self, Error> {
        let name = |name: &str| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
        };
        if scope.len() > SCOPE_MAX || !scope.split(' ').all(name) {
            return Err(Error::Client);
        }
        self.scope = Some(scope);
        Ok(self)
    }

    /// The login is `OpenID` Connect's: its authorize request carries a
    /// `nonce` made for it, which the ID token that comes of it must
    /// repeat (`OpenID` Connect Core 3.1.2.1), and [`finish`] gives it
    /// back for that.  So a token got by one login cannot be put in
    /// another's place.
    #[must_use]
    pub const fn with_nonce(mut self) -> Self {
        self.nonce = Nonce::Sent;
        self
    }

    /// Its id at the auth server.
    #[must_use]
    pub const fn id(&self) -> &'p str {
        self.id
    }

    /// The service a login is for, which the lws auth server shows who
    /// is logging in: its `service_name`.
    ///
    /// # Errors
    ///
    /// [`Error::Client`] unless it is visible ASCII.
    pub fn with_service(mut self, service: &'p str) -> Result<Self, Error> {
        if !is_visible(service.as_bytes()) {
            return Err(Error::Client);
        }
        self.service = Some(service);
        Ok(self)
    }

    /// The auth server's issuer identifier, which the `iss` it sends
    /// back with a code must then be (RFC 9207): what keeps a code
    /// meant for another server's client from being taken here.
    ///
    /// # Errors
    ///
    /// [`Error::Client`] unless it is visible ASCII.
    pub fn with_issuer(mut self, issuer: &'p str) -> Result<Self, Error> {
        if !is_visible(issuer.as_bytes()) {
            return Err(Error::Client);
        }
        self.issuer = Some(issuer);
        Ok(self)
    }

    /// Where its logins come back to.
    #[must_use]
    pub const fn redirect_uri(&self) -> &'p str {
        self.redirect_uri
    }
}

/// Writes to the front of a buffer, and refuses what does not fit.
pub(crate) struct Out<'o> {
    pub(crate) buf: &'o mut [u8],
    pub(crate) len: usize,
}

impl Out<'_> {
    fn room(&mut self, n: usize) -> Result<&mut [u8], Error> {
        let end = self.len.checked_add(n).ok_or(Error::TooLong)?;
        let room = self.buf.get_mut(self.len..end).ok_or(Error::TooLong)?;
        self.len = end;
        Ok(room)
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.room(bytes.len())?.copy_from_slice(bytes);
        Ok(())
    }

    /// `bytes` as a query's value: all but RFC 3986's unreserved
    /// characters percent-encoded.
    fn value(&mut self, bytes: &[u8]) -> Result<(), Error> {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        for b in bytes {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                self.put(&[*b])?;
            } else {
                let hex = |nibble: u8| HEX.get(usize::from(nibble)).copied().unwrap_or(b'0');
                self.put(&[b'%', hex(b >> 4), hex(b & 0xf)])?;
            }
        }
        Ok(())
    }

    /// `bytes` as base64url.
    fn base64(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let len = url::encoded_len(bytes.len()).ok_or(Error::TooLong)?;
        url::encode(bytes, self.room(len)?)
            .map(|_| ())
            .map_err(|_| Error::TooLong)
    }
}

/// Whether `back` is somewhere on this site to return to: a path, with
/// its query if it has one, of visible ASCII, and not one a browser
/// would read as another site's (`//host`, `/\host`).
fn is_back(back: &[u8]) -> bool {
    back.len() <= BACK_MAX
        && back.first() == Some(&b'/')
        && !matches!(back.get(1), Some(b'/' | b'\\'))
        && is_visible(back)
}

/// A login begun: what the browser is answered with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Begun<'o> {
    /// Where it is sent: the auth server's authorize url, with the
    /// client, the `state` and the PKCE challenge.
    pub location: &'o str,
    /// The `Set-Cookie` it is sent with: [`STATE_COOKIE`], which it
    /// keeps until it is back, for [`PENDING_SECS`].
    pub set_cookie: &'o str,
}

/// Begins a login for `client`, at `now`, for someone who was going to
/// `back`: a `state` and a PKCE verifier are made from the library's
/// random, and what is to be remembered is sealed under `key`.  Both
/// texts are written to `out`.
///
/// # Errors
///
/// [`Error::Back`] if `back` is not a path on this site, of
/// [`BACK_MAX`] at most; [`Error::Crypto`] if the library has not
/// random, SHA-256 or AES-256-GCM; [`Error::TooLong`] if `out` is too
/// short, and nothing of the login is left in it.
pub fn begin<'o, C: Crypto>(
    c: &C,
    key: &Sealing,
    client: &Client<'_>,
    back: &[u8],
    now: NumericDate,
    out: &'o mut [u8],
) -> Result<Begun<'o>, Error> {
    if !is_back(back) {
        return Err(Error::Back);
    }
    let written = begun(c, key, client, back, now, out);
    let (location_len, len) = match written {
        Ok(lens) => lens,
        Err(e) => {
            out.zeroize();
            return Err(e);
        }
    };
    let out: &'o [u8] = out;
    let text = |bytes: Option<&'o [u8]>| {
        bytes
            .and_then(|b| core::str::from_utf8(b).ok())
            .ok_or(Error::TooLong)
    };
    Ok(Begun {
        location: text(out.get(..location_len))?,
        set_cookie: text(out.get(location_len..len))?,
    })
}

/// [`begin`]'s writing: how long the location is, and all of it.
fn begun<C: Crypto>(
    c: &C,
    key: &Sealing,
    client: &Client<'_>,
    back: &[u8],
    now: NumericDate,
    out: &mut [u8],
) -> Result<(usize, usize), Error> {
    let mut random = Zeroizing::new([0u8; 96 + AeadAlg::NONCE_LEN]);
    c.random(&mut random[..]).map_err(Error::Crypto)?;
    let (words, nonce) = random.split_at(96);
    let (for_verifier, words) = words.split_at(32);
    let (for_state, for_own) = words.split_at(32);
    let mut verifier = Zeroizing::new([0u8; WORD]);
    let (mut state, mut own) = ([0u8; WORD], [0u8; WORD]);
    url::encode(for_verifier, &mut verifier[..]).map_err(|_| Error::TooLong)?;
    url::encode(for_state, &mut state).map_err(|_| Error::TooLong)?;
    url::encode(for_own, &mut own).map_err(|_| Error::TooLong)?;
    let challenge = c
        .hash(HashAlg::Sha256, &[&verifier[..]])
        .map_err(Error::Crypto)?;

    // nonce, then what is sealed, then its tag
    let mut sealed = Zeroizing::new([0u8; SEALED_FIXED + BACK_MAX]);
    let plain_len = SEALED_PLAIN.saturating_add(back.len());
    let total = AeadAlg::NONCE_LEN
        .saturating_add(plain_len)
        .saturating_add(AeadAlg::TAG_LEN);
    {
        let mut w = Out {
            buf: &mut sealed[..],
            len: 0,
        };
        w.put(nonce)?;
        w.put(&verifier[..])?;
        w.put(&own)?;
        w.put(&now.after(PENDING_SECS).secs().to_be_bytes())?;
        w.put(back)?;
        let plain = w
            .buf
            .get_mut(AeadAlg::NONCE_LEN..w.len)
            .ok_or(Error::TooLong)?;
        let tag = c
            .seal(AeadAlg::AesGcm, &key.0[..], nonce, &state, plain)
            .map_err(Error::Crypto)?;
        w.put(&tag)?;
    }

    let mut w = Out { buf: out, len: 0 };
    w.put(client.authorize.as_bytes())?;
    w.put(b"?client_id=")?;
    w.value(client.id.as_bytes())?;
    w.put(b"&redirect_uri=")?;
    w.value(client.redirect_uri.as_bytes())?;
    w.put(b"&state=")?;
    w.put(&state)?;
    w.put(b"&code_challenge=")?;
    w.base64(challenge.as_ref())?;
    w.put(b"&code_challenge_method=S256&response_type=code")?;
    if let Some(service) = client.service {
        w.put(b"&service_name=")?;
        w.value(service.as_bytes())?;
    }
    if let Some(scope) = client.scope {
        w.put(b"&scope=")?;
        w.value(scope.as_bytes())?;
    }
    match client.nonce {
        Nonce::Sent => {
            w.put(b"&nonce=")?;
            w.put(&own)?;
        }
        Nonce::Unsent => {}
    }
    let location_len = w.len;
    w.put(STATE_COOKIE.as_bytes())?;
    w.put(b"=")?;
    w.base64(sealed.get(..total).ok_or(Error::TooLong)?)?;
    w.put(STATE_KEPT.as_bytes())?;
    Ok((location_len, w.len))
}

/// What the auth server sent the browser back with: the arguments of
/// the request for the client's `redirect_uri`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Callback<'a> {
    code: Option<&'a [u8]>,
    state: Option<&'a [u8]>,
    iss: Option<&'a [u8]>,
    error: Option<&'a [u8]>,
}

impl<'a> Callback<'a> {
    /// The callback whose arguments are `args`, each `name=value`,
    /// decoded: `code`, `state`, `iss` and `error` are read, and any
    /// other passed over.
    ///
    /// ```
    /// use npro_login::flow::Callback;
    ///
    /// let args = [&b"code=abc"[..], b"state=xyz", b"iss=https://auth.example"];
    /// assert!(Callback::of(args).is_ok());
    /// // an argument twice is no callback of the auth server's
    /// assert!(Callback::of([&b"code=a"[..], b"code=b"]).is_err());
    /// ```
    ///
    /// # Errors
    ///
    /// [`Error::Callback`] if one of the four comes twice.
    pub fn of(args: impl IntoIterator<Item = &'a [u8]>) -> Result<Self, Error> {
        let mut callback = Self::default();
        for arg in args {
            let at = arg.iter().position(|b| *b == b'=').unwrap_or(arg.len());
            let (name, value) = arg.split_at(at);
            let value = value.get(1..).unwrap_or_default();
            let slot = match name {
                b"code" => &mut callback.code,
                b"state" => &mut callback.state,
                b"iss" => &mut callback.iss,
                b"error" => &mut callback.error,
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return Err(Error::Callback);
            }
        }
        Ok(callback)
    }
}

/// A login come back: what is asked of the auth server, and where the
/// browser goes once it has its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Returned<'o> {
    /// The body of the token request, a form
    /// (`application/x-www-form-urlencoded`) to POST to the auth
    /// server's token endpoint.  It holds the PKCE verifier: the buffer
    /// it is in is the caller's to wipe once it is sent.
    pub form: &'o [u8],
    /// Where the browser was going: a path on this site.
    pub back: &'o str,
    /// The nonce the login's authorize request carried, if the client
    /// sends one ([`Client::with_nonce`]): what the ID token that comes
    /// of this request must repeat.
    pub nonce: Option<&'o str>,
}

/// Takes a login that came back, at `now`: `callback` is what the auth
/// server sent, and `cookie` the value of the request's
/// [`STATE_COOKIE`], if it has one.  The callback must be for a login
/// begun here, by this browser, within [`PENDING_SECS`]: only then
/// does the cookie open under `key` with the callback's `state`.
///
/// # Errors
///
/// [`Error::Denied`] if the auth server sent an `error`;
/// [`Error::Issuer`] if `client` has an issuer and the callback's
/// `iss` is not it; [`Error::Callback`] with no `code` or `state`, or
/// ones that are none; [`Error::State`] if the cookie is not there, is
/// not one sealed here for this `state`, or has ended;
/// [`Error::Crypto`] if the library has not AES-256-GCM;
/// [`Error::TooLong`] if `out` is too short.  Nothing is left in `out`
/// then.
pub fn finish<'o, C: Crypto>(
    c: &C,
    key: &Sealing,
    client: &Client<'_>,
    callback: &Callback<'_>,
    cookie: Option<&[u8]>,
    now: NumericDate,
    out: &'o mut [u8],
) -> Result<Returned<'o>, Error> {
    let written = returned(c, key, client, callback, cookie, now, out);
    let (form_len, back_len, len) = match written {
        Ok(lens) => lens,
        Err(e) => {
            out.zeroize();
            return Err(e);
        }
    };
    let out: &'o [u8] = out;
    let text = |bytes: Option<&'o [u8]>| {
        bytes
            .and_then(|b| core::str::from_utf8(b).ok())
            .ok_or(Error::TooLong)
    };
    Ok(Returned {
        form: out.get(..form_len).ok_or(Error::TooLong)?,
        back: text(out.get(form_len..back_len))?,
        nonce: match client.nonce {
            Nonce::Sent => Some(text(out.get(back_len..len))?),
            Nonce::Unsent => None,
        },
    })
}

/// [`finish`]'s work: where the form ends, where what follows it, the
/// way back, ends, and where the nonce after that does.
fn returned<C: Crypto>(
    c: &C,
    key: &Sealing,
    client: &Client<'_>,
    callback: &Callback<'_>,
    cookie: Option<&[u8]>,
    now: NumericDate,
    out: &mut [u8],
) -> Result<(usize, usize, usize), Error> {
    if callback.error.is_some() {
        return Err(Error::Denied);
    }
    if let Some(issuer) = client.issuer {
        if callback.iss != Some(issuer.as_bytes()) {
            return Err(Error::Issuer);
        }
    }
    let word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let state = callback
        .state
        .filter(|s| s.len() == WORD && s.iter().all(word))
        .ok_or(Error::Callback)?;
    let code = callback
        .code
        .filter(|code| code.len() <= CODE_MAX && is_visible(code))
        .ok_or(Error::Callback)?;

    let cookie = cookie
        .filter(|v| v.len() <= SEALED_MAX)
        .ok_or(Error::State)?;
    let mut sealed = Zeroizing::new([0u8; SEALED_FIXED + BACK_MAX]);
    let total = url::decode(cookie, &mut sealed[..]).map_err(|_| Error::State)?;
    let (nonce, rest) = sealed
        .get_mut(..total)
        .and_then(|s| s.split_at_mut_checked(AeadAlg::NONCE_LEN))
        .ok_or(Error::State)?;
    let plain_len = rest
        .len()
        .checked_sub(AeadAlg::TAG_LEN)
        .filter(|n| *n > SEALED_PLAIN)
        .ok_or(Error::State)?;
    let (plain, tag) = rest.split_at_mut(plain_len);
    c.open(AeadAlg::AesGcm, &key.0[..], nonce, state, plain, tag)
        .map_err(|e| match e {
            // not sealed here, or not for this state
            npro_gencrypto::Error::Failed => Error::State,
            e @ (npro_gencrypto::Error::Unsupported(_)
            | npro_gencrypto::Error::Key(_)
            | npro_gencrypto::Error::BufferTooSmall
            | npro_gencrypto::Error::Length) => Error::Crypto(e),
        })?;
    let (verifier, after) = plain.split_at_checked(WORD).ok_or(Error::State)?;
    let (own, after) = after.split_at_checked(WORD).ok_or(Error::State)?;
    let (until, back) = after.split_first_chunk::<8>().ok_or(Error::State)?;
    if now.secs() >= u64::from_be_bytes(*until) || !is_back(back) {
        return Err(Error::State);
    }

    let mut w = Out { buf: out, len: 0 };
    w.put(b"grant_type=authorization_code&client_id=")?;
    w.value(client.id.as_bytes())?;
    w.put(b"&redirect_uri=")?;
    w.value(client.redirect_uri.as_bytes())?;
    w.put(b"&code=")?;
    w.value(code)?;
    w.put(b"&code_verifier=")?;
    w.put(verifier)?;
    let form_len = w.len;
    w.put(back)?;
    let back_len = w.len;
    w.put(own)?;
    Ok((form_len, back_len, w.len))
}

/// The `Authorization` a token request carries for a client that has a
/// secret, written to `out`: HTTP Basic, of the client's id and the
/// secret, each form-encoded first, which is how RFC 6749 2.3.1 has a
/// client say who it is, and what every server must take.  The lws
/// auth server's clients have none: PKCE is all that holds a code to
/// who began its login.
///
/// The secret is in what is written, hardly hidden: `out` is the
/// caller's to wipe once it is sent.
///
/// ```
/// use npro_login::flow::{Client, basic};
///
/// let client = Client::new(
///     "https://accounts.example/authorize",
///     "s6BhdRkqt3",
///     "https://npro.rs/oauth/callback",
/// )?;
/// let mut out = [0u8; 64];
/// // RFC 6749 2.3.1's own client, and RFC 7617's way of writing it
/// assert_eq!(
///     basic(&client, b"7Fjfp0ZBr1KtDRbnfVdmIw", &mut out)?,
///     "Basic czZCaGRSa3F0Mzo3RmpmcDBaQnIxS3REUmJuZlZkbUl3"
/// );
/// # Ok::<(), npro_login::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Client`] unless the secret is visible ASCII, of
/// [`SECRET_MAX`] at most; [`Error::TooLong`] if `out` is too short, or
/// the client's id is longer than a secret may be.  Nothing is left in
/// `out` then.
pub fn basic<'o>(client: &Client<'_>, secret: &[u8], out: &'o mut [u8]) -> Result<&'o str, Error> {
    if secret.len() > SECRET_MAX || !is_visible(secret) {
        return Err(Error::Client);
    }
    // each of the two, with every byte of it encoded, and the colon
    let mut pair = Zeroizing::new([0u8; SECRET_MAX * 6 + 1]);
    let mut p = Out {
        buf: &mut pair[..],
        len: 0,
    };
    p.value(client.id.as_bytes())?;
    p.put(b":")?;
    p.value(secret)?;
    let pair_len = p.len;
    let written = (|| {
        let mut w = Out {
            buf: &mut *out,
            len: 0,
        };
        w.put(b"Basic ")?;
        let len = npro_core::base64::encoded_len(pair_len).ok_or(Error::TooLong)?;
        npro_core::base64::encode(pair.get(..pair_len).ok_or(Error::TooLong)?, w.room(len)?)
            .map_err(|_| Error::TooLong)?;
        Ok(w.len)
    })();
    let len = match written {
        Ok(len) => len,
        Err(e) => {
            out.zeroize();
            return Err(e);
        }
    };
    let out: &'o [u8] = out;
    out.get(..len)
        .and_then(|b| core::str::from_utf8(b).ok())
        .ok_or(Error::TooLong)
}

/// Where a token response's reader is.
#[derive(Clone, Copy)]
enum At {
    Start,
    Members,
    Token,
    Type,
    Skip { nesting: u8 },
    Done,
}

/// The access token in `json`, the auth server's answer to a token
/// request (RFC 6749 5.1), copied to the front of `out`: it is the
/// session's token, which is no session until the [`crate::Guard`] has
/// verified it.  `scratch` is the JSON parser's, its `token` to hold
/// the longest string of the answer, the token itself.
///
/// That is the lws auth server's way.  An access token is otherwise
/// for whatever it gives access to, and nothing a client reads: of an
/// `OpenID` provider's answer, [`id_token`] is the one.
///
/// ```
/// use npro_login::flow::access_token;
///
/// let json = br#"{"access_token":"a.b.c","token_type":"Bearer","expires_in":86400}"#;
/// let (mut out, mut token, mut names) = ([0u8; 64], [0u8; 64], [0u8; 64]);
/// let scratch = npro_json::Storage { token: &mut token[..], names: &mut names[..] };
/// assert_eq!(access_token(json, &mut out, scratch)?, "a.b.c");
/// # Ok::<(), npro_login::Error>(())
/// ```
///
/// # Errors
///
/// [`Error::Json`] and [`Error::Shape`] for what is not one JSON
/// object; [`Error::Token`] if it has no `access_token` that is a
/// string, or a `token_type` that is not `Bearer`; [`Error::TooLong`]
/// if `out` is too short.
pub fn access_token<'o>(
    json: &[u8],
    out: &'o mut [u8],
    scratch: Storage<&mut [u8]>,
) -> Result<&'o str, Error> {
    member(json, "access_token", out, scratch)
}

/// The ID token in `json`, an `OpenID` provider's answer to a token
/// request (`OpenID` Connect Core 3.1.3.3), copied to the front of
/// `out`: who logged in, signed by the provider, and to be believed
/// only once [`crate::openid::check`] has verified it.  `scratch` is as
/// for [`access_token`].
///
/// ```
/// use npro_login::flow::id_token;
///
/// let json = br#"{"access_token":"opaque","token_type":"Bearer","expires_in":3599,
///     "scope":"openid email","id_token":"a.b.c"}"#;
/// let (mut out, mut token, mut names) = ([0u8; 64], [0u8; 64], [0u8; 64]);
/// let scratch = npro_json::Storage { token: &mut token[..], names: &mut names[..] };
/// assert_eq!(id_token(json, &mut out, scratch)?, "a.b.c");
/// # Ok::<(), npro_login::Error>(())
/// ```
///
/// # Errors
///
/// As [`access_token`], with [`Error::Token`] if it has no `id_token`
/// that is a string.
pub fn id_token<'o>(
    json: &[u8],
    out: &'o mut [u8],
    scratch: Storage<&mut [u8]>,
) -> Result<&'o str, Error> {
    member(json, "id_token", out, scratch)
}

/// The token that is the member `wanted` of `json`, a token request's
/// answer, copied to the front of `out`.
fn member<'o>(
    json: &[u8],
    wanted: &str,
    out: &'o mut [u8],
    scratch: Storage<&mut [u8]>,
) -> Result<&'o str, Error> {
    let mut parser = Parser::new(scratch, JsonConfig::new()).map_err(|_| Error::Scratch)?;
    let (mut at, mut len) = (At::Start, None);
    let mut input = json;
    loop {
        let step = parser.next(input)?;
        input = input.get(step.consumed..).unwrap_or_default();
        let event = match step.event {
            Some(event) => event,
            None if step.consumed == 0 || input.is_empty() => match parser.end()? {
                Some(event) => event,
                None => break,
            },
            None => continue,
        };
        at = match (at, event) {
            (At::Start, Event::ObjectStart) => At::Members,
            (At::Members, Event::Name(name)) if name == wanted => At::Token,
            (At::Members, Event::Name("token_type")) => At::Type,
            (At::Members, Event::Name(_)) => At::Skip { nesting: 0 },
            (At::Members, Event::ObjectEnd) => At::Done,
            (At::Start | At::Members | At::Done, _) => return Err(Error::Shape),
            (At::Token, Event::String(token)) if !token.is_empty() => {
                out.get_mut(..token.len())
                    .ok_or(Error::TooLong)?
                    .copy_from_slice(token.as_bytes());
                len = Some(token.len());
                At::Members
            }
            (At::Type, Event::String(kind)) if kind.eq_ignore_ascii_case("bearer") => At::Members,
            (At::Token | At::Type, _) => return Err(Error::Token),
            (At::Skip { nesting }, Event::ObjectStart | Event::ArrayStart) => At::Skip {
                nesting: nesting.checked_add(1).ok_or(Error::Shape)?,
            },
            (At::Skip { nesting }, Event::ObjectEnd | Event::ArrayEnd) => {
                match nesting.checked_sub(1).ok_or(Error::Shape)? {
                    0 => At::Members,
                    nesting => At::Skip { nesting },
                }
            }
            (At::Skip { nesting: 0 }, _) => At::Members,
            (At::Skip { nesting }, _) => At::Skip { nesting },
        };
    }
    match at {
        At::Done => {}
        At::Start | At::Members | At::Token | At::Type | At::Skip { .. } => {
            return Err(Error::Json(npro_json::ErrorKind::Incomplete));
        }
    }
    let out: &'o [u8] = out;
    len.and_then(|n| out.get(..n))
        .and_then(|token| core::str::from_utf8(token).ok())
        .ok_or(Error::Token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cookie_is_kept_as_long_as_a_login_has() {
        extern crate alloc;
        let kept = alloc::format!("; Max-Age={PENDING_SECS};");
        assert!(STATE_KEPT.contains(kept.as_str()));
        assert!(STATE_FORGOTTEN.starts_with(STATE_COOKIE));
    }
}
