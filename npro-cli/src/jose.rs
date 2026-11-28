//! The JOSE tools: `npro jwk`, `npro jws` and `npro jwe`, which are C's
//! `lws-crypto-jwk`, `lws-crypto-jws` and `lws-crypto-jwe` with their
//! options, over npro-jose and aws-lc (docs/crypto.md, "The tools").
//!
//! They are also the worked example of npro-jose: a key made ready
//! once, a token taken apart, its header read, and only then anything
//! verified or decrypted.
//!
//! What is read is bounded: a key file by [`KEY_FILE_MAX`], and what is
//! signed, verified, encrypted or decrypted by [`INPUT_MAX`].  What may
//! be secret, a private key and a plaintext, is wiped when done with.
//!
//! ```
//! use npro_cli::jose::{Form, Signature, Tool};
//!
//! let args = ["-s", "ES256", "-k", "key.json", "-f"].map(String::from);
//! let Ok(Tool::Jws { doing, form, .. }) = Tool::jws(&args) else {
//!     panic!("not understood");
//! };
//! assert_eq!(doing, Signature::Sign(npro_jose::jwa::Signing::Es256));
//! assert_eq!(form, Form::Flattened);
//! ```

use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use npro_aws_lc::crypto::AwsLc;
use npro_gencrypto::{Curve, OkpCurve, Zeroize};
use npro_jose::jwa::{Alg, Encryption, KeyManagement, Signing};
use npro_jose::jwe::{self, Decrypter, Encrypter, Encs, KeyAlgs};
use npro_jose::jwk::{self, Jwk, KeyOp, KeyOps, Kind, Part, Use};
use npro_jose::jws::{self, Algs, Header, PROTECTED_MAX, Signer, TYPE_MAX, Verifier};
use npro_json::Storage;

/// The longest key file read.
pub const KEY_FILE_MAX: usize = 64 * 1024;

/// The most that is read to sign, verify, encrypt or decrypt.
pub const INPUT_MAX: usize = 1024 * 1024;

/// Room for the longest key written: eight elements of
/// [`jwk::ELEMENT_MAX`] as base64url, a `kid` escaped, and the names.
const KEY_TEXT_MAX: usize = 16 * 1024;

/// What flattened JSON has besides its strings: the members' names and
/// the punctuation.
const FLATTENED_MORE: usize = 96;

/// What a JWS's header keeps: `kid`, `typ` and `cty`.
const JWS_HEADER_STORE: usize = jwk::KID_MAX + TYPE_MAX * 2;

/// What a JWE's header keeps: a JWS's, and `apu` and `apv`.
const JWE_HEADER_STORE: usize = JWS_HEADER_STORE + jwe::PARTY_MAX * 2;

/// Why a tool did not do what was asked.
#[derive(Debug)]
pub enum Error {
    /// The options are not ones the tool has, or do not go together.
    Usage(String),
    /// The file, or stdin, could not be read.
    Read(String, io::Error),
    /// The file, or stdout, could not be written.
    Write(String, io::Error),
    /// The file, or stdin, has more than this many bytes.
    TooLong(String, usize),
    /// The file is not a key.
    Key(PathBuf, npro_jose::Error),
    /// What was read is not the parts of a compact token.
    NotCompact,
    /// npro-jose refused, doing this.
    Jose(&'static str, npro_jose::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(why) => f.write_str(why),
            Self::Read(what, e) | Self::Write(what, e) => write!(f, "{what}: {e}"),
            Self::TooLong(what, max) => write!(f, "{what}: more than {max} bytes"),
            Self::Key(file, e) => write!(f, "{}: {e}", file.display()),
            Self::NotCompact => {
                f.write_str("stdin: not a compact token's parts; -f reads flattened JSON")
            }
            Self::Jose(doing, e) => write!(f, "{doing}: {e}"),
        }
    }
}

impl std::error::Error for Error {}

fn usage(why: impl Into<String>) -> Error {
    Error::Usage(why.into())
}

/// An error of npro-jose's, as what was being done.
fn while_doing(doing: &'static str) -> impl Fn(npro_jose::Error) -> Error {
    move |e| Error::Jose(doing, e)
}

/// Bytes on the heap that may be secret: wiped when dropped.
struct Wiped(Vec<u8>);

impl Wiped {
    fn new(len: usize) -> Self {
        Self(vec![0u8; len])
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// How a JWS or a JWE is written, and read: C's `-f`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// The compact serialization: the parts with dots between.
    Compact,
    /// The flattened JSON serialization.
    Flattened,
}

/// What `npro jws` does with stdin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature {
    /// Signs it, by this algorithm: C's `-s`.
    Sign(Signing),
    /// Verifies it, and writes the payload.
    Verify,
}

/// What `npro jwe` does with stdin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealing {
    /// Encrypts it, by these algorithms: C's `-e`.
    Encrypt(KeyManagement, Encryption),
    /// Decrypts it, and writes the plaintext.
    Decrypt,
}

/// A key to make, and what it is to say of itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Make {
    kind: Kind,
    kid: Option<String>,
    usage: Option<Use>,
    alg: Option<Alg>,
    ops: Option<KeyOps>,
    public: Option<PathBuf>,
}

/// One of the tools, with what its options said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tool {
    /// `npro jwk`: makes a key.
    Jwk(Make),
    /// `npro jws`: signs or verifies.
    Jws {
        /// Which.
        doing: Signature,
        /// The key's file: `-k`.
        key: PathBuf,
        /// `-f`, or not.
        form: Form,
    },
    /// `npro jwe`: encrypts or decrypts.
    Jwe {
        /// Which.
        doing: Sealing,
        /// The key's file: `-k`.
        key: PathBuf,
        /// `-f`, or not.
        form: Form,
    },
}

/// The value an option is followed by.
fn value<'a>(it: &mut std::slice::Iter<'a, String>, option: &str) -> Result<&'a str, Error> {
    it.next()
        .map(String::as_str)
        .ok_or_else(|| usage(format!("{option} needs a value")))
}

/// The key `-t`, `-b` and `--curve` ask for.
fn kind(kty: Option<&str>, bits: Option<u32>, curve: Option<&str>) -> Result<Kind, Error> {
    let kty = kty.ok_or_else(|| usage("-t RSA, OCT, EC or OKP says what key to make"))?;
    let not_for = |option: &str| usage(format!("{option} is not for a key of type {kty}"));
    let sized = matches!(kty, "RSA" | "OCT");
    if sized && curve.is_some() {
        return Err(not_for("--curve"));
    }
    if !sized && bits.is_some() {
        return Err(not_for("-b"));
    }
    match kty {
        "RSA" => {
            let bits = bits.unwrap_or(4096);
            let most = u32::try_from(jwk::ELEMENT_MAX.saturating_mul(8)).unwrap_or(u32::MAX);
            if bits < jwk::RSA_MIN_BITS || bits > most {
                return Err(usage(format!(
                    "-b: an RSA key is of {} to {most} bits",
                    jwk::RSA_MIN_BITS
                )));
            }
            Ok(Kind::Rsa(bits))
        }
        "OCT" => {
            let bits = bits.unwrap_or(256);
            let bytes = usize::try_from(bits / 8).unwrap_or(usize::MAX);
            if bits % 8 != 0 || bytes == 0 || bytes > jwk::ELEMENT_MAX {
                return Err(usage(format!(
                    "-b: a symmetric key is of whole bytes, to {}",
                    jwk::ELEMENT_MAX
                )));
            }
            Ok(Kind::Oct(bytes))
        }
        "EC" => Curve::from_name(curve.unwrap_or("P-256"))
            .map(Kind::Ec)
            .ok_or_else(|| usage("--curve: an EC key is on P-256, P-384 or P-521")),
        "OKP" => OkpCurve::from_name(curve.unwrap_or("Ed25519"))
            .map(Kind::Okp)
            .ok_or_else(|| usage("--curve: an OKP key is on Ed25519, Ed448, X25519 or X448")),
        other => Err(usage(format!("-t {other:?}: a key is RSA, OCT, EC or OKP"))),
    }
}

/// `--key-ops`: the names, with spaces or commas between, as C's.
fn key_ops(names: &str) -> Result<KeyOps, Error> {
    let mut ops = KeyOps::NONE;
    for name in names
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|n| !n.is_empty())
    {
        let op = KeyOp::from_name(name)
            .ok_or_else(|| usage(format!("--key-ops: {name:?} is not an operation")))?;
        ops = ops.with(op);
    }
    Ok(ops)
}

/// `-s` or nothing, `-k` and `-f`, which `jws` and `jwe` share but for
/// what their one option of their own is given.
fn key_and_form<T>(
    tool: &str,
    own: &str,
    args: &[String],
    read: impl Fn(&str) -> Result<T, Error>,
) -> Result<(Option<T>, PathBuf, Form), Error> {
    let (mut doing, mut key, mut form) = (None, None, Form::Compact);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-k" => key = Some(PathBuf::from(value(&mut it, "-k")?)),
            "-f" => form = Form::Flattened,
            o if o == own => doing = Some(read(value(&mut it, own)?)?),
            other => return Err(usage(format!("{tool}: {other:?} is not an option"))),
        }
    }
    let key = key.ok_or_else(|| usage(format!("{tool}: -k FILE, the key, is needed")))?;
    Ok((doing, key, form))
}

impl Tool {
    /// `npro jwk`, from the arguments after it.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`].
    pub fn jwk(args: &[String]) -> Result<Self, Error> {
        let (mut kty, mut bits, mut curve) = (None, None, None);
        let (mut name, mut usage_said, mut alg, mut ops, mut public) =
            (None, None, None, None, None);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-t" => kty = Some(value(&mut it, "-t")?),
                "-b" => {
                    let said = value(&mut it, "-b")?;
                    let n = said
                        .parse::<u32>()
                        .map_err(|_| usage(format!("-b {said:?}: not a number of bits")))?;
                    bits = Some(n);
                }
                // C's tool has it as -v
                "--curve" | "-v" => curve = Some(value(&mut it, "--curve")?),
                "--kid" => name = Some(value(&mut it, "--kid")?.to_owned()),
                "--use" => {
                    let said = value(&mut it, "--use")?;
                    let u = Use::from_name(said)
                        .ok_or_else(|| usage(format!("--use {said:?}: sig or enc")))?;
                    usage_said = Some(u);
                }
                "--alg" => {
                    let said = value(&mut it, "--alg")?;
                    let named = Alg::from_name(said)
                        .ok_or_else(|| usage(format!("--alg {said:?}: not an algorithm")))?;
                    alg = Some(named);
                }
                "--key-ops" => ops = Some(key_ops(value(&mut it, "--key-ops")?)?),
                "--public" => public = Some(PathBuf::from(value(&mut it, "--public")?)),
                other => return Err(usage(format!("jwk: {other:?} is not an option"))),
            }
        }
        let making = kind(kty, bits, curve)?;
        if public.is_some() && matches!(making, Kind::Oct(_)) {
            return Err(usage("--public: a symmetric key has no public part"));
        }
        Ok(Self::Jwk(Make {
            kind: making,
            kid: name,
            usage: usage_said,
            alg,
            ops,
            public,
        }))
    }

    /// `npro jws`, from the arguments after it.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`].
    pub fn jws(args: &[String]) -> Result<Self, Error> {
        let (alg, key, form) = key_and_form("jws", "-s", args, |said| {
            Signing::from_name(said)
                .ok_or_else(|| usage(format!("-s {said:?}: not a signing algorithm")))
        })?;
        let doing = alg.map_or(Signature::Verify, Signature::Sign);
        Ok(Self::Jws { doing, key, form })
    }

    /// `npro jwe`, from the arguments after it.
    ///
    /// # Errors
    ///
    /// [`Error::Usage`].
    pub fn jwe(args: &[String]) -> Result<Self, Error> {
        let (pair, key, form) = key_and_form("jwe", "-e", args, |said| {
            let mut names = said.split_ascii_whitespace();
            let (Some(alg), Some(enc), None) = (names.next(), names.next(), names.next()) else {
                return Err(usage(
                    "-e \"ALG ENC\": the two algorithms, as -e \"RSA-OAEP A256GCM\"",
                ));
            };
            let alg = KeyManagement::from_name(alg)
                .ok_or_else(|| usage(format!("-e: {alg:?} is not a key management algorithm")))?;
            let enc = Encryption::from_name(enc)
                .ok_or_else(|| usage(format!("-e: {enc:?} is not a content encryption")))?;
            Ok((alg, enc))
        })?;
        let doing = pair.map_or(Sealing::Decrypt, |(alg, enc)| Sealing::Encrypt(alg, enc));
        Ok(Self::Jwe { doing, key, form })
    }

    /// Does it: what there is to read is `input`, a program's stdin, and
    /// what it makes goes to `output`, its stdout.
    ///
    /// A key and flattened JSON are written with a new line after them,
    /// as JSON may be.  A compact token is written with nothing after
    /// it, as C's tools write one; white space after one is passed over
    /// when it is read, as by C's.  A payload or a plaintext is written
    /// as the bytes it is.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], [`Error::Write`] and [`Error::TooLong`];
    /// [`Error::NotCompact`];
    /// [`Error::Key`] for a key file that is not one; [`Error::Jose`]
    /// for what npro-jose refuses, a signature that is not the key's and
    /// a JWE that does not decrypt among them.  Nothing is written of
    /// what failed.
    pub fn run(&self, input: &mut dyn Read, output: &mut dyn Write) -> Result<(), Error> {
        let wrote = |e| Error::Write("stdout".into(), e);
        match self {
            Self::Jwk(make) => {
                let text = make.made()?;
                output.write_all(text.bytes()).map_err(wrote)
            }
            Self::Jws { doing, key, form } => {
                let text = read_all(input, INPUT_MAX, "stdin")?;
                let made = with_key(key, |key| match doing {
                    Signature::Sign(alg) => sign(key, *alg, *form, text.bytes()),
                    Signature::Verify => verify(key, *form, text.bytes()),
                })?;
                output.write_all(made.bytes()).map_err(wrote)
            }
            Self::Jwe { doing, key, form } => {
                let text = read_all(input, INPUT_MAX, "stdin")?;
                let made = with_key(key, |key| match doing {
                    Sealing::Encrypt(alg, enc) => encrypt(key, *alg, *enc, *form, text.bytes()),
                    Sealing::Decrypt => decrypt(key, *form, text.bytes()),
                })?;
                output.write_all(made.bytes()).map_err(wrote)
            }
        }
    }
}

/// What a tool made or read: the front of a buffer that is wiped.
struct Text {
    buf: Wiped,
    len: usize,
}

impl Text {
    fn bytes(&self) -> &[u8] {
        self.buf.0.get(..self.len).unwrap_or_default()
    }

    /// The front `len` bytes of `buf`, and a new line if `line` says so
    /// and there is room for it.
    fn of(mut buf: Wiped, len: usize, end: End) -> Self {
        let len = match (end, buf.0.get_mut(len)) {
            (End::Line, Some(after)) => {
                *after = b'\n';
                len.saturating_add(1)
            }
            (End::Line, None) | (End::Exact, _) => len,
        };
        Self { buf, len }
    }
}

/// What follows what is written.
#[derive(Clone, Copy)]
enum End {
    /// A new line: after JSON, which may have one.
    Line,
    /// Nothing: the bytes are someone's own.
    Exact,
}

/// All of `from`, which is `what`, if it is no more than `max` bytes.
fn read_all(from: &mut dyn Read, max: usize, what: &str) -> Result<Text, Error> {
    // room for all of it at once, so that nothing of it is left where a
    // buffer that grew was
    let mut all = Wiped(Vec::with_capacity(max.saturating_add(1)));
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    from.take(limit)
        .read_to_end(&mut all.0)
        .map_err(|e| Error::Read(what.into(), e))?;
    let len = all.0.len();
    if len > max {
        return Err(Error::TooLong(what.into(), max));
    }
    Ok(Text { buf: all, len })
}

/// Reads the key in `file`, and does `with` it.
fn with_key<T>(file: &Path, with: impl FnOnce(&Jwk<'_>) -> Result<T, Error>) -> Result<T, Error> {
    let name = || file.display().to_string();
    let mut opened = File::open(file).map_err(|e| Error::Read(name(), e))?;
    let json = read_all(&mut opened, KEY_FILE_MAX, &name())?;
    let mut store = Wiped::new(jwk::STORE_MAX);
    let (mut token, mut names) = (Wiped::new(jwk::TOKEN_LEN), vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: token.0.as_mut_slice(),
        names: names.as_mut_slice(),
    };
    let key = Jwk::from_json(json.bytes(), &mut store.0, scratch)
        .map_err(|e| Error::Key(file.to_owned(), e))?;
    with(&key)
}

impl Make {
    /// Makes the key: its private form, to be written, having written
    /// the public one to the file `--public` named.
    fn made(&self) -> Result<Text, Error> {
        let mut store = Wiped::new(self.kind.store_len());
        let mut key = Jwk::generate(&AwsLc, self.kind, &mut store.0)
            .map_err(while_doing("making the key"))?;
        if let Some(kid) = &self.kid {
            key = key.with_kid(kid).map_err(while_doing("--kid"))?;
        }
        if let Some(u) = self.usage {
            key = key.with_use(u);
        }
        if let Some(ops) = self.ops {
            key = key.with_ops(ops);
        }
        if let Some(alg) = self.alg {
            key = key.with_alg(alg);
        }
        let writing = while_doing("writing the key");
        if let Some(file) = &self.public {
            let mut text = vec![0u8; KEY_TEXT_MAX];
            let n = key.write(Part::Public, &mut text).map_err(&writing)?;
            text.truncate(n);
            text.push(b'\n');
            std::fs::write(file, &text).map_err(|e| Error::Write(file.display().to_string(), e))?;
        }
        let mut text = Wiped::new(KEY_TEXT_MAX);
        let n = key.write(Part::Private, &mut text.0).map_err(&writing)?;
        Ok(Text::of(text, n, End::Line))
    }
}

/// The header a token made with `key` has: the key's `kid`, if it has
/// one, for whoever must find the key again.
fn header_for<'k>(key: &Jwk<'k>) -> Header<'k> {
    key.kid()
        .map_or_else(Header::new, |kid| Header::new().with_kid(kid))
}

/// A compact token of `len` bytes at the front of `buf`, as `form`.
fn written(
    buf: Wiped,
    len: usize,
    form: Form,
    flattened: impl FnOnce(&[u8], &mut [u8]) -> Result<usize, npro_jose::Error>,
) -> Result<Text, Error> {
    match form {
        Form::Compact => Ok(Text::of(buf, len, End::Exact)),
        Form::Flattened => {
            // and a new line
            let mut json = Wiped::new(len.saturating_add(FLATTENED_MORE).saturating_add(1));
            let n = flattened(buf.0.get(..len).unwrap_or_default(), &mut json.0)
                .map_err(while_doing("writing JSON"))?;
            Ok(Text::of(json, n, End::Line))
        }
    }
}

/// The compact token `text` is, as `form`: itself without the white
/// space after it, or what `flattened` makes of the JSON in `room`.
fn compact_of<'a, T>(
    text: &'a [u8],
    form: Form,
    room: &'a mut [u8],
    parse: impl FnOnce(&'a [u8]) -> Result<T, npro_jose::Error>,
    flattened: impl FnOnce(&'a [u8], &'a mut [u8], Storage<&mut [u8]>) -> Result<T, npro_jose::Error>,
) -> Result<T, Error> {
    match form {
        Form::Compact => parse(text.trim_ascii_end()).map_err(|e| {
            // not the number of parts it must be
            if e == npro_jose::Error::Shape {
                Error::NotCompact
            } else {
                Error::Jose("reading the token", e)
            }
        }),
        Form::Flattened => {
            // room for the longest of its strings, and for a name
            let mut token = Wiped::new(text.len().max(16));
            let mut names = vec![0u8; jwk::NAMES_LEN];
            let scratch = Storage {
                token: token.0.as_mut_slice(),
                names: names.as_mut_slice(),
            };
            flattened(text, room, scratch).map_err(while_doing("reading the JSON"))
        }
    }
}

fn sign(key: &Jwk<'_>, alg: Signing, form: Form, payload: &[u8]) -> Result<Text, Error> {
    let c = AwsLc;
    // where the key is held to what it says it is for
    let signer = Signer::new(&c, key, alg).map_err(while_doing("the key"))?;
    let header = header_for(key);
    let len = jws::compact_len(&signer, &header, payload.len())
        .ok_or_else(|| Error::TooLong("stdin".into(), INPUT_MAX))?;
    let mut token = Wiped::new(len);
    let n =
        jws::sign(&c, &signer, &header, payload, &mut token.0).map_err(while_doing("signing"))?;
    written(token, n, form, |compact, json| {
        jws::Compact::parse(compact)?.write_flattened(json)
    })
}

fn verify(key: &Jwk<'_>, form: Form, text: &[u8]) -> Result<Text, Error> {
    let c = AwsLc;
    let mut room = vec![0u8; text.len()];
    let jws = compact_of(
        text,
        form,
        &mut room,
        jws::Compact::parse,
        jws::Compact::from_flattened,
    )?;
    let mut store = vec![0u8; JWS_HEADER_STORE];
    let (mut token, mut names) = (vec![0u8; PROTECTED_MAX], vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: token.as_mut_slice(),
        names: names.as_mut_slice(),
    };
    let (alg, _) = jws
        .header(&mut store, scratch)
        .map_err(while_doing("the header"))?;
    // every algorithm the key's own type does, and no other
    let verifier = Verifier::new(&c, key, Algs::ALL).map_err(while_doing("the key"))?;
    let mut out = Wiped::new(text.len());
    let payload = jws
        .verify(&c, &verifier, alg, &mut out.0)
        .map_err(while_doing("verifying"))?;
    let mut exact = Wiped::new(payload.len());
    exact.0.copy_from_slice(payload);
    let n = exact.0.len();
    Ok(Text::of(exact, n, End::Exact))
}

fn encrypt(
    key: &Jwk<'_>,
    alg: KeyManagement,
    enc: Encryption,
    form: Form,
    plain: &[u8],
) -> Result<Text, Error> {
    let c = AwsLc;
    let encrypter = Encrypter::new(&c, key, alg, enc).map_err(while_doing("the key"))?;
    let header = header_for(key);
    let len = jwe::compact_len(&encrypter, &header, plain.len())
        .ok_or_else(|| Error::TooLong("stdin".into(), INPUT_MAX))?;
    let mut token = Wiped::new(len);
    let n = jwe::encrypt(&c, &encrypter, &header, plain, &mut token.0)
        .map_err(while_doing("encrypting"))?;
    written(token, n, form, |compact, json| {
        jwe::Compact::parse(compact)?.write_flattened(json)
    })
}

fn decrypt(key: &Jwk<'_>, form: Form, text: &[u8]) -> Result<Text, Error> {
    let c = AwsLc;
    let mut room = vec![0u8; text.len()];
    let jwe = compact_of(
        text,
        form,
        &mut room,
        jwe::Compact::parse,
        jwe::Compact::from_flattened,
    )?;
    let mut store = vec![0u8; JWE_HEADER_STORE];
    let (mut token, mut names) = (vec![0u8; PROTECTED_MAX], vec![0u8; jwk::NAMES_LEN]);
    let scratch = Storage {
        token: token.as_mut_slice(),
        names: names.as_mut_slice(),
    };
    let said = jwe
        .header(&mut store, scratch)
        .map_err(while_doing("the header"))?;
    // every algorithm the key's own type does, and no other
    let decrypter =
        Decrypter::new(&c, key, KeyAlgs::ALL, Encs::ALL).map_err(while_doing("the key"))?;
    let mut out = Wiped::new(jwe.decrypt_len().unwrap_or(text.len()));
    let n = jwe
        .decrypt(&c, &decrypter, &said, &mut out.0)
        .map_err(while_doing("decrypting"))?
        .len();
    Ok(Text { buf: out, len: n })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split(' ')
            .filter(|a| !a.is_empty())
            .map(String::from)
            .collect()
    }

    fn refused(tool: Result<Tool, Error>) -> String {
        match tool {
            Err(Error::Usage(why)) => why,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_key_is_what_its_options_say() {
        let made = |text: &str| match Tool::jwk(&args(text)) {
            Ok(Tool::Jwk(make)) => make,
            other => panic!("{other:?}"),
        };
        assert_eq!(made("-t RSA").kind, Kind::Rsa(4096));
        assert_eq!(made("-t RSA -b 2048").kind, Kind::Rsa(2048));
        assert_eq!(made("-t OCT").kind, Kind::Oct(32));
        assert_eq!(made("-t OCT -b 128").kind, Kind::Oct(16));
        assert_eq!(made("-t EC").kind, Kind::Ec(Curve::P256));
        assert_eq!(made("-t EC -v P-521").kind, Kind::Ec(Curve::P521));
        assert_eq!(made("-t OKP").kind, Kind::Okp(OkpCurve::Ed25519));
        assert_eq!(
            made("-t OKP --curve X25519").kind,
            Kind::Okp(OkpCurve::X25519)
        );
        let all = made("-t EC --kid k --use sig --alg ES256 --key-ops sign,verify --public p.json");
        assert_eq!(all.kid.as_deref(), Some("k"));
        assert_eq!(all.usage, Some(Use::Sig));
        assert_eq!(all.alg, Some(Alg::Signing(Signing::Es256)));
        assert_eq!(
            all.ops,
            Some(KeyOps::NONE.with(KeyOp::Sign).with(KeyOp::Verify))
        );
        assert_eq!(all.public, Some(PathBuf::from("p.json")));
        // C's own spelling of several: one argument, with spaces
        let spaced = ["-t", "OCT", "--key-ops", "wrapKey unwrapKey"].map(String::from);
        let Ok(Tool::Jwk(wrapping)) = Tool::jwk(&spaced) else {
            panic!("not understood");
        };
        assert_eq!(
            wrapping.ops,
            Some(KeyOps::NONE.with(KeyOp::WrapKey).with(KeyOp::UnwrapKey))
        );
    }

    #[test]
    fn a_key_that_cannot_be_is_not_asked_for() {
        for (text, why) in [
            ("", "-t RSA, OCT, EC or OKP"),
            ("-t DSA", "a key is RSA, OCT, EC or OKP"),
            ("-t rsa", "a key is RSA, OCT, EC or OKP"),
            ("-t RSA -b 1024", "an RSA key is of 2048 to 4096 bits"),
            ("-t RSA -b 8192", "an RSA key is of 2048 to 4096 bits"),
            ("-t RSA -b many", "not a number of bits"),
            (
                "-t RSA --curve P-256",
                "--curve is not for a key of type RSA",
            ),
            ("-t OCT -b 0", "whole bytes"),
            ("-t OCT -b 129", "whole bytes"),
            ("-t OCT -b 8192", "whole bytes"),
            ("-t OCT --public p.json", "no public part"),
            ("-t EC -b 256", "-b is not for a key of type EC"),
            ("-t EC --curve P-192", "P-256, P-384 or P-521"),
            ("-t EC --curve Ed25519", "P-256, P-384 or P-521"),
            ("-t OKP --curve P-256", "Ed25519, Ed448, X25519 or X448"),
            ("-t EC --use both", "sig or enc"),
            ("-t EC --alg ES257", "not an algorithm"),
            (
                "-t EC --key-ops sign,forge",
                "\"forge\" is not an operation",
            ),
            ("-t EC --kid", "--kid needs a value"),
            ("-t EC -c", "\"-c\" is not an option"),
        ] {
            let said = refused(Tool::jwk(&args(text)));
            assert!(said.contains(why), "{text}: {said}");
        }
    }

    #[test]
    fn signing_is_asked_for_and_verifying_is_not() {
        assert_eq!(
            Tool::jws(&args("-k key.json")).ok(),
            Some(Tool::Jws {
                doing: Signature::Verify,
                key: PathBuf::from("key.json"),
                form: Form::Compact,
            })
        );
        assert_eq!(
            Tool::jws(&args("-f -s EdDSA -k key.json")).ok(),
            Some(Tool::Jws {
                doing: Signature::Sign(Signing::EdDsa),
                key: PathBuf::from("key.json"),
                form: Form::Flattened,
            })
        );
        for (text, why) in [
            ("", "-k FILE, the key, is needed"),
            ("-s ES256", "-k FILE, the key, is needed"),
            ("-k key.json -s none", "not a signing algorithm"),
            ("-k key.json -s A128KW", "not a signing algorithm"),
            ("-k key.json -s", "-s needs a value"),
            ("-k key.json -e", "\"-e\" is not an option"),
        ] {
            let said = refused(Tool::jws(&args(text)));
            assert!(said.contains(why), "{text}: {said}");
        }
    }

    #[test]
    fn encrypting_is_asked_for_and_decrypting_is_not() {
        assert_eq!(
            Tool::jwe(&args("-k key.json -f")).ok(),
            Some(Tool::Jwe {
                doing: Sealing::Decrypt,
                key: PathBuf::from("key.json"),
                form: Form::Flattened,
            })
        );
        let both = ["-k", "key.json", "-e", "ECDH-ES+A128KW  A256GCM"].map(String::from);
        assert_eq!(
            Tool::jwe(&both).ok(),
            Some(Tool::Jwe {
                doing: Sealing::Encrypt(KeyManagement::EcdhEsA128Kw, Encryption::A256Gcm),
                key: PathBuf::from("key.json"),
                form: Form::Compact,
            })
        );
        for (given, why) in [
            (vec!["-e", "dir A128GCM"], "-k FILE, the key, is needed"),
            (vec!["-k", "k", "-e", "dir"], "the two algorithms"),
            (
                vec!["-k", "k", "-e", "dir A128GCM more"],
                "the two algorithms",
            ),
            (
                vec!["-k", "k", "-e", "RSA1_5 A128GCM"],
                "not a key management",
            ),
            (
                vec!["-k", "k", "-e", "dir A128KW"],
                "not a content encryption",
            ),
            (vec!["-k", "k", "-s", "ES256"], "\"-s\" is not an option"),
        ] {
            let given: Vec<String> = given.into_iter().map(String::from).collect();
            let said = refused(Tool::jwe(&given));
            assert!(said.contains(why), "{given:?}: {said}");
        }
    }

    #[test]
    fn what_is_read_has_an_end() {
        let mut exact: &[u8] = &[7u8; 16];
        assert_eq!(read_all(&mut exact, 16, "it").unwrap().bytes(), [7u8; 16]);
        let mut more: &[u8] = &[7u8; 17];
        assert!(matches!(
            read_all(&mut more, 16, "it"),
            Err(Error::TooLong(what, 16)) if what == "it"
        ));
    }
}
