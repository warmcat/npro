//! Logging: what npro has to say about what it is doing, and above all
//! about what went wrong, given to whatever the application chose to hear
//! it with.
//!
//! C's `lwsl_err()` and the rest end in one emit function the application
//! may replace (`lws_set_log_level()`), with stderr the default.  Here
//! the application gives a [`Sink`], and the default is none: a library
//! that was given no sink says nothing, formats nothing, and costs a call
//! that returns `false`.  Nothing in npro opens a file or picks a level;
//! that is the sink's, and so the application's (docs/logging.md).
//!
//! - [`Level`]: how much it matters, a threshold as the `log` crate's is,
//!   where C's is a mask;
//! - [`Sink`]: where records go, and which of them it wants at all;
//! - [`Log`]: the handle the crates carry, a `Copy` reference to a sink;
//! - [`Record`]: one thing said: its level, where in npro it was said
//!   (the module, for a sink to filter by), who it is about (a
//!   connection, a listener: C's log context tag), and the message, not
//!   formatted until a sink writes it;
//! - [`Cx`]: a log and the tag of one connection, C's `lws_log_cx`, which
//!   a connection's state machines carry so that each says what happens
//!   to it where it happens, with everything known there;
//! - [`Masked`]: text that came from a peer, made fit to be written to a
//!   log.  Every log site with a peer's bytes goes through it.
//!
//! A log site is one of the macros, which ask the sink first, so that
//! what a message is made from is not even looked at when nobody listens:
//!
//! ```
//! use core::sync::atomic::{AtomicUsize, Ordering};
//! use npro_core::log::{Level, Log, Record, Sink};
//!
//! /// Counts what it is told, at warn and above.
//! struct Count(AtomicUsize);
//!
//! impl Sink for Count {
//!     fn enabled(&self, level: Level, _target: &str) -> bool {
//!         Level::Warn.allows(level)
//!     }
//!     fn log(&self, _record: &Record<'_>) {
//!         self.0.fetch_add(1, Ordering::Relaxed);
//!     }
//! }
//!
//! static COUNT: Count = Count(AtomicUsize::new(0));
//! let log = Log::to(&COUNT);
//!
//! npro_core::warn!(log, on "conn 3.1", "closed: {}", "the peer hung up");
//! npro_core::debug!(log, "not wanted, so not said");
//! assert_eq!(COUNT.0.load(Ordering::Relaxed), 1);
//!
//! // and with no sink, nothing
//! npro_core::error!(Log::none(), "said to nobody");
//! ```

use core::fmt;

/// How much a record matters: the `log` crate's five, in its order, each
/// including those before it when used as a threshold.
///
/// C's levels are a mask and have one more, so they map like this:
/// `lwsl_err` is [`Level::Error`], `lwsl_warn` [`Level::Warn`],
/// `lwsl_notice` [`Level::Info`], `lwsl_info` [`Level::Debug`], and
/// `lwsl_debug` and below [`Level::Trace`].
///
/// ```
/// use npro_core::log::Level;
///
/// assert!(Level::Info.allows(Level::Warn));
/// assert!(!Level::Info.allows(Level::Debug));
/// assert_eq!(Level::from_name("debug"), Some(Level::Debug));
/// assert_eq!(Level::Warn.name(), "warn");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// Something failed that npro could not put right: what was asked
    /// for is not happening.
    Error,
    /// Something went wrong that npro dealt with: a connection refused,
    /// dropped or failed, a peer breaking the protocol.
    Warn,
    /// Something happened once, worth knowing in a running system:
    /// listening, stopping.
    Info,
    /// The life of each connection and stream: accepted, closed, and why.
    Debug,
    /// Everything else, for following one connection closely.
    Trace,
}

impl Level {
    /// Every level, least verbose first.
    pub const ALL: [Self; 5] = [
        Self::Error,
        Self::Warn,
        Self::Info,
        Self::Debug,
        Self::Trace,
    ];

    /// Whether a sink whose threshold this is wants a record at `level`.
    #[must_use]
    pub fn allows(self, level: Self) -> bool {
        level <= self
    }

    /// The level's name, in lower case, as [`Level::from_name`] reads it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    /// The level `name` names, in lower case.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.name() == name)
    }

    /// The level's letter, as C's log lines carry one: `E`, `W`, `I`,
    /// `D`, `T`.
    #[must_use]
    pub const fn letter(self) -> char {
        match self {
            Self::Error => 'E',
            Self::Warn => 'W',
            Self::Info => 'I',
            Self::Debug => 'D',
            Self::Trace => 'T',
        }
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// One thing said.  Its message is not formatted until a sink writes it.
///
/// As [`fmt::Display`] it is the tag in brackets, if it has one, then
/// the message: what a sink that writes lines puts after its own stamp.
///
/// ```
/// use npro_core::log::{Level, Record};
///
/// let r = Record::new(Level::Warn, "npro_ss::ss", Some(&"conn 3.1"), format_args!("closed"));
/// assert_eq!(r.to_string(), "[conn 3.1] closed");
/// assert_eq!((r.level(), r.target()), (Level::Warn, "npro_ss::ss"));
/// ```
#[derive(Clone, Copy)]
pub struct Record<'a> {
    level: Level,
    target: &'static str,
    tag: Option<&'a dyn fmt::Display>,
    message: fmt::Arguments<'a>,
}

impl<'a> Record<'a> {
    /// A record: the macros make them.
    #[must_use]
    pub const fn new(
        level: Level,
        target: &'static str,
        tag: Option<&'a dyn fmt::Display>,
        message: fmt::Arguments<'a>,
    ) -> Self {
        Self {
            level,
            target,
            tag,
            message,
        }
    }

    /// How much it matters.
    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    /// Where in npro it was said: the module's path, `npro_ss::ss`, for a
    /// sink to filter by, as the `log` crate's targets are.
    #[must_use]
    pub const fn target(&self) -> &'static str {
        self.target
    }

    /// Who it is about, if anyone in particular: a connection, a
    /// listener.  C's log context tag.
    #[must_use]
    pub const fn tag(&self) -> Option<&'a dyn fmt::Display> {
        self.tag
    }

    /// What is said.
    #[must_use]
    pub const fn message(&self) -> fmt::Arguments<'a> {
        self.message
    }
}

impl fmt::Display for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(tag) = self.tag {
            write!(f, "[{tag}] ")?;
        }
        f.write_fmt(self.message)
    }
}

impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {self}", self.level.letter(), self.target)
    }
}

/// Where records go.  It is shared by every thread that logs, so what it
/// keeps, it keeps behind its own lock or in atomics.
///
/// A sink is called from inside npro's turns, under whatever lock the
/// adapter holds: it should not wait on anything that waits on npro.
///
/// ```
/// use npro_core::log::{Level, Record, Sink};
///
/// /// Hears errors from the h2 crate, and nothing else.
/// struct H2Errors;
///
/// impl Sink for H2Errors {
///     fn enabled(&self, level: Level, target: &str) -> bool {
///         level == Level::Error && target.starts_with("npro_h2")
///     }
///     fn log(&self, record: &Record<'_>) {
///         let _line = format!("{record}");
///     }
/// }
/// ```
pub trait Sink: Sync {
    /// Whether a record at `level` from `target` is wanted.  The macros
    /// ask this first, and when it says no, what the message would have
    /// been made from is not evaluated.
    fn enabled(&self, level: Level, target: &str) -> bool;

    /// A record that [`Sink::enabled`] wanted.
    fn log(&self, record: &Record<'_>);
}

/// The sink of a library given none.
struct Discard;

impl Sink for Discard {
    fn enabled(&self, _: Level, _: &str) -> bool {
        false
    }

    fn log(&self, _: &Record<'_>) {}
}

/// The handle npro's crates carry: a sink, by reference, or none.
///
/// The sink is `'static`, as the `log` crate's logger is: a handle is
/// then a plain `Copy` value that every layer and every thread of an
/// adapter can hold, with no lifetime to thread through their types.  A
/// sink with nothing in it is a `static` as it stands; one made at run
/// time is leaked once (`Box::leak`), living as long as the process as a
/// logger does.
///
/// ```
/// use npro_core::log::{Level, Log};
///
/// let log = Log::default();
/// assert!(!log.enabled(Level::Error, "npro_io"));
/// ```
#[derive(Clone, Copy)]
pub struct Log {
    sink: &'static dyn Sink,
}

impl Log {
    /// No sink: nothing is said.
    #[must_use]
    pub const fn none() -> Self {
        Self { sink: &Discard }
    }

    /// What is said goes to `sink`.
    #[must_use]
    pub const fn to(sink: &'static dyn Sink) -> Self {
        Self { sink }
    }

    /// Whether the sink wants a record at `level` from `target`.
    #[must_use]
    pub fn enabled(self, level: Level, target: &str) -> bool {
        self.sink.enabled(level, target)
    }

    /// Gives the sink `record`, if it wants it: what the macros do, for a
    /// record made some other way.
    pub fn emit(self, record: &Record<'_>) {
        if self.sink.enabled(record.level, record.target) {
            self.sink.log(record);
        }
    }
}

impl Default for Log {
    fn default() -> Self {
        Self::none()
    }
}

impl fmt::Debug for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Log")
    }
}

/// Who a record is about, as a value small enough for every state machine
/// of a connection to carry: a name and the two numbers npro's ids are
/// made of, `conn 3.1`.  C's log context tag.
///
/// ```
/// use npro_core::log::Tag;
///
/// assert_eq!(Tag::new("conn", 3, 1).to_string(), "conn 3.1");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tag {
    name: &'static str,
    index: u32,
    generation: u32,
}

impl Tag {
    /// The tag of the `generation`th thing to be number `index` of the
    /// things called `name`.
    #[must_use]
    pub const fn new(name: &'static str, index: u32, generation: u32) -> Self {
        Self {
            name,
            index,
            generation,
        }
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}.{}", self.name, self.index, self.generation)
    }
}

/// A log and the tag of what speaks to it: what a connection's state
/// machines are given, so that each says what happens to the connection
/// at the moment and in the place it happens, where the detail is.  C's
/// `lws_log_cx`.
///
/// A machine made without one has [`Cx::none`], and says nothing.  The
/// macros take one with `in`:
///
/// ```
/// use npro_core::log::{Cx, Log, Tag};
///
/// let cx = Cx::new(Log::none(), Tag::new("conn", 3, 1));
/// npro_core::warn!(in cx, "the request's head was not whole in {}s", 5);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Cx {
    log: Log,
    tag: Tag,
}

impl Cx {
    /// No log: nothing is said.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            log: Log::none(),
            tag: Tag::new("", 0, 0),
        }
    }

    /// What is said goes to `log`, as `tag`'s.
    #[must_use]
    pub const fn new(log: Log, tag: Tag) -> Self {
        Self { log, tag }
    }

    /// The log.
    #[must_use]
    pub const fn log(self) -> Log {
        self.log
    }

    /// Whose it is.
    #[must_use]
    pub const fn tag(self) -> Tag {
        self.tag
    }
}

impl Default for Cx {
    fn default() -> Self {
        Self::none()
    }
}

/// Text that came from a peer, as it may be written to a log: every byte
/// that is not printable ASCII shown as `.`, so no control character,
/// escape sequence or newline of the peer's reaches a terminal or splits
/// a line, and no more than [`Masked::MAX`] bytes of it, so a peer cannot
/// fill a log with one message.
///
/// What must not be logged at all (a credential, a cookie, a key) is not
/// made safe by this: it is not given to a log site.
///
/// ```
/// use npro_core::log::Masked;
///
/// assert_eq!(Masked::text(b"a\x1b[2Jb\r\nc\xff").to_string(), "a.[2Jb..c.");
/// // a request's target is logged without its query, which may carry
/// // what is secret
/// assert_eq!(Masked::path(b"/login?token=hunter2").to_string(), "/login");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Masked<'a> {
    bytes: &'a [u8],
}

impl<'a> Masked<'a> {
    /// The most bytes of a peer's text one record shows; past it, how
    /// many more there were is said in their place.
    pub const MAX: usize = 96;

    /// `bytes`, masked.
    #[must_use]
    pub const fn text(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// A request's target as far as its `?`, masked: its path, without
    /// its query.
    #[must_use]
    pub fn path(target: &'a [u8]) -> Self {
        let end = target
            .iter()
            .position(|b| *b == b'?')
            .unwrap_or(target.len());
        Self {
            bytes: target.get(..end).unwrap_or_default(),
        }
    }
}

impl fmt::Display for Masked<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fmt::Write as _;

        for b in self.bytes.iter().take(Self::MAX) {
            f.write_char(if b.is_ascii_graphic() || *b == b' ' {
                char::from(*b)
            } else {
                '.'
            })?;
        }
        match self.bytes.len().checked_sub(Self::MAX) {
            None | Some(0) => Ok(()),
            Some(more) => write!(f, "... ({more} more)"),
        }
    }
}

/// Says something at a level, to a [`Log`]: `log!(log, level, "..", ..)`,
/// or `log!(log, level, on tag, "..", ..)` for what is about one
/// connection or listener, `tag` being anything that is
/// [`Display`](core::fmt::Display); or `log!(in cx, level, "..", ..)`
/// with a [`Cx`], which is both.  The record's target is the module it
/// is said in.
///
/// The sink is asked first: when it does not want the record, neither
/// the tag nor the message's arguments are evaluated.  A log site
/// therefore costs nothing worth counting when nobody listens, and may
/// not be relied on to do anything.
///
/// ```
/// use npro_core::log::{Level, Log};
///
/// let log = Log::none();
/// npro_core::log!(log, Level::Info, "listening on {}", "[::]:443");
/// npro_core::log!(log, Level::Warn, on 7, "refused: {}", "no room");
/// ```
#[macro_export]
macro_rules! log {
    (in $cx:expr, $level:expr, $($arg:tt)+) => {
        $crate::log!(
            $crate::log::Cx::log($cx),
            $level,
            on $crate::log::Cx::tag($cx),
            $($arg)+
        )
    };
    ($log:expr, $level:expr, on $tag:expr, $($arg:tt)+) => {
        if $crate::log::Log::enabled($log, $level, ::core::module_path!()) {
            $crate::log::Log::emit(
                $log,
                &$crate::log::Record::new(
                    $level,
                    ::core::module_path!(),
                    ::core::option::Option::Some(&$tag),
                    ::core::format_args!($($arg)+),
                ),
            );
        }
    };
    ($log:expr, $level:expr, $($arg:tt)+) => {
        if $crate::log::Log::enabled($log, $level, ::core::module_path!()) {
            $crate::log::Log::emit(
                $log,
                &$crate::log::Record::new(
                    $level,
                    ::core::module_path!(),
                    ::core::option::Option::None,
                    ::core::format_args!($($arg)+),
                ),
            );
        }
    };
}

/// [`log!`] at [`Level::Error`](crate::log::Level::Error): C's
/// `lwsl_err()`.
///
/// ```
/// npro_core::error!(npro_core::log::Log::none(), "no {}", "storage");
/// ```
#[macro_export]
macro_rules! error {
    (in $cx:expr, $($arg:tt)+) => {
        $crate::log!(in $cx, $crate::log::Level::Error, $($arg)+)
    };
    ($log:expr, $($arg:tt)+) => {
        $crate::log!($log, $crate::log::Level::Error, $($arg)+)
    };
}

/// [`log!`] at [`Level::Warn`](crate::log::Level::Warn): C's
/// `lwsl_warn()`.
///
/// ```
/// npro_core::warn!(npro_core::log::Log::none(), on "conn 1.0", "dropped");
/// ```
#[macro_export]
macro_rules! warn {
    (in $cx:expr, $($arg:tt)+) => {
        $crate::log!(in $cx, $crate::log::Level::Warn, $($arg)+)
    };
    ($log:expr, $($arg:tt)+) => {
        $crate::log!($log, $crate::log::Level::Warn, $($arg)+)
    };
}

/// [`log!`] at [`Level::Info`](crate::log::Level::Info): C's
/// `lwsl_notice()`.
///
/// ```
/// npro_core::info!(npro_core::log::Log::none(), "listening");
/// ```
#[macro_export]
macro_rules! info {
    (in $cx:expr, $($arg:tt)+) => {
        $crate::log!(in $cx, $crate::log::Level::Info, $($arg)+)
    };
    ($log:expr, $($arg:tt)+) => {
        $crate::log!($log, $crate::log::Level::Info, $($arg)+)
    };
}

/// [`log!`] at [`Level::Debug`](crate::log::Level::Debug): C's
/// `lwsl_info()`.
///
/// ```
/// npro_core::debug!(npro_core::log::Log::none(), on "conn 1.0", "accepted");
/// ```
#[macro_export]
macro_rules! debug {
    (in $cx:expr, $($arg:tt)+) => {
        $crate::log!(in $cx, $crate::log::Level::Debug, $($arg)+)
    };
    ($log:expr, $($arg:tt)+) => {
        $crate::log!($log, $crate::log::Level::Debug, $($arg)+)
    };
}

/// [`log!`] at [`Level::Trace`](crate::log::Level::Trace): C's
/// `lwsl_debug()` and below.
///
/// ```
/// npro_core::trace!(npro_core::log::Log::none(), "read {} bytes", 12);
/// ```
#[macro_export]
macro_rules! trace {
    (in $cx:expr, $($arg:tt)+) => {
        $crate::log!(in $cx, $crate::log::Level::Trace, $($arg)+)
    };
    ($log:expr, $($arg:tt)+) => {
        $crate::log!($log, $crate::log::Level::Trace, $($arg)+)
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Keeps what it is told, at its threshold and above.
    struct Keep {
        threshold: Level,
        lines: Mutex<Vec<String>>,
    }

    impl Keep {
        const fn new(threshold: Level) -> Self {
            Self {
                threshold,
                lines: Mutex::new(Vec::new()),
            }
        }

        fn lines(&self) -> Vec<String> {
            self.lines.lock().unwrap().clone()
        }
    }

    impl Sink for Keep {
        fn enabled(&self, level: Level, _: &str) -> bool {
            self.threshold.allows(level)
        }

        fn log(&self, record: &Record<'_>) {
            self.lines.lock().unwrap().push(format!("{record:?}"));
        }
    }

    #[test]
    fn a_record_carries_its_level_target_tag_and_message() {
        static KEEP: Keep = Keep::new(Level::Trace);
        let log = Log::to(&KEEP);
        crate::error!(log, "no {}", "storage");
        crate::warn!(log, on 7u8, "refused: {}", "no room");
        crate::info!(log, "listening");
        crate::debug!(log, on "conn 3.1", "accepted");
        crate::trace!(log, "read {} bytes", 12);
        assert_eq!(
            KEEP.lines(),
            [
                "E npro_core::log::tests: no storage",
                "W npro_core::log::tests: [7] refused: no room",
                "I npro_core::log::tests: listening",
                "D npro_core::log::tests: [conn 3.1] accepted",
                "T npro_core::log::tests: read 12 bytes",
            ]
        );
    }

    #[test]
    fn what_a_sink_does_not_want_is_not_evaluated() {
        static KEEP: Keep = Keep::new(Level::Warn);
        let log = Log::to(&KEEP);
        let looked = core::cell::Cell::new(0u32);
        let look = || {
            looked.set(looked.get().saturating_add(1));
            "x"
        };
        crate::warn!(log, "{}", look());
        crate::info!(log, "{}", look());
        crate::debug!(log, on look(), "{}", look());
        assert_eq!(looked.get(), 1);
        assert_eq!(KEEP.lines().len(), 1);
        // and with no sink, nothing at all is
        crate::error!(Log::none(), "{}", look());
        assert_eq!(looked.get(), 1);
    }

    #[test]
    fn a_cx_is_a_log_and_whose_it_is() {
        static KEEP: Keep = Keep::new(Level::Debug);
        let cx = Cx::new(Log::to(&KEEP), Tag::new("conn", 3, 1));
        crate::error!(in cx, "one");
        crate::warn!(in cx, "two {}", 2);
        crate::info!(in cx, "three");
        crate::debug!(in cx, "four");
        crate::trace!(in cx, "not wanted");
        crate::log!(in cx, Level::Warn, "five");
        // one made with none says nothing, and evaluates nothing
        let looked = core::cell::Cell::new(false);
        crate::error!(in Cx::default(), "{}", {
            looked.set(true);
            1
        });
        assert!(!looked.get());
        assert_eq!(
            KEEP.lines(),
            [
                "E npro_core::log::tests: [conn 3.1] one",
                "W npro_core::log::tests: [conn 3.1] two 2",
                "I npro_core::log::tests: [conn 3.1] three",
                "D npro_core::log::tests: [conn 3.1] four",
                "W npro_core::log::tests: [conn 3.1] five",
            ]
        );
    }

    #[test]
    fn emit_asks_the_sink_as_the_macros_do() {
        static KEEP: Keep = Keep::new(Level::Error);
        let log = Log::to(&KEEP);
        for level in Level::ALL {
            log.emit(&Record::new(level, "t", None, format_args!("{level}")));
        }
        assert_eq!(KEEP.lines(), ["E t: error"]);
    }

    #[test]
    fn levels_are_a_threshold_and_have_their_names() {
        for (i, level) in Level::ALL.into_iter().enumerate() {
            assert_eq!(Level::from_name(level.name()), Some(level));
            for (j, other) in Level::ALL.into_iter().enumerate() {
                assert_eq!(level.allows(other), j <= i, "{level} {other}");
            }
        }
        assert_eq!(Level::from_name("Warn"), None);
        assert_eq!(Level::from_name("off"), None);
        assert_eq!(Level::ALL.map(Level::letter), ['E', 'W', 'I', 'D', 'T']);
    }

    #[test]
    fn a_peers_text_is_masked_and_bounded() {
        let every: Vec<u8> = (0..=255).collect();
        for chunk in every.chunks(Masked::MAX) {
            let shown = Masked::text(chunk).to_string();
            assert_eq!(shown.len(), chunk.len());
            for (b, c) in chunk.iter().zip(shown.chars()) {
                if (0x20..0x7f).contains(b) {
                    assert_eq!(c, char::from(*b));
                } else {
                    assert_eq!(c, '.');
                }
            }
        }
        let long = vec![b'a'; Masked::MAX + 5];
        assert_eq!(
            Masked::text(&long).to_string(),
            format!("{}... (5 more)", "a".repeat(Masked::MAX))
        );
        assert_eq!(
            Masked::text(&long[..Masked::MAX]).to_string().len(),
            Masked::MAX
        );
        assert_eq!(Masked::text(b"").to_string(), "");
        assert_eq!(Masked::path(b"/a/b").to_string(), "/a/b");
        assert_eq!(Masked::path(b"/a?b?c").to_string(), "/a");
        assert_eq!(Masked::path(b"?x").to_string(), "");
    }
}
