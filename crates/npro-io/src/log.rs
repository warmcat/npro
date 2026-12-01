//! Sinks for npro's log ([`npro_core::log`](mod@npro_core::log)): where what npro says goes,
//! for an application that does not want to write its own.
//!
//! - [`Stderr`], with the `std` feature: lines to the process' stderr, as
//!   C's default emit writes them, each with its time and level;
//! - [`Lines`], with `std`: the same lines to anything that is
//!   [`Write`], a file say;
//! - [`ToLog`], with the `log` feature: every record passed to the `log`
//!   crate's logger, whatever the application installed there, so npro's
//!   lines come out with the rest of the program's, filtered as it
//!   filters them.  A program on `tracing` hears them the same way, by
//!   its `tracing-log` bridge.
//!
//! None of them is installed by anything: the application gives one to
//! what it runs (npro-ss' `Ss::set_log`), and until it does, nothing is
//! said (docs/logging.md).

#[cfg(feature = "std")]
extern crate alloc;

#[cfg(feature = "std")]
use alloc::string::String;
#[cfg(feature = "std")]
use core::fmt::Write as _;
#[cfg(feature = "std")]
use core::time::Duration;
#[cfg(feature = "std")]
use std::io::Write;
#[cfg(feature = "std")]
use std::sync::{Mutex, PoisonError};
#[cfg(feature = "std")]
use std::time::{SystemTime, UNIX_EPOCH};

use npro_core::log::{Level, Record, Sink};
#[cfg(feature = "std")]
use npro_core::time::Civil;

/// A record as a line, in the form of C's: `[2026/11/27 14:03:01:1234]
/// W: [conn 3.1] the message`, the time UTC and to a tenth of a
/// millisecond, the level its letter.  C writes local time; a clock with
/// no zone to look up is the same on every platform.
#[cfg(feature = "std")]
fn line(since_epoch: Duration, record: &Record<'_>) -> String {
    let at = Civil::from_unix(since_epoch.as_secs());
    let mut line = String::new();
    // writing to a String does not fail
    let _ = writeln!(
        line,
        "[{:04}/{:02}/{:02} {:02}:{:02}:{:02}:{:04}] {}: {record}",
        at.year,
        at.month,
        at.day,
        at.hour,
        at.minute,
        at.second,
        since_epoch.subsec_micros() / 100,
        record.level().letter(),
    );
    line
}

/// How long since the epoch it is, by the system's clock; none at all if
/// the clock is set before it.
#[cfg(feature = "std")]
fn since_epoch() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Lines to the process' stderr, for records at a threshold and above:
/// what C's log does by default.  Each line is written whole, under
/// stderr's lock.
///
/// ```
/// use npro_core::log::{Level, Log};
/// use npro_io::log::Stderr;
///
/// static STDERR: Stderr = Stderr::new(Level::Warn);
/// let log = Log::to(&STDERR);
/// assert!(log.enabled(Level::Error, "npro_ss::ss"));
/// assert!(!log.enabled(Level::Info, "npro_ss::ss"));
/// ```
#[cfg(feature = "std")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stderr {
    threshold: Level,
}

#[cfg(feature = "std")]
impl Stderr {
    /// A sink for records at `threshold` and above.
    #[must_use]
    pub const fn new(threshold: Level) -> Self {
        Self { threshold }
    }
}

#[cfg(feature = "std")]
impl Sink for Stderr {
    fn enabled(&self, level: Level, _: &str) -> bool {
        self.threshold.allows(level)
    }

    fn log(&self, record: &Record<'_>) {
        let line = line(since_epoch(), record);
        // a log that cannot be written has nowhere to say so
        drop(std::io::stderr().lock().write_all(line.as_bytes()));
    }
}

/// The lines [`Stderr`] writes, to `W`: a file, a pipe, a buffer.  Each
/// line is one `write_all`, under this sink's lock, then flushed; one
/// that fails is lost, a log having nowhere to say so.
///
/// A buffer can be a `static` as it stands, [`Lines::new`] being `const`;
/// a writer opened at run time, a `File`, is leaked once with
/// `Box::leak`, living as long as the process as a logger does.
///
/// ```
/// use npro_core::log::{Level, Log};
/// use npro_io::log::Lines;
///
/// static SINK: Lines<Vec<u8>> = Lines::new(Level::Info, Vec::new());
/// let log = Log::to(&SINK);
/// npro_core::info!(log, on "listener 0", "listening on {}", "[::]:443");
/// npro_core::debug!(log, "not wanted");
/// let wrote = SINK.with(|w| String::from_utf8(w.clone()).unwrap());
/// assert!(wrote.ends_with("] I: [listener 0] listening on [::]:443\n"), "{wrote}");
/// assert_eq!(wrote.lines().count(), 1);
/// ```
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct Lines<W> {
    threshold: Level,
    to: Mutex<W>,
}

#[cfg(feature = "std")]
impl<W> Lines<W> {
    /// A sink writing records at `threshold` and above to `to`.
    #[must_use]
    pub const fn new(threshold: Level, to: W) -> Self {
        Self {
            threshold,
            to: Mutex::new(to),
        }
    }

    /// What it writes to, under its lock: to read back what a test
    /// logged, or to reopen a file that was rotated.
    pub fn with<T>(&self, f: impl FnOnce(&mut W) -> T) -> T {
        f(&mut self.to.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

#[cfg(feature = "std")]
impl<W: Write + Send> Sink for Lines<W> {
    fn enabled(&self, level: Level, _: &str) -> bool {
        self.threshold.allows(level)
    }

    fn log(&self, record: &Record<'_>) {
        let line = line(since_epoch(), record);
        self.with(|w| {
            drop(w.write_all(line.as_bytes()).and_then(|()| w.flush()));
        });
    }
}

/// Every record passed to the `log` crate's logger: the application
/// installs what it likes there (`env_logger`, syslog, the journal), and
/// npro's records are filtered and written as the rest of the program's
/// are.  A record's target is its module, `npro_ss::ss`, so
/// `RUST_LOG=npro_ss=debug` means what it says; its tag goes at the front
/// of its message, in brackets.  With no logger installed, `log`'s own
/// default discards them.
///
/// ```
/// use npro_core::log::{Level, Log};
/// use npro_io::log::ToLog;
///
/// static TO_LOG: ToLog = ToLog;
/// let log = Log::to(&TO_LOG);
/// // nothing is installed here, so nothing is wanted
/// assert!(!log.enabled(Level::Error, "npro_io"));
/// npro_core::error!(log, "said to nobody");
/// ```
#[cfg(feature = "log")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ToLog;

/// The `log` crate's level for one of npro's: they are the same five.
#[cfg(feature = "log")]
const fn theirs(level: Level) -> ::log::Level {
    match level {
        Level::Error => ::log::Level::Error,
        Level::Warn => ::log::Level::Warn,
        Level::Info => ::log::Level::Info,
        Level::Debug => ::log::Level::Debug,
        Level::Trace => ::log::Level::Trace,
    }
}

#[cfg(feature = "log")]
impl Sink for ToLog {
    fn enabled(&self, level: Level, target: &str) -> bool {
        let level = theirs(level);
        level <= ::log::max_level()
            && ::log::logger().enabled(
                &::log::Metadata::builder()
                    .level(level)
                    .target(target)
                    .build(),
            )
    }

    fn log(&self, record: &Record<'_>) {
        ::log::logger().log(
            &::log::Record::builder()
                .level(theirs(record.level()))
                .target(record.target())
                .module_path_static(Some(record.target()))
                .args(format_args!("{record}"))
                .build(),
        );
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use npro_core::log::Log;

    #[test]
    fn a_line_has_its_time_level_tag_and_message() {
        // 2026-11-27 14:03:01.123456 UTC
        let at = Duration::new(1_795_788_181, 123_456_000);
        let said = |level, tag: Option<&dyn core::fmt::Display>| {
            line(
                at,
                &Record::new(level, "t", tag, format_args!("closed: {}", 7)),
            )
        };
        assert_eq!(
            said(Level::Warn, Some(&"conn 3.1")),
            "[2026/11/27 14:03:01:1234] W: [conn 3.1] closed: 7\n"
        );
        assert_eq!(
            said(Level::Debug, None),
            "[2026/11/27 14:03:01:1234] D: closed: 7\n"
        );
    }

    #[test]
    fn lines_go_whole_and_only_at_the_threshold() {
        static SINK: Lines<Vec<u8>> = Lines::new(Level::Warn, Vec::new());
        let log = Log::to(&SINK);
        npro_core::error!(log, "one");
        npro_core::warn!(log, on 2, "two");
        npro_core::info!(log, "three");
        let wrote = SINK.with(|w| String::from_utf8_lossy(w).into_owned());
        let lines: Vec<&str> = wrote.lines().collect();
        assert_eq!(lines.len(), 2, "{wrote}");
        assert!(lines[0].ends_with("] E: one"), "{wrote}");
        assert!(lines[1].ends_with("] W: [2] two"), "{wrote}");
    }
}
