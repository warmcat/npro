//! npro's log given to the `log` crate's logger: what an application
//! with a logger of its own hears of npro, filtered as it filters.

#![expect(
    unused_crate_dependencies,
    reason = "an integration test sees all of its crate's dependencies; this one uses npro-core, npro-io and log"
)]

// held to clippy's rules for tests
#[cfg(test)]
mod tolog {
    use std::sync::Mutex;

    use npro_core::log::{Level, Log};
    use npro_io::log::ToLog;

    /// A logger that wants everything of `npro_io`'s and warnings of
    /// anyone's, and keeps what it is given.
    struct Kept(Mutex<Vec<String>>);

    impl log::Log for Kept {
        fn enabled(&self, m: &log::Metadata<'_>) -> bool {
            m.target().starts_with("tolog") || m.level() <= log::Level::Warn
        }

        fn log(&self, r: &log::Record<'_>) {
            self.0.lock().unwrap().push(format!(
                "{} {} {:?}: {}",
                r.level(),
                r.target(),
                r.module_path(),
                r.args()
            ));
        }

        fn flush(&self) {}
    }

    static KEPT: Kept = Kept(Mutex::new(Vec::new()));
    static TO_LOG: ToLog = ToLog;

    // one test: the logger is the process'
    #[test]
    fn records_reach_the_programs_logger_as_it_filters_them() {
        let log = Log::to(&TO_LOG);
        // none installed: nothing is wanted, and nothing is evaluated
        assert!(!log.enabled(Level::Error, "tolog"));
        npro_core::error!(log, "{}", String::from("to nobody"));

        log::set_logger(&KEPT).unwrap();
        // the program's maximum is asked first, as log's macros ask it
        log::set_max_level(log::LevelFilter::Debug);
        assert!(log.enabled(Level::Debug, "tolog"));
        assert!(!log.enabled(Level::Trace, "tolog"));
        // and then the logger, by target
        assert!(log.enabled(Level::Warn, "elsewhere"));
        assert!(!log.enabled(Level::Info, "elsewhere"));

        npro_core::warn!(log, on "conn 3.1", "closed: {}", "tls failed");
        npro_core::debug!(log, "serving");
        npro_core::trace!(log, "too much");
        assert_eq!(
            *KEPT.0.lock().unwrap(),
            [
                "WARN tolog::tolog Some(\"tolog::tolog\"): [conn 3.1] closed: tls failed",
                "DEBUG tolog::tolog Some(\"tolog::tolog\"): serving",
            ]
        );
    }
}
