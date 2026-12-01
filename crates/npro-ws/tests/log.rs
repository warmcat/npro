//! What a ws connection says of itself, to the log it is given: what the
//! peer sent that ws does not allow and the close it got for it, a close
//! or a ping left unanswered, and which; and nothing until it is told
//! where.

#![cfg_attr(
    feature = "pmd",
    expect(
        unused_crate_dependencies,
        reason = "an integration test sees all of its crate's dependencies; this one uses npro-core, npro-h1 and npro-ws, not miniz_oxide, which only the pmd feature brings"
    )
)]

// held to clippy's rules for tests
#[cfg(test)]
mod log {
    use core::time::Duration;
    use std::sync::Mutex;

    use npro_core::close::Close;
    use npro_core::log::{Cx, Level, Log, Record, Sink, Tag};
    use npro_core::time::Instant;
    use npro_h1::server::NoPayload;
    use npro_ws::conn::{AsServer, Ws};

    const T0: Instant = Instant::from_micros(1_000_000);

    fn after(secs: u64) -> Instant {
        T0.checked_add(Duration::from_secs(secs)).unwrap()
    }

    /// Keeps what it is told.
    struct Said(Mutex<Vec<String>>);

    impl Said {
        const fn new() -> Self {
            Self(Mutex::new(Vec::new()))
        }

        fn take(&self) -> Vec<String> {
            core::mem::take(&mut *self.0.lock().unwrap())
        }
    }

    impl Sink for Said {
        fn enabled(&self, level: Level, _: &str) -> bool {
            Level::Debug.allows(level)
        }

        fn log(&self, record: &Record<'_>) {
            self.0.lock().unwrap().push(format!("{record:?}"));
        }
    }

    fn server(said: &'static Said) -> Ws<AsServer> {
        let mut ws = Ws::server(b"", T0);
        ws.set_log(Cx::new(Log::to(said), Tag::new("conn", 3, 1)));
        ws
    }

    /// What a server says of `frame`, from a peer.
    fn said_of(said: &'static Said, frame: &[u8]) -> Vec<String> {
        let mut ws = server(said);
        let mut input = frame.to_vec();
        let mut out = [0u8; 64];
        let _ = ws.rx(T0, &mut input, &mut out);
        said.take()
    }

    #[test]
    fn what_the_peer_may_not_send_is_said_with_the_close_it_got() {
        static SAID: Said = Said::new();
        let cases: [(&[u8], &str); 5] = [
            // a client's frame with no mask
            (
                b"\x81\x01a",
                "the peer sent what ws does not allow (client unmasked): closing with 1002",
            ),
            // an opcode there is none of
            (
                b"\x83\x80\0\0\0\0",
                "the peer sent what ws does not allow (bad opc): closing with 1002",
            ),
            // a reserved bit, with no extension to give it a meaning
            (
                b"\xc1\x81\0\0\0\0a",
                "the peer sent what ws does not allow (rsv bits): closing with 1002",
            ),
            // text that is not utf-8
            (
                b"\x81\x81\0\0\0\0\xff",
                "the peer sent what ws does not allow (bad utf8): closing with 1007",
            ),
            // a close with 1005, which is never sent
            (
                b"\x88\x82\0\0\0\0\x03\xed",
                "the peer closed with 1005, a code it may not send: answering 1002",
            ),
        ];
        for (frame, what) in cases {
            assert_eq!(
                said_of(&SAID, frame),
                [format!("W npro_ws::conn: [conn 3.1] {what}")]
            );
        }
        // a message, and a close in order, are nothing to say
        assert_eq!(said_of(&SAID, b"\x81\x81\0\0\0\0a"), Vec::<String>::new());
        assert_eq!(
            said_of(&SAID, b"\x88\x82\0\0\0\0\x03\xe8"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_close_or_a_ping_left_unanswered_is_said_and_which() {
        static SAID: Said = Said::new();
        let mut out = [0u8; 64];

        // our close, which the peer never took
        let mut untaken = server(&SAID);
        untaken.close_with(T0, 1000, b"");
        untaken.deadline_passed(after(6));
        assert_eq!(
            SAID.take(),
            ["W npro_ws::conn: [conn 3.1] the peer did not take our close within 5s: dropped"]
        );
        assert_eq!(untaken.close(), Some(Close::Abort));

        // it went, and was never answered
        let mut unanswered = server(&SAID);
        unanswered.close_with(T0, 1000, b"");
        assert!(unanswered.tx(T0, &mut out, &mut NoPayload) > 0);
        unanswered.deadline_passed(after(6));
        assert_eq!(
            SAID.take(),
            ["W npro_ws::conn: [conn 3.1] the peer did not answer our close within 5s: dropped"]
        );

        // the peer's close, whose answer it never took
        let mut returned = server(&SAID);
        let mut close = *b"\x88\x82\0\0\0\0\x03\xe8";
        let _ = returned.rx(T0, &mut close, &mut out);
        returned.deadline_passed(after(6));
        assert_eq!(
            SAID.take(),
            [
                "W npro_ws::conn: [conn 3.1] the peer did not take the answer to its close within 5s: dropped"
            ]
        );

        // the application done, and its last never taken
        let mut flushing = server(&SAID);
        flushing.close_when_flushed(T0);
        flushing.deadline_passed(after(6));
        assert_eq!(
            SAID.take(),
            [
                "W npro_ws::conn: [conn 3.1] the peer did not take the last of what was sent it within 5s: dropped"
            ]
        );

        // quiet: pinged at 40s, and with no pong by 50s closed, in order
        let mut quiet = server(&SAID);
        quiet.deadline_passed(after(40));
        assert_eq!(SAID.take(), Vec::<String>::new());
        quiet.deadline_passed(after(50));
        assert_eq!(
            SAID.take(),
            [
                "W npro_ws::conn: [conn 3.1] nothing came from the peer for 50s, a ping unanswered for the last 10s: closing"
            ]
        );
    }

    #[test]
    fn nothing_is_said_until_it_is_told_where() {
        static SAID: Said = Said::new();
        let mut ws = Ws::server(b"", T0);
        let mut unmasked = *b"\x81\x01a";
        let mut out = [0u8; 64];
        let _ = ws.rx(T0, &mut unmasked, &mut out);
        ws.deadline_passed(after(60));
        assert_eq!(SAID.take(), Vec::<String>::new());
    }
}
