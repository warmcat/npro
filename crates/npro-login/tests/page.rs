//! What a guarded page asks, with no crypto library: which requests
//! are the guard's own, which are from the site's own pages, and the
//! status of nobody.  Somebody's status needs a session, and so a
//! library: that is npro-test's suite (`npro_test::login`).

// held to clippy's rules for tests
#[cfg(test)]
mod page {
    use npro_core as _;
    use npro_gencrypto as _;
    use npro_jose::jwt::NumericDate;
    use npro_json as _;
    use npro_login::page::{self, Asks, LogsIn, own};
    use npro_login::{Anonymous, Error, Level, Rule, Who};

    #[test]
    fn the_guards_own_names_are_a_last_segment_exactly() {
        for (path, asks) in [
            (&b"/.lws-login-status"[..], Some(Asks::Status)),
            (b"/sai/.lws-login-status", Some(Asks::Status)),
            (b"/sai/deep/er/.lws-login-start", Some(Asks::Start)),
            (b"/sai/.lws-login-logout", Some(Asks::Logout)),
            (b"/sai/lws-login.js", Some(Asks::Script)),
            (b"/sai/lws-login.css", Some(Asks::Style)),
            // with no `/` at all, it is all one segment
            (b"lws-login.js", Some(Asks::Script)),
            (b"/sai/", None),
            (b"", None),
            (b"/", None),
            (b"/sai/.lws-login-status/", None),
            (b"/sai/.lws-login-status/x", None),
            (b"/sai/x.lws-login-status", None),
            (b"/sai/.lws-login-statusx", None),
            (b"/sai/.LWS-LOGIN-STATUS", None),
            (b"/sai/lws-login.js.map", None),
            // C's others, which are not here
            (b"/sai/.lws-login-refresh", None),
            (b"/sai/.lws-login-sso", None),
        ] {
            assert_eq!(Asks::of(path), asks, "{}", String::from_utf8_lossy(path));
        }
    }

    #[test]
    fn a_request_is_the_sites_own_by_what_the_browser_says() {
        let host = Some(&b"npro.rs"[..]);
        for (site, origin, asked, is) in [
            (Some(&b"same-origin"[..]), None, host, true),
            (Some(b"Same-Origin"), None, None, true),
            // what the browser says of the site decides, whatever else
            (
                Some(b"same-site"),
                Some(&b"https://npro.rs"[..]),
                host,
                false,
            ),
            (Some(b"cross-site"), Some(b"https://npro.rs"), host, false),
            (Some(b"none"), Some(b"https://npro.rs"), host, false),
            (Some(b""), Some(b"https://npro.rs"), host, false),
            // and with nothing said of it, the origin
            (None, Some(b"https://npro.rs"), host, true),
            (None, Some(b"http://npro.rs"), host, true),
            (None, Some(b"https://NPRO.rs"), host, true),
            (
                None,
                Some(b"https://npro.rs:8443"),
                Some(b"npro.rs:8443"),
                true,
            ),
            (None, Some(b"https://npro.rs:8443"), host, false),
            (None, Some(b"https://npro.rs.evil.example"), host, false),
            (None, Some(b"https://evil.example/npro.rs"), host, false),
            (None, Some(b"https://npro.rs/"), host, false),
            (None, Some(b"npro.rs"), host, false),
            (None, Some(b"null"), host, false),
            (None, Some(b"ftp://npro.rs"), host, false),
            (None, Some(b"https://"), Some(b""), false),
            (None, Some(b"https://npro.rs"), None, false),
            (None, None, host, false),
            (None, None, None, false),
        ] {
            assert_eq!(
                own(site, origin, asked),
                is,
                "{site:?} {origin:?} {asked:?}"
            );
        }
    }

    #[test]
    fn nobodys_status_says_so_and_how_to_log_in() {
        let now = NumericDate::new(1_800_000_000);
        let mut out = [0u8; page::STATUS_MAX];
        for (anonymous, logs_in, want) in [
            (
                Anonymous::Refused,
                LogsIn::Here,
                r#"{"logged_in":0,"login_state":0,"server_now":1800000000,"unauth_allow":0,"login_url":".lws-login-start"}"#,
            ),
            (
                Anonymous::Allowed,
                LogsIn::Elsewhere,
                r#"{"logged_in":0,"login_state":0,"server_now":1800000000,"unauth_allow":1,"login_url":""}"#,
            ),
        ] {
            let rule = Rule::new("sai", Level::new(1), anonymous).unwrap();
            let who = Who::nobody(&rule);
            assert_eq!(page::status(&who, &rule, logs_in, now, &mut out), Ok(want));
            // and in no less room than it takes
            let mut tight = vec![0u8; want.len()];
            assert_eq!(
                page::status(&who, &rule, logs_in, now, &mut tight),
                Ok(want)
            );
            tight.pop();
            assert_eq!(
                page::status(&who, &rule, logs_in, now, &mut tight),
                Err(Error::TooLong)
            );
        }
    }

    #[test]
    fn the_script_and_its_stylesheet_are_what_a_page_expects() {
        // the function a page calls, and the names it asks by
        assert!(page::SCRIPT_TEXT.contains("window.renderLwsLoginStatus"));
        for name in [page::STATUS, page::LOGOUT, page::STYLE] {
            assert!(page::SCRIPT_TEXT.contains(name), "{name}");
        }
        // a site's content-security-policy need allow nothing for it:
        // no markup made of text, nothing run from text
        for never in ["innerHTML", "eval(", "document.write", "javascript:"] {
            assert!(!page::SCRIPT_TEXT.contains(never), "{never}");
        }
        assert!(page::STYLE_TEXT.contains(".lws-login-box"));
    }
}
