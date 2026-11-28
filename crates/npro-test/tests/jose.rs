//! The JOSE suite itself, on the backend that does nothing: every check
//! must then end at the library's refusal, which is each one's first
//! use of it tried.

// held to clippy's rules for tests
#[cfg(test)]
mod jose {
    use npro_core as _;
    use npro_files as _;
    use npro_gencrypto::NoCrypto;
    use npro_h1 as _;
    use npro_h2 as _;
    use npro_io as _;
    use npro_jose::jwk::Kind;
    use npro_json as _;
    use npro_login as _;
    use npro_ss as _;
    use npro_test::jose::{self, Check};
    use npro_ws as _;

    #[test]
    fn with_no_library_every_check_ends_unsupported() {
        let all = jose::checks();
        let report = jose::run(&NoCrypto, &all).unwrap();
        assert_eq!(report.unsupported, all);
        assert_eq!(report.passed, []);
    }

    #[test]
    fn a_check_not_said_to_be_lacking_fails_by_name() {
        let all = jose::checks();
        let failure = jose::run(&NoCrypto, &all[1..]).unwrap_err();
        assert_eq!(failure.check, Check::Thumbprint);
        assert!(failure.to_string().starts_with("a key's thumbprint: "));
        let stranger = Check::Generate(Kind::Rsa(1024));
        let unknown = jose::run(&NoCrypto, &[stranger]).unwrap_err();
        assert_eq!(unknown.check, stranger);
    }

    #[test]
    fn no_check_is_there_twice() {
        let all = jose::checks();
        for (n, check) in all.iter().enumerate() {
            assert!(!all[..n].contains(check), "{check}");
        }
    }
}
