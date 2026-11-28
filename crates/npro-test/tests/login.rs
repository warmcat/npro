//! The login suite itself, on the backend that does nothing: it has no
//! keys to sign sessions with, and says so.

// held to clippy's rules for tests
#[cfg(test)]
mod login {
    use npro_core as _;
    use npro_files as _;
    use npro_gencrypto::NoCrypto;
    use npro_h1 as _;
    use npro_h2 as _;
    use npro_io as _;
    use npro_jose as _;
    use npro_json as _;
    use npro_login as _;
    use npro_ss as _;
    use npro_test::login;
    use npro_ws as _;

    #[test]
    fn with_no_library_there_are_no_keys() {
        let failure = login::run(&NoCrypto).unwrap_err();
        assert_eq!(failure.check, "keys");
        assert!(
            failure
                .to_string()
                .starts_with("keys: the backend makes no P-256 key: ")
        );
    }
}
