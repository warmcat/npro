//! The crypto suite, held to itself: with no library behind it, every
//! operation it tries must come out as one the backend lacks, and
//! nothing else may pass for that.
//!
//! A backend with a library runs the same suite from its own workspace
//! (`npro-aws-lc/tests/crypto.rs`).

// held to clippy's rules for tests
#[cfg(test)]
mod gencrypto {
    use npro_core as _;
    use npro_files as _;
    use npro_gencrypto::{Crypto, HashAlg, NoCrypto, Op};
    use npro_h1 as _;
    use npro_h2 as _;
    use npro_io as _;
    use npro_jose as _;
    use npro_json as _;
    use npro_login as _;
    use npro_ss as _;
    use npro_test::gencrypto::{self, Defaults};
    use npro_ws as _;

    #[test]
    fn no_library_lacks_everything_and_says_so() {
        let all = gencrypto::ops();
        let report = gencrypto::run(&NoCrypto, &all).unwrap();
        assert_eq!(report.passed, []);
        assert_eq!(report.unsupported, all);
        // and through what npro builds on a backend, the same
        let through = gencrypto::run(&Defaults(&NoCrypto), &all).unwrap();
        assert_eq!(through.unsupported, all);
    }

    #[test]
    fn a_backend_that_lacks_what_it_was_not_said_to_fails() {
        let mut all = gencrypto::ops();
        let left_out = all.remove(0);
        let failure = gencrypto::run(&NoCrypto, &all).unwrap_err();
        assert_eq!(failure.op, left_out);
        assert!(failure.to_string().contains("supports()"), "{failure}");
    }

    #[test]
    fn a_name_the_suite_does_not_try_is_refused() {
        let mut all = gencrypto::ops();
        all.push(Op::RsaBits(12345));
        let failure = gencrypto::run(&NoCrypto, &all).unwrap_err();
        assert_eq!(failure.op, Op::RsaBits(12345));
    }

    #[test]
    fn every_operation_is_tried_once() {
        let all = gencrypto::ops();
        for (i, op) in all.iter().enumerate() {
            assert!(!all[..i].contains(op), "{op}");
        }
        assert!(all.contains(&Op::Hash(HashAlg::Sha256)));
        assert!(!NoCrypto.supports(Op::Random));
    }
}
