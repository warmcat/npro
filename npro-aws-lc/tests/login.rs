//! npro-login's guard over aws-lc-rs, held by the suite any backend is
//! (`npro_test::login`): sessions signed as the lws auth server signs
//! them, passed as whom they are of, and everything that is no session
//! refused.

use npro_aws_lc::crypto::AwsLc;
use npro_test::login;

#[test]
fn the_guard_over_aws_lc_does_all_the_suite_asks() {
    login::run(&AwsLc).unwrap();
}
