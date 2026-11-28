//! npro-jose over aws-lc-rs, held to the RFCs by the suite any backend
//! is (`npro_test::jose`): the thumbprints RFC 7638 and RFC 8037 work
//! out, RFC 7517's keys signing and verifying as the pairs they are,
//! RFC 8037's signature, and keys made, written and read back; then a
//! JWS by every algorithm, RFC 7515's worked examples and what C's
//! `lws-crypto-jws` signed among them, and a JWT signed and validated;
//! and a JWE by every `alg` with every `enc`, RFC 7516's, RFC 7518's
//! and RFC 7520's worked examples, node-jose's, and what C's
//! `lws-crypto-jwe` encrypted among them.

use npro_aws_lc::crypto::AwsLc;
use npro_gencrypto::OkpCurve;
use npro_jose::jwk::Kind;
use npro_test::jose::{self, Check};

/// What aws-lc-rs has not the crypto for: the two curves of 448 bits,
/// and an RSA private key that is its exponent alone.
const LACKS: &[Check] = &[
    Check::Generate(Kind::Okp(OkpCurve::Ed448)),
    Check::Generate(Kind::Okp(OkpCurve::X448)),
    Check::JwsNoCrt,
];

#[test]
fn jose_over_aws_lc_does_all_the_suite_tries_but_what_it_is_known_to_lack() {
    let report = jose::run(&AwsLc, LACKS).unwrap();
    assert_eq!(report.unsupported, LACKS);
    assert_eq!(
        report.passed.len() + report.unsupported.len(),
        jose::checks().len()
    );
}

#[test]
fn a_list_of_lacks_that_is_wrong_fails() {
    // something it does, said not to be done
    let mut more = LACKS.to_vec();
    more.push(Check::Thumbprint);
    let failure = jose::run(&AwsLc, &more).unwrap_err();
    assert_eq!(failure.check, Check::Thumbprint);
    // something it lacks, not said
    let failure = jose::run(&AwsLc, &LACKS[..1]).unwrap_err();
    assert_eq!(failure.check, LACKS[1]);
    // and something the suite does not try
    let unknown = Check::Generate(Kind::Oct(7));
    assert_eq!(jose::run(&AwsLc, &[unknown]).unwrap_err().check, unknown);
}
