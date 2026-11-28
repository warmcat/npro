//! libFuzzer target for [`npro_fuzz::Target::Jwk`].

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| npro_fuzz::Target::Jwk.run(data));
