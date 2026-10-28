//! libFuzzer target for [`npro_fuzz::Target::H2Server`].

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| npro_fuzz::Target::H2Server.run(data));
