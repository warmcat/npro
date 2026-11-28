//! libFuzzer target for [`npro_fuzz::Target::Jws`].

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| npro_fuzz::Target::Jws.run(data));
