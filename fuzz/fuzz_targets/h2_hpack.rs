//! libFuzzer target for [`npro_fuzz::Target::H2Hpack`].

#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| npro_fuzz::Target::H2Hpack.run(data));
