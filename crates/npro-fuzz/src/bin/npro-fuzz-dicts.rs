//! Writes each fuzz target's libFuzzer dictionary, `<dir>/<target>.dict`,
//! for the targets that have one: `npro-fuzz-dicts <dir>`.
//! `scripts/fuzz.sh` runs it before fuzzing, so the dictionaries are
//! always made from the tables and harnesses being fuzzed.

#![forbid(unsafe_code)]
#![expect(
    unused_crate_dependencies,
    reason = "a bin sees all of its crate's dependencies; this one uses only npro-fuzz"
)]

use std::path::PathBuf;
use std::{env, fs, io};

use npro_fuzz::Target;

fn main() -> io::Result<()> {
    let Some(dir) = env::args_os().nth(1).map(PathBuf::from) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: npro-fuzz-dicts <dir>",
        ));
    };
    fs::create_dir_all(&dir)?;
    for t in Target::ALL {
        if let Some(d) = t.dictionary() {
            fs::write(dir.join(format!("{}.dict", t.name())), d.to_file(t))?;
        }
    }
    Ok(())
}
