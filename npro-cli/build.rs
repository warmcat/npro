//! Finds the git commit `npro` is being built from, for `--version`.
//!
//! What C's CMakeLists.txt does for `LWS_BUILD_HASH`.  It is the program's
//! to know, not the library's: npro's crates have no build script, so
//! nothing that depends on them has one to admit.
//!
//! It asks the local `git`, and only where this crate's Cargo.toml is a
//! file of the repository around it, so a copy unpacked under somebody's
//! own repository (a home directory kept in git) is not given their
//! commit.  It does not touch the network, and it writes nothing: git is
//! asked only things it can answer without refreshing its index, and with
//! `GIT_OPTIONAL_LOCKS=0`, so a build never rewrites `.git/index` under
//! the developer, nor makes the index it watches look changed.  Where git
//! is not there or will not say, the build goes on and the commit is not
//! known: it is never a reason to fail.
//!
//! The commit is found again when the repository's HEAD or index change,
//! so on a commit, a checkout or a `git add`.  A change that is only in
//! the work tree does not: `-dirty` may be a build late in appearing.

use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

/// How much of the commit's hash is kept, at least: git gives more where
/// that many would not be unique.
const DIGITS: &str = "--short=10";

/// What `git`, run in `dir`, says to `args`, trimmed, maybe nothing:
/// `None` if it is not there or fails.
fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        // what only reads takes no lock and writes no refreshed index
        .env("GIT_OPTIONAL_LOCKS", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()
        .map(|said| said.trim().to_owned())
}

/// The commit of the repository the crate at `dir` is a part of, with
/// `-dirty` if tracked files differ from it, and the files of that
/// repository that change when either does.
fn checked_out(dir: &Path) -> Option<(String, Vec<PathBuf>)> {
    git(dir, &["ls-files", "--error-unmatch", "Cargo.toml"])?;
    let mut rev = git(dir, &["rev-parse", DIGITS, "HEAD"]).filter(|r| !r.is_empty())?;
    // `describe --dirty` would say this too, but writes the index it
    // refreshes; status compares the same, and keeps what it finds
    let changes = git(dir, &["status", "--porcelain", "--untracked-files=no"])?;
    if !changes.is_empty() {
        rev.push_str("-dirty");
    }
    let watched = git(dir, &["rev-parse", "--absolute-git-dir"])
        .map(|at| {
            ["HEAD", "logs/HEAD", "index"]
                .iter()
                .map(|f| Path::new(&at).join(f))
                .filter(|f| f.exists())
                .collect()
        })
        .unwrap_or_default();
    Some((rev, watched))
}

fn main() -> io::Result<()> {
    let dir = env::var_os("CARGO_MANIFEST_DIR").map_or_else(|| PathBuf::from("."), PathBuf::from);
    let (rev, watched) = checked_out(&dir).map_or((None, Vec::new()), |(rev, w)| (Some(rev), w));
    // what goes into the build is a hash and no more, whatever said it
    let rev = rev.filter(|r| r.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));

    let mut out = io::stdout().lock();
    // naming anything here stops cargo running this whenever a source
    // file changes, which is what it does when nothing is named
    writeln!(out, "cargo::rerun-if-changed=build.rs")?;
    for file in &watched {
        writeln!(out, "cargo::rerun-if-changed={}", file.display())?;
    }
    match &rev {
        Some(rev) => writeln!(out, "cargo::rustc-env=NPRO_GIT_REV={rev}"),
        None => Ok(()),
    }
}
