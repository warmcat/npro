//! A directory of a test's own, removed when the test is done with it.
//!
//! A test that needs files, a policy naming a certificate by path, a
//! unix socket, a key a tool writes, makes a [`Scratch`] and puts them
//! in it.  The directory goes when the `Scratch` is dropped, which a
//! test that fails does as it unwinds: nothing is left in the temporary
//! directory by a run, whether it passed or not.  Only a test process
//! that is killed, or aborts, leaves its directories, and the next to be
//! given the same process id clears what it finds.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process,
};

/// A directory under the system's temporary one, which is removed, with
/// all that is in it, when this is dropped.
///
/// ```
/// let path = {
///     let scratch = npro_test::Scratch::new("doc-scratch")?;
///     std::fs::write(scratch.join("policy.json"), b"{}")?;
///     scratch.path().to_owned()
/// };
/// assert!(!path.exists());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    /// Makes the directory `npro-NAME-PID`, private to this user where
    /// the system has that.  `name` is the test's own, since the tests
    /// of one binary share a process id.
    ///
    /// ```
    /// let scratch = npro_test::Scratch::new("doc-new")?;
    /// assert!(scratch.path().is_dir());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// What the system said, when one left behind under the same name
    /// could not be removed, or the directory could not be made: it is
    /// not made over one that is already there.
    pub fn new(name: &str) -> io::Result<Self> {
        let dir = env::temp_dir().join(format!("npro-{name}-{}", process::id()));
        // a killed run's, its process id come round again
        match fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        private_dir_builder().create(&dir)?;
        Ok(Self { dir })
    }

    /// The directory.
    ///
    /// ```
    /// let scratch = npro_test::Scratch::new("doc-path")?;
    /// assert!(scratch.path().starts_with(std::env::temp_dir()));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    /// The path of `name` in the directory.
    ///
    /// ```
    /// let scratch = npro_test::Scratch::new("doc-join")?;
    /// assert_eq!(scratch.join("a.pem"), scratch.path().join("a.pem"));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn join<P: AsRef<Path>>(&self, name: P) -> PathBuf {
        self.dir.join(name)
    }
}

/// A builder for a directory only this user may enter.
#[cfg(unix)]
fn private_dir_builder() -> fs::DirBuilder {
    use std::os::unix::fs::DirBuilderExt as _;

    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder
}

/// A builder for a directory: the system's defaults decide who else may
/// enter it, there being no mode bits to set.
#[cfg(not(unix))]
fn private_dir_builder() -> fs::DirBuilder {
    fs::DirBuilder::new()
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // nothing to tell: a test is ending, and may be unwinding
        drop(fs::remove_dir_all(&self.dir));
    }
}
