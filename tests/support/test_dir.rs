//! A folder for one test, which removes itself.

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// The folder of one test. It goes away with this value, also when an assertion fails.
///
/// A test that hands paths into a task or a thread keeps the value itself until that work is over.
pub struct TestDir {
    path: PathBuf,
    _folder: tempfile::TempDir,
}

impl TestDir {
    /// A new, empty folder whose name begins with `prefix`. On Unix only this user can enter it.
    ///
    /// Symbolic links in front of it are resolved: an ATP receiver refuses a destination that
    /// lies behind one, and on macOS the temporary folder does.
    pub fn new(prefix: &str) -> Self {
        let mut builder = tempfile::Builder::new();
        builder.prefix(prefix);
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let folder = builder.tempdir().expect("create the folder of the test");
        let path = folder
            .path()
            .canonicalize()
            .expect("resolve the folder of the test");
        Self {
            path,
            _folder: folder,
        }
    }
}

impl Deref for TestDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for TestDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}
