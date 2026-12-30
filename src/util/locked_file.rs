//! A file that is locked for one owner, and whose lock ends with that owner.

use std::fs::{File, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Deref;
use std::sync::atomic::AtomicBool;

/// An exclusively locked file. Dropping it ends the lock.
///
/// Closing a locked file does not always end its lock. On Unix the lock belongs to the open file
/// description, and a forked child shares that description until its exec closes the descriptor. If
/// the owner goes away in that time, the file stays locked although nobody uses it any more, and the
/// next owner is refused. An explicit unlock ends the lock for the child's descriptor as well.
///
/// For the same reason it ends the lock for every duplicate of the file. The owner must therefore
/// outlive each write, also one that goes through a duplicate, or call
/// [`Self::unlock_only_by_closing`].
#[derive(Debug)]
pub struct LockedFile {
    file: File,
    unlock_on_drop: AtomicBool,
}

impl LockedFile {
    /// Lock `file` for this owner, without waiting for another one.
    pub fn try_lock(file: File) -> Result<Self, TryLockError> {
        file.try_lock()?;
        Ok(Self {
            file,
            unlock_on_drop: AtomicBool::new(true),
        })
    }

    /// Keep the lock until the last duplicate of the file is closed.
    ///
    /// For an owner that goes away while a write through a duplicate still runs.
    #[cfg(all(feature = "tls", unix))]
    pub fn unlock_only_by_closing(&self) {
        self.unlock_on_drop
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        if *self.unlock_on_drop.get_mut() {
            // If this fails, closing the file is still there to end the lock.
            let _ = self.file.unlock();
        }
    }
}

impl Deref for LockedFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.file
    }
}

impl Read for LockedFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for LockedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for LockedFile {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.file.seek(position)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use tempfile::NamedTempFile;

    fn is_locked(file: &NamedTempFile) -> bool {
        match LockedFile::try_lock(file.reopen().unwrap()) {
            Ok(_) => false,
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(error)) => panic!("lock: {error}"),
        }
    }

    #[test]
    fn a_lock_ends_with_its_owner_while_a_child_still_has_the_file() {
        let file = NamedTempFile::new().unwrap();
        let owner = LockedFile::try_lock(file.reopen().unwrap()).unwrap();
        // The child gets a duplicate of the locked descriptor, like every child between its fork
        // and its exec, and keeps it until the test ends the child.
        let mut child = Command::new("sleep")
            .arg("600")
            .stdin(Stdio::from(owner.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let locked_before = is_locked(&file);
        drop(owner);
        let locked_after = is_locked(&file);
        let running = child.try_wait().unwrap().is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(locked_before, "the owner has the lock");
        assert!(running, "the child has the file during both looks");
        assert!(!locked_after, "nobody owns the file any more");
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_running_write_through_a_duplicate_keeps_the_lock_until_it_is_closed() {
        let file = NamedTempFile::new().unwrap();
        let owner = LockedFile::try_lock(file.reopen().unwrap()).unwrap();
        let duplicate = owner.try_clone().unwrap();
        owner.unlock_only_by_closing();
        drop(owner);
        assert!(is_locked(&file), "the duplicate can still write");
        drop(duplicate);
        // A child of another test may have a copy of the descriptor for a moment.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while is_locked(&file) {
            assert!(std::time::Instant::now() < deadline, "the lock stays");
            std::thread::yield_now();
        }
    }
}
