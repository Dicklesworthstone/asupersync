//! Secure path validation utilities for preventing directory traversal attacks.
//!
//! This module provides path canonicalization and bounds checking to ensure
//! user-supplied paths cannot escape intended directories or access sensitive
//! system files.
//!
//! # Security Model
//!
//! 1. **Canonicalization**: All paths are canonicalized to resolve ".." and "." components
//! 2. **Bounds checking**: Canonical paths must stay within allowed directories
//! 3. **Fail-safe**: Invalid or suspicious paths are rejected with clear error messages
//! 4. **Audit trail**: Security violations are logged for monitoring
//!
//! # Example
//!
//! ```ignore
//! use asupersync::util::path_security::{SecurePath, PathSecurityError};
//!
//! // Create a secure path validator with allowed base directory
//! let secure_path = SecurePath::new("/app/data")?;
//!
//! // Validate a user-supplied path
//! let validated = secure_path.validate_path("configs/app.toml")?;
//! assert_eq!(validated.as_path(), Path::new("/app/data/configs/app.toml"));
//!
//! // This would fail with PathTraversalAttempt error
//! let result = secure_path.validate_path("../../etc/passwd");
//! assert!(result.is_err());
//! ```

#[cfg(unix)]
use nix::{
    errno::Errno,
    fcntl::{AtFlags, OFlag, openat, renameat},
    sys::stat::{Mode, mkdirat},
    unistd::{UnlinkatFlags, linkat, unlinkat},
};
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Errors that can occur during path security validation.
#[derive(Error, Debug)]
pub enum PathSecurityError {
    /// Path contains directory traversal attempts (e.g., "../../../etc/passwd").
    #[error("Path traversal attempt detected: {path}")]
    PathTraversalAttempt { path: String },

    /// Path canonicalization failed due to I/O error.
    #[error("Failed to canonicalize path {path}: {source}")]
    CanonicalizationFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },

    /// Canonical path is outside the allowed bounds.
    #[error("Path {path} is outside allowed bounds {allowed_base}")]
    OutsideAllowedBounds { path: String, allowed_base: String },

    /// Base directory does not exist or is not accessible.
    #[error("Base directory {base} is not accessible: {source}")]
    BaseDirectoryInaccessible {
        base: String,
        #[source]
        source: std::io::Error,
    },

    /// Path is empty or contains null bytes.
    #[error("Invalid path: {reason}")]
    InvalidPath { reason: String },
}

/// A validated and canonicalized secure path.
#[derive(Debug, Clone)]
pub struct ValidatedPath {
    /// The canonicalized path that has been validated as safe.
    canonical_path: PathBuf,
    /// The original user-supplied path for audit purposes.
    original_path: String,
}

impl ValidatedPath {
    /// Get the validated canonical path.
    pub fn as_path(&self) -> &Path {
        &self.canonical_path
    }

    /// Get the validated canonical path as PathBuf.
    pub fn to_path_buf(&self) -> PathBuf {
        self.canonical_path.clone()
    }

    /// Get the original user-supplied path for audit/logging.
    pub fn original_path(&self) -> &str {
        &self.original_path
    }
}

/// Secure path validator that prevents directory traversal attacks.
#[derive(Debug, Clone)]
pub struct SecurePath {
    /// The canonicalized base directory that constrains all validated paths.
    allowed_base: PathBuf,
}

impl SecurePath {
    /// Create a new secure path validator with the given base directory.
    ///
    /// The base directory must exist and be accessible. All validated paths
    /// will be constrained to stay within this directory tree.
    pub fn new<P: AsRef<Path>>(base_dir: P) -> Result<Self, PathSecurityError> {
        let base_path = base_dir.as_ref();

        // Canonicalize the base directory to ensure it's absolute and resolved
        let allowed_base =
            base_path
                .canonicalize()
                .map_err(|e| PathSecurityError::BaseDirectoryInaccessible {
                    base: base_path.display().to_string(),
                    source: e,
                })?;

        Ok(Self { allowed_base })
    }

    /// Validate a user-supplied path to ensure it's safe for file operations.
    ///
    /// This method performs the following security checks:
    /// 1. Validates the path is not empty and contains no null bytes
    /// 2. Joins the path with the allowed base directory
    /// 3. Canonicalizes the result to resolve any ".." or "." components
    /// 4. Verifies the canonical path stays within the allowed base
    ///
    /// Returns a `ValidatedPath` if the path is safe, or an error if validation fails.
    pub fn validate_path<P: AsRef<Path>>(
        &self,
        user_path: P,
    ) -> Result<ValidatedPath, PathSecurityError> {
        let user_path_ref = user_path.as_ref();
        let user_path_str = user_path_ref.to_string_lossy().to_string();

        // Check for empty path or null bytes
        if user_path_str.is_empty() {
            return Err(PathSecurityError::InvalidPath {
                reason: "Path is empty".to_string(),
            });
        }

        if user_path_str.contains('\0') {
            return Err(PathSecurityError::InvalidPath {
                reason: "Path contains null bytes".to_string(),
            });
        }

        // Pre-check for obvious traversal attempts before canonicalization
        if user_path_str.contains("..") {
            // This is a preliminary check; canonicalization will be the final arbiter
            #[cfg(feature = "tracing-integration")]
            tracing::warn!(
                "Potential path traversal attempt detected: {}",
                user_path_str
            );
        }

        let joined_path = if user_path_ref.is_absolute() {
            user_path_ref.to_path_buf()
        } else {
            self.allowed_base.join(user_path_ref)
        };
        let normalized_path = normalize_lexically(&joined_path);

        if !normalized_path.starts_with(&self.allowed_base) {
            return Err(PathSecurityError::OutsideAllowedBounds {
                path: normalized_path.display().to_string(),
                allowed_base: self.allowed_base.display().to_string(),
            });
        }

        let canonical_path = self.resolve_existing_ancestor(&normalized_path, &user_path_str)?;

        // Verify the canonical path is within the allowed bounds
        if !canonical_path.starts_with(&self.allowed_base) {
            return Err(PathSecurityError::OutsideAllowedBounds {
                path: canonical_path.display().to_string(),
                allowed_base: self.allowed_base.display().to_string(),
            });
        }

        // Log successful validation for audit purposes
        #[cfg(feature = "tracing-integration")]
        tracing::debug!(
            "Path validation successful: {} -> {}",
            user_path_str,
            canonical_path.display()
        );

        Ok(ValidatedPath {
            canonical_path,
            original_path: user_path_str,
        })
    }

    /// Get the base directory for this secure path validator.
    pub fn base_directory(&self) -> &Path {
        &self.allowed_base
    }

    fn resolve_existing_ancestor(
        &self,
        normalized_path: &Path,
        original_path: &str,
    ) -> Result<PathBuf, PathSecurityError> {
        let mut probe = normalized_path.to_path_buf();
        let mut missing_suffix = PathBuf::new();

        loop {
            if probe.exists() {
                let canonical_probe = probe.canonicalize().map_err(|e| {
                    PathSecurityError::CanonicalizationFailed {
                        path: original_path.to_string(),
                        source: e,
                    }
                })?;
                if !canonical_probe.starts_with(&self.allowed_base) {
                    return Err(PathSecurityError::OutsideAllowedBounds {
                        path: canonical_probe.display().to_string(),
                        allowed_base: self.allowed_base.display().to_string(),
                    });
                }
                // When the whole path already exists, `missing_suffix` is empty.
                // `PathBuf::join("")` appends a trailing separator, yielding e.g.
                // `.../test.txt/`, which the OS treats as a directory request and
                // rejects file reads with `NotADirectory`. Only join when there is
                // an actually-missing tail to append.
                if missing_suffix.as_os_str().is_empty() {
                    return Ok(canonical_probe);
                }
                return Ok(canonical_probe.join(missing_suffix));
            }

            let Some(name) = probe.file_name() else {
                return Err(PathSecurityError::CanonicalizationFailed {
                    path: original_path.to_string(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no existing ancestor found",
                    ),
                });
            };

            let mut next_suffix = PathBuf::from(name);
            if !missing_suffix.as_os_str().is_empty() {
                next_suffix.push(missing_suffix);
            }
            missing_suffix = next_suffix;

            if !probe.pop() {
                return Err(PathSecurityError::CanonicalizationFailed {
                    path: original_path.to_string(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no existing ancestor found",
                    ),
                });
            }
        }
    }

    fn prepare_write_path<P: AsRef<Path>>(
        &self,
        user_path: P,
    ) -> Result<ValidatedPath, PathSecurityError> {
        let validated = self.validate_path(user_path)?;
        self.prepare_validated_write_path(&validated)
    }

    fn prepare_validated_write_path(
        &self,
        validated: &ValidatedPath,
    ) -> Result<ValidatedPath, PathSecurityError> {
        if let Some(parent) = validated.as_path().parent() {
            fs::create_dir_all(parent).map_err(|e| PathSecurityError::CanonicalizationFailed {
                path: validated.original_path().to_string(),
                source: e,
            })?;
        }

        let revalidated = self.validate_path(validated.original_path())?;
        if let Some(parent) = revalidated.as_path().parent() {
            let canonical_parent =
                parent
                    .canonicalize()
                    .map_err(|e| PathSecurityError::CanonicalizationFailed {
                        path: validated.original_path().to_string(),
                        source: e,
                    })?;
            if !canonical_parent.starts_with(&self.allowed_base) {
                return Err(PathSecurityError::OutsideAllowedBounds {
                    path: canonical_parent.display().to_string(),
                    allowed_base: self.allowed_base.display().to_string(),
                });
            }
        }

        Ok(revalidated)
    }
}

fn create_no_follow_file(path: &Path) -> io::Result<File> {
    #[cfg(all(unix, not(feature = "native-runtime")))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "O_NOFOLLOW file creation requires feature `native-runtime`",
        ))
    }
    #[cfg(not(all(unix, not(feature = "native-runtime"))))]
    {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(all(unix, feature = "native-runtime"))]
        options.custom_flags(libc::O_NOFOLLOW);
        options.open(path)
    }
}

fn write_all_no_follow(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_no_follow_file(path)?;
    file.write_all(bytes)
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

/// Secure wrapper functions for common file operations.
impl SecurePath {
    /// Securely read a file to a string with path validation.
    pub fn read_to_string<P: AsRef<Path>>(
        &self,
        user_path: P,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let validated = self.validate_path(user_path)?;
        let content = fs::read_to_string(validated.as_path())?;
        Ok(content)
    }

    /// Securely write a string to a file with path validation.
    pub fn write_string<P: AsRef<Path>, C: AsRef<str>>(
        &self,
        user_path: P,
        content: C,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let validated = self.prepare_write_path(user_path)?;
        write_all_no_follow(validated.as_path(), content.as_ref().as_bytes())?;
        Ok(())
    }

    /// Securely read file bytes with path validation.
    pub fn read_bytes<P: AsRef<Path>>(
        &self,
        user_path: P,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let validated = self.validate_path(user_path)?;
        let bytes = fs::read(validated.as_path())?;
        Ok(bytes)
    }

    /// Securely write bytes to a file with path validation.
    pub fn write_bytes<P: AsRef<Path>, B: AsRef<[u8]>>(
        &self,
        user_path: P,
        bytes: B,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let validated = self.prepare_write_path(user_path)?;
        write_all_no_follow(validated.as_path(), bytes.as_ref())?;
        Ok(())
    }

    /// Securely copy a file with source and destination path validation.
    pub fn copy_file<P1: AsRef<Path>, P2: AsRef<Path>>(
        &self,
        src: P1,
        dst: P2,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        let validated_src = self.validate_path(src)?;
        let validated_dst = self.prepare_write_path(dst)?;

        let bytes = fs::read(validated_src.as_path())?;
        write_all_no_follow(validated_dst.as_path(), &bytes)?;
        Ok(bytes.len() as u64)
    }
}

/// A directory that is open. What is done through it happens in this directory, whatever is found
/// at its path by then.
///
/// [`SecurePath`] looks at a path and leaves its use to the caller. Between the two, somebody who
/// may write there can put a link in the place of a directory. Here every step starts at a
/// directory that is open already, and no step follows a link.
///
/// `std` has such steps for no system, and this crate has them for Unix. On other systems each step
/// looks at the path first, so that the gap remains there, for the time of one step.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub(crate) struct Directory {
    #[cfg(unix)]
    handle: File,
    path: PathBuf,
}

/// A link where none may be, or something else than a directory on the way.
#[cfg(not(target_arch = "wasm32"))]
fn leads_away(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("'{}' is a link, or not a directory", path.display()),
    )
}

#[cfg(not(target_arch = "wasm32"))]
impl Directory {
    /// Where the directory was when it was opened.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The directory that `way` leads to from this one. `way` leads downwards only, and no part of
    /// it may be a link. With `create`, the parts that are missing are made.
    pub(crate) fn beneath(&self, way: &Path, create: bool) -> io::Result<Self> {
        let mut found = self.again()?;
        for part in way.components() {
            match part {
                Component::Normal(name) => found = found.child(name, create)?,
                Component::CurDir => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("'{}' does not lead downwards", way.display()),
                    ));
                }
            }
        }
        Ok(found)
    }

    /// Gives the file `staged` the name `name` as well, in one step. `false` if something has this
    /// name already.
    fn publish(&self, staged: &OsStr, name: &OsStr) -> io::Result<bool> {
        let taken = |error: &io::Error| error.kind() == io::ErrorKind::AlreadyExists;
        match self.link(staged, name) {
            Ok(()) => return Ok(true),
            Err(error) if taken(&error) => return Ok(false),
            Err(_) => {}
        }
        // Not every file system has links. An empty file can hold the name until the content is
        // there.
        match self.create_file(name) {
            Ok(_) => {}
            Err(error) if taken(&error) => return Ok(false),
            Err(error) => return Err(error),
        }
        self.rename(staged, name).inspect_err(|_| {
            let _ = self.remove(name);
        })?;
        Ok(true)
    }
}

#[cfg(unix)]
impl Directory {
    /// Opens `path`. Links on the way are followed.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(OFlag::O_DIRECTORY.bits())
            .open(path)?;
        Ok(Self {
            handle,
            path: path.to_path_buf(),
        })
    }

    fn again(&self) -> io::Result<Self> {
        Ok(Self {
            handle: self.handle.try_clone()?,
            path: self.path.clone(),
        })
    }

    fn open_entry(&self, name: &OsStr, flags: OFlag) -> io::Result<File> {
        let flags = flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        // The usual rights of a new file. The process takes its umask off.
        let mode = Mode::from_bits_truncate(0o666);
        match openat(&self.handle, name, flags, mode) {
            Ok(entry) => Ok(File::from(entry)),
            // Which one says "a link" depends on the system and on the flags.
            Err(Errno::ELOOP | Errno::EMLINK | Errno::ENOTDIR) => {
                Err(leads_away(&self.path.join(name)))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn child(&self, name: &OsStr, create: bool) -> io::Result<Self> {
        let open = || self.open_entry(name, OFlag::O_RDONLY | OFlag::O_DIRECTORY);
        let handle = match open() {
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                match mkdirat(&self.handle, name, Mode::from_bits_truncate(0o777)) {
                    Ok(()) => self.sync()?,
                    // Somebody else was faster.
                    Err(Errno::EEXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                open()?
            }
            opened => opened?,
        };
        Ok(Self {
            handle,
            path: self.path.join(name),
        })
    }

    /// Opens the file `name` for reading, if it is a regular one, and gives its length.
    pub(crate) fn open_file(&self, name: &OsStr) -> io::Result<(File, u64)> {
        // Without waiting: a named pipe would wait for its writer.
        regular(self.open_entry(name, OFlag::O_RDONLY | OFlag::O_NONBLOCK)?)
    }

    fn create_file(&self, name: &OsStr) -> io::Result<File> {
        self.open_entry(name, OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL)
    }

    fn link(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let flags = AtFlags::empty();
        Ok(linkat(&self.handle, from, &self.handle, to, flags)?)
    }

    fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        Ok(renameat(&self.handle, from, &self.handle, to)?)
    }

    fn remove(&self, name: &OsStr) -> io::Result<()> {
        Ok(unlinkat(&self.handle, name, UnlinkatFlags::NoRemoveDir)?)
    }

    /// Makes new, renamed and deleted entries survive a power failure.
    fn sync(&self) -> io::Result<()> {
        self.handle.sync_all()
    }
}

#[cfg(not(any(unix, target_arch = "wasm32")))]
impl Directory {
    /// Opens `path`. Links on the way are followed.
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        if fs::metadata(path)?.is_dir() {
            let path = path.to_path_buf();
            Ok(Self { path })
        } else {
            Err(io::ErrorKind::NotADirectory.into())
        }
    }

    fn again(&self) -> io::Result<Self> {
        Self::open(&self.path)
    }

    fn child(&self, name: &OsStr, create: bool) -> io::Result<Self> {
        let path = self.path.join(name);
        if create
            && let Err(error) = fs::create_dir(&path)
            && error.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(error);
        }
        if fs::symlink_metadata(&path)?.is_dir() {
            Ok(Self { path })
        } else {
            Err(leads_away(&path))
        }
    }

    /// Opens the file `name` for reading, if it is a regular one, and gives its length.
    pub(crate) fn open_file(&self, name: &OsStr) -> io::Result<(File, u64)> {
        let path = self.path.join(name);
        if fs::symlink_metadata(&path)?.is_file() {
            regular(File::open(path)?)
        } else {
            Err(leads_away(&path))
        }
    }

    fn create_file(&self, name: &OsStr) -> io::Result<File> {
        File::create_new(self.path.join(name))
    }

    fn link(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        fs::hard_link(self.path.join(from), self.path.join(to))
    }

    fn rename(&self, from: &OsStr, to: &OsStr) -> io::Result<()> {
        fs::rename(self.path.join(from), self.path.join(to))
    }

    fn remove(&self, name: &OsStr) -> io::Result<()> {
        fs::remove_file(self.path.join(name))
    }

    /// A directory cannot be synchronized here.
    #[allow(clippy::unnecessary_wraps)]
    const fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

/// `file` with its length, if it is a regular one.
#[cfg(not(target_arch = "wasm32"))]
fn regular(file: File) -> io::Result<(File, u64)> {
    let metadata = file.metadata()?;
    if metadata.is_file() {
        Ok((file, metadata.len()))
    } else {
        Err(io::Error::other("not a regular file"))
    }
}

/// Opens the file at `path` for reading, if it is a regular one, and gives its length. Links are
/// followed.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn open_regular_file(path: &Path) -> io::Result<(File, u64)> {
    // Asked before as well, because some devices do something when they are opened.
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    // Without waiting: a named pipe would wait for its writer.
    #[cfg(unix)]
    options.custom_flags(OFlag::O_NONBLOCK.bits());
    regular(options.open(path)?)
}

/// A file that is being written, under a name that nobody looks for. It is deleted unless it is
/// published.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub(crate) struct StagedFile {
    directory: Directory,
    file: File,
    staged: OsString,
    name: OsString,
}

#[cfg(not(target_arch = "wasm32"))]
impl StagedFile {
    /// Starts the file that is to be `name` in `directory`.
    pub(crate) fn create(directory: Directory, name: &OsStr) -> io::Result<Self> {
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
        let staged = OsString::from(format!(".atp-staged.{}.part", hex::encode(random)));
        let file = directory.create_file(&staged)?;
        Ok(Self {
            directory,
            file,
            staged,
            name: name.to_os_string(),
        })
    }

    /// Where the file is once it is published.
    pub(crate) fn path(&self) -> PathBuf {
        self.directory.path().join(&self.name)
    }

    pub(crate) fn write(&mut self, piece: &[u8]) -> io::Result<()> {
        self.file.write_all(piece)
    }

    /// Waits until what was written is on the disk. Then [`publish`](Self::publish) is quick.
    pub(crate) fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }

    /// Gives the file its name in one step, and with its whole content. If something has this name
    /// already, it is replaced, or left alone and the answer is `false`.
    pub(crate) fn publish(&self, replace: bool) -> io::Result<bool> {
        self.file.sync_all()?;
        let published = if replace {
            self.directory.rename(&self.staged, &self.name)?;
            true
        } else {
            self.directory.publish(&self.staged, &self.name)?
        };
        if published {
            self.directory.sync()?;
        }
        Ok(published)
    }

    /// Opens what has the name of this file, if that is a regular file, and gives its length.
    pub(crate) fn open_published(&self) -> io::Result<(File, u64)> {
        self.directory.open_file(&self.name)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = self.directory.remove(&self.staged);
    }
}

#[cfg(test)]
#[path = "path_security_inline_tests.rs"]
mod tests;
