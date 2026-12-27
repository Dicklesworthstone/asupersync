//! Receiver-side mirror (`rsync --delete`) reconciliation, with safety rails.
//!
//! After a verified transfer commits, *mirror mode* makes the destination an
//! exact one-way copy of the sender by deleting receiver files/dirs that are
//! absent from the sender's manifest. That is dangerous without rails:
//!
//! - **Opt-in.** [`MirrorPolicy::default`] is a dry-run that deletes nothing. A
//!   sender's [`MirrorRequest`] counts only at a receiver that allows it.
//! - **Previewable.** A dry-run returns the exact list of would-be deletions
//!   ([`MirrorReport::planned`]) without touching the filesystem.
//! - **Contained.** The walk never follows symlinks (a link is removed, never
//!   its target), every deletion path is verified to be strictly under the
//!   destination root, and the root itself is never removed.
//! - **Bounded.** Nothing is deleted for a sender whose source is empty, or if more
//!   than a set share of the entries would go ([`MirrorPolicy::max_delete_fraction`]).
//! - **Audited.** Every real or would-be deletion goes to [`Cx::trace_with_fields`].
//!
//! The TCP, RaptorQ and QUIC receive paths do what the sender asked for once all
//! files are in place. TCP also applies the receiver's own [`MirrorPolicy`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::atp::safety::portable_path_collision_key;
use crate::cx::Cx;
use crate::net::atp::protocol::frames::{Frame, FrameType, ProtocolVersion};
use crate::security::{AuthenticationTag, SecurityContext};

use super::metadata::path_is_link_or_reparse;

/// What kind of destination entry a mirror deletion targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MirrorEntryKind {
    /// A regular file.
    File,
    /// A directory (removed only once its extra children are gone).
    Dir,
    /// A symlink (the link itself is removed; its target is never followed).
    Symlink,
}

impl MirrorEntryKind {
    /// Stable lowercase label for tracing/reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Dir => "dir",
            Self::Symlink => "symlink",
        }
    }
}

/// One destination entry absent from the sender manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorExtra {
    /// Forward-slash path relative to the destination root.
    pub rel_path: String,
    /// Absolute path under the destination root.
    pub abs_path: PathBuf,
    /// The entry kind.
    pub kind: MirrorEntryKind,
}

/// Mirror deletion policy. The default deletes nothing (dry-run preview).
#[derive(Debug, Clone, Copy)]
pub struct MirrorPolicy {
    /// When `false` (default) the reconciliation is a dry-run: it computes the
    /// would-be deletions but never touches the filesystem. Must be explicitly
    /// set `true` to actually delete.
    pub enabled: bool,
    /// Abort (delete nothing) if the would-be deletions exceed this fraction of
    /// the total destination entries. `1.0` disables the guard; values are
    /// clamped to `[0.0, 1.0]`. Only enforced when `enabled` is `true`.
    pub max_delete_fraction: f64,
}

impl Default for MirrorPolicy {
    fn default() -> Self {
        // Safe by default: dry-run, and a conservative guard for opt-in callers.
        Self {
            enabled: false,
            max_delete_fraction: 0.5,
        }
    }
}

/// Outcome of a [`mirror_dest`] reconciliation.
#[derive(Debug, Clone)]
pub struct MirrorReport {
    /// Whether this was a dry-run (nothing deleted).
    pub dry_run: bool,
    /// Total destination entries scanned (files + dirs + symlinks).
    pub dest_entries: usize,
    /// Every extra found (absent from the manifest), in deletion order
    /// (deepest first).
    pub planned: Vec<MirrorExtra>,
    /// Number of extras actually deleted (`0` for a dry-run).
    pub deleted: usize,
}

/// Errors from [`mirror_dest`].
#[derive(Debug, thiserror::Error)]
pub enum MirrorError {
    /// A filesystem error while scanning or deleting.
    #[error("mirror io error: {0}")]
    Io(#[from] std::io::Error),
    /// A deletion path escaped the destination root — refused (should be
    /// impossible given the no-follow walk; a defensive last line).
    #[error("mirror refused: path {path} is not contained under destination root {root}")]
    PathEscape {
        /// The offending path.
        path: String,
        /// The destination root it escaped.
        root: String,
    },
    /// The max-delete fraction guard tripped; nothing was deleted.
    #[error(
        "mirror max-delete guard tripped: {would_delete} of {dest_entries} entries \
         ({fraction:.1}%) exceed the {limit:.1}% limit; refusing to delete"
    )]
    MaxDeleteGuard {
        /// Entries that would be deleted.
        would_delete: usize,
        /// Total destination entries.
        dest_entries: usize,
        /// Percentage that would be deleted.
        fraction: f64,
        /// Configured limit percentage.
        limit: f64,
    },
    /// The operation was cancelled via the capability context.
    #[error("mirror cancelled")]
    Cancelled,
    /// A destination path was not valid Unicode and therefore cannot be
    /// compared safely across case-folding/canonicalizing filesystems.
    #[error("mirror refused non-Unicode destination path: {0}")]
    NonUnicode(String),
    /// The destination root itself is link-like and must never be traversed.
    #[error("mirror refused symlink or reparse-point destination root: {0}")]
    ReparseRoot(String),
    /// An ancestor was replaced with a symlink or Windows reparse point after
    /// the mirror plan was built.
    #[error("mirror refused symlink or reparse-point destination ancestor: {0}")]
    ReparseAncestor(String),
}

/// Revalidate every existing path component that an operation would traverse.
///
/// Mirror planning and deletion are separated by async suspension points. A
/// local process can replace a previously scanned directory with a symlink or
/// Windows junction during that interval, so lexical containment alone is not
/// sufficient. `include_target` is true before reading a directory and false
/// before deleting a leaf (a symlink leaf itself is safe to unlink).
async fn reject_mirror_reparse_ancestors(
    dest_base: &Path,
    target: &Path,
    include_target: bool,
) -> Result<(), MirrorError> {
    let rel = target
        .strip_prefix(dest_base)
        .map_err(|_| MirrorError::PathEscape {
            path: target.display().to_string(),
            root: dest_base.display().to_string(),
        })?;

    let components = rel.components().collect::<Vec<_>>();
    let mut current = dest_base.to_path_buf();
    reject_mirror_reparse_component(&current).await?;
    let component_count = components.len();
    for (index, component) in components.into_iter().enumerate() {
        let std::path::Component::Normal(component) = component else {
            return Err(MirrorError::PathEscape {
                path: target.display().to_string(),
                root: dest_base.display().to_string(),
            });
        };
        current.push(component);
        if include_target || index + 1 < component_count {
            reject_mirror_reparse_component(&current).await?;
        }
    }
    Ok(())
}

async fn reject_mirror_reparse_component(path: &Path) -> Result<(), MirrorError> {
    match path_is_link_or_reparse(path).await {
        Ok(false) => Ok(()),
        Ok(true) => Err(MirrorError::ReparseAncestor(path.display().to_string())),
        Err(error) => Err(MirrorError::Io(error)),
    }
}

async fn remove_mirror_entry(
    dest_base: &Path,
    path: &Path,
    expected_kind: MirrorEntryKind,
) -> Result<(), MirrorError> {
    #[cfg(windows)]
    {
        let dest_base = dest_base.to_path_buf();
        let path = path.to_path_buf();
        return crate::runtime::spawn_blocking_io(move || {
            remove_mirror_entry_windows(&dest_base, &path, expected_kind)
        })
        .await
        .map_err(MirrorError::Io);
    }

    #[cfg(not(windows))]
    {
        let _ = dest_base;
        let metadata = crate::fs::symlink_metadata(path).await?;
        let kind_matches = match expected_kind {
            MirrorEntryKind::File => metadata.is_file() && !metadata.file_type().is_symlink(),
            MirrorEntryKind::Dir => metadata.is_dir() && !metadata.file_type().is_symlink(),
            MirrorEntryKind::Symlink => metadata.file_type().is_symlink(),
        };
        if !kind_matches {
            return Err(MirrorError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "mirror deletion target changed filesystem kind: {}",
                    path.display()
                ),
            )));
        }
        match expected_kind {
            MirrorEntryKind::Dir => crate::fs::remove_dir(path).await?,
            MirrorEntryKind::File | MirrorEntryKind::Symlink => {
                crate::fs::remove_file(path).await?;
            }
        }
        Ok(())
    }
}

#[cfg(windows)]
fn windows_final_path_is_strict_descendant(root: &[u16], target: &[u16]) -> bool {
    const BACKSLASH: u16 = b'\\' as u16;
    const SLASH: u16 = b'/' as u16;

    let mut root_len = root.len();
    while root_len > 0 && matches!(root[root_len - 1], BACKSLASH | SLASH) {
        root_len -= 1;
    }
    target.len() > root_len
        && target.get(..root_len) == root.get(..root_len)
        && matches!(target[root_len], BACKSLASH | SLASH)
}

#[cfg(windows)]
#[allow(unsafe_code)] // Query the kernel-resolved name for an RAII-owned handle.
fn windows_final_path(file: &std::fs::File) -> std::io::Result<Vec<u16>> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    const INITIAL_PATH_UNITS: usize = 512;
    const MAX_PATH_UNITS: usize = 1024 * 1024;

    let mut capacity = INITIAL_PATH_UNITS;
    loop {
        let mut path = vec![0_u16; capacity];
        let path_capacity = u32::try_from(path.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mirror handle path buffer exceeds Win32 limits",
            )
        })?;
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                path.as_mut_ptr(),
                path_capacity,
                FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
            )
        };
        if len == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let len = usize::try_from(len).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "mirror handle path length does not fit usize",
            )
        })?;
        if len < path.len() {
            path.truncate(len);
            return Ok(path);
        }
        capacity = len
            .checked_add(1)
            .filter(|len| *len <= MAX_PATH_UNITS)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "mirror handle path exceeds the containment-proof limit",
                )
            })?;
    }
}

#[cfg(windows)]
fn windows_handle_path_display(path: &[u16]) -> String {
    String::from_utf16_lossy(path)
}

#[cfg(windows)]
fn open_mirror_windows_handle(path: &Path, access: u32) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let mut options = std::fs::OpenOptions::new();
    options
        .access_mode(access)
        // Deliberately omit FILE_SHARE_DELETE. A successful open pins this
        // namespace entry against rename/delete until the containment proof and
        // handle-based disposition complete.
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(windows)]
#[allow(unsafe_code)] // Delete one proven-contained no-follow handle without mutating inode attrs.
fn remove_mirror_entry_windows(
    dest_base: &Path,
    path: &Path,
    expected_kind: MirrorEntryKind,
) -> std::io::Result<()> {
    use std::os::windows::fs::MetadataExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO_EX, FILE_READ_ATTRIBUTES, FileDispositionInfoEx,
        SetFileInformationByHandle,
    };

    let root = open_mirror_windows_handle(dest_base, FILE_READ_ATTRIBUTES)?;
    let root_metadata = root.metadata()?;
    if root_metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !root_metadata.is_dir()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mirror destination root handle is not a real directory",
        ));
    }

    let file = open_mirror_windows_handle(path, DELETE | FILE_READ_ATTRIBUTES)?;
    let metadata = file.metadata()?;
    let reparse = metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    let kind_matches = match expected_kind {
        MirrorEntryKind::File => !reparse && metadata.is_file(),
        MirrorEntryKind::Dir => !reparse && metadata.is_dir(),
        MirrorEntryKind::Symlink => reparse,
    };
    if !kind_matches {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "mirror deletion target changed from expected {} kind: {}",
                expected_kind.as_str(),
                path.display()
            ),
        ));
    }

    let root_path = windows_final_path(&root)?;
    let target_path = windows_final_path(&file)?;
    if !windows_final_path_is_strict_descendant(&root_path, &target_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "mirror target handle {} is not strictly under root handle {}",
                windows_handle_path_display(&target_path),
                windows_handle_path_display(&root_path)
            ),
        ));
    }

    // IGNORE_READONLY deletes this directory entry without clearing the inode's
    // shared READONLY attribute, so hardlinks outside the mirror root retain it.
    let disposition = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let disposition_size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO_EX>())
        .expect("FILE_DISPOSITION_INFO_EX size fits in u32");
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            std::ptr::from_ref(&disposition).cast(),
            disposition_size,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    drop(file);
    drop(root);
    Ok(())
}

/// Reconcile `dest_base` against the sender manifest's kept paths.
///
/// Deletes (or, in dry-run, lists) destination entries absent from
/// `keep_rel_paths` — the set of forward-slash file paths the sender sent
/// (manifest entry `rel_path`s). Their ancestor directories are kept implicitly.
/// Everything else under `dest_base` is an extra.
///
/// Returns the [`MirrorReport`]. With [`MirrorPolicy::enabled`] `false` this is a
/// pure dry-run. With it `true`, deletions happen deepest-first after the
/// max-delete guard passes — otherwise [`MirrorError::MaxDeleteGuard`] is
/// returned and nothing is removed.
pub async fn mirror_dest(
    cx: &Cx,
    dest_base: &Path,
    keep_rel_paths: &BTreeSet<String>,
    policy: MirrorPolicy,
) -> Result<MirrorReport, MirrorError> {
    let (dest_entries, extras) = find_extras(cx, dest_base, keep_rel_paths).await?;
    if !policy.enabled {
        trace_dry_run(cx, &extras);
        return Ok(MirrorReport {
            dry_run: true,
            dest_entries,
            planned: extras,
            deleted: 0,
        });
    }

    // Max-delete guard: refuse to delete a suspiciously large fraction.
    let limit = policy.max_delete_fraction.clamp(0.0, 1.0);
    if dest_entries > 0 {
        #[allow(clippy::cast_precision_loss)]
        let fraction = extras.len() as f64 / dest_entries as f64;
        if fraction > limit {
            return Err(MirrorError::MaxDeleteGuard {
                would_delete: extras.len(),
                dest_entries,
                fraction: fraction * 100.0,
                limit: limit * 100.0,
            });
        }
    }

    let (deleted, result) = delete_extras(cx, dest_base, &extras).await;
    result?;
    Ok(MirrorReport {
        dry_run: false,
        dest_entries,
        planned: extras,
        deleted,
    })
}

/// Counts everything under `dest_base` and collects what is absent from
/// `keep_rel_paths`, deepest first. A missing destination has no entries.
async fn find_extras(
    cx: &Cx,
    dest_base: &Path,
    keep_rel_paths: &BTreeSet<String>,
) -> Result<(usize, Vec<MirrorExtra>), MirrorError> {
    cx.checkpoint().map_err(|_| MirrorError::Cancelled)?;

    match path_is_link_or_reparse(dest_base).await {
        Ok(true) => {
            return Err(MirrorError::ReparseRoot(dest_base.display().to_string()));
        }
        Ok(false) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((0, Vec::new()));
        }
        Err(error) => return Err(MirrorError::Io(error)),
    }

    // Nothing to reconcile if the destination is missing or not a directory.
    match crate::fs::symlink_metadata(dest_base).await {
        Ok(md) if md.is_dir() => {}
        Ok(_) => return Ok((0, Vec::new())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, Vec::new())),
        Err(e) => return Err(MirrorError::Io(e)),
    }

    let keep = expand_keep_set(keep_rel_paths);
    let mut keep_aliases = BTreeMap::<String, Vec<String>>::new();
    for path in &keep {
        keep_aliases
            .entry(portable_path_collision_key(path))
            .or_default()
            .push(path.clone());
    }

    // Walk the whole destination tree (recursing into real directories only,
    // never following symlinks). Classify every entry; collect the extras.
    let mut dest_entries: usize = 0;
    let mut scanned: Vec<MirrorExtra> = Vec::new();
    // Stack of directories to scan: (absolute path, forward-slash rel path).
    let mut stack: Vec<(PathBuf, String)> = vec![(dest_base.to_path_buf(), String::new())];

    while let Some((dir_abs, dir_rel)) = stack.pop() {
        cx.checkpoint().map_err(|_| MirrorError::Cancelled)?;
        reject_mirror_reparse_ancestors(dest_base, &dir_abs, true).await?;
        let mut rd = crate::fs::read_dir(&dir_abs).await?;
        while let Some(entry) = rd.next_entry().await? {
            let abs = entry.path();
            let name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| MirrorError::NonUnicode(abs.display().to_string()))?
                .to_string();
            let rel = if dir_rel.is_empty() {
                name
            } else {
                format!("{dir_rel}/{name}")
            };
            let link_like = path_is_link_or_reparse(&abs).await?;
            let md = crate::fs::symlink_metadata(&abs).await?;
            let kind = if link_like {
                MirrorEntryKind::Symlink
            } else if md.is_dir() {
                MirrorEntryKind::Dir
            } else {
                MirrorEntryKind::File
            };

            dest_entries += 1;

            // Recurse only into real directories (never into symlinks), whether
            // kept or extra, so we enumerate extras nested inside kept dirs and
            // the full subtree of extra dirs (needed for deepest-first removal).
            if kind == MirrorEntryKind::Dir {
                stack.push((abs.clone(), rel.clone()));
            }

            scanned.push(MirrorExtra {
                rel_path: rel,
                abs_path: abs,
                kind,
            });
        }
    }

    let destination_paths = scanned
        .iter()
        .map(|entry| entry.rel_path.clone())
        .collect::<BTreeSet<_>>();
    let mut extras = scanned
        .into_iter()
        .filter(|entry| {
            !destination_entry_is_kept(&entry.rel_path, &keep, &keep_aliases, &destination_paths)
        })
        .collect::<Vec<_>>();

    // Deepest-first so an extra directory's children are removed before it.
    extras.sort_by(|a, b| {
        depth(&b.rel_path)
            .cmp(&depth(&a.rel_path))
            .then_with(|| b.rel_path.cmp(&a.rel_path))
    });
    Ok((dest_entries, extras))
}

fn trace_dry_run(cx: &Cx, extras: &[MirrorExtra]) {
    for x in extras {
        cx.trace_with_fields(
            "atp.mirror.dry_run",
            &[("rel_path", x.rel_path.as_str()), ("kind", x.kind.as_str())],
        );
    }
}

/// Deletes `extras` in their order until one cannot be deleted. Returns how many
/// are gone together with the reason for the stop.
async fn delete_extras(
    cx: &Cx,
    dest_base: &Path,
    extras: &[MirrorExtra],
) -> (usize, Result<(), MirrorError>) {
    for (deleted, x) in extras.iter().enumerate() {
        if let Err(error) = delete_extra(cx, dest_base, x).await {
            return (deleted, Err(error));
        }
    }
    (extras.len(), Ok(()))
}

async fn delete_extra(cx: &Cx, dest_base: &Path, x: &MirrorExtra) -> Result<(), MirrorError> {
    cx.checkpoint().map_err(|_| MirrorError::Cancelled)?;
    // Defensive containment check: never delete outside the destination root.
    if !x.abs_path.starts_with(dest_base) {
        return Err(MirrorError::PathEscape {
            path: x.abs_path.display().to_string(),
            root: dest_base.display().to_string(),
        });
    }
    cx.trace_with_fields(
        "atp.mirror.delete",
        &[("rel_path", x.rel_path.as_str()), ("kind", x.kind.as_str())],
    );
    // Re-check the complete real-directory chain immediately before the
    // leaf operation. The earlier scan is planning evidence, not an
    // authority to traverse a path that another process may have swapped.
    reject_mirror_reparse_ancestors(dest_base, &x.abs_path, false).await?;
    let current_link_like = path_is_link_or_reparse(&x.abs_path).await?;
    let delete_kind = match (x.kind, current_link_like) {
        // Files and symlinks: remove the entry itself (a symlink is unlinked,
        // never its target).
        (MirrorEntryKind::File, false) => MirrorEntryKind::File,
        (_, true) => MirrorEntryKind::Symlink,
        // Directories are empty by now (deepest-first ordering removed their
        // extra children); remove_dir refuses a non-empty dir, which would
        // surface an unexpected kept child rather than silently nuking it.
        (MirrorEntryKind::Dir, false) => MirrorEntryKind::Dir,
        (MirrorEntryKind::Symlink, false) => {
            return Err(MirrorError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "mirror entry changed from link-like to regular: {}",
                    x.abs_path.display()
                ),
            )));
        }
    };
    remove_mirror_entry(dest_base, &x.abs_path, delete_kind).await
}

/// Expand the manifest's file rel-paths into the full keep set.
///
/// Each file plus all of its ancestor directories, so a kept file is never
/// orphaned by deleting a parent directory.
fn expand_keep_set(keep_rel_paths: &BTreeSet<String>) -> BTreeSet<String> {
    let mut keep = BTreeSet::new();
    for path in keep_rel_paths {
        let normalized = path.trim_matches('/');
        if normalized.is_empty() {
            continue;
        }
        let mut prefix = String::new();
        for component in normalized.split('/') {
            if component.is_empty() {
                continue;
            }
            if prefix.is_empty() {
                prefix = component.to_string();
            } else {
                prefix.push('/');
                prefix.push_str(component);
            }
            keep.insert(prefix.clone());
        }
    }
    keep
}

fn destination_entry_is_kept(
    rel_path: &str,
    keep: &BTreeSet<String>,
    keep_aliases: &BTreeMap<String, Vec<String>>,
    destination_paths: &BTreeSet<String>,
) -> bool {
    if keep.contains(rel_path) {
        return true;
    }
    let Some(candidates) = keep_aliases.get(&portable_path_collision_key(rel_path)) else {
        return false;
    };

    // A case-sensitive/canonical-sensitive filesystem enumerates both the kept
    // spelling and a stale alias as separate directory entries. A folding
    // filesystem enumerates only its stored spelling. Keep the alias only in
    // the latter case; this preserves exact mirror deletion on Linux while
    // avoiding deletion of a just-committed file whose spelling Windows/APFS
    // retained from an older name.
    candidates
        .iter()
        .any(|candidate| !destination_paths.contains(candidate))
}

/// Depth of a forward-slash rel-path (number of path components).
fn depth(rel: &str) -> usize {
    rel.split('/').filter(|c| !c.is_empty()).count()
}

// ─── Mirroring on request of the sender ──────────────────────────────────────

/// Handshake extension with which a sender asks for a mirror.
pub(crate) const MIRROR_REQUEST_EXTENSION: u16 = 0x010A;
/// Handshake-ack extension with which the receiver takes that request.
pub(crate) const MIRROR_ACCEPT_EXTENSION: u16 = 0x010B;
/// Manifest extension with which a sender proves its key, see [`MirrorGrant`].
pub(crate) const MIRROR_PROOF_EXTENSION: u16 = 0x010C;

const REQUEST_VERSION: u8 = 1;
const REQUEST_DELETES: u8 = 1;
const REQUEST_BYTES: usize = 4;
const PROOF_DOMAIN: &[u8] = b"ATP-MIRROR-MANIFEST-V1\0";

/// How many bytes of path names one [`MirrorSummary`] lists at most, as JSON.
/// The whole summary has to fit into one frame of 1 MiB.
const MAX_LISTED_BYTES: usize = 512 * 1024;

/// What a sender asks the receiver to do with destination entries that its
/// source does not have.
///
/// The receiver decides. It takes a request only if it was started for that,
/// and never deletes more than its own limit allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MirrorRequest {
    delete: bool,
    max_delete_percent: u8,
}

impl MirrorRequest {
    /// The share of the destination that a request deletes at most, unless
    /// [`Self::with_max_delete_percent`] sets another one.
    pub const DEFAULT_MAX_DELETE_PERCENT: u8 = 50;

    /// The receiver only lists what [`Self::delete`] would delete.
    #[must_use]
    pub const fn preview() -> Self {
        Self {
            delete: false,
            max_delete_percent: Self::DEFAULT_MAX_DELETE_PERCENT,
        }
    }

    /// The receiver deletes what the source does not have.
    #[must_use]
    pub const fn delete() -> Self {
        Self {
            delete: true,
            max_delete_percent: Self::DEFAULT_MAX_DELETE_PERCENT,
        }
    }

    /// Nothing is deleted if it would be more than `percent` of all files,
    /// directories and links that the destination has after the transfer.
    /// 100 or more switches the limit off.
    #[must_use]
    pub const fn with_max_delete_percent(mut self, percent: u8) -> Self {
        self.max_delete_percent = if percent > 100 { 100 } else { percent };
        self
    }

    /// Whether this request deletes. A preview does not.
    #[must_use]
    pub const fn deletes(self) -> bool {
        self.delete
    }

    /// See [`Self::with_max_delete_percent`].
    #[must_use]
    pub const fn max_delete_percent(self) -> u8 {
        self.max_delete_percent
    }

    const fn to_record(self) -> [u8; REQUEST_BYTES] {
        let flags = if self.delete { REQUEST_DELETES } else { 0 };
        [REQUEST_VERSION, flags, self.max_delete_percent, 0]
    }

    fn from_record(record: &[u8]) -> Option<Self> {
        match *record {
            [REQUEST_VERSION, flags, max_delete_percent, 0]
                if flags <= REQUEST_DELETES && max_delete_percent <= 100 =>
            {
                Some(Self {
                    delete: flags == REQUEST_DELETES,
                    max_delete_percent,
                })
            }
            _ => None,
        }
    }

    /// Adds this request to a sender's Hello.
    pub(crate) fn offer(self, hello: &mut Frame) {
        hello
            .header
            .extensions
            .insert(MIRROR_REQUEST_EXTENSION, self.to_record().to_vec());
    }

    /// Reads the request of a Hello and grants it up to `allowed_percent`, the
    /// receiver's own limit. A receiver without one takes no request. The error
    /// is the reason for turning the sender away.
    pub(crate) fn admit(
        hello: &Frame,
        allowed_percent: Option<u8>,
    ) -> Result<Option<Self>, &'static str> {
        let Some(record) = hello.header.extensions.get(&MIRROR_REQUEST_EXTENSION) else {
            return Ok(None);
        };
        let request =
            Self::from_record(record).ok_or("the mirror request has an unknown format")?;
        let allowed_percent = allowed_percent.ok_or(
            "this receiver lets no sender mirror; it has to be started with --allow-mirror",
        )?;
        Ok(Some(Self {
            max_delete_percent: request.max_delete_percent.min(allowed_percent),
            ..request
        }))
    }

    /// Reads what the receiver has granted of this request. Receivers up to
    /// 0.7.0 ignore a request that they do not know, so the sender has to stop
    /// here, before it sends anything of the source.
    pub(crate) fn granted(self, ack: &Frame) -> Result<MirrorGrant, &'static str> {
        let answer = ack
            .header
            .extensions
            .get(&MIRROR_ACCEPT_EXTENSION)
            .ok_or("the receiver does not know mirroring, its atp is too old")?;
        let (record, challenge) = answer.split_at(answer.len().min(REQUEST_BYTES));
        let request = Self::from_record(record).filter(|granted| {
            granted.delete == self.delete && granted.max_delete_percent <= self.max_delete_percent
        });
        let challenge = match challenge {
            [] => Some(None),
            bytes => bytes.try_into().ok().map(Some),
        };
        request
            .zip(challenge)
            .map(|(request, challenge)| MirrorGrant { request, challenge })
            .ok_or("the receiver granted another mirror request than this one")
    }
}

/// A [`MirrorRequest`] that the receiver has taken.
///
/// A receiver with a key adds a fresh challenge to its answer. The sender signs it
/// together with the manifest, because the manifest decides what is deleted. So
/// nobody deletes anything there without the key, or by repeating or changing what
/// a sender with the key has sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MirrorGrant {
    request: MirrorRequest,
    challenge: Option<[u8; 32]>,
}

impl MirrorGrant {
    /// The grant of a receiver whose senders have to prove `key`, if there is one.
    pub(crate) fn new(cx: &Cx, request: MirrorRequest, key: Option<&SecurityContext>) -> Self {
        let challenge = key.map(|_| {
            let mut challenge = [0; 32];
            cx.random_bytes(&mut challenge);
            challenge
        });
        Self { request, challenge }
    }

    /// What was granted, within the limits of both peers.
    pub(crate) const fn request(self) -> MirrorRequest {
        self.request
    }

    /// Adds the grant to the receiver's answer.
    pub(crate) fn announce(self, ack: &mut Frame) {
        let mut answer = self.request.to_record().to_vec();
        answer.extend(self.challenge.iter().flatten());
        ack.header
            .extensions
            .insert(MIRROR_ACCEPT_EXTENSION, answer);
    }

    fn transcript(self, challenge: [u8; 32], manifest: &Frame) -> Vec<u8> {
        let mut transcript = challenge.to_vec();
        transcript.extend(self.request.to_record());
        transcript.extend(Sha256::digest(manifest.payload()));
        transcript
    }

    /// Signs the sender's `manifest` frame, whose payload is complete by now, if the
    /// receiver wants that.
    pub(crate) fn prove(
        self,
        manifest: &mut Frame,
        key: Option<&SecurityContext>,
    ) -> Result<(), &'static str> {
        let Some(challenge) = self.challenge else {
            return Ok(());
        };
        let key = key.ok_or("the receiver mirrors only for a sender that has its key")?;
        let proof = key.sign_domain_payload(PROOF_DOMAIN, &self.transcript(challenge, manifest));
        manifest
            .header
            .extensions
            .insert(MIRROR_PROOF_EXTENSION, proof.as_bytes().to_vec());
        Ok(())
    }

    /// Checks the signature of [`Self::prove`], with the key of [`Self::new`].
    pub(crate) fn check_proof(
        self,
        manifest: &Frame,
        key: Option<&SecurityContext>,
    ) -> Result<(), &'static str> {
        let Some(challenge) = self.challenge else {
            return Ok(());
        };
        let proof = manifest.header.extensions.get(&MIRROR_PROOF_EXTENSION);
        let proof = proof.and_then(|bytes| bytes.as_slice().try_into().ok());
        let proven = key.zip(proof).is_some_and(|(key, proof)| {
            key.verify_domain_payload(
                PROOF_DOMAIN,
                &self.transcript(challenge, manifest),
                &AuthenticationTag::from_bytes(proof),
            )
        });
        if proven {
            Ok(())
        } else {
            Err("a mirror request came from a sender that did not prove its key")
        }
    }
}

/// What a receiver did for a [`MirrorRequest`].
///
/// It describes the destination after the files of the transfer were in place.
/// On the sender's side it is a statement of the receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MirrorSummary {
    /// The request was a preview.
    pub dry_run: bool,
    /// Files, directories and links in the destination.
    pub dest_entries: u64,
    /// How many of them the source does not have.
    pub planned: u64,
    /// How many of those were deleted.
    pub deleted: u64,
    /// Why some of `planned` are still there after a deletion. In a preview, why
    /// a deletion would leave them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The entries that `planned` counts, in the order of their deletion. The
    /// list ends early if there are very many.
    pub listed: Vec<MirrorListing>,
}

/// One destination entry that the source does not have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MirrorListing {
    /// Its path below the transferred directory, with forward slashes.
    pub path: String,
    /// What it is.
    pub kind: MirrorEntryKind,
}

impl MirrorSummary {
    /// Whether a deletion was asked for and entries were left because of a limit
    /// or an error.
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        !self.dry_run && self.refused.is_some()
    }

    /// The frame that tells the sender, just before the receipt.
    pub(crate) fn to_frame(&self) -> Result<Frame, String> {
        let payload = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        Frame::new(ProtocolVersion::CURRENT, FrameType::Control, payload)
            .map_err(|error| error.to_string())
    }

    /// Reads the frame of [`Self::to_frame`], the answer to `request`.
    pub(crate) fn from_frame(frame: &Frame, request: MirrorRequest) -> Result<Self, String> {
        let summary: Self = serde_json::from_slice(frame.payload())
            .map_err(|error| format!("unreadable mirror report: {error}"))?;
        summary.check(request)?;
        Ok(summary)
    }

    /// Checks a summary from the network against the request it answers.
    fn check(&self, request: MirrorRequest) -> Result<(), &'static str> {
        let consistent = self.dry_run != request.delete
            && self.planned <= self.dest_entries
            && self.deleted <= self.planned
            && self.listed.len() as u64 <= self.planned
            && !(self.dry_run && self.deleted != 0)
            && (self.dry_run || self.refused.is_some() || self.deleted == self.planned);
        if consistent {
            Ok(())
        } else {
            Err("the receiver's mirror report contradicts itself or the request")
        }
    }

    fn list(&mut self, extras: &[MirrorExtra]) {
        let mut budget = MAX_LISTED_BYTES;
        for extra in extras {
            // Around the path, one listing needs 27 bytes at most.
            let size = serde_json::to_string(&extra.rel_path).map_or(usize::MAX, |json| json.len());
            let Some(rest) = budget.checked_sub(size.saturating_add(27)) else {
                break;
            };
            budget = rest;
            self.listed.push(MirrorListing {
                path: extra.rel_path.clone(),
                kind: extra.kind,
            });
        }
    }
}

/// The result of a transfer that made, or previewed, a mirror.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[must_use = "the transfer can succeed while the receiver refuses to delete, see MirrorSummary::refused"]
pub struct MirrorSent<R> {
    /// What the same transfer without a mirror request returns.
    pub report: R,
    /// What the receiver did with the entries that the source does not have.
    pub mirror: MirrorSummary,
}

impl<R> MirrorSent<R> {
    pub(crate) const fn new(report: R, mirror: MirrorSummary) -> Self {
        Self { report, mirror }
    }
}

/// Does below `dest_base` what `request` asks for, once the files of the
/// transfer are in place. `keep_rel_paths` has every path of the source.
///
/// Only a cancellation is an error. The transfer has succeeded by now, so
/// everything else that leaves entries in place is told in the summary.
pub(crate) async fn mirror_for_sender(
    cx: &Cx,
    dest_base: &Path,
    keep_rel_paths: &BTreeSet<String>,
    request: MirrorRequest,
) -> Result<MirrorSummary, MirrorError> {
    let mut summary = MirrorSummary {
        dry_run: !request.delete,
        dest_entries: 0,
        planned: 0,
        deleted: 0,
        refused: None,
        listed: Vec::new(),
    };
    // Far more often a missing mount or a wrong path than a wish to empty the
    // destination.
    if keep_rel_paths.is_empty() {
        summary.refused = Some("the source is empty".to_string());
        return Ok(summary);
    }
    let (dest_entries, extras) = match find_extras(cx, dest_base, keep_rel_paths).await {
        Ok(found) => found,
        Err(MirrorError::Cancelled) => return Err(MirrorError::Cancelled),
        Err(error) => {
            summary.refused = Some(refusal_text(cx, &error));
            return Ok(summary);
        }
    };
    summary.dest_entries = dest_entries as u64;
    summary.planned = extras.len() as u64;
    summary.list(&extras);
    let percent = request.max_delete_percent;
    if u128::from(summary.planned) * 100 > u128::from(summary.dest_entries) * u128::from(percent) {
        summary.refused = Some(format!(
            "{} of {} entries are not in the source, more than the limit of {percent} %",
            summary.planned, summary.dest_entries
        ));
    }
    if summary.dry_run {
        trace_dry_run(cx, &extras);
    } else if summary.refused.is_none() {
        let (deleted, result) = delete_extras(cx, dest_base, &extras).await;
        summary.deleted = deleted as u64;
        match result {
            Ok(()) => {}
            Err(MirrorError::Cancelled) => return Err(MirrorError::Cancelled),
            Err(error) => summary.refused = Some(refusal_text(cx, &error)),
        }
    }
    Ok(summary)
}

/// Polls `work` for at most `pause`. Between two such calls a receiver tells its
/// sender that it is alive, since `work` can take longer than the sender waits.
pub(crate) async fn poll_for<F: Future>(
    cx: &Cx,
    pause: std::time::Duration,
    mut work: std::pin::Pin<&mut F>,
) -> Option<F::Output> {
    use std::task::Poll;

    let mut timer = std::pin::pin!(crate::time::sleep(cx.now(), pause));
    std::future::poll_fn(|task| {
        if let Poll::Ready(done) = work.as_mut().poll(task) {
            return Poll::Ready(Some(done));
        }
        timer.as_mut().poll(task).map(|()| None)
    })
    .await
}

/// The text of `error` for the sender, without the receiver's absolute paths.
/// The whole error goes to the receiver's own trace.
fn refusal_text(cx: &Cx, error: &MirrorError) -> String {
    cx.trace_with_fields(
        "atp.mirror.stopped",
        &[("error", error.to_string().as_str())],
    );
    match error {
        MirrorError::Io(error) => format!("the receiver's file system failed: {}", error.kind()),
        MirrorError::NonUnicode(_) => {
            "the destination has a name that is not valid Unicode".to_string()
        }
        MirrorError::ReparseRoot(_)
        | MirrorError::ReparseAncestor(_)
        | MirrorError::PathEscape { .. } => {
            "the destination has a link where a directory belongs".to_string()
        }
        MirrorError::MaxDeleteGuard { .. } | MirrorError::Cancelled => error.to_string(),
    }
}

#[cfg(test)]
#[path = "mirror_inline_tests.rs"]
mod tests;
