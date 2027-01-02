//! Bounded directory reconciliation planner, snapshot-bound executor, and
//! bounded watch engine for `asupersync atp` (`sync`, `mirror`, `watch`).
//!
//! All three surfaces—`--explain`, `--dry-run`, and live execution—share one
//! bounded planner backed by [`crate::atp::sync::plan_directory_sync`]. Plans
//! are cryptographically bound to both source and destination directory
//! snapshots (`plan_id`, `source_snapshot_hash`, `destination_snapshot_hash`):
//!
//! - **Non-destructive `sync`** preserves destination-only content (`DeletePolicy::Never`),
//!   requires explicit `allow_updates` before overwriting changed files, and
//!   never replaces a directory with a file (or vice versa) automatically.
//! - **Authoritative `mirror`** makes removals explicit (`DeletePolicy::MirrorWhenExplicit`),
//!   refuses execution if any planned deletion lacks `allow_deletes`, and
//!   refuses stale plans whenever the source or destination snapshot has mutated
//!   since plan capture.
//! - **Mid-transfer mutation detection** streams file copies through temporary
//!   staging files, verifies source content digests both before and after
//!   streaming, and records an explicit conflict rather than publishing torn
//!   or mutated bytes.
//! - **Nothing outside the destination changes.** The two roots must be apart,
//!   and nothing is created, moved or removed below a symlink. An entry that is
//!   no longer what the plan has seen is a conflict and stays.
//! - **Permission bits** of a new file or directory come from the source, less
//!   the umask, as with `cp`; a new directory is always open to its owner. An
//!   update keeps the bits of the destination. Owners, times and extended
//!   attributes are not carried over.
//! - **Bounded `watch`** funnels filesystem observations through a finite event
//!   queue; queue overflows, changes during a scan or a transfer, or restart
//!   recovery set a bounded rescan flag and drive byte-for-byte convergence
//!   once inputs stabilize.

#![forbid(unsafe_code)]

use crate::atp::sync::{
    ConflictPolicy, DeletePolicy, DestructiveAuthorization, DirectoryEntryKind,
    DirectoryEntryMetadata, DirectoryManifest, DirectoryManifestEntry, DirectoryPath,
    DirectorySyncAction, DirectorySyncDecision, DirectorySyncMode, DirectorySyncPlan,
    DirectorySyncPolicy, MetadataCaveat, PathNormalizationRules, PermissionPolicy, RenamePolicy,
    SymlinkPolicy, plan_directory_sync,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Schema identifier for bound directory reconciliation plans and execution reports.
pub const DIRECTORY_RECONCILE_SCHEMA_VERSION: &str = "atp-dir-reconcile-v1";

/// How the names of staged copies begin. A directory walk leaves such files out.
const STAGING_PREFIX: &str = ".atp-reconcile-tmp-";

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// The conflict kind for an entry whose parent in the destination is a file, a
/// symlink or missing.
const PARENT_IS_NOT_A_DIRECTORY: &str = "parent_is_not_a_directory";

/// Resource limits bounding directory snapshot walks and reconciliation plans.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileBounds {
    /// Maximum entries (files, directories, symlinks) scanned per tree.
    pub max_entries: usize,
    /// Maximum relative directory depth.
    pub max_depth: usize,
    /// Maximum byte size of a single regular file.
    pub max_file_bytes: u64,
    /// Maximum cumulative regular-file bytes per tree.
    pub max_total_bytes: u64,
}

impl Default for ReconcileBounds {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_depth: 64,
            max_file_bytes: 16 * 1024 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024 * 1024,
        }
    }
}

impl ReconcileBounds {
    /// Validate that all bounds are positive and within safe limits.
    pub fn validate(&self) -> Result<(), ReconcileError> {
        if self.max_entries == 0 || self.max_entries > 1_000_000 {
            return Err(ReconcileError::InvalidArgument {
                detail: format!(
                    "max_entries must be within 1..=1_000_000, got {}",
                    self.max_entries
                ),
            });
        }
        if self.max_depth == 0 || self.max_depth > 256 {
            return Err(ReconcileError::InvalidArgument {
                detail: format!("max_depth must be within 1..=256, got {}", self.max_depth),
            });
        }
        if self.max_file_bytes == 0 || self.max_total_bytes == 0 {
            return Err(ReconcileError::InvalidArgument {
                detail: "max_file_bytes and max_total_bytes must be positive".to_string(),
            });
        }
        Ok(())
    }
}

/// High-level operation mode for the shared reconciliation planner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileMode {
    /// Non-destructive sync: preserves destination-only entries.
    Sync,
    /// Authoritative mirror: makes destination-only deletions explicit.
    Mirror,
}

impl ReconcileMode {
    /// Stable lowercase mode name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Mirror => "mirror",
        }
    }
}

/// Operator-supplied policy options for planning and execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileOptions {
    /// Sync vs mirror mode.
    pub mode: ReconcileMode,
    /// Explicitly authorize overwriting changed destination files.
    pub allow_updates: bool,
    /// Explicitly authorize deleting destination-only entries (mirror mode only).
    pub allow_deletes: bool,
    /// Preview-only mode (no filesystem mutations).
    pub dry_run: bool,
    /// Bounds enforced on both source and destination walks.
    pub bounds: ReconcileBounds,
}

impl ReconcileOptions {
    /// Build non-destructive sync options.
    #[must_use]
    pub fn sync(allow_updates: bool, dry_run: bool) -> Self {
        Self {
            mode: ReconcileMode::Sync,
            allow_updates,
            allow_deletes: false,
            dry_run,
            bounds: ReconcileBounds::default(),
        }
    }

    /// Build authoritative mirror options.
    #[must_use]
    pub fn mirror(allow_deletes: bool, dry_run: bool) -> Self {
        Self {
            mode: ReconcileMode::Mirror,
            allow_updates: true,
            allow_deletes,
            dry_run,
            bounds: ReconcileBounds::default(),
        }
    }

    /// Convert to the underlying [`DirectorySyncPolicy`] consumed by [`plan_directory_sync`].
    #[must_use]
    pub fn to_sync_policy(&self) -> DirectorySyncPolicy {
        match self.mode {
            ReconcileMode::Sync => DirectorySyncPolicy {
                mode: DirectorySyncMode::Sync,
                delete_policy: DeletePolicy::Never,
                conflict_policy: if self.allow_updates {
                    ConflictPolicy::OverwriteWhenExplicit
                } else {
                    ConflictPolicy::PreserveLocal
                },
                symlink_policy: SymlinkPolicy::Skip,
                permission_policy: PermissionPolicy::RecordOnly,
                rename_policy: RenamePolicy::DetectByStableIdentity,
                authorization: DestructiveAuthorization {
                    allow_delete: false,
                    allow_overwrite: self.allow_updates,
                    allow_permission_change: false,
                    allow_symlink_materialization: false,
                    dry_run: self.dry_run,
                },
            },
            ReconcileMode::Mirror => DirectorySyncPolicy {
                mode: DirectorySyncMode::Mirror,
                delete_policy: DeletePolicy::MirrorWhenExplicit,
                conflict_policy: ConflictPolicy::OverwriteWhenExplicit,
                symlink_policy: SymlinkPolicy::Skip,
                permission_policy: PermissionPolicy::RecordOnly,
                rename_policy: RenamePolicy::DetectByStableIdentity,
                authorization: DestructiveAuthorization {
                    allow_delete: self.allow_deletes,
                    allow_overwrite: true,
                    allow_permission_change: false,
                    allow_symlink_materialization: false,
                    dry_run: self.dry_run,
                },
            },
        }
    }
}

/// Errors returned by bounded directory snapshot, planning, execution, or watching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ReconcileError {
    /// Invalid user argument or path configuration.
    InvalidArgument { detail: String },
    /// Source root is missing or not a directory.
    SourceNotDirectory { path: String, detail: String },
    /// Destination root exists as a non-directory or cannot be opened safely.
    DestinationInvalid { path: String, detail: String },
    /// A configured entry, depth, or byte bound was exceeded.
    LimitExceeded {
        limit: String,
        path: String,
        detail: String,
    },
    /// Execution required explicit authorization (`--allow-deletes` or `--allow-updates`).
    DestructiveAuthorizationRequired {
        mode: String,
        unauthorized_paths: Vec<String>,
        detail: String,
    },
    /// A bound plan no longer matches current source or destination snapshots.
    StalePlan {
        expected_plan_id: String,
        observed_plan_id: String,
        expected_source_snapshot: String,
        observed_source_snapshot: String,
        expected_destination_snapshot: String,
        observed_destination_snapshot: String,
        conflicting_paths: Vec<String>,
        detail: String,
    },
    /// Filesystem I/O failure.
    Io { path: String, detail: String },
}

impl ReconcileError {
    /// Stable CLI error code token.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidArgument { .. } => "atp_reconcile_invalid_argument",
            Self::SourceNotDirectory { .. } => "atp_source_not_directory",
            Self::DestinationInvalid { .. } => "atp_destination_invalid",
            Self::LimitExceeded { .. } => "atp_reconcile_limit_exceeded",
            Self::DestructiveAuthorizationRequired { .. } => "atp_destructive_authorization_required",
            Self::StalePlan { .. } => "atp_stale_plan",
            Self::Io { .. } => "atp_reconcile_io_error",
        }
    }
}

impl fmt::Display for ReconcileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument { detail } => write!(f, "invalid reconcile argument: {detail}"),
            Self::SourceNotDirectory { path, detail } => {
                write!(f, "source path '{path}' is not a directory: {detail}")
            }
            Self::DestinationInvalid { path, detail } => {
                write!(f, "destination path '{path}' is invalid: {detail}")
            }
            Self::LimitExceeded {
                limit,
                path,
                detail,
            } => write!(f, "reconcile bound '{limit}' exceeded at '{path}': {detail}"),
            Self::DestructiveAuthorizationRequired {
                mode,
                unauthorized_paths,
                detail,
            } => write!(
                f,
                "{mode} refused without explicit destructive authorization ({} path(s)): {detail}",
                unauthorized_paths.len()
            ),
            Self::StalePlan {
                expected_plan_id,
                observed_plan_id,
                conflicting_paths,
                detail,
                ..
            } => write!(
                f,
                "stale {expected_plan_id} != {observed_plan_id} ({} conflicting path(s)): {detail}",
                conflicting_paths.len()
            ),
            Self::Io { path, detail } => write!(f, "I/O error at '{path}': {detail}"),
        }
    }
}

impl std::error::Error for ReconcileError {}

/// Single captured entry inside a directory snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEntry {
    /// Canonical relative POSIX-style path.
    pub relative_path: String,
    /// Entry kind (`regular_file`, `directory`, `symlink`).
    pub kind: DirectoryEntryKind,
    /// Byte length for regular files.
    pub size_bytes: u64,
    /// Hex SHA-256 digest for regular files.
    pub sha256: Option<String>,
    /// Symlink target text when `kind == Symlink`.
    pub symlink_target: Option<String>,
}

/// Complete bounded snapshot of one directory root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    /// Root path photographed.
    pub root: PathBuf,
    /// Whether the destination root existed at capture time.
    pub root_existed: bool,
    /// Entries keyed by canonical relative path.
    pub entries: BTreeMap<String, SnapshotEntry>,
    /// Total regular file bytes in the snapshot.
    pub total_bytes: u64,
    /// Deterministic SHA-256 hash over all entries, kinds, sizes, and digests.
    pub snapshot_hash: String,
}

impl DirectorySnapshot {
    /// Build a [`DirectoryManifest`] compatible with [`plan_directory_sync`].
    ///
    /// Content digests that appear more than once across either tree are given
    /// path-scoped `stable_identity` values so identical copies or empty files
    /// never trigger false `stable_identity_conflict` errors, while unique
    /// content digests retain identity matching for rename detection.
    fn to_manifest(&self, ambiguous_digests: &BTreeSet<String>) -> Result<DirectoryManifest, ReconcileError> {
        // The walk has joined these paths from single names, so none is absolute,
        // and a backslash or a colon is a part of the name, as Unix allows it.
        let rules = PathNormalizationRules {
            normalize_backslashes: false,
            reject_absolute_paths: false,
            ..PathNormalizationRules::default()
        };
        let mut manifest = DirectoryManifest::new(rules);
        for (rel, entry) in &self.entries {
            let dir_path = DirectoryPath::normalize(rel, rules).map_err(|err| {
                ReconcileError::InvalidArgument {
                    detail: format!("invalid path '{rel}': {err}"),
                }
            })?;
            let metadata = match entry.kind {
                DirectoryEntryKind::File => {
                    let stable_identity = entry.sha256.as_ref().and_then(|sha| {
                        if ambiguous_digests.contains(sha) {
                            Some(format!("path:{rel}"))
                        } else {
                            None
                        }
                    });
                    DirectoryEntryMetadata {
                        size_bytes: Some(entry.size_bytes),
                        stable_identity,
                        ..DirectoryEntryMetadata::default()
                    }
                }
                DirectoryEntryKind::Directory => DirectoryEntryMetadata::default(),
                DirectoryEntryKind::Symlink => DirectoryEntryMetadata {
                    symlink_target: entry.symlink_target.clone(),
                    ..DirectoryEntryMetadata::default()
                },
                DirectoryEntryKind::HardLink | DirectoryEntryKind::SparseFile => {
                    DirectoryEntryMetadata {
                        size_bytes: Some(entry.size_bytes),
                        ..DirectoryEntryMetadata::default()
                    }
                }
            };
            let manifest_entry = DirectoryManifestEntry::new(
                dir_path,
                entry.kind,
                entry.sha256.clone(),
                metadata,
            );
            manifest.insert(manifest_entry).map_err(|err| ReconcileError::InvalidArgument {
                detail: format!("duplicate canonical path '{rel}': {err}"),
            })?;
        }
        Ok(manifest)
    }
}

/// Summary counters for a planned or applied directory reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanActionCounts {
    pub create: usize,
    pub update: usize,
    pub rename: usize,
    pub delete: usize,
    pub preserve: usize,
    pub conflict: usize,
    pub skip: usize,
}

/// Single planned decision with byte accounting and human/machine explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedDecision {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_path: Option<String>,
    pub entry_kind: String,
    pub action: String,
    pub authorized: bool,
    pub would_apply: bool,
    pub reason: String,
    pub planned_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_sha256: Option<String>,
}

/// Snapshot-bound reconciliation plan produced by the single shared planner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundDirectoryPlan {
    pub schema_version: String,
    pub mode: ReconcileMode,
    pub dry_run: bool,
    pub allow_updates: bool,
    pub allow_deletes: bool,
    pub source_root: PathBuf,
    pub destination_root: PathBuf,
    pub source_snapshot_hash: String,
    pub destination_snapshot_hash: String,
    pub plan_id: String,
    pub replay_pointer: String,
    pub source_entries: usize,
    pub destination_entries: usize,
    pub source_bytes: u64,
    pub destination_bytes: u64,
    pub planned_transfer_bytes: u64,
    pub counts: PlanActionCounts,
    pub destructive_actions_authorized: bool,
    pub decisions: Vec<PlannedDecision>,
    pub explanation: Vec<String>,
    #[serde(skip)]
    pub source_snapshot: Option<DirectorySnapshot>,
    #[serde(skip)]
    pub destination_snapshot: Option<DirectorySnapshot>,
}

impl BoundDirectoryPlan {
    /// The symlinks of the source that the destination lacks or has differently.
    ///
    /// No run copies a symlink, so a mirror with one of them never converges.
    pub fn symlinks_not_copied(&self) -> impl Iterator<Item = &str> {
        self.decisions
            .iter()
            .filter(|dec| dec.action == "skip" && dec.reason != "symlink_already_matches")
            .map(|dec| dec.path.as_str())
    }
}

/// Conflict encountered during planning or execution (including mid-transfer mutation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileConflict {
    pub path: String,
    pub kind: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_sha256: Option<String>,
}

/// Effect record for one applied (or skipped/conflicted) path during execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedEffect {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_path: Option<String>,
    pub action: String,
    pub status: String,
    pub bytes_written: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Full execution report returned by `execute_bound_plan` / `plan_and_execute`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryExecutionReport {
    pub schema_version: String,
    pub mode: ReconcileMode,
    pub plan_id: String,
    pub source_root: PathBuf,
    pub destination_root: PathBuf,
    pub source_snapshot_hash: String,
    pub destination_snapshot_hash_before: String,
    pub destination_snapshot_hash_after: String,
    pub allow_updates: bool,
    pub allow_deletes: bool,
    pub status: String,
    pub counts: PlanActionCounts,
    pub bytes_transferred: u64,
    pub files_created: usize,
    pub files_updated: usize,
    pub files_renamed: usize,
    pub entries_deleted: usize,
    pub entries_preserved: usize,
    pub conflicts: Vec<ReconcileConflict>,
    /// See [`BoundDirectoryPlan::symlinks_not_copied`].
    pub symlinks_not_copied: Vec<String>,
    pub effects: Vec<AppliedEffect>,
    pub elapsed_ms: u64,
    pub converged: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub explanation: Vec<String>,
}

/// Capture a bounded snapshot of `root`.
///
/// If `allow_missing` is true and `root` does not exist yet, returns an empty
/// snapshot with `root_existed = false` (used for destinations before first sync).
pub fn capture_directory_snapshot(
    root: &Path,
    bounds: &ReconcileBounds,
    allow_missing: bool,
) -> Result<DirectorySnapshot, ReconcileError> {
    bounds.validate()?;
    if !root.exists() {
        if allow_missing {
            return Ok(finalize_snapshot(root.to_path_buf(), false, BTreeMap::new(), 0));
        }
        return Err(ReconcileError::SourceNotDirectory {
            path: root.display().to_string(),
            detail: "path does not exist".to_string(),
        });
    }
    let root_meta = fs::symlink_metadata(root).map_err(|err| ReconcileError::Io {
        path: root.display().to_string(),
        detail: err.to_string(),
    })?;
    if !root_meta.file_type().is_dir() {
        return Err(if allow_missing {
            ReconcileError::DestinationInvalid {
                path: root.display().to_string(),
                detail: "existing destination path is not a directory".to_string(),
            }
        } else {
            ReconcileError::SourceNotDirectory {
                path: root.display().to_string(),
                detail: "path is not a directory".to_string(),
            }
        });
    }

    let mut entries = BTreeMap::new();
    let mut total_bytes = 0u64;
    walk_directory_bounded(root, root, 0, bounds, &mut entries, &mut total_bytes)?;
    Ok(finalize_snapshot(
        root.to_path_buf(),
        true,
        entries,
        total_bytes,
    ))
}

fn walk_directory_bounded(
    root: &Path,
    current: &Path,
    depth: usize,
    bounds: &ReconcileBounds,
    entries: &mut BTreeMap<String, SnapshotEntry>,
    total_bytes: &mut u64,
) -> Result<(), ReconcileError> {
    if depth >= bounds.max_depth {
        return Err(ReconcileError::LimitExceeded {
            limit: "max_depth".to_string(),
            path: current.display().to_string(),
            detail: format!("directory depth reached limit {}", bounds.max_depth),
        });
    }

    // What disappears during the walk is left out. Before anything is applied, a
    // second walk has to find the same entries.
    let listing = match fs::read_dir(current) {
        Ok(listing) => listing,
        Err(err) if depth > 0 && err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_error(current, &err)),
    };
    let mut dir_entries: Vec<fs::DirEntry> = listing
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| io_error(current, &err))?;
    dir_entries.sort_by_key(fs::DirEntry::file_name);

    for entry in dir_entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip internal atomic staging temp files created by reconcile itself.
        if name_str.starts_with(STAGING_PREFIX) {
            continue;
        }
        let abs_path = entry.path();
        let rel_path = abs_path
            .strip_prefix(root)
            .map_err(|err| ReconcileError::Io {
                path: abs_path.display().to_string(),
                detail: err.to_string(),
            })?;
        let rel_posix = path_to_posix(rel_path)?;

        if entries.len() >= bounds.max_entries {
            return Err(ReconcileError::LimitExceeded {
                limit: "max_entries".to_string(),
                path: rel_posix,
                detail: format!("entry count exceeded limit {}", bounds.max_entries),
            });
        }

        let Some(meta) = metadata_if_present(&abs_path)? else {
            continue;
        };
        let ft = meta.file_type();

        if ft.is_symlink() {
            let target = link_text(&abs_path);
            entries.insert(
                rel_posix.clone(),
                SnapshotEntry {
                    relative_path: rel_posix,
                    kind: DirectoryEntryKind::Symlink,
                    size_bytes: 0,
                    sha256: None,
                    symlink_target: Some(target),
                },
            );
        } else if ft.is_dir() {
            entries.insert(
                rel_posix.clone(),
                SnapshotEntry {
                    relative_path: rel_posix,
                    kind: DirectoryEntryKind::Directory,
                    size_bytes: 0,
                    sha256: None,
                    symlink_target: None,
                },
            );
            walk_directory_bounded(root, &abs_path, depth + 1, bounds, entries, total_bytes)?;
        } else if ft.is_file() {
            let file = match File::open(&abs_path) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(io_error(&abs_path, &err)),
            };
            let (size, digest) = hash_open_file(file, &abs_path, bounds.max_file_bytes)?;
            let new_total = total_bytes.saturating_add(size);
            if new_total > bounds.max_total_bytes {
                return Err(ReconcileError::LimitExceeded {
                    limit: "max_total_bytes".to_string(),
                    path: rel_posix,
                    detail: format!(
                        "cumulative bytes {new_total} exceeded limit {}",
                        bounds.max_total_bytes
                    ),
                });
            }
            *total_bytes = new_total;
            entries.insert(
                rel_posix.clone(),
                SnapshotEntry {
                    relative_path: rel_posix,
                    kind: DirectoryEntryKind::File,
                    size_bytes: size,
                    sha256: Some(digest),
                    symlink_target: None,
                },
            );
        }
    }

    Ok(())
}

fn finalize_snapshot(
    root: PathBuf,
    root_existed: bool,
    entries: BTreeMap<String, SnapshotEntry>,
    total_bytes: u64,
) -> DirectorySnapshot {
    let mut hasher = Sha256::new();
    hasher.update(b"asupersync:atp:dir-snapshot:v1\0");
    hasher.update([u8::from(root_existed)]);
    for (rel, entry) in &entries {
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update(entry.kind.code().as_bytes());
        hasher.update([0]);
        hasher.update(entry.size_bytes.to_le_bytes());
        if let Some(sha) = &entry.sha256 {
            hasher.update(sha.as_bytes());
        }
        hasher.update([0]);
        if let Some(target) = &entry.symlink_target {
            hasher.update(target.as_bytes());
        }
        hasher.update([0]);
    }
    let snapshot_hash = hex::encode(hasher.finalize());
    DirectorySnapshot {
        root,
        root_existed,
        entries,
        total_bytes,
        snapshot_hash,
    }
}

fn path_to_posix(path: &Path) -> Result<String, ReconcileError> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| ReconcileError::InvalidArgument {
                    detail: format!("non-UTF-8 path component in '{}'", path.display()),
                })?;
                if s.contains('/') || s.contains('\0') {
                    return Err(ReconcileError::InvalidArgument {
                        detail: format!("unsafe path segment '{s}'"),
                    });
                }
                parts.push(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(ReconcileError::InvalidArgument {
                    detail: format!("disallowed path component in '{}'", path.display()),
                });
            }
        }
    }
    Ok(parts.join("/"))
}

fn hash_regular_file(path: &Path, max_file_bytes: u64) -> Result<(u64, String), ReconcileError> {
    let file = File::open(path).map_err(|err| io_error(path, &err))?;
    hash_open_file(file, path, max_file_bytes)
}

fn hash_open_file(
    mut file: File,
    path: &Path,
    max_file_bytes: u64,
) -> Result<(u64, String), ReconcileError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|err| ReconcileError::Io {
            path: path.display().to_string(),
            detail: err.to_string(),
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_file_bytes {
            return Err(ReconcileError::LimitExceeded {
                limit: "max_file_bytes".to_string(),
                path: path.display().to_string(),
                detail: format!("file size {total} exceeded limit {max_file_bytes}"),
            });
        }
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Shared bounded reconciliation planner used by `--explain`, `--dry-run`,
/// `sync`, `mirror`, and `watch`.
pub fn build_bound_plan(
    source_root: &Path,
    destination_root: &Path,
    options: ReconcileOptions,
) -> Result<BoundDirectoryPlan, ReconcileError> {
    options.bounds.validate()?;
    refuse_nested_roots(source_root, destination_root)?;
    let source_snapshot = capture_directory_snapshot(source_root, &options.bounds, false)?;
    let destination_snapshot = capture_directory_snapshot(destination_root, &options.bounds, true)?;
    plan_from_snapshots(source_snapshot, destination_snapshot, options)
}

/// Refuses two roots that are the same or of which one contains the other.
///
/// A mirror would delete its own source with the other destination-only
/// entries, or each run would copy the copy of the run before.
fn refuse_nested_roots(source: &Path, destination: &Path) -> Result<(), ReconcileError> {
    let real_source = resolve_existing_part(source)?;
    let real_destination = resolve_existing_part(destination)?;
    if real_source.starts_with(&real_destination) || real_destination.starts_with(&real_source) {
        return Err(ReconcileError::InvalidArgument {
            detail: format!(
                "source '{}' and destination '{}' must be separate directories, neither inside the other",
                source.display(),
                destination.display()
            ),
        });
    }
    Ok(())
}

/// The canonical form of a path whose last components may not exist yet.
fn resolve_existing_part(path: &Path) -> Result<PathBuf, ReconcileError> {
    let absolute = std::path::absolute(path).map_err(|err| io_error(path, &err))?;
    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    loop {
        match fs::canonicalize(existing) {
            Ok(mut resolved) => {
                resolved.extend(missing.iter().rev());
                return Ok(resolved);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else {
                    return Err(io_error(path, &err));
                };
                missing.push(name);
                existing = parent;
            }
            Err(err) => return Err(io_error(path, &err)),
        }
    }
}

/// Whether names that differ only in case mean the same entry in this directory.
///
/// Its own name is the test, or that of the nearest parent that exists and has
/// a letter in its name. So a mount point gets the answer of the filesystem
/// around it. Without an answer the names count as the same.
fn ignores_case(directory: &Path) -> bool {
    let Ok(resolved) = resolve_existing_part(directory) else {
        return true;
    };
    resolved
        .ancestors()
        .filter(|parent| parent.exists())
        .find_map(|existing| {
            let name = existing.file_name()?.to_str()?;
            let swapped: String = name
                .chars()
                .map(|letter| {
                    if letter.is_ascii_uppercase() {
                        letter.to_ascii_lowercase()
                    } else {
                        letter.to_ascii_uppercase()
                    }
                })
                .collect();
            (swapped != name).then(|| {
                fs::canonicalize(existing.with_file_name(swapped))
                    .is_ok_and(|other| other == existing)
            })
        })
        .unwrap_or(true)
}

/// Build a [`BoundDirectoryPlan`] from already-captured snapshots. Only for names
/// that differ in nothing but case is the destination looked at once more.
pub fn plan_from_snapshots(
    source_snapshot: DirectorySnapshot,
    destination_snapshot: DirectorySnapshot,
    options: ReconcileOptions,
) -> Result<BoundDirectoryPlan, ReconcileError> {
    let ambiguous_digests = collect_ambiguous_digests(&source_snapshot, &destination_snapshot);
    let source_manifest = source_snapshot.to_manifest(&ambiguous_digests)?;
    let destination_manifest = destination_snapshot.to_manifest(&ambiguous_digests)?;
    let policy = options.to_sync_policy();

    let mut raw_plan: DirectorySyncPlan =
        plan_directory_sync(&source_manifest, &destination_manifest, policy);

    // The planner warns of names that differ only in case, in addition to what
    // it decides for each of them. Where both can exist, nothing is wrong.
    let warns_of_case =
        |raw: &DirectorySyncDecision| raw.caveats.contains(&MetadataCaveat::CaseSensitivity);
    if raw_plan.decisions.iter().any(warns_of_case) && !ignores_case(&destination_snapshot.root) {
        raw_plan.decisions.retain(|raw| !warns_of_case(raw));
    }

    let mut counts = PlanActionCounts::default();
    let mut planned_transfer_bytes = 0u64;
    let mut decisions = Vec::with_capacity(raw_plan.decisions.len());
    // Source directories whose place in the destination stays taken by a file
    // or a symlink. The decisions are in path order, so each of them is known
    // before the entries below it.
    let mut blocked_directories: BTreeSet<String> = BTreeSet::new();

    for raw in &raw_plan.decisions {
        let path_str = raw.path.as_str().to_string();
        let src_entry = source_snapshot.entries.get(&path_str);
        let dst_entry = destination_snapshot.entries.get(&path_str);

        // An update must not silently trade a directory for a file or a symlink,
        // or the other way round, and nothing may go below a blocked directory.
        let refusal = if parents(&path_str).any(|parent| blocked_directories.contains(parent)) {
            Some(PARENT_IS_NOT_A_DIRECTORY)
        } else if matches!(raw.action, DirectorySyncAction::Update) {
            refused_replacement(options, src_entry, dst_entry)
        } else {
            None
        };
        let (effective_action, effective_reason, effective_authorized) = match refusal {
            Some(reason) => (DirectorySyncAction::Conflict, reason.to_string(), true),
            None => (raw.action, raw.reason.clone(), raw.authorized),
        };
        if effective_action == DirectorySyncAction::Conflict
            && src_entry.is_some_and(|e| e.kind == DirectoryEntryKind::Directory)
            && dst_entry.is_some_and(|e| e.kind != DirectoryEntryKind::Directory)
        {
            blocked_directories.insert(path_str.clone());
        }

        let effective_would_apply = effective_authorized
            && !options.dry_run
            && !matches!(
                effective_action,
                DirectorySyncAction::Preserve
                    | DirectorySyncAction::Conflict
                    | DirectorySyncAction::Skip
            );

        let entry_kind = src_entry
            .or(dst_entry)
            .map_or("unknown", |e| e.kind.code())
            .to_string();

        let planned_bytes = match effective_action {
            DirectorySyncAction::Create | DirectorySyncAction::Update => {
                src_entry.map_or(0, |e| e.size_bytes)
            }
            _ => 0,
        };
        planned_transfer_bytes = planned_transfer_bytes.saturating_add(planned_bytes);

        match effective_action {
            DirectorySyncAction::Create | DirectorySyncAction::Restore => counts.create += 1,
            DirectorySyncAction::Update | DirectorySyncAction::PermissionChange => {
                counts.update += 1;
            }
            DirectorySyncAction::Rename => counts.rename += 1,
            DirectorySyncAction::Delete => counts.delete += 1,
            DirectorySyncAction::Preserve => counts.preserve += 1,
            DirectorySyncAction::Conflict | DirectorySyncAction::Quarantine => counts.conflict += 1,
            DirectorySyncAction::Skip | DirectorySyncAction::SymlinkMaterialize => counts.skip += 1,
        }

        decisions.push(PlannedDecision {
            path: path_str,
            from_path: raw.from_path.as_ref().map(|p| p.as_str().to_string()),
            entry_kind,
            action: effective_action.code().to_string(),
            authorized: effective_authorized,
            would_apply: effective_would_apply,
            reason: effective_reason,
            planned_bytes,
            source_sha256: src_entry.and_then(|e| e.sha256.clone()),
            destination_sha256: dst_entry.and_then(|e| e.sha256.clone()),
        });
    }

    let destructive_actions_authorized = decisions.iter().all(|d| d.authorized);
    let plan_id = compute_plan_id(
        options.mode,
        options.allow_updates,
        options.allow_deletes,
        &source_snapshot.snapshot_hash,
        &destination_snapshot.snapshot_hash,
        &decisions,
    );

    let mut explanation = vec![
        format!(
            "planner=asupersync::atp::sync::plan_directory_sync mode={} dry_run={} allow_updates={} allow_deletes={}",
            options.mode.as_str(),
            options.dry_run,
            options.allow_updates,
            options.allow_deletes
        ),
        format!(
            "snapshots: source={} ({} entries, {} bytes) destination={} ({} entries, {} bytes)",
            source_snapshot.snapshot_hash,
            source_snapshot.entries.len(),
            source_snapshot.total_bytes,
            destination_snapshot.snapshot_hash,
            destination_snapshot.entries.len(),
            destination_snapshot.total_bytes
        ),
        format!(
            "plan_id={plan_id} actions: create={} update={} rename={} delete={} preserve={} conflict={} skip={} planned_transfer_bytes={planned_transfer_bytes}",
            counts.create,
            counts.update,
            counts.rename,
            counts.delete,
            counts.preserve,
            counts.conflict,
            counts.skip
        ),
    ];
    if options.mode == ReconcileMode::Sync {
        explanation.push(
            "delete_policy=never: destination-only entries are preserved in sync mode".to_string(),
        );
    } else {
        explanation.push(format!(
            "delete_policy=mirror_when_explicit: {} deletion(s) require allow_deletes=true (authorized={})",
            counts.delete, options.allow_deletes
        ));
    }

    Ok(BoundDirectoryPlan {
        schema_version: DIRECTORY_RECONCILE_SCHEMA_VERSION.to_string(),
        mode: options.mode,
        dry_run: options.dry_run,
        allow_updates: options.allow_updates,
        allow_deletes: options.allow_deletes,
        source_root: source_snapshot.root.clone(),
        destination_root: destination_snapshot.root.clone(),
        source_snapshot_hash: source_snapshot.snapshot_hash.clone(),
        destination_snapshot_hash: destination_snapshot.snapshot_hash.clone(),
        plan_id,
        replay_pointer: raw_plan.proof.replay_pointer,
        source_entries: source_snapshot.entries.len(),
        destination_entries: destination_snapshot.entries.len(),
        source_bytes: source_snapshot.total_bytes,
        destination_bytes: destination_snapshot.total_bytes,
        planned_transfer_bytes,
        counts,
        destructive_actions_authorized,
        decisions,
        explanation,
        source_snapshot: Some(source_snapshot),
        destination_snapshot: Some(destination_snapshot),
    })
}

/// Why the entry of the source must not take the place of the one in the
/// destination, if exactly one of them is a directory.
fn refused_replacement(
    options: ReconcileOptions,
    source: Option<&SnapshotEntry>,
    destination: Option<&SnapshotEntry>,
) -> Option<&'static str> {
    let source_is_directory = source?.kind == DirectoryEntryKind::Directory;
    let destination_is_directory = destination?.kind == DirectoryEntryKind::Directory;
    if source_is_directory == destination_is_directory {
        return None;
    }
    match options.mode {
        ReconcileMode::Sync => Some("type_mismatch_preserved_in_sync"),
        ReconcileMode::Mirror if !options.allow_deletes => {
            Some("type_mismatch_needs_allow_deletes")
        }
        ReconcileMode::Mirror => None,
    }
}

/// The parents of a relative path, the outermost first.
fn parents(relative: &str) -> impl Iterator<Item = &str> {
    relative
        .match_indices('/')
        .filter_map(|(end, _)| relative.get(..end))
}

fn collect_ambiguous_digests(
    source: &DirectorySnapshot,
    destination: &DirectorySnapshot,
) -> BTreeSet<String> {
    let mut src_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in source.entries.values() {
        if let Some(sha) = entry.sha256.as_deref() {
            *src_counts.entry(sha).or_insert(0) += 1;
        }
    }
    let mut dst_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for entry in destination.entries.values() {
        if let Some(sha) = entry.sha256.as_deref() {
            *dst_counts.entry(sha).or_insert(0) += 1;
        }
    }
    let mut ambiguous = BTreeSet::new();
    for (sha, count) in src_counts {
        if count > 1 {
            ambiguous.insert(sha.to_string());
        }
    }
    for (sha, count) in dst_counts {
        if count > 1 {
            ambiguous.insert(sha.to_string());
        }
    }
    ambiguous
}

/// Plan ID binds mode, authorization semantics (independent of `dry_run` so a
/// preview `--dry-run` plan ID matches live execution on the exact same
/// snapshots), source snapshot hash, destination snapshot hash, and ordered
/// decision tuples.
fn compute_plan_id(
    mode: ReconcileMode,
    allow_updates: bool,
    allow_deletes: bool,
    source_snapshot_hash: &str,
    destination_snapshot_hash: &str,
    decisions: &[PlannedDecision],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"asupersync:atp:dir-plan:v1\0");
    hasher.update(mode.as_str().as_bytes());
    hasher.update([0, u8::from(allow_updates), u8::from(allow_deletes), 0]);
    hasher.update(source_snapshot_hash.as_bytes());
    hasher.update([0]);
    hasher.update(destination_snapshot_hash.as_bytes());
    hasher.update([0]);
    for d in decisions {
        hasher.update(d.path.as_bytes());
        hasher.update([0]);
        if let Some(from) = &d.from_path {
            hasher.update(from.as_bytes());
        }
        hasher.update([0]);
        hasher.update(d.action.as_bytes());
        hasher.update([0, u8::from(d.authorized), 0]);
        if let Some(sha) = &d.source_sha256 {
            hasher.update(sha.as_bytes());
        }
        hasher.update([0]);
        if let Some(sha) = &d.destination_sha256 {
            hasher.update(sha.as_bytes());
        }
        hasher.update([0]);
    }
    hex::encode(hasher.finalize())
}

/// Optional execution-time verification and testing controls.
#[derive(Default)]
pub struct ExecutePlanOptions<'a> {
    /// Require the current snapshots' plan ID to match this previously previewed ID.
    pub expected_plan_id: Option<&'a str>,
    /// Optional hook invoked after staging a regular file and before final
    /// source-digest verification & publish (used by tests to simulate a real
    /// mid-transfer source file mutation deterministically).
    pub mid_transfer_hook: Option<&'a dyn Fn(&str, &Path)>,
}

/// Plan and execute directory reconciliation against `source_root` and
/// `destination_root`, enforcing snapshot binding and destructive gates.
pub fn execute_directory_reconcile(
    source_root: &Path,
    destination_root: &Path,
    mut options: ReconcileOptions,
    exec_opts: ExecutePlanOptions<'_>,
) -> Result<DirectoryExecutionReport, ReconcileError> {
    options.dry_run = false;
    let plan = build_bound_plan(source_root, destination_root, options)?;
    if let Some(expected_id) = exec_opts.expected_plan_id
        && expected_id != plan.plan_id
    {
        let conflicting_paths = plan
            .decisions
            .iter()
            .filter(|d| d.action != "preserve")
            .map(|d| d.path.clone())
            .collect::<Vec<_>>();
        return Err(ReconcileError::StalePlan {
            expected_plan_id: expected_id.to_string(),
            observed_plan_id: plan.plan_id.clone(),
            expected_source_snapshot: "bound-to-expected-plan-id".to_string(),
            observed_source_snapshot: plan.source_snapshot_hash.clone(),
            expected_destination_snapshot: "bound-to-expected-plan-id".to_string(),
            observed_destination_snapshot: plan.destination_snapshot_hash.clone(),
            conflicting_paths,
            detail: "source or destination directory changed since the previewed plan was captured; refusing to apply stale plan".to_string(),
        });
    }
    apply_bound_plan(&plan, options.bounds, exec_opts)
}

/// Apply a previously captured [`BoundDirectoryPlan`], re-verifying snapshots
/// immediately before mutating the destination so stale mirror removals or
/// conflicting edits are refused fail-closed.
pub fn apply_bound_plan(
    bound_plan: &BoundDirectoryPlan,
    bounds: ReconcileBounds,
    exec_opts: ExecutePlanOptions<'_>,
) -> Result<DirectoryExecutionReport, ReconcileError> {
    let started = Instant::now();
    bounds.validate()?;
    refuse_nested_roots(&bound_plan.source_root, &bound_plan.destination_root)?;

    // Re-snapshot both trees and verify the bound plan is NOT stale before
    // performing ANY destructive action (or any write at all).
    let fresh_src = capture_directory_snapshot(&bound_plan.source_root, &bounds, false)?;
    let fresh_dst = capture_directory_snapshot(&bound_plan.destination_root, &bounds, true)?;
    let fresh_opts = ReconcileOptions {
        mode: bound_plan.mode,
        allow_updates: bound_plan.allow_updates,
        allow_deletes: bound_plan.allow_deletes,
        dry_run: false,
        bounds,
    };
    let fresh_plan = plan_from_snapshots(fresh_src.clone(), fresh_dst.clone(), fresh_opts)?;

    if fresh_plan.source_snapshot_hash != bound_plan.source_snapshot_hash
        || fresh_plan.destination_snapshot_hash != bound_plan.destination_snapshot_hash
        || fresh_plan.plan_id != bound_plan.plan_id
    {
        let mut conflicting_paths = BTreeSet::new();
        if let Some(old_dst) = &bound_plan.destination_snapshot {
            for (path, entry) in &fresh_dst.entries {
                if old_dst.entries.get(path) != Some(entry) {
                    conflicting_paths.insert(path.clone());
                }
            }
            for path in old_dst.entries.keys() {
                if !fresh_dst.entries.contains_key(path) {
                    conflicting_paths.insert(path.clone());
                }
            }
        }
        if let Some(old_src) = &bound_plan.source_snapshot {
            for (path, entry) in &fresh_src.entries {
                if old_src.entries.get(path) != Some(entry) {
                    conflicting_paths.insert(path.clone());
                }
            }
            for path in old_src.entries.keys() {
                if !fresh_src.entries.contains_key(path) {
                    conflicting_paths.insert(path.clone());
                }
            }
        }
        return Err(ReconcileError::StalePlan {
            expected_plan_id: bound_plan.plan_id.clone(),
            observed_plan_id: fresh_plan.plan_id,
            expected_source_snapshot: bound_plan.source_snapshot_hash.clone(),
            observed_source_snapshot: fresh_plan.source_snapshot_hash,
            expected_destination_snapshot: bound_plan.destination_snapshot_hash.clone(),
            observed_destination_snapshot: fresh_plan.destination_snapshot_hash,
            conflicting_paths: conflicting_paths.into_iter().collect(),
            detail: "directory snapshot changed after plan capture; refusing stale plan before applying changes".to_string(),
        });
    }

    // Refuse execution if any planned destructive action lacks explicit authorization.
    let unauthorized: Vec<String> = fresh_plan
        .decisions
        .iter()
        .filter(|d| !d.authorized)
        .map(|d| d.path.clone())
        .collect();
    if !unauthorized.is_empty() {
        return Err(ReconcileError::DestructiveAuthorizationRequired {
            mode: fresh_plan.mode.as_str().to_string(),
            unauthorized_paths: unauthorized,
            detail: if fresh_plan.mode == ReconcileMode::Mirror {
                "mirror plan includes removals; re-run with --allow-deletes to authorize removals"
                    .to_string()
            } else {
                "sync plan includes overwrites; re-run with --allow-updates to authorize overwrites"
                    .to_string()
            },
        });
    }

    // Ensure destination root exists.
    fs::create_dir_all(&fresh_plan.destination_root).map_err(|err| ReconcileError::Io {
        path: fresh_plan.destination_root.display().to_string(),
        detail: err.to_string(),
    })?;

    // Directories come first, then renames inside the destination, then new and
    // changed files. Deletions are last: what the source no longer has goes
    // only after everything else has arrived.
    let mut run = PlanRun::new(
        &fresh_plan,
        &fresh_dst,
        bounds.max_file_bytes,
        exec_opts.mid_transfer_hook,
    );
    run.create_directories()?;
    run.rename_files()?;
    run.write_files()?;
    run.delete_destination_only()?;
    let PlanRun {
        mut effects,
        mut conflicts,
        bytes_transferred,
        files_created,
        files_updated,
        files_renamed,
        entries_deleted,
        ..
    } = run;
    let mut entries_preserved = 0usize;

    // Record preserved, planned-conflict, and skipped decisions for preview-to-effect auditability.
    for dec in &fresh_plan.decisions {
        match dec.action.as_str() {
            "preserve" => {
                entries_preserved += 1;
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: "preserve".to_string(),
                    status: "preserved".to_string(),
                    bytes_written: 0,
                    verified_sha256: dec.destination_sha256.clone(),
                    detail: Some(dec.reason.clone()),
                });
            }
            "conflict" => {
                conflicts.push(ReconcileConflict {
                    path: dec.path.clone(),
                    kind: dec.reason.clone(),
                    detail: "destination preserved because overwrite was not authorized or entry types conflicted".to_string(),
                    expected_sha256: dec.source_sha256.clone(),
                    observed_sha256: dec.destination_sha256.clone(),
                });
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: "conflict".to_string(),
                    status: "preserved".to_string(),
                    bytes_written: 0,
                    verified_sha256: dec.destination_sha256.clone(),
                    detail: Some(dec.reason.clone()),
                });
            }
            "skip" => {
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: "skip".to_string(),
                    status: "skipped".to_string(),
                    bytes_written: 0,
                    verified_sha256: None,
                    detail: Some(dec.reason.clone()),
                });
            }
            _ => {}
        }
    }

    let post_dst = capture_directory_snapshot(&fresh_plan.destination_root, &bounds, true)?;
    let post_src = capture_directory_snapshot(&fresh_plan.source_root, &bounds, false)?;
    let converged = conflicts.is_empty()
        && match fresh_plan.mode {
            ReconcileMode::Mirror => post_src.snapshot_hash == post_dst.snapshot_hash,
            ReconcileMode::Sync => post_src.entries.iter().all(|(path, src_entry)| {
                if src_entry.kind == DirectoryEntryKind::Symlink {
                    return true;
                }
                post_dst.entries.get(path) == Some(src_entry)
            }),
        };

    let symlinks_not_copied = fresh_plan
        .symlinks_not_copied()
        .map(str::to_string)
        .collect();
    let status = if conflicts.is_empty() {
        "completed".to_string()
    } else {
        "completed_with_conflicts".to_string()
    };

    Ok(DirectoryExecutionReport {
        schema_version: DIRECTORY_RECONCILE_SCHEMA_VERSION.to_string(),
        mode: fresh_plan.mode,
        plan_id: fresh_plan.plan_id,
        source_root: fresh_plan.source_root,
        destination_root: fresh_plan.destination_root,
        source_snapshot_hash: fresh_plan.source_snapshot_hash,
        destination_snapshot_hash_before: fresh_plan.destination_snapshot_hash,
        destination_snapshot_hash_after: post_dst.snapshot_hash,
        allow_updates: fresh_plan.allow_updates,
        allow_deletes: fresh_plan.allow_deletes,
        status,
        counts: fresh_plan.counts,
        bytes_transferred,
        files_created,
        files_updated,
        files_renamed,
        entries_deleted,
        entries_preserved,
        conflicts,
        symlinks_not_copied,
        effects,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        converged,
        explanation: fresh_plan.explanation,
    })
}

/// The conflict kind for an entry that is no longer what an update replaces.
const CHANGED_BEFORE_UPDATE: &str = "destination_changed_before_update";

/// What a conflict reports in place of a digest when the source file is gone.
const SOURCE_UNREADABLE: &str = "missing_or_unreadable_during_transfer";

/// Why a step was not carried out. The destination keeps what it has there.
struct Obstacle {
    kind: &'static str,
    detail: String,
    expected_sha256: Option<String>,
    observed_sha256: Option<String>,
}

impl Obstacle {
    fn new(kind: &'static str, detail: String) -> Self {
        Self {
            kind,
            detail,
            expected_sha256: None,
            observed_sha256: None,
        }
    }

    fn source_changed(expected_sha256: Option<String>, observed_sha256: String) -> Self {
        Self {
            kind: "mid_transfer_source_mutation",
            detail: "source file changed while transferring; rescan required".to_string(),
            expected_sha256,
            observed_sha256: Some(observed_sha256),
        }
    }
}

/// One run of a plan against the destination.
///
/// Each step looks at the destination again directly before it changes
/// anything, and becomes a conflict if something else is there by then. The
/// look and the change are two system calls: this does not stop a process that
/// exchanges a directory for a symlink exactly between them.
struct PlanRun<'a> {
    plan: &'a BoundDirectoryPlan,
    planned_destination: &'a DirectorySnapshot,
    max_file_bytes: u64,
    mid_transfer_hook: Option<&'a dyn Fn(&str, &Path)>,
    /// The planned deletions in the order in which they can happen.
    deletes: Vec<&'a PlannedDecision>,
    /// Deletions that were due earlier, to make room for a file.
    handled_deletes: BTreeSet<&'a str>,
    effects: Vec<AppliedEffect>,
    conflicts: Vec<ReconcileConflict>,
    bytes_transferred: u64,
    files_created: usize,
    files_updated: usize,
    files_renamed: usize,
    entries_deleted: usize,
}

impl<'a> PlanRun<'a> {
    fn new(
        plan: &'a BoundDirectoryPlan,
        planned_destination: &'a DirectorySnapshot,
        max_file_bytes: u64,
        mid_transfer_hook: Option<&'a dyn Fn(&str, &Path)>,
    ) -> Self {
        Self {
            plan,
            planned_destination,
            max_file_bytes,
            mid_transfer_hook,
            deletes: deletes_in_order(plan),
            handled_deletes: BTreeSet::new(),
            effects: Vec::new(),
            conflicts: Vec::new(),
            bytes_transferred: 0,
            files_created: 0,
            files_updated: 0,
            files_renamed: 0,
            entries_deleted: 0,
        }
    }

    fn create_directories(&mut self) -> Result<(), ReconcileError> {
        let plan = self.plan;
        let mut directories: Vec<&PlannedDecision> = plan
            .decisions
            .iter()
            .filter(|dec| is_write(dec) && dec.entry_kind == "directory")
            .collect();
        directories.sort_by_key(|dec| depth(&dec.path));
        for dec in directories {
            match self.create_directory(&dec.path)? {
                Some(obstacle) => self.refuse(dec, obstacle),
                None => self.applied(dec, 0, None, Some("created directory".to_string())),
            }
        }
        Ok(())
    }

    fn create_directory(&self, relative: &str) -> Result<Option<Obstacle>, ReconcileError> {
        if let Some(obstacle) = self.obstacle_above(relative)? {
            return Ok(Some(obstacle));
        }
        let target = self.destination(relative);
        if metadata_if_present(&target)?.is_some_and(|metadata| metadata.is_dir()) {
            return Ok(None);
        }
        let in_the_way = if self.planned_destination.entries.contains_key(relative) {
            self.remove_as_planned(relative, CHANGED_BEFORE_UPDATE)?
        } else {
            self.obstacle_at(relative, CHANGED_BEFORE_UPDATE)?
        };
        if in_the_way.is_some() {
            return Ok(in_the_way);
        }
        let mode = fs::metadata(join_relative(&self.plan.source_root, relative))
            .map_or(0o700, |metadata| permission_bits(&metadata));
        make_directory(&target, mode).map_err(|err| io_error(&target, &err))?;
        Ok(None)
    }

    fn rename_files(&mut self) -> Result<(), ReconcileError> {
        let plan = self.plan;
        for dec in plan.decisions.iter().filter(|dec| dec.action == "rename") {
            let Some(from) = dec.from_path.as_deref() else {
                continue;
            };
            if let Some(obstacle) = self.rename_obstacle(from, &dec.path)? {
                self.refuse(dec, obstacle);
                continue;
            }
            let target = self.destination(&dec.path);
            fs::rename(self.destination(from), &target).map_err(|err| io_error(&target, &err))?;
            self.files_renamed += 1;
            self.applied(
                dec,
                0,
                dec.source_sha256.clone(),
                Some(format!("renamed from '{from}'")),
            );
        }
        Ok(())
    }

    fn rename_obstacle(&self, from: &str, to: &str) -> Result<Option<Obstacle>, ReconcileError> {
        const CHANGED: &str = "stale_rename_source";
        for relative in [from, to] {
            if let Some(obstacle) = self.obstacle_above(relative)? {
                return Ok(Some(obstacle));
            }
        }
        if let Some(obstacle) = self.obstacle_at(from, CHANGED)? {
            return Ok(Some(obstacle));
        }
        let in_the_way = self.obstacle_at(to, CHANGED)?;
        // Where the filesystem ignores case, both names can mean this one file.
        if in_the_way.is_some() && is_same_file(&self.destination(from), &self.destination(to)) {
            return Ok(None);
        }
        Ok(in_the_way)
    }

    fn write_files(&mut self) -> Result<(), ReconcileError> {
        let plan = self.plan;
        for dec in plan
            .decisions
            .iter()
            .filter(|dec| is_write(dec) && dec.entry_kind != "directory")
        {
            if let Some(obstacle) = self.write_file(dec)? {
                self.refuse(dec, obstacle);
            }
        }
        Ok(())
    }

    fn write_file(&mut self, dec: &PlannedDecision) -> Result<Option<Obstacle>, ReconcileError> {
        if let Some(obstacle) = self.obstacle_above(&dec.path)? {
            return Ok(Some(obstacle));
        }
        let target = self.destination(&dec.path);
        let (staged, bytes, sha256) = match self.stage(dec, &target)? {
            Staging::Ready {
                copy,
                bytes,
                sha256,
            } => (copy, bytes, sha256),
            Staging::Refused(obstacle) => return Ok(Some(obstacle)),
        };
        // The copy may have taken minutes, so the destination is looked at now.
        if let Some(obstacle) = self.make_room(&dec.path)? {
            return Ok(Some(obstacle));
        }
        staged.publish(&target)?;
        self.bytes_transferred = self.bytes_transferred.saturating_add(bytes);
        if dec.action == "create" {
            self.files_created += 1;
        } else {
            self.files_updated += 1;
        }
        self.applied(dec, bytes, Some(sha256), None);
        Ok(None)
    }

    /// Copies a source file next to its destination and verifies the copy.
    fn stage(&self, dec: &PlannedDecision, target: &Path) -> Result<Staging, ReconcileError> {
        let source = join_relative(&self.plan.source_root, &dec.path);
        let reader = match File::open(&source) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(Staging::Refused(Obstacle::source_changed(
                    dec.source_sha256.clone(),
                    SOURCE_UNREADABLE.to_string(),
                )));
            }
            Err(err) => return Err(io_error(&source, &err)),
        };
        let source_metadata = reader.metadata().map_err(|err| io_error(&source, &err))?;
        if !source_metadata.is_file() {
            return Ok(Staging::Refused(Obstacle::source_changed(
                dec.source_sha256.clone(),
                SOURCE_UNREADABLE.to_string(),
            )));
        }
        let replaced = if self.planned_kind(&dec.path) == Some(DirectoryEntryKind::File) {
            metadata_if_present(target)?.filter(fs::Metadata::is_file)
        } else {
            None
        };

        let directory = target.parent().unwrap_or(&self.plan.destination_root);
        let (copy, writer) = if let Some(metadata) = replaced {
            let (copy, writer) = StagedFile::create(directory, 0o600)?;
            set_permission_bits(&writer, permission_bits(&metadata))
                .map_err(|err| io_error(&copy.path, &err))?;
            (copy, writer)
        } else {
            StagedFile::create(directory, permission_bits(&source_metadata))?
        };
        let (bytes, copied) =
            copy_and_hash(reader, writer, &source, &copy.path, self.max_file_bytes)?;

        if let Some(hook) = self.mid_transfer_hook {
            hook(&dec.path, &source);
        }

        // Reading the source once more catches a change during the copy.
        let expected = dec.source_sha256.clone().unwrap_or_else(|| copied.clone());
        let observed = hash_regular_file(&source, self.max_file_bytes)
            .map_or_else(|_| SOURCE_UNREADABLE.to_string(), |(_, sha256)| sha256);
        if copied != expected || observed != expected {
            let differing = if observed == expected {
                copied
            } else {
                observed
            };
            return Ok(Staging::Refused(Obstacle::source_changed(
                Some(expected),
                differing,
            )));
        }
        Ok(Staging::Ready {
            copy,
            bytes,
            sha256: copied,
        })
    }

    /// Checks that a file can be published at this path.
    ///
    /// If it replaces a directory, what the plan has seen in there is deleted
    /// first, entry by entry. Anything else in there keeps the directory.
    fn make_room(&mut self, relative: &str) -> Result<Option<Obstacle>, ReconcileError> {
        if let Some(obstacle) = self.obstacle_above(relative)? {
            return Ok(Some(obstacle));
        }
        if self.planned_kind(relative) != Some(DirectoryEntryKind::Directory) {
            return self.obstacle_at(relative, CHANGED_BEFORE_UPDATE);
        }
        let below = format!("{relative}/");
        let children: Vec<&'a PlannedDecision> = self
            .deletes
            .iter()
            .copied()
            .filter(|dec| dec.path.starts_with(&below))
            .collect();
        for child in children {
            self.handled_deletes.insert(&child.path);
            self.delete(child)?;
        }
        self.remove_as_planned(relative, CHANGED_BEFORE_UPDATE)
    }

    fn delete_destination_only(&mut self) -> Result<(), ReconcileError> {
        let remaining: Vec<&'a PlannedDecision> = self
            .deletes
            .iter()
            .copied()
            .filter(|dec| !self.handled_deletes.contains(dec.path.as_str()))
            .collect();
        for dec in remaining {
            self.delete(dec)?;
        }
        Ok(())
    }

    fn delete(&mut self, dec: &PlannedDecision) -> Result<(), ReconcileError> {
        if metadata_if_present(&self.destination(&dec.path))?.is_none() {
            return Ok(());
        }
        let obstacle = match self.obstacle_above(&dec.path)? {
            Some(obstacle) => Some(obstacle),
            None => self.remove_as_planned(&dec.path, "stale_delete_conflict")?,
        };
        if let Some(obstacle) = obstacle {
            self.refuse(dec, obstacle);
        } else {
            self.entries_deleted += 1;
            self.applied(
                dec,
                0,
                dec.destination_sha256.clone(),
                Some(format!("deleted destination-only {}", dec.entry_kind)),
            );
        }
        Ok(())
    }

    /// Removes one entry if it is still what the plan has seen.
    fn remove_as_planned(
        &self,
        relative: &str,
        changed: &'static str,
    ) -> Result<Option<Obstacle>, ReconcileError> {
        if let Some(obstacle) = self.obstacle_at(relative, changed)? {
            return Ok(Some(obstacle));
        }
        let path = self.destination(relative);
        if self.planned_kind(relative) == Some(DirectoryEntryKind::Directory) {
            return Ok(fs::remove_dir(&path).err().map(|err| {
                Obstacle::new(
                    "directory_not_empty",
                    format!("the directory could not be removed: {err}"),
                )
            }));
        }
        fs::remove_file(&path).map_err(|err| io_error(&path, &err))?;
        Ok(None)
    }

    /// The first parent of this path that is not a directory. A symlink to a
    /// directory is none: what is written below it lands somewhere else.
    fn obstacle_above(&self, relative: &str) -> Result<Option<Obstacle>, ReconcileError> {
        for parent in parents(relative) {
            let metadata = metadata_if_present(&self.destination(parent))?;
            if !metadata.is_some_and(|metadata| metadata.is_dir()) {
                return Ok(Some(Obstacle::new(
                    PARENT_IS_NOT_A_DIRECTORY,
                    format!("'{parent}' is not a directory in the destination"),
                )));
            }
        }
        Ok(None)
    }

    /// Reports an entry of the destination that is not what the plan has seen.
    fn obstacle_at(
        &self,
        relative: &str,
        changed: &'static str,
    ) -> Result<Option<Obstacle>, ReconcileError> {
        let path = self.destination(relative);
        let present = metadata_if_present(&path)?;
        let Some(planned) = self.planned_destination.entries.get(relative) else {
            return Ok(present.map(|_| {
                Obstacle::new(
                    "destination_appeared",
                    "an entry appeared in the destination after the plan was made; it stays"
                        .to_string(),
                )
            }));
        };
        let observed_sha256 = if present.as_ref().is_some_and(fs::Metadata::is_file) {
            match hash_regular_file(&path, self.max_file_bytes) {
                Ok((_, sha256)) => Some(sha256),
                // The plan has seen a file within the limit, so this one has grown.
                Err(ReconcileError::LimitExceeded { .. }) => None,
                Err(err) => return Err(err),
            }
        } else {
            None
        };
        let unchanged = present.is_some_and(|metadata| match planned.kind {
            DirectoryEntryKind::Directory => metadata.is_dir(),
            DirectoryEntryKind::Symlink => {
                metadata.is_symlink()
                    && planned.symlink_target.as_deref() == Some(link_text(&path).as_str())
            }
            DirectoryEntryKind::File
            | DirectoryEntryKind::HardLink
            | DirectoryEntryKind::SparseFile => {
                metadata.is_file() && observed_sha256 == planned.sha256
            }
        });
        if unchanged {
            return Ok(None);
        }
        Ok(Some(Obstacle {
            kind: changed,
            detail: format!("'{relative}' changed in the destination after the plan was made"),
            expected_sha256: planned.sha256.clone(),
            observed_sha256,
        }))
    }

    fn planned_kind(&self, relative: &str) -> Option<DirectoryEntryKind> {
        self.planned_destination
            .entries
            .get(relative)
            .map(|entry| entry.kind)
    }

    fn destination(&self, relative: &str) -> PathBuf {
        join_relative(&self.plan.destination_root, relative)
    }

    fn applied(
        &mut self,
        dec: &PlannedDecision,
        bytes_written: u64,
        verified_sha256: Option<String>,
        detail: Option<String>,
    ) {
        self.effects.push(AppliedEffect {
            path: dec.path.clone(),
            from_path: dec.from_path.clone(),
            action: dec.action.clone(),
            status: "applied".to_string(),
            bytes_written,
            verified_sha256,
            detail,
        });
    }

    fn refuse(&mut self, dec: &PlannedDecision, obstacle: Obstacle) {
        self.effects.push(AppliedEffect {
            path: dec.path.clone(),
            from_path: dec.from_path.clone(),
            action: dec.action.clone(),
            status: "conflict".to_string(),
            bytes_written: 0,
            verified_sha256: None,
            detail: Some(obstacle.detail.clone()),
        });
        self.conflicts.push(ReconcileConflict {
            path: dec.path.clone(),
            kind: obstacle.kind.to_string(),
            detail: obstacle.detail,
            expected_sha256: obstacle.expected_sha256,
            observed_sha256: obstacle.observed_sha256,
        });
    }
}

enum Staging {
    Ready {
        copy: StagedFile,
        bytes: u64,
        sha256: String,
    },
    Refused(Obstacle),
}

/// A file under a temporary name in the directory where it belongs. It is
/// removed again unless it gets published.
struct StagedFile {
    path: PathBuf,
    published: bool,
}

impl StagedFile {
    fn create(directory: &Path, mode: u32) -> Result<(Self, File), ReconcileError> {
        const ATTEMPTS: usize = 1024;
        for _ in 0..ATTEMPTS {
            let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!("{STAGING_PREFIX}{}-{seq}", std::process::id()));
            match open_new_file(&path, mode) {
                Ok(file) => {
                    let copy = Self {
                        path,
                        published: false,
                    };
                    return Ok((copy, file));
                }
                // An earlier process with the same id has left it behind.
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(io_error(&path, &err)),
            }
        }
        Err(ReconcileError::Io {
            path: directory.display().to_string(),
            detail: format!(
                "no free name for a temporary file after {ATTEMPTS} attempts; earlier runs have left {STAGING_PREFIX}* files behind"
            ),
        })
    }

    fn publish(mut self, target: &Path) -> Result<(), ReconcileError> {
        fs::rename(&self.path, target).map_err(|err| io_error(target, &err))?;
        self.published = true;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn copy_and_hash(
    mut reader: File,
    mut writer: File,
    source: &Path,
    target: &Path,
    max_file_bytes: u64,
) -> Result<(u64, String), ReconcileError> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|err| io_error(source, &err))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_file_bytes {
            return Err(ReconcileError::LimitExceeded {
                limit: "max_file_bytes".to_string(),
                path: source.display().to_string(),
                detail: format!("file grew past max_file_bytes ({max_file_bytes})"),
            });
        }
        hasher.update(&buf[..n]);
        writer
            .write_all(&buf[..n])
            .map_err(|err| io_error(target, &err))?;
    }
    writer.sync_all().map_err(|err| io_error(target, &err))?;
    Ok((total, hex::encode(hasher.finalize())))
}

/// The planned deletions: files and symlinks first, then directories from the
/// innermost outwards.
fn deletes_in_order(plan: &BoundDirectoryPlan) -> Vec<&PlannedDecision> {
    let mut deletes: Vec<&PlannedDecision> = if plan.allow_deletes {
        plan.decisions
            .iter()
            .filter(|dec| dec.action == "delete")
            .collect()
    } else {
        Vec::new()
    };
    deletes.sort_by_key(|dec| {
        (
            dec.entry_kind == "directory",
            std::cmp::Reverse(depth(&dec.path)),
        )
    });
    deletes
}

fn is_write(dec: &PlannedDecision) -> bool {
    matches!(dec.action.as_str(), "create" | "update")
}

fn depth(relative: &str) -> usize {
    relative.matches('/').count()
}

fn io_error(path: &Path, err: &io::Error) -> ReconcileError {
    ReconcileError::Io {
        path: path.display().to_string(),
        detail: err.to_string(),
    }
}

/// What is at this path itself, without following a symlink.
fn metadata_if_present(path: &Path) -> Result<Option<fs::Metadata>, ReconcileError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(io_error(path, &err)),
    }
}

fn link_text(path: &Path) -> String {
    fs::read_link(path)
        .map(|target| target.display().to_string())
        .unwrap_or_default()
}

/// Whether two names lead to the same directory entry, not to two hard links.
fn is_same_file(first: &Path, second: &Path) -> bool {
    fs::symlink_metadata(second).is_ok_and(|metadata| metadata.is_file())
        && matches!(
            (fs::canonicalize(first), fs::canonicalize(second)),
            (Ok(first), Ok(second)) if first == second
        )
}

/// The permission bits of an entry, without setuid, setgid and sticky.
#[cfg(unix)]
fn permission_bits(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn permission_bits(_metadata: &fs::Metadata) -> u32 {
    0o777
}

#[cfg(unix)]
fn set_permission_bits(file: &File, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_permission_bits(_file: &File, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Creates a file that does not exist yet. The umask applies to `mode`.
fn open_new_file(path: &Path, mode: u32) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

/// Creates a directory in which this process can write. The umask applies.
fn make_directory(path: &Path, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new().mode(mode | 0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        fs::create_dir(path)
    }
}

fn join_relative(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for seg in rel.split('/') {
        if !seg.is_empty() {
            out.push(seg);
        }
    }
    out
}

/// Bounded watch event representing a changed relative path or stream interruption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchSignal {
    /// A path changed in the watched source directory.
    PathChanged { relative_path: String },
    /// The underlying watch stream was interrupted and must reconcile on resume.
    StreamInterrupted { reason: String },
}

/// Durable checkpoint persisted across watch interruptions and restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchCheckpointState {
    pub schema_version: String,
    pub mode: ReconcileMode,
    /// The absolute path of the source, with every symlink resolved.
    pub source_root: PathBuf,
    /// The absolute path of the destination, with every symlink resolved.
    pub destination_root: PathBuf,
    pub last_source_snapshot_hash: Option<String>,
    pub last_destination_snapshot_hash: Option<String>,
    pub cycles_completed: u64,
    pub queue_overflows_total: u64,
    pub rescans_total: u64,
    pub interruptions_total: u64,
    pub rescan_pending: bool,
    pub updated_at_epoch_secs: u64,
}

/// Outcome of one bounded watch reconciliation cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchCycleReport {
    pub cycle: u64,
    pub trigger: String,
    pub bounded_rescan_executed: bool,
    pub queue_overflows: u64,
    pub dropped_events: u64,
    pub events_drained: usize,
    pub plan_id: String,
    pub source_snapshot_hash: String,
    pub destination_snapshot_hash_after: String,
    /// How many entries of the destination this cycle created, replaced, renamed or deleted.
    pub entries_changed: usize,
    pub bytes_transferred: u64,
    pub conflicts: Vec<ReconcileConflict>,
    /// See [`BoundDirectoryPlan::symlinks_not_copied`].
    pub symlinks_not_copied: Vec<String>,
    pub converged: bool,
}

/// Bounded watch engine with finite event queue, overflow -> bounded rescan,
/// durable restart checkpointing, and mid-transfer mutation recovery.
pub struct BoundedDirectoryWatch {
    source_root: PathBuf,
    destination_root: PathBuf,
    options: ReconcileOptions,
    queue_capacity: usize,
    queue: VecDeque<WatchSignal>,
    dropped_events_since_rescan: u64,
    rescan_required: bool,
    state_file: Option<PathBuf>,
    checkpoint: WatchCheckpointState,
}

impl BoundedDirectoryWatch {
    /// Open or resume a bounded watch session.
    ///
    /// If `state_file` already exists on disk (e.g., after an interruption and
    /// restart), loads the prior checkpoint and arms `rescan_required = true`
    /// so missed events during downtime are reconciled by a bounded full-tree
    /// scan on the very first cycle.
    ///
    /// The state file of a watch of two other directories is refused.
    pub fn open(
        source_root: PathBuf,
        destination_root: PathBuf,
        mut options: ReconcileOptions,
        queue_capacity: usize,
        state_file: Option<PathBuf>,
    ) -> Result<Self, ReconcileError> {
        options.dry_run = false;
        options.bounds.validate()?;
        if queue_capacity == 0 {
            return Err(ReconcileError::InvalidArgument {
                detail: "watch queue_capacity must be >= 1".to_string(),
            });
        }
        let real_source = resolve_existing_part(&source_root)?;
        let real_destination = resolve_existing_part(&destination_root)?;
        // Each cycle writes the state file. Inside one of the directories that
        // is a change for the next cycle, so the watch would never converge.
        if let Some(state) = &state_file {
            let real_state = resolve_existing_part(state)?;
            for (root, real_root) in [
                (&source_root, &real_source),
                (&destination_root, &real_destination),
            ] {
                if real_state.starts_with(real_root) {
                    return Err(ReconcileError::InvalidArgument {
                        detail: format!(
                            "state file '{}' must be outside '{}'",
                            state.display(),
                            root.display()
                        ),
                    });
                }
            }
        }

        let (checkpoint, rescan_required) = if let Some(ref sf) = state_file
            && sf.is_file()
        {
            let raw = fs::read_to_string(sf).map_err(|err| ReconcileError::Io {
                path: sf.display().to_string(),
                detail: err.to_string(),
            })?;
            let mut loaded: WatchCheckpointState =
                serde_json::from_str(&raw).map_err(|err| ReconcileError::Io {
                    path: sf.display().to_string(),
                    detail: format!("corrupt watch checkpoint JSON: {err}"),
                })?;
            if is_other_directory(&loaded.source_root, &real_source)
                || is_other_directory(&loaded.destination_root, &real_destination)
            {
                return Err(ReconcileError::InvalidArgument {
                    detail: format!(
                        "state file '{}' belongs to a watch from '{}' to '{}'; use another state file for this one",
                        sf.display(),
                        loaded.source_root.display(),
                        loaded.destination_root.display()
                    ),
                });
            }
            loaded.mode = options.mode;
            loaded.source_root = real_source;
            loaded.destination_root = real_destination;
            loaded.rescan_pending = true;
            (loaded, true)
        } else {
            (
                WatchCheckpointState {
                    schema_version: DIRECTORY_RECONCILE_SCHEMA_VERSION.to_string(),
                    mode: options.mode,
                    source_root: real_source,
                    destination_root: real_destination,
                    last_source_snapshot_hash: None,
                    last_destination_snapshot_hash: None,
                    cycles_completed: 0,
                    queue_overflows_total: 0,
                    rescans_total: 0,
                    interruptions_total: 0,
                    rescan_pending: true,
                    updated_at_epoch_secs: now_epoch_secs(),
                },
                true,
            )
        };

        Ok(Self {
            source_root,
            destination_root,
            options,
            queue_capacity,
            queue: VecDeque::with_capacity(queue_capacity),
            dropped_events_since_rescan: 0,
            rescan_required,
            state_file,
            checkpoint,
        })
    }

    /// Push a watch signal into the bounded queue.
    ///
    /// Returns `true` if queued cleanly, or `false` if the queue overflowed
    /// (in which case the event is dropped, overflow counters increment, and a
    /// bounded full-tree rescan is armed so no change is ever silently missed).
    pub fn push_signal(&mut self, signal: WatchSignal) -> bool {
        if matches!(signal, WatchSignal::StreamInterrupted { .. }) {
            self.checkpoint.interruptions_total =
                self.checkpoint.interruptions_total.saturating_add(1);
            self.rescan_required = true;
            self.checkpoint.rescan_pending = true;
        }
        if self.queue.len() >= self.queue_capacity {
            self.dropped_events_since_rescan = self.dropped_events_since_rescan.saturating_add(1);
            self.checkpoint.queue_overflows_total =
                self.checkpoint.queue_overflows_total.saturating_add(1);
            self.rescan_required = true;
            self.checkpoint.rescan_pending = true;
            return false;
        }
        self.queue.push_back(signal);
        true
    }

    /// Mark the watch stream interrupted, persist durable checkpoint state, and
    /// arm a bounded rescan for the next resumed cycle.
    pub fn record_interruption(&mut self, reason: impl Into<String>) -> Result<(), ReconcileError> {
        let _ = self.push_signal(WatchSignal::StreamInterrupted {
            reason: reason.into(),
        });
        self.persist_checkpoint()
    }

    /// Inspect current durable checkpoint state.
    #[must_use]
    pub fn checkpoint(&self) -> &WatchCheckpointState {
        &self.checkpoint
    }

    /// Execute one bounded watch reconciliation cycle.
    ///
    /// Drains queued events, triggers a bounded full-tree rescan whenever the
    /// queue overflowed, the stream was interrupted/restarted, a prior cycle
    /// reported a mid-transfer conflict, or periodic reconciliation detects
    /// snapshot drift, then persists the updated checkpoint atomically.
    pub fn run_cycle(
        &mut self,
        mid_transfer_hook: Option<&dyn Fn(&str, &Path)>,
    ) -> Result<WatchCycleReport, ReconcileError> {
        let drained = self.queue.len();
        let mut saw_interruption = false;
        while let Some(sig) = self.queue.pop_front() {
            if matches!(sig, WatchSignal::StreamInterrupted { .. }) {
                saw_interruption = true;
            }
        }
        let dropped = self.dropped_events_since_rescan;
        self.dropped_events_since_rescan = 0;

        let trigger = if dropped > 0 && saw_interruption {
            "overflow_and_interruption_rescan"
        } else if dropped > 0 {
            "queue_overflow_rescan"
        } else if saw_interruption {
            "interruption_rescan"
        } else if self.rescan_required {
            "bounded_rescan"
        } else if drained > 0 {
            "queued_events"
        } else {
            "periodic_poll"
        };

        let bounded_rescan_executed = self.rescan_required || dropped > 0 || saw_interruption;
        if bounded_rescan_executed {
            self.checkpoint.rescans_total = self.checkpoint.rescans_total.saturating_add(1);
        }

        let outcome = execute_directory_reconcile(
            &self.source_root,
            &self.destination_root,
            self.options,
            ExecutePlanOptions {
                expected_plan_id: None,
                mid_transfer_hook,
            },
        );
        let mut report = WatchCycleReport {
            cycle: self.checkpoint.cycles_completed.saturating_add(1),
            trigger: trigger.to_string(),
            bounded_rescan_executed,
            queue_overflows: self.checkpoint.queue_overflows_total,
            dropped_events: dropped,
            events_drained: drained,
            plan_id: String::new(),
            source_snapshot_hash: String::new(),
            destination_snapshot_hash_after: String::new(),
            entries_changed: 0,
            bytes_transferred: 0,
            conflicts: Vec::new(),
            symlinks_not_copied: Vec::new(),
            converged: false,
        };
        match outcome {
            Ok(done) => {
                report.plan_id = done.plan_id;
                report.source_snapshot_hash = done.source_snapshot_hash;
                report.destination_snapshot_hash_after = done.destination_snapshot_hash_after;
                report.entries_changed = done
                    .effects
                    .iter()
                    .filter(|effect| effect.status == "applied")
                    .count();
                report.bytes_transferred = done.bytes_transferred;
                report.conflicts = done.conflicts;
                report.symlinks_not_copied = done.symlinks_not_copied;
                report.converged = done.converged;
            }
            // Something changed between the two scans, so nothing was applied.
            // That is what a watch is for: the next cycle scans again.
            Err(ReconcileError::StalePlan {
                observed_plan_id,
                observed_source_snapshot,
                observed_destination_snapshot,
                conflicting_paths,
                ..
            }) => {
                report.plan_id = observed_plan_id;
                report.source_snapshot_hash = observed_source_snapshot;
                report.destination_snapshot_hash_after = observed_destination_snapshot;
                report.conflicts = conflicting_paths
                    .into_iter()
                    .map(|path| ReconcileConflict {
                        path,
                        kind: "changed_during_scan".to_string(),
                        detail: "changed between the two scans of this cycle; rescan required"
                            .to_string(),
                        expected_sha256: None,
                        observed_sha256: None,
                    })
                    .collect();
            }
            Err(err) => return Err(err),
        }

        self.checkpoint.cycles_completed = report.cycle;
        self.checkpoint.last_source_snapshot_hash = Some(report.source_snapshot_hash.clone());
        self.checkpoint.last_destination_snapshot_hash =
            Some(report.destination_snapshot_hash_after.clone());
        // If any conflict (e.g. mid-transfer source mutation) occurred, keep rescan armed!
        self.rescan_required = !report.conflicts.is_empty() || !report.converged;
        self.checkpoint.rescan_pending = self.rescan_required;
        self.checkpoint.updated_at_epoch_secs = now_epoch_secs();
        self.persist_checkpoint()?;

        Ok(report)
    }

    /// Run `max_cycles` cycles, with a sleep of `poll_interval` between two of them.
    ///
    /// The sleep blocks the thread, and nothing ends the run early. A caller that must be able to
    /// stop calls [`Self::run_cycle`] in a loop of its own, as `asupersync atp watch` does.
    pub fn run_bounded_poll_loop(
        &mut self,
        max_cycles: u32,
        poll_interval: Duration,
    ) -> Result<Vec<WatchCycleReport>, ReconcileError> {
        let mut reports = Vec::new();
        for idx in 0..max_cycles {
            if idx > 0 && !poll_interval.is_zero() {
                std::thread::sleep(poll_interval);
            }
            let report = self.run_cycle(None)?;
            reports.push(report);
        }
        Ok(reports)
    }

    fn persist_checkpoint(&self) -> Result<(), ReconcileError> {
        let Some(ref path) = self.state_file else {
            return Ok(());
        };
        let directory = path.parent().unwrap_or_else(|| Path::new(""));
        fs::create_dir_all(directory).map_err(|err| io_error(directory, &err))?;
        let bytes =
            serde_json::to_vec_pretty(&self.checkpoint).map_err(|err| ReconcileError::Io {
                path: path.display().to_string(),
                detail: format!("serialize watch checkpoint: {err}"),
            })?;
        let (staged, mut writer) = StagedFile::create(directory, 0o666)?;
        writer
            .write_all(&bytes)
            .and_then(|()| writer.sync_all())
            .map_err(|err| io_error(&staged.path, &err))?;
        drop(writer);
        staged.publish(path)
    }
}

/// Whether the root in a state file is another directory than `real_root`.
///
/// The files of earlier versions may hold relative paths. What they were
/// relative to is unknown, so such a path is never another directory.
fn is_other_directory(stored: &Path, real_root: &Path) -> bool {
    stored.is_absolute()
        && !resolve_existing_part(stored).is_ok_and(|resolved| resolved == real_root)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Resolve whether an `atp sync` / `atp mirror` / `atp watch` target string
/// refers to a local directory path or an unresolved remote peer/host target.
///
/// Remote specifiers like `peer:/dst`, `user@host:/dst`, or `127.0.0.1:8080`
/// are NEVER silently treated as relative local directory names.
pub fn resolve_local_directory_target(target: &str) -> Result<PathBuf, ReconcileError> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(ReconcileError::InvalidArgument {
            detail: "target directory cannot be empty".to_string(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() {
            return Err(ReconcileError::InvalidArgument {
                detail: "file:// target path cannot be empty".to_string(),
            });
        }
        return Ok(PathBuf::from(rest));
    }
    let candidate = Path::new(trimmed);
    // Reject peer:/path, host:port, or scheme:// targets unless they explicitly exist as a directory.
    if trimmed.contains(':') && !candidate.is_dir() {
        return Err(ReconcileError::DestinationInvalid {
            path: trimmed.to_string(),
            detail: "remote peer/host target has no live directory inventory endpoint; pass a local directory path or file:// path".to_string(),
        });
    }
    Ok(candidate.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folders {
        root: tempfile::TempDir,
        source: PathBuf,
        destination: PathBuf,
    }

    impl Folders {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("temporary directory");
            let source = root.path().join("source");
            let destination = root.path().join("destination");
            fs::create_dir(&source).expect("create the source");
            fs::create_dir(&destination).expect("create the destination");
            Self {
                root,
                source,
                destination,
            }
        }

        fn run(&self, options: ReconcileOptions) -> DirectoryExecutionReport {
            self.run_with(options, None)
        }

        /// Runs the plan and checks that the preview has announced every
        /// conflict, unless a hook changes something during the run.
        fn run_with(
            &self,
            options: ReconcileOptions,
            hook: Option<&dyn Fn(&str, &Path)>,
        ) -> DirectoryExecutionReport {
            let preview = build_bound_plan(&self.source, &self.destination, options)
                .expect("plan the reconciliation");
            let report = execute_directory_reconcile(
                &self.source,
                &self.destination,
                options,
                ExecutePlanOptions {
                    expected_plan_id: Some(&preview.plan_id),
                    mid_transfer_hook: hook,
                },
            )
            .expect("run the reconciliation");
            if hook.is_none() {
                let announced: Vec<(&str, &str)> = preview
                    .decisions
                    .iter()
                    .filter(|dec| dec.action == "conflict")
                    .map(|dec| (dec.path.as_str(), dec.reason.as_str()))
                    .collect();
                assert_eq!(conflicts(&report), announced);
            }
            report
        }
    }

    fn put(root: &Path, relative: &str, content: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("create the parents");
        fs::write(path, content).expect("write a file");
    }

    fn content(root: &Path, relative: &str) -> Option<String> {
        fs::read_to_string(root.join(relative)).ok()
    }

    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .expect("list a directory")
            .map(|entry| {
                let name = entry.expect("directory entry").file_name();
                name.to_string_lossy().into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn conflicts(report: &DirectoryExecutionReport) -> Vec<(&str, &str)> {
        report
            .conflicts
            .iter()
            .map(|conflict| (conflict.path.as_str(), conflict.kind.as_str()))
            .collect()
    }

    fn conflict_paths(report: &DirectoryExecutionReport) -> Vec<&str> {
        report
            .conflicts
            .iter()
            .map(|conflict| conflict.path.as_str())
            .collect()
    }

    #[cfg(unix)]
    fn mode(root: &Path, relative: &str) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        let metadata = fs::metadata(root.join(relative)).expect("metadata");
        metadata.permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_mode(root: &Path, relative: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(root.join(relative), fs::Permissions::from_mode(mode))
            .expect("set the permissions");
    }

    #[cfg(unix)]
    #[test]
    fn nothing_is_written_through_a_symlink_in_the_destination() {
        for options in [
            ReconcileOptions::sync(false, false),
            ReconcileOptions::sync(true, false),
            ReconcileOptions::mirror(false, false),
        ] {
            let folders = Folders::new();
            let elsewhere = folders.root.path().join("elsewhere");
            fs::create_dir(&elsewhere).expect("create the link target");
            std::os::unix::fs::symlink(&elsewhere, folders.destination.join("sub"))
                .expect("create a symlink");
            put(&folders.source, "sub/one", "one");
            put(&folders.source, "sub/inner/two", "two");
            put(&folders.source, "three", "three");

            let report = folders.run(options);

            assert_eq!(names_in(&elsewhere), Vec::<String>::new());
            assert_eq!(
                conflict_paths(&report),
                ["sub", "sub/inner", "sub/inner/two", "sub/one"]
            );
            assert_eq!(
                fs::read_link(folders.destination.join("sub")).ok(),
                Some(elsewhere)
            );
            assert_eq!(
                content(&folders.destination, "three").as_deref(),
                Some("three")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_mirror_replaces_the_symlink_and_leaves_its_target_alone() {
        let folders = Folders::new();
        let elsewhere = folders.root.path().join("elsewhere");
        put(&elsewhere, "kept", "kept");
        std::os::unix::fs::symlink(&elsewhere, folders.destination.join("sub"))
            .expect("create a symlink");
        put(&folders.source, "sub/one", "one");

        let report = folders.run(ReconcileOptions::mirror(true, false));

        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
        assert!(report.converged);
        assert_eq!(names_in(&elsewhere), ["kept"]);
        assert_eq!(names_in(&folders.destination.join("sub")), ["one"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_becomes_a_symlink_during_the_run_gets_nothing() {
        let folders = Folders::new();
        let elsewhere = folders.root.path().join("elsewhere");
        fs::create_dir(&elsewhere).expect("create the link target");
        put(&folders.source, "sub/one", "one");
        put(&folders.source, "sub/two", "two");
        let sub = folders.destination.join("sub");
        let moved = folders.root.path().join("moved");

        let report = folders.run_with(
            ReconcileOptions::sync(false, false),
            Some(&|relative, _| {
                if relative == "sub/one" {
                    fs::rename(&sub, &moved).expect("move the directory away");
                    std::os::unix::fs::symlink(&elsewhere, &sub).expect("create a symlink");
                }
            }),
        );

        assert_eq!(names_in(&elsewhere), Vec::<String>::new());
        assert_eq!(
            conflicts(&report),
            [
                ("sub/one", "parent_is_not_a_directory"),
                ("sub/two", "parent_is_not_a_directory"),
            ]
        );
    }

    #[test]
    fn roots_inside_each_other_are_refused() {
        let root = tempfile::tempdir().expect("temporary directory");
        put(root.path(), "outer/inner/precious", "precious");
        put(root.path(), "outer-copy/other", "other");
        let outer = root.path().join("outer");
        let inner = outer.join("inner");
        let missing = outer.join("not/there/yet");
        let detour = outer.join("inner/..");

        for (source, destination) in [
            (&inner, &outer),
            (&outer, &inner),
            (&outer, &outer),
            (&outer, &missing),
            (&outer, &detour),
        ] {
            for options in [
                ReconcileOptions::mirror(true, false),
                ReconcileOptions::sync(true, false),
            ] {
                let result = execute_directory_reconcile(
                    source,
                    destination,
                    options,
                    ExecutePlanOptions::default(),
                );
                assert!(
                    matches!(result, Err(ReconcileError::InvalidArgument { .. })),
                    "{} -> {}: {result:?}",
                    source.display(),
                    destination.display()
                );
            }
        }
        assert_eq!(content(&inner, "precious").as_deref(), Some("precious"));
        assert_eq!(names_in(&outer), ["inner"]);

        // A common beginning of the names does not make one contain the other.
        build_bound_plan(
            &outer,
            &root.path().join("outer-copy"),
            ReconcileOptions::sync(false, true),
        )
        .expect("two separate directories");
    }

    #[cfg(unix)]
    #[test]
    fn a_root_behind_a_symlink_is_recognized() {
        let root = tempfile::tempdir().expect("temporary directory");
        put(root.path(), "outer/inner/precious", "precious");
        let outer = root.path().join("outer");
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&outer, &alias).expect("create a symlink");

        let result = build_bound_plan(
            &outer.join("inner"),
            &alias,
            ReconcileOptions::mirror(true, false),
        );

        assert!(
            matches!(result, Err(ReconcileError::InvalidArgument { .. })),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_entry_is_not_more_open_than_its_source() {
        let folders = Folders::new();
        put(&folders.source, "secrets/key", "key");
        put(&folders.source, "tool", "tool");
        set_mode(&folders.source, "secrets/key", 0o600);
        set_mode(&folders.source, "secrets", 0o700);
        set_mode(&folders.source, "tool", 0o755);

        folders.run(ReconcileOptions::sync(false, false));

        assert_eq!(mode(&folders.destination, "secrets/key"), 0o600);
        assert_eq!(mode(&folders.destination, "secrets"), 0o700);
        // The umask may take bits from the others, but not from the owner.
        assert_eq!(mode(&folders.destination, "tool") & 0o700, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn an_update_keeps_the_permissions_of_the_destination() {
        let folders = Folders::new();
        for (relative, bits) in [("private", 0o600), ("tool", 0o755), ("read-only", 0o444)] {
            put(&folders.source, relative, "new");
            set_mode(&folders.source, relative, 0o644);
            put(&folders.destination, relative, "old");
            set_mode(&folders.destination, relative, bits);
        }

        let report = folders.run(ReconcileOptions::sync(true, false));

        assert_eq!(report.files_updated, 3);
        for (relative, bits) in [("private", 0o600), ("tool", 0o755), ("read-only", 0o444)] {
            assert_eq!(
                content(&folders.destination, relative).as_deref(),
                Some("new")
            );
            assert_eq!(mode(&folders.destination, relative), bits, "{relative}");
        }
    }

    #[test]
    fn a_directory_gives_way_to_a_file_entry_by_entry() {
        let folders = Folders::new();
        put(&folders.source, "place", "file");
        put(&folders.destination, "place/one", "one");
        put(&folders.destination, "place/inner/two", "two");

        let report = folders.run(ReconcileOptions::mirror(true, false));

        assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
        assert!(report.converged);
        assert_eq!(
            content(&folders.destination, "place").as_deref(),
            Some("file")
        );
        assert_eq!(report.entries_deleted, 3);
    }

    #[test]
    fn a_directory_with_something_new_in_it_stays() {
        let folders = Folders::new();
        put(&folders.source, "first", "first");
        put(&folders.source, "place", "file");
        put(&folders.destination, "place/old", "old");
        let destination = folders.destination.clone();

        let report = folders.run_with(
            ReconcileOptions::mirror(true, false),
            Some(&|relative, _| {
                if relative == "first" {
                    put(&destination, "place/new", "new");
                }
            }),
        );

        assert_eq!(conflicts(&report), [("place", "directory_not_empty")]);
        assert_eq!(names_in(&folders.destination.join("place")), ["new"]);
        assert_eq!(
            content(&folders.destination, "place/new").as_deref(),
            Some("new")
        );
    }

    #[test]
    fn a_file_that_appears_or_changes_during_the_copy_stays() {
        let folders = Folders::new();
        put(&folders.source, "created", "source");
        put(&folders.source, "updated", "source");
        put(&folders.destination, "updated", "before");
        let destination = folders.destination.clone();

        let report = folders.run_with(
            ReconcileOptions::sync(true, false),
            Some(&|relative, _| put(&destination, relative, "someone else")),
        );

        assert_eq!(
            conflicts(&report),
            [
                ("created", "destination_appeared"),
                ("updated", "destination_changed_before_update"),
            ]
        );
        assert_eq!(names_in(&folders.destination), ["created", "updated"]);
        for relative in ["created", "updated"] {
            assert_eq!(
                content(&folders.destination, relative).as_deref(),
                Some("someone else")
            );
        }
    }

    #[test]
    fn a_mirror_keeps_what_changed_after_the_plan() {
        let folders = Folders::new();
        put(&folders.source, "first", "first");
        put(&folders.destination, "changed", "before");
        put(&folders.destination, "obsolete", "obsolete");
        let destination = folders.destination.clone();

        let report = folders.run_with(
            ReconcileOptions::mirror(true, false),
            Some(&|_, _| put(&destination, "changed", "after")),
        );

        assert_eq!(conflicts(&report), [("changed", "stale_delete_conflict")]);
        assert_eq!(names_in(&folders.destination), ["changed", "first"]);
        assert_eq!(
            content(&folders.destination, "changed").as_deref(),
            Some("after")
        );
    }

    #[test]
    fn a_file_in_place_of_a_directory_does_not_end_the_run() {
        for options in [
            ReconcileOptions::sync(true, false),
            ReconcileOptions::mirror(false, false),
        ] {
            let folders = Folders::new();
            put(&folders.source, "place/one", "one");
            put(&folders.source, "place/inner/two", "two");
            put(&folders.source, "zebra", "zebra");
            put(&folders.destination, "place", "file");

            let report = folders.run(options);

            assert_eq!(
                conflict_paths(&report),
                ["place", "place/inner", "place/inner/two", "place/one"]
            );
            assert_eq!(
                content(&folders.destination, "place").as_deref(),
                Some("file")
            );
            assert_eq!(
                content(&folders.destination, "zebra").as_deref(),
                Some("zebra")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_backslash_or_a_colon_is_a_part_of_the_name() {
        let folders = Folders::new();
        for relative in ["back\\slash", "c:olon", "dir\\ectory/file"] {
            put(&folders.source, relative, relative);
        }

        let report = folders.run(ReconcileOptions::sync(false, false));

        assert!(report.converged);
        assert_eq!(
            names_in(&folders.destination),
            ["back\\slash", "c:olon", "dir\\ectory"]
        );
        for relative in ["back\\slash", "c:olon", "dir\\ectory/file"] {
            assert_eq!(
                content(&folders.destination, relative).as_deref(),
                Some(relative)
            );
        }
    }

    #[test]
    fn leftovers_of_a_process_with_the_same_id_do_not_stop_a_run() {
        let folders = Folders::new();
        put(&folders.source, "file", "file");
        let next = STAGING_SEQ.load(Ordering::Relaxed);
        for seq in next..next + 512 {
            let leftover = format!(".atp-reconcile-tmp-{}-{seq}", std::process::id());
            put(&folders.destination, &leftover, "leftover");
        }

        folders.run(ReconcileOptions::sync(false, false));

        assert_eq!(
            content(&folders.destination, "file").as_deref(),
            Some("file")
        );
        assert_eq!(names_in(&folders.destination).len(), 513);
    }

    #[test]
    fn leftovers_do_not_stop_the_checkpoint_of_a_watch() {
        let folders = Folders::new();
        let state = folders.root.path().join("state");
        let next = STAGING_SEQ.load(Ordering::Relaxed);
        for seq in next..next + 512 {
            for prefix in [".atp-reconcile-tmp-", ".atp-watch-state-tmp-"] {
                let leftover = format!("{prefix}{}-{seq}", std::process::id());
                put(&state, &leftover, "leftover");
            }
        }
        let mut watch = BoundedDirectoryWatch::open(
            folders.source.clone(),
            folders.destination.clone(),
            ReconcileOptions::sync(false, false),
            4,
            Some(state.join("watch.json")),
        )
        .expect("open the watch");

        watch.run_cycle(None).expect("first cycle");

        let saved = content(&state, "watch.json").expect("checkpoint");
        let saved: WatchCheckpointState = serde_json::from_str(&saved).expect("valid checkpoint");
        assert_eq!(&saved, watch.checkpoint());
        assert_eq!(names_in(&state).len(), 1025);
    }

    #[test]
    fn a_watch_outlives_changes_during_its_scans() {
        let folders = Folders::new();
        put(&folders.source, "steady", "steady");
        let mut watch = BoundedDirectoryWatch::open(
            folders.source.clone(),
            folders.destination.clone(),
            ReconcileOptions::sync(true, false),
            4,
            None,
        )
        .expect("open the watch");
        let stop = std::sync::atomic::AtomicBool::new(false);

        let outcome = std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut version = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    version += 1;
                    put(&folders.source, "draft", &version.to_string());
                    fs::rename(folders.source.join("draft"), folders.source.join("live"))
                        .expect("publish a version");
                }
            });
            let outcome = (0..20).try_for_each(|_| watch.run_cycle(None).map(drop));
            stop.store(true, Ordering::Relaxed);
            outcome
        });

        assert_eq!(outcome, Ok(()));
        let last = watch.run_cycle(None).expect("cycle after the last change");
        assert!(last.converged, "{:?}", last.conflicts);
        assert_eq!(last.cycle, 21);
        assert_eq!(
            content(&folders.destination, "live"),
            content(&folders.source, "live")
        );
        assert_eq!(
            content(&folders.destination, "steady").as_deref(),
            Some("steady")
        );
    }

    #[test]
    fn a_state_file_inside_a_watched_directory_is_refused() {
        let folders = Folders::new();
        for state in [
            folders.source.join("watch.json"),
            folders.destination.join("not/there/yet/watch.json"),
        ] {
            let result = BoundedDirectoryWatch::open(
                folders.source.clone(),
                folders.destination.clone(),
                ReconcileOptions::sync(false, false),
                4,
                Some(state),
            );
            assert!(matches!(
                result,
                Err(ReconcileError::InvalidArgument { .. })
            ));
        }
    }

    #[test]
    fn a_state_file_belongs_to_one_pair_of_directories() {
        let folders = Folders::new();
        let state = folders.root.path().join("watch.json");
        let open = |source: &Path, destination: &Path| {
            BoundedDirectoryWatch::open(
                source.to_path_buf(),
                destination.to_path_buf(),
                ReconcileOptions::sync(false, false),
                4,
                Some(state.clone()),
            )
        };
        let mut watch = open(&folders.source, &folders.destination).expect("open the watch");
        watch.run_cycle(None).expect("first cycle");
        let saved = watch.checkpoint().clone();

        let other = folders.root.path().join("other");
        for (source, destination) in [(&folders.source, &other), (&other, &folders.destination)] {
            assert!(matches!(
                open(source, destination),
                Err(ReconcileError::InvalidArgument { .. })
            ));
        }

        // The same directories by another path, then with the relative paths
        // that earlier versions have saved.
        let detour = folders.destination.join("../source");
        let resumed = open(&detour, &folders.destination).expect("resume the watch");
        assert_eq!(resumed.checkpoint(), &saved_and_pending(&saved));
        let relative = WatchCheckpointState {
            source_root: PathBuf::from("source"),
            destination_root: PathBuf::from("destination"),
            ..saved.clone()
        };
        let relative = serde_json::to_string(&relative).expect("serialize the checkpoint");
        fs::write(&state, relative).expect("write the state file");
        let resumed = open(&folders.source, &folders.destination).expect("resume the watch");
        assert_eq!(resumed.checkpoint(), &saved_and_pending(&saved));
    }

    fn saved_and_pending(saved: &WatchCheckpointState) -> WatchCheckpointState {
        WatchCheckpointState {
            rescan_pending: true,
            ..saved.clone()
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_source_file_that_becomes_a_directory_leaves_no_temporary_file() {
        let folders = Folders::new();
        put(&folders.source, "first", "first");
        put(&folders.source, "second", "second");
        let second = folders.source.join("second");
        let moved = folders.root.path().join("moved");

        let report = folders.run_with(
            ReconcileOptions::sync(false, false),
            Some(&|relative, _| {
                if relative == "first" {
                    fs::rename(&second, &moved).expect("move the file away");
                    fs::create_dir(&second).expect("create a directory");
                }
            }),
        );

        assert_eq!(
            conflicts(&report),
            [("second", "mid_transfer_source_mutation")]
        );
        assert_eq!(names_in(&folders.destination), ["first"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn names_that_differ_only_in_case_are_no_conflict() {
        let files = [
            ("Makefile", "one"),
            ("makefile", "two"),
            ("Src/file", "three"),
            ("src/file", "four"),
        ];
        for options in [
            ReconcileOptions::sync(false, false),
            ReconcileOptions::mirror(true, false),
        ] {
            let folders = Folders::new();
            for (relative, text) in files {
                put(&folders.source, relative, text);
            }

            let first = folders.run(options);
            let second = folders.run(options);

            for report in [&first, &second] {
                assert_eq!(conflicts(report), Vec::<(&str, &str)>::new());
                assert!(report.converged);
            }
            assert_eq!(first.files_created, files.len());
            assert_eq!(second.bytes_transferred, 0);
            for (relative, text) in files {
                assert_eq!(
                    content(&folders.destination, relative).as_deref(),
                    Some(text)
                );
            }
        }
    }

    #[test]
    fn a_directory_tells_whether_its_filesystem_ignores_case() {
        let folders = Folders::new();
        put(&folders.destination, "probe", "probe");
        let expected = folders.destination.join("PROBE").exists();

        assert_eq!(ignores_case(&folders.destination), expected);
        assert_eq!(
            ignores_case(&folders.destination.join("123/not-yet")),
            expected
        );
    }

    #[test]
    fn a_rename_does_not_overwrite_what_appeared_at_its_target() {
        let folders = Folders::new();
        put(&folders.source, "after", "moved");
        put(&folders.destination, "before", "moved");
        let bounds = ReconcileBounds::default();
        let source = capture_directory_snapshot(&folders.source, &bounds, false)
            .expect("snapshot of the source");
        let destination = capture_directory_snapshot(&folders.destination, &bounds, true)
            .expect("snapshot of the destination");
        let plan = plan_from_snapshots(
            source,
            destination.clone(),
            ReconcileOptions::sync(false, false),
        )
        .expect("plan the reconciliation");
        assert_eq!(plan.counts.rename, 1);
        put(&folders.destination, "after", "someone else");

        let mut run = PlanRun::new(&plan, &destination, bounds.max_file_bytes, None);
        run.rename_files().expect("rename phase");

        assert_eq!(run.files_renamed, 0);
        assert_eq!(run.conflicts.len(), 1);
        assert_eq!(run.conflicts[0].kind, "destination_appeared");
        assert_eq!(
            content(&folders.destination, "after").as_deref(),
            Some("someone else")
        );
        assert_eq!(
            content(&folders.destination, "before").as_deref(),
            Some("moved")
        );
    }
}
