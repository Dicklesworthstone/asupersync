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
//! - **Bounded `watch`** funnels filesystem observations through a finite event
//!   queue; queue overflows, mid-transfer mutations, or restart recovery set a
//!   bounded rescan flag and drive byte-for-byte convergence once inputs
//!   stabilize.

#![forbid(unsafe_code)]

use crate::atp::sync::{
    ConflictPolicy, DeletePolicy, DestructiveAuthorization, DirectoryEntryKind,
    DirectoryEntryMetadata, DirectoryManifest, DirectoryManifestEntry, DirectoryPath,
    DirectorySyncAction, DirectorySyncMode, DirectorySyncPlan,
    DirectorySyncPolicy, PathNormalizationRules, PermissionPolicy, RenamePolicy, SymlinkPolicy,
    plan_directory_sync,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Schema identifier for bound directory reconciliation plans and execution reports.
pub const DIRECTORY_RECONCILE_SCHEMA_VERSION: &str = "atp-dir-reconcile-v1";

static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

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
        let rules = PathNormalizationRules::default();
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

    let mut dir_entries: Vec<fs::DirEntry> = fs::read_dir(current)
        .map_err(|err| ReconcileError::Io {
            path: current.display().to_string(),
            detail: err.to_string(),
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| ReconcileError::Io {
            path: current.display().to_string(),
            detail: err.to_string(),
        })?;
    dir_entries.sort_by_key(fs::DirEntry::file_name);

    for entry in dir_entries {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip internal atomic staging temp files created by reconcile itself.
        if name_str.starts_with(".atp-reconcile-tmp-") {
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

        let meta = fs::symlink_metadata(&abs_path).map_err(|err| ReconcileError::Io {
            path: abs_path.display().to_string(),
            detail: err.to_string(),
        })?;
        let ft = meta.file_type();

        if ft.is_symlink() {
            let target = fs::read_link(&abs_path)
                .map(|p| p.display().to_string())
                .unwrap_or_default();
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
            let (size, digest) = hash_regular_file(&abs_path, bounds.max_file_bytes)?;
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
    let mut file = File::open(path).map_err(|err| ReconcileError::Io {
        path: path.display().to_string(),
        detail: err.to_string(),
    })?;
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
    let source_snapshot = capture_directory_snapshot(source_root, &options.bounds, false)?;
    let destination_snapshot = capture_directory_snapshot(destination_root, &options.bounds, true)?;
    plan_from_snapshots(source_snapshot, destination_snapshot, options)
}

/// Build a [`BoundDirectoryPlan`] purely from already-captured snapshots.
pub fn plan_from_snapshots(
    source_snapshot: DirectorySnapshot,
    destination_snapshot: DirectorySnapshot,
    options: ReconcileOptions,
) -> Result<BoundDirectoryPlan, ReconcileError> {
    let ambiguous_digests = collect_ambiguous_digests(&source_snapshot, &destination_snapshot);
    let source_manifest = source_snapshot.to_manifest(&ambiguous_digests)?;
    let destination_manifest = destination_snapshot.to_manifest(&ambiguous_digests)?;
    let policy = options.to_sync_policy();

    let raw_plan: DirectorySyncPlan =
        plan_directory_sync(&source_manifest, &destination_manifest, policy);

    let mut counts = PlanActionCounts::default();
    let mut planned_transfer_bytes = 0u64;
    let mut decisions = Vec::with_capacity(raw_plan.decisions.len());

    for raw in &raw_plan.decisions {
        let path_str = raw.path.as_str().to_string();
        let src_entry = source_snapshot.entries.get(&path_str);
        let dst_entry = destination_snapshot.entries.get(&path_str);

        // Guard against silent file<->directory type-clash overwrite in non-mirror sync.
        let (effective_action, effective_reason, effective_authorized) =
            if options.mode == ReconcileMode::Sync
                && matches!(raw.action, DirectorySyncAction::Update)
                && matches!(
                    (src_entry.map(|e| e.kind), dst_entry.map(|e| e.kind)),
                    (Some(DirectoryEntryKind::File), Some(DirectoryEntryKind::Directory))
                        | (Some(DirectoryEntryKind::Directory), Some(DirectoryEntryKind::File))
                )
            {
                (
                    DirectorySyncAction::Conflict,
                    "type_mismatch_preserved_in_sync".to_string(),
                    true,
                )
            } else {
                (raw.action, raw.reason.clone(), raw.authorized)
            };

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

    let mut effects = Vec::new();
    let mut conflicts = Vec::new();
    let mut bytes_transferred = 0u64;
    let mut files_created = 0usize;
    let mut files_updated = 0usize;
    let mut files_renamed = 0usize;
    let mut entries_deleted = 0usize;
    let mut entries_preserved = 0usize;

    // Phase 1: Create directories first (shallowest to deepest), and in Mirror
    // mode with --allow-deletes also handle file -> directory replacements.
    let mut dir_creates: Vec<&PlannedDecision> = fresh_plan
        .decisions
        .iter()
        .filter(|d| matches!(d.action.as_str(), "create" | "update") && d.entry_kind == "directory")
        .collect();
    dir_creates.sort_by_key(|d| d.path.matches('/').count());
    for dec in dir_creates {
        let dst_path = join_relative(&fresh_plan.destination_root, &dec.path);
        if let Ok(meta) = fs::symlink_metadata(&dst_path)
            && !meta.file_type().is_dir()
        {
            if fresh_plan.mode == ReconcileMode::Mirror && fresh_plan.allow_deletes {
                fs::remove_file(&dst_path).map_err(|err| ReconcileError::Io {
                    path: dst_path.display().to_string(),
                    detail: err.to_string(),
                })?;
            } else {
                conflicts.push(ReconcileConflict {
                    path: dec.path.clone(),
                    kind: "type_mismatch".to_string(),
                    detail: "destination is a non-directory; refusing replacement without mirror --allow-deletes".to_string(),
                    expected_sha256: None,
                    observed_sha256: dec.destination_sha256.clone(),
                });
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: dec.action.clone(),
                    status: "conflict".to_string(),
                    bytes_written: 0,
                    verified_sha256: None,
                    detail: Some("destination file vs source directory conflict preserved".to_string()),
                });
                continue;
            }
        }
        fs::create_dir_all(&dst_path).map_err(|err| ReconcileError::Io {
            path: dst_path.display().to_string(),
            detail: err.to_string(),
        })?;
        effects.push(AppliedEffect {
            path: dec.path.clone(),
            from_path: None,
            action: dec.action.clone(),
            status: "applied".to_string(),
            bytes_written: 0,
            verified_sha256: None,
            detail: Some("created directory".to_string()),
        });
    }

    // Phase 2: Apply renames (verified against snapshot digest before rename).
    for dec in fresh_plan.decisions.iter().filter(|d| d.action == "rename") {
        let Some(from_rel) = dec.from_path.as_deref() else {
            continue;
        };
        let from_abs = join_relative(&fresh_plan.destination_root, from_rel);
        let to_abs = join_relative(&fresh_plan.destination_root, &dec.path);
        if let Some(parent) = to_abs.parent() {
            fs::create_dir_all(parent).map_err(|err| ReconcileError::Io {
                path: parent.display().to_string(),
                detail: err.to_string(),
            })?;
        }
        // Verify source and destination-old content still match snapshot before renaming.
        let expected_sha = dec.source_sha256.as_deref();
        let observed_dst = hash_regular_file(&from_abs, bounds.max_file_bytes)
            .ok()
            .map(|(_, h)| h);
        if expected_sha.is_some() && observed_dst.as_deref() != expected_sha {
            conflicts.push(ReconcileConflict {
                path: dec.path.clone(),
                kind: "stale_rename_source".to_string(),
                detail: format!("destination entry '{from_rel}' changed before rename"),
                expected_sha256: expected_sha.map(ToOwned::to_owned),
                observed_sha256: observed_dst,
            });
            effects.push(AppliedEffect {
                path: dec.path.clone(),
                from_path: Some(from_rel.to_string()),
                action: "rename".to_string(),
                status: "conflict".to_string(),
                bytes_written: 0,
                verified_sha256: None,
                detail: Some("aborted rename due to destination change".to_string()),
            });
            continue;
        }
        fs::rename(&from_abs, &to_abs).map_err(|err| ReconcileError::Io {
            path: to_abs.display().to_string(),
            detail: err.to_string(),
        })?;
        files_renamed += 1;
        effects.push(AppliedEffect {
            path: dec.path.clone(),
            from_path: Some(from_rel.to_string()),
            action: "rename".to_string(),
            status: "applied".to_string(),
            bytes_written: 0,
            verified_sha256: expected_sha.map(ToOwned::to_owned),
            detail: Some(format!("renamed from '{from_rel}'")),
        });
    }

    // Phase 3: Apply file creates and updates via verified atomic staging.
    for dec in fresh_plan
        .decisions
        .iter()
        .filter(|d| matches!(d.action.as_str(), "create" | "update") && d.entry_kind != "directory")
    {
        let src_abs = join_relative(&fresh_plan.source_root, &dec.path);
        let dst_abs = join_relative(&fresh_plan.destination_root, &dec.path);

        // If Mirror mode replaces a directory with a file, remove the empty/stale
        // directory subtree only when mirror + allow_deletes authorized it.
        if let Ok(dst_meta) = fs::symlink_metadata(&dst_abs)
            && dst_meta.file_type().is_dir()
        {
            if fresh_plan.mode == ReconcileMode::Mirror && fresh_plan.allow_deletes {
                fs::remove_dir_all(&dst_abs).map_err(|err| ReconcileError::Io {
                    path: dst_abs.display().to_string(),
                    detail: err.to_string(),
                })?;
            } else {
                conflicts.push(ReconcileConflict {
                    path: dec.path.clone(),
                    kind: "type_mismatch".to_string(),
                    detail: "destination is a directory; refusing overwrite without mirror --allow-deletes".to_string(),
                    expected_sha256: dec.source_sha256.clone(),
                    observed_sha256: None,
                });
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: dec.action.clone(),
                    status: "conflict".to_string(),
                    bytes_written: 0,
                    verified_sha256: None,
                    detail: Some("destination directory conflict preserved".to_string()),
                });
                continue;
            }
        }

        // For updates, confirm destination file has not mutated since snapshot capture.
        if dec.action == "update"
            && let Some(expected_dst_sha) = dec.destination_sha256.as_deref()
            && dst_abs.is_file()
        {
            let (_, current_dst_sha) = hash_regular_file(&dst_abs, bounds.max_file_bytes)?;
            if current_dst_sha != expected_dst_sha {
                conflicts.push(ReconcileConflict {
                    path: dec.path.clone(),
                    kind: "destination_changed_before_update".to_string(),
                    detail: "destination file changed after plan capture; refusing overwrite"
                        .to_string(),
                    expected_sha256: Some(expected_dst_sha.to_string()),
                    observed_sha256: Some(current_dst_sha),
                });
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: dec.action.clone(),
                    status: "conflict".to_string(),
                    bytes_written: 0,
                    verified_sha256: None,
                    detail: Some("destination mutated since snapshot".to_string()),
                });
                continue;
            }
        }

        match copy_verified_detecting_source_mutation(
            &dec.path,
            &src_abs,
            &dst_abs,
            dec.source_sha256.as_deref(),
            bounds.max_file_bytes,
            exec_opts.mid_transfer_hook,
        )? {
            CopyOutcome::Published { bytes, sha256 } => {
                bytes_transferred = bytes_transferred.saturating_add(bytes);
                if dec.action == "create" {
                    files_created += 1;
                } else {
                    files_updated += 1;
                }
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: dec.action.clone(),
                    status: "applied".to_string(),
                    bytes_written: bytes,
                    verified_sha256: Some(sha256),
                    detail: None,
                });
            }
            CopyOutcome::MidTransferSourceMutation {
                expected_sha256,
                observed_sha256,
            } => {
                conflicts.push(ReconcileConflict {
                    path: dec.path.clone(),
                    kind: "mid_transfer_source_mutation".to_string(),
                    detail: "source file changed while transferring; staged bytes discarded and rescan required".to_string(),
                    expected_sha256: Some(expected_sha256),
                    observed_sha256: Some(observed_sha256),
                });
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: dec.action.clone(),
                    status: "conflict".to_string(),
                    bytes_written: 0,
                    verified_sha256: None,
                    detail: Some("aborted mid-transfer due to source mutation".to_string()),
                });
            }
        }
    }

    // Phase 4: Apply explicit deletions ONLY in Mirror mode with allow_deletes.
    // Remove files/symlinks first, then directories deepest-first.
    if fresh_plan.mode == ReconcileMode::Mirror && fresh_plan.allow_deletes {
        let mut deletes: Vec<&PlannedDecision> = fresh_plan
            .decisions
            .iter()
            .filter(|d| d.action == "delete")
            .collect();
        deletes.sort_by(|a, b| {
            let a_is_dir = u8::from(a.entry_kind == "directory");
            let b_is_dir = u8::from(b.entry_kind == "directory");
            a_is_dir
                .cmp(&b_is_dir)
                .then_with(|| b.path.matches('/').count().cmp(&a.path.matches('/').count()))
                .then_with(|| a.path.cmp(&b.path))
        });
        for dec in deletes {
            let dst_abs = join_relative(&fresh_plan.destination_root, &dec.path);
            let Ok(meta) = fs::symlink_metadata(&dst_abs) else {
                continue;
            };
            if meta.file_type().is_file() {
                // Re-verify exact digest before deleting so a concurrent write is never lost.
                if let Some(expected_sha) = dec.destination_sha256.as_deref() {
                    let (_, observed_sha) = hash_regular_file(&dst_abs, bounds.max_file_bytes)?;
                    if observed_sha != expected_sha {
                        conflicts.push(ReconcileConflict {
                            path: dec.path.clone(),
                            kind: "stale_delete_conflict".to_string(),
                            detail: "destination file changed before deletion; refusing removal"
                                .to_string(),
                            expected_sha256: Some(expected_sha.to_string()),
                            observed_sha256: Some(observed_sha),
                        });
                        effects.push(AppliedEffect {
                            path: dec.path.clone(),
                            from_path: None,
                            action: "delete".to_string(),
                            status: "conflict".to_string(),
                            bytes_written: 0,
                            verified_sha256: None,
                            detail: Some("refused deletion of mutated file".to_string()),
                        });
                        continue;
                    }
                }
                fs::remove_file(&dst_abs).map_err(|err| ReconcileError::Io {
                    path: dst_abs.display().to_string(),
                    detail: err.to_string(),
                })?;
                entries_deleted += 1;
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: "delete".to_string(),
                    status: "applied".to_string(),
                    bytes_written: 0,
                    verified_sha256: dec.destination_sha256.clone(),
                    detail: Some("deleted destination-only file".to_string()),
                });
            } else if meta.file_type().is_symlink() {
                fs::remove_file(&dst_abs).map_err(|err| ReconcileError::Io {
                    path: dst_abs.display().to_string(),
                    detail: err.to_string(),
                })?;
                entries_deleted += 1;
                effects.push(AppliedEffect {
                    path: dec.path.clone(),
                    from_path: None,
                    action: "delete".to_string(),
                    status: "applied".to_string(),
                    bytes_written: 0,
                    verified_sha256: None,
                    detail: Some("deleted destination-only symlink".to_string()),
                });
            } else if meta.file_type().is_dir() {
                match fs::remove_dir(&dst_abs) {
                    Ok(()) => {
                        entries_deleted += 1;
                        effects.push(AppliedEffect {
                            path: dec.path.clone(),
                            from_path: None,
                            action: "delete".to_string(),
                            status: "applied".to_string(),
                            bytes_written: 0,
                            verified_sha256: None,
                            detail: Some("deleted destination-only directory".to_string()),
                        });
                    }
                    Err(err) => {
                        conflicts.push(ReconcileConflict {
                            path: dec.path.clone(),
                            kind: "directory_not_empty".to_string(),
                            detail: format!("refused removing non-empty directory: {err}"),
                            expected_sha256: None,
                            observed_sha256: None,
                        });
                        effects.push(AppliedEffect {
                            path: dec.path.clone(),
                            from_path: None,
                            action: "delete".to_string(),
                            status: "conflict".to_string(),
                            bytes_written: 0,
                            verified_sha256: None,
                            detail: Some("directory not empty".to_string()),
                        });
                    }
                }
            }
        }
    }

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
        effects,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        converged,
        explanation: fresh_plan.explanation,
    })
}

enum CopyOutcome {
    Published {
        bytes: u64,
        sha256: String,
    },
    MidTransferSourceMutation {
        expected_sha256: String,
        observed_sha256: String,
    },
}

fn copy_verified_detecting_source_mutation(
    rel_path: &str,
    src_abs: &Path,
    dst_abs: &Path,
    expected_sha: Option<&str>,
    max_file_bytes: u64,
    mid_transfer_hook: Option<&dyn Fn(&str, &Path)>,
) -> Result<CopyOutcome, ReconcileError> {
    if let Some(parent) = dst_abs.parent() {
        fs::create_dir_all(parent).map_err(|err| ReconcileError::Io {
            path: parent.display().to_string(),
            detail: err.to_string(),
        })?;
    }

    let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".atp-reconcile-tmp-{}-{seq}", std::process::id());
    let tmp_path = dst_abs
        .parent()
        .map_or_else(|| PathBuf::from(&tmp_name), |p| p.join(&tmp_name));

    let (copied_bytes, copied_sha) = {
        let mut reader = File::open(src_abs).map_err(|err| ReconcileError::Io {
            path: src_abs.display().to_string(),
            detail: err.to_string(),
        })?;
        let mut writer = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| ReconcileError::Io {
                path: tmp_path.display().to_string(),
                detail: err.to_string(),
            })?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf).map_err(|err| ReconcileError::Io {
                path: src_abs.display().to_string(),
                detail: err.to_string(),
            })?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > max_file_bytes {
                let _ = fs::remove_file(&tmp_path);
                return Err(ReconcileError::LimitExceeded {
                    limit: "max_file_bytes".to_string(),
                    path: rel_path.to_string(),
                    detail: format!("file grew past max_file_bytes ({max_file_bytes})"),
                });
            }
            hasher.update(&buf[..n]);
            writer.write_all(&buf[..n]).map_err(|err| {
                let _ = fs::remove_file(&tmp_path);
                ReconcileError::Io {
                    path: tmp_path.display().to_string(),
                    detail: err.to_string(),
                }
            })?;
        }
        writer.sync_all().map_err(|err| {
            let _ = fs::remove_file(&tmp_path);
            ReconcileError::Io {
                path: tmp_path.display().to_string(),
                detail: err.to_string(),
            }
        })?;
        (total, hex::encode(hasher.finalize()))
    };

    // Invoke optional mid-transfer test hook right before final source verification & publish.
    if let Some(hook) = mid_transfer_hook {
        hook(rel_path, src_abs);
    }

    // Re-hash source file after streaming to catch mid-transfer edits deterministically.
    let (_, post_src_sha) = match hash_regular_file(src_abs, max_file_bytes) {
        Ok(pair) => pair,
        Err(_) => {
            let _ = fs::remove_file(&tmp_path);
            return Ok(CopyOutcome::MidTransferSourceMutation {
                expected_sha256: expected_sha.unwrap_or(&copied_sha).to_string(),
                observed_sha256: "missing_or_unreadable_during_transfer".to_string(),
            });
        }
    };

    let baseline_sha = expected_sha.unwrap_or(&copied_sha);
    if copied_sha != baseline_sha || post_src_sha != baseline_sha {
        let _ = fs::remove_file(&tmp_path);
        return Ok(CopyOutcome::MidTransferSourceMutation {
            expected_sha256: baseline_sha.to_string(),
            observed_sha256: post_src_sha,
        });
    }

    fs::rename(&tmp_path, dst_abs).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        ReconcileError::Io {
            path: dst_abs.display().to_string(),
            detail: err.to_string(),
        }
    })?;
    Ok(CopyOutcome::Published {
        bytes: copied_bytes,
        sha256: copied_sha,
    })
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
    pub source_root: PathBuf,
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
    pub bytes_transferred: u64,
    pub conflicts: Vec<ReconcileConflict>,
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
            loaded.rescan_pending = true;
            (loaded, true)
        } else {
            (
                WatchCheckpointState {
                    schema_version: DIRECTORY_RECONCILE_SCHEMA_VERSION.to_string(),
                    mode: options.mode,
                    source_root: source_root.clone(),
                    destination_root: destination_root.clone(),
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

        let exec_report = execute_directory_reconcile(
            &self.source_root,
            &self.destination_root,
            self.options,
            ExecutePlanOptions {
                expected_plan_id: None,
                mid_transfer_hook,
            },
        )?;

        self.checkpoint.cycles_completed = self.checkpoint.cycles_completed.saturating_add(1);
        self.checkpoint.last_source_snapshot_hash = Some(exec_report.source_snapshot_hash.clone());
        self.checkpoint.last_destination_snapshot_hash =
            Some(exec_report.destination_snapshot_hash_after.clone());
        // If any conflict (e.g. mid-transfer source mutation) occurred, keep rescan armed!
        self.rescan_required = !exec_report.conflicts.is_empty() || !exec_report.converged;
        self.checkpoint.rescan_pending = self.rescan_required;
        self.checkpoint.updated_at_epoch_secs = now_epoch_secs();
        self.persist_checkpoint()?;

        Ok(WatchCycleReport {
            cycle: self.checkpoint.cycles_completed,
            trigger: trigger.to_string(),
            bounded_rescan_executed,
            queue_overflows: self.checkpoint.queue_overflows_total,
            dropped_events: dropped,
            events_drained: drained,
            plan_id: exec_report.plan_id,
            source_snapshot_hash: exec_report.source_snapshot_hash,
            destination_snapshot_hash_after: exec_report.destination_snapshot_hash_after,
            bytes_transferred: exec_report.bytes_transferred,
            conflicts: exec_report.conflicts,
            converged: exec_report.converged,
        })
    }

    /// Run a bounded number of watch polling cycles (for CLI `atp watch`).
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
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| ReconcileError::Io {
                path: parent.display().to_string(),
                detail: err.to_string(),
            })?;
        }
        let bytes = serde_json::to_vec_pretty(&self.checkpoint).map_err(|err| {
            ReconcileError::Io {
                path: path.display().to_string(),
                detail: format!("serialize watch checkpoint: {err}"),
            }
        })?;
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(
            ".atp-watch-state-tmp-{}-{seq}",
            std::process::id()
        ));
        {
            let mut f = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp)
                .map_err(|err| ReconcileError::Io {
                    path: tmp.display().to_string(),
                    detail: err.to_string(),
                })?;
            f.write_all(&bytes).map_err(|err| ReconcileError::Io {
                path: tmp.display().to_string(),
                detail: err.to_string(),
            })?;
            f.sync_all().map_err(|err| ReconcileError::Io {
                path: tmp.display().to_string(),
                detail: err.to_string(),
            })?;
        }
        fs::rename(&tmp, path).map_err(|err| {
            let _ = fs::remove_file(&tmp);
            ReconcileError::Io {
                path: path.display().to_string(),
                detail: err.to_string(),
            }
        })?;
        Ok(())
    }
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
