//! Transport-agnostic bounded-memory streaming + merkle-digest helpers.
//!
//! These are the load-bearing primitives that let an ATP transport build a
//! transfer manifest, hash file content, and reproduce the canonical flat
//! object-graph merkle root **without ever holding a whole file — let alone a
//! whole transfer — in memory**. Peak resident memory is `O(chunk_size)` for the
//! streaming hash and `O(number_of_entries)` digests for the merkle, never
//! `O(total_bytes)`.
//!
//! They were first written private to [`crate::net::atp::transport_tcp`]
//! (`82f15fb65`, "stream files for O(chunk) memory — beat rsync RSS"). They are
//! extracted here verbatim (byte-identical behavior) so the native QUIC transport
//! (`transport_quic`, epic `b0k8qo` phase B) reuses exactly the same manifest,
//! content-id, and merkle computation — identical roots on both transports — and
//! inherits the same bounded-memory discipline. The existing
//! `atp_tcp_loopback_e2e` / `atp_tcp_bounded_memory` suites plus the in-module
//! differential oracle (owned `ObjectGraph` vs [`flat_merkle_root_from_digests`])
//! pin the byte-identical guarantee.
//!
//! # Error mapping
//!
//! The walk/hash helpers fail closed with a [`StreamingError`] carrying a
//! pre-formatted, source-path-scoped message. A transport maps it into its own
//! taxonomy with a `From` impl — e.g. transport_tcp maps it to
//! `TransportError::Source`, preserving the exact message — so relocating the
//! code changes neither the success path nor the error strings.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::atp::manifest::GraphMerkleV2Hasher;
use crate::atp::object::{
    ContentId, ContentIdHasher, MetadataPolicy, Object, ObjectEdge, ObjectId, ObjectKind,
    ObjectMetadata, PlatformMetadata,
};

/// Failure from a transport-agnostic streaming/walk helper.
///
/// Carries a pre-formatted, source-scoped message (the same string the
/// original transport_tcp helpers embedded in `TransportError::Source`). A
/// transport converts it into its own error type with a `From<StreamingError>`
/// impl, keeping error messages byte-identical to the pre-extraction code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamingError(String);

impl StreamingError {
    /// Wrap an already-formatted, source-scoped failure message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    /// Borrow the failure message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.0
    }

    /// Consume the error, yielding its message (for `From` conversions that wrap
    /// the string in a transport-specific variant without copying).
    #[must_use]
    pub fn into_message(self) -> String {
        self.0
    }
}

impl std::fmt::Display for StreamingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StreamingError {}

/// Per-entry content digests sufficient to reproduce the flat object-graph
/// merkle root without holding any file content in memory.
///
/// The sender fills these while streaming each file off disk; the receiver
/// fills them while streaming incoming chunks. Both then call
/// [`flat_merkle_root_from_digests`].
#[derive(Debug, Clone)]
pub struct EntryDigest {
    /// Transfer-relative path (forward-slash separated).
    pub rel_path: String,
    /// Content length in bytes.
    pub size: u64,
    /// Content-addressed object id (`ContentId::from_bytes` over the content).
    pub content_id: ObjectId,
    /// Plain SHA-256 of the content. Matches the manifest entry hash and the
    /// `Sha256::digest(content)` term the owned-graph merkle hashes per file.
    pub content_sha256: [u8; 32],
}

/// One node in the flattened object graph used for merkle hashing.
enum FlatNode<'a> {
    File {
        size: u64,
        content_sha256: &'a [u8; 32],
    },
    Dir {
        kind: ObjectKind,
        size_bytes: Option<u64>,
        children: Vec<ObjectEdge>,
    },
}

/// Reproduce `MerkleRoot::from_graph` over the flat object graph from per-entry
/// digests alone.
///
/// The hashing is byte-identical to the owned-graph builder, but it never
/// materializes file content, so peak memory is `O(number_of_entries)` digests
/// rather than `O(total_bytes)`. Identical builders on both sides produce
/// identical roots.
#[must_use]
pub fn flat_merkle_root_from_digests(entries: &[EntryDigest]) -> String {
    let mut sorted: Vec<&EntryDigest> = entries.iter().collect();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut objects: BTreeMap<ObjectId, FlatNode<'_>> = BTreeMap::new();
    let mut edges = Vec::with_capacity(sorted.len());
    for entry in sorted {
        // Content-addressed: identical files collapse to one node (idempotent).
        objects
            .entry(entry.content_id.clone())
            .or_insert(FlatNode::File {
                size: entry.size,
                content_sha256: &entry.content_sha256,
            });
        edges.push(ObjectEdge::new(
            entry.content_id.clone(),
            entry.rel_path.clone(),
        ));
    }

    let root = Object::directory(edges);
    objects.insert(
        root.id,
        FlatNode::Dir {
            kind: root.metadata.kind,
            size_bytes: root.metadata.size_bytes,
            children: root.children,
        },
    );

    let mut hasher = Sha256::new();
    for (id, node) in objects {
        hasher.update(id.hash_bytes());
        match node {
            FlatNode::File {
                size,
                content_sha256,
            } => {
                hasher.update([ObjectKind::FileObject as u8]);
                hasher.update(size.to_be_bytes());
                // A file object has no children; its content term is the plain
                // SHA-256 of the bytes, identical to `Sha256::digest(content)`.
                hasher.update(content_sha256);
            }
            FlatNode::Dir {
                kind,
                size_bytes,
                children,
            } => {
                hasher.update([kind as u8]);
                if let Some(size) = size_bytes {
                    hasher.update(size.to_be_bytes());
                }
                let mut child_indices: Vec<usize> = (0..children.len()).collect();
                child_indices.sort_by(|&a, &b| children[a].name.cmp(&children[b].name));
                for idx in child_indices {
                    let edge = &children[idx];
                    hasher.update(edge.name.as_bytes());
                    hasher.update(edge.child_id.hash_bytes());
                    hasher.update([u8::from(edge.is_symlink)]);
                    if let Some(target) = &edge.symlink_target {
                        hasher.update(target.as_os_str().as_encoded_bytes());
                    }
                }
            }
        }
    }

    hex_encode(&hasher.finalize())
}

/// Compute the flat object-graph merkle root from in-memory `(rel_path, bytes)`
/// slices.
///
/// This is useful for tests, golden vectors, and callers that already hold
/// content; streaming transports should prefer
/// [`flat_merkle_root_from_digests`].
#[must_use]
pub fn flat_merkle_root_from_slices<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> String {
    let digests: Vec<EntryDigest> = entries
        .into_iter()
        .map(|(rel_path, bytes)| EntryDigest {
            rel_path: rel_path.to_string(),
            size: bytes.len() as u64,
            content_id: ObjectId::content(ContentId::from_bytes(bytes)),
            content_sha256: Sha256::digest(bytes).into(),
        })
        .collect();
    flat_merkle_root_from_digests(&digests)
}

/// Compute the v2 flat object-graph commitment without materializing content.
///
/// Uses the same domain-separated, length-prefixed transcript as
/// [`crate::atp::manifest::MerkleRoot::from_graph_v2`], including the root set,
/// typed object ids, metadata, edge boundaries and optional content digests.
/// Memory remains `O(number_of_entries)` regardless of content sizes. Legacy
/// transfer identities continue to use [`flat_merkle_root_from_digests`].
///
/// # Errors
///
/// Rejects duplicate paths, non-content-addressed file ids, and contradictory
/// size or SHA-256 claims for a shared content id. Silently keeping the first
/// such claim would leave part of the supplied transfer outside the commitment.
pub fn flat_merkle_root_v2_from_digests(entries: &[EntryDigest]) -> Result<String, StreamingError> {
    let mut sorted: Vec<&EntryDigest> = entries.iter().collect();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let mut files: BTreeMap<&ObjectId, &EntryDigest> = BTreeMap::new();
    let mut edges = Vec::with_capacity(sorted.len());
    let mut previous_path = None;
    for entry in sorted {
        if previous_path == Some(entry.rel_path.as_str()) {
            return Err(StreamingError::new(format!(
                "duplicate path in v2 Merkle commitment: {}",
                entry.rel_path
            )));
        }
        previous_path = Some(entry.rel_path.as_str());
        if !entry.content_id.is_content_addressed() {
            return Err(StreamingError::new(format!(
                "non-content-addressed file in v2 Merkle commitment: {}",
                entry.rel_path
            )));
        }
        if let Some(previous) = files.get(&entry.content_id) {
            if previous.size != entry.size || previous.content_sha256 != entry.content_sha256 {
                return Err(StreamingError::new(format!(
                    "conflicting content digests in v2 Merkle commitment: {}",
                    entry.rel_path
                )));
            }
        } else {
            files.insert(&entry.content_id, entry);
        }
        edges.push(ObjectEdge::new(
            entry.content_id.clone(),
            entry.rel_path.clone(),
        ));
    }

    let root = Object::directory(edges);
    let mut hasher = GraphMerkleV2Hasher::new(std::slice::from_ref(&root.id), files.len() + 1);
    // ObjectId orders Content before Manifest. Every file was checked above,
    // so this is the same object order as the owned graph's BTreeMap.
    for (id, entry) in files {
        let metadata = ObjectMetadata {
            kind: ObjectKind::FileObject,
            size_bytes: Some(entry.size),
            platform: PlatformMetadata::default(),
            application: None,
        };
        hasher.object(id, &metadata, &[], Some((entry.size, entry.content_sha256)));
    }
    hasher.object(&root.id, &root.metadata, &root.children, None);
    Ok(hasher.finish().to_hex())
}

/// Compute a v2 flat graph commitment from content already held in memory.
///
/// Streaming callers should use [`flat_merkle_root_v2_from_digests`] instead.
///
/// # Errors
///
/// Returns an error for duplicate paths or inconsistent content identities.
pub fn flat_merkle_root_v2_from_slices<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<String, StreamingError> {
    let digests: Vec<EntryDigest> = entries
        .into_iter()
        .map(|(rel_path, bytes)| EntryDigest {
            rel_path: rel_path.to_string(),
            size: bytes.len() as u64,
            content_id: ObjectId::content(ContentId::from_bytes(bytes)),
            content_sha256: Sha256::digest(bytes).into(),
        })
        .collect();
    flat_merkle_root_v2_from_digests(&digests)
}

/// Lowercase hex encoding, two chars per byte. Shared so the merkle root and any
/// transport's per-entry SHA-256 comparison render identically.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0x0f), 16).unwrap_or('0'));
    }
    out
}

/// One source file discovered by [`collect_entries`]: its transfer-relative
/// path and absolute on-disk path.
///
/// Crucially this carries no content: files are streamed off disk later (size is
/// computed during the streaming hash pass), never slurped into RAM.
#[derive(Debug, Clone)]
pub struct SourceEntry {
    /// Transfer-relative path (forward-slash separated).
    pub rel_path: String,
    /// Absolute on-disk path the bytes are streamed from.
    pub abs_path: PathBuf,
}

/// Walk a path into [`SourceEntry`] metadata (paths only). A single file yields
/// one entry keyed by its file name.
///
/// A directory yields one entry per regular file keyed by path relative to the
/// directory. No bytes are read here.
///
/// Returns `(root_name, is_directory, entries)`.
///
/// # Errors
///
/// Returns [`StreamingError`] if `root` cannot be stat'd, a directory cannot be
/// read, or `root` is neither a regular file nor a directory.
pub async fn collect_entries(
    root: &Path,
) -> Result<(String, bool, Vec<SourceEntry>), StreamingError> {
    collect_entries_with_policy(root, &MetadataPolicy::default()).await
}

/// Policy-aware source walk used by metadata-preserving transports.
///
/// Symbolic links are emitted as leaves when preservation is enabled. Other
/// reparse points and links disallowed by policy fail closed before traversal.
/// Root inspection and bounded directory batches observe ambient I/O authority
/// and cancellation while waiting. This includes single-file and preserved-link
/// roots. Cancellation masks are respected; a submitted filesystem operation
/// may still finish after its wait is abandoned. Traversal is iterative and
/// returned entry paths remain sorted. This is not an atomic filesystem snapshot.
pub async fn collect_entries_with_policy(
    root: &Path,
    policy: &MetadataPolicy,
) -> Result<(String, bool, Vec<SourceEntry>), StreamingError> {
    collect_entries_with_policy_filtered(root, policy, &super::FilterSet::new()).await
}

/// Discover selected source entries, pruning excluded directories before descent.
///
/// Patterns match paths relative to a directory source, or the basename of a
/// single-file source. Filtering precedes portable-name validation of child
/// entries, metadata capture, and content reads. Selected physical empty
/// directories remain entries; directories emptied only by exclusions do not.
///
/// # Errors
///
/// Returns the same source errors as [`collect_entries_with_policy`] for selected
/// paths, or an error when an explicitly named single-file source is excluded.
pub async fn collect_entries_with_policy_filtered(
    root: &Path,
    policy: &MetadataPolicy,
    filter: &super::FilterSet,
) -> Result<(String, bool, Vec<SourceEntry>), StreamingError> {
    super::source_root::collect_entries_with_policy(root, policy, filter).await
}

/// Stream a file off disk, computing its size, content id, and plain SHA-256
/// without materializing the file. `buf.len()` bounds each batch (up to 128 KiB).
///
/// The borrowed-scratch API is retained for existing transport callers. Its
/// contents are unspecified; one bounded owned scratch allocation is reused by
/// the blocking jobs instead of allocating and copying on every async read.
/// Opening, the first reads and a short file's EOF share one job. Both digest
/// updates run on that worker, with at most 64 read attempts per batch.
/// Dropping the future prevents later batches, but cannot preempt a running
/// filesystem syscall.
///
/// # Errors
///
/// Returns [`StreamingError`] if the buffer is empty, the file cannot be opened,
/// the caller lacks ambient I/O authority, or a read fails.
pub async fn hash_file_streaming(
    path: &Path,
    buf: &mut [u8],
) -> Result<(u64, ObjectId, [u8; 32]), StreamingError> {
    super::file_hash::hash_file_batched(path, buf.len()).await
}

/// One source file's digest in progress, for a caller on the blocking pool
/// (br-asupersync-dfdwyt).
///
/// It hashes what [`hash_file_streaming`] hashes. A caller can finish many
/// small files in one pool task, and spread a large one over several tasks
/// with a bounded number of bytes each, so a dropped transfer stops reading
/// within one task.
pub(crate) struct SyncFileHash {
    file: std::fs::File,
    sha: Sha256,
    cid: ContentIdHasher,
    size: u64,
}

impl SyncFileHash {
    /// Opens `path` for hashing. The caller checks the ambient-I/O gate
    /// first, as [`crate::fs::File::open`] does.
    ///
    /// # Errors
    ///
    /// Returns [`StreamingError`] if the file cannot be opened.
    pub(crate) fn open(path: &Path) -> Result<Self, StreamingError> {
        let file = std::fs::File::open(path)
            .map_err(|e| StreamingError::new(format!("{}: {e}", path.display())))?;
        Ok(Self {
            file,
            sha: Sha256::new(),
            cid: ContentId::streaming(),
            size: 0,
        })
    }

    /// Reads up to `buf.len()` more bytes of the file at `path` and hashes
    /// them: `Ok(0)` at the end of the file. A read interrupted by a signal
    /// is retried.
    ///
    /// # Errors
    ///
    /// Returns [`StreamingError`] if a read fails.
    pub(crate) fn read_some(
        &mut self,
        path: &Path,
        buf: &mut [u8],
    ) -> Result<usize, StreamingError> {
        use std::io::Read;

        loop {
            match self.file.read(buf) {
                Ok(n) => {
                    self.sha.update(&buf[..n]);
                    self.cid.update(&buf[..n]);
                    self.size = self.size.saturating_add(n as u64);
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(StreamingError::new(format!("{}: {e}", path.display()))),
            }
        }
    }

    /// Bytes hashed so far.
    #[cfg(test)]
    pub(crate) const fn size(&self) -> u64 {
        self.size
    }

    /// The size, content id and SHA-256 of the bytes read.
    pub(crate) fn finish(self) -> (u64, ObjectId, [u8; 32]) {
        let content_sha256: [u8; 32] = self.sha.finalize().into();
        (
            self.size,
            ObjectId::content(self.cid.finalize()),
            content_sha256,
        )
    }
}

/// Incremental receive-side state for one staged manifest entry.
///
/// Transports use this while writing incoming chunks to disk. It keeps only
/// per-entry counters and hash state in memory, so the caller can verify the
/// entry digest after the final chunk without materializing the entry bytes.
pub struct StagedEntryReceive {
    /// Staging file path for this entry.
    pub staging_path: PathBuf,
    /// Bytes accepted for this entry so far.
    pub bytes_written: u64,
    /// Whether a non-empty staging file has been created by incoming data.
    pub created: bool,
    sha: Sha256,
    cid: ContentIdHasher,
}

impl StagedEntryReceive {
    /// Build an empty receive state for `staging_path`.
    #[must_use]
    pub fn new(staging_path: PathBuf) -> Self {
        Self {
            staging_path,
            bytes_written: 0,
            created: false,
            sha: Sha256::new(),
            cid: ContentId::streaming(),
        }
    }

    /// Mark that the caller has created the staging file for this entry.
    pub fn mark_created(&mut self) {
        self.created = true;
    }

    /// Fold one received chunk into the incremental SHA-256, content id, and
    /// byte counter. The caller remains responsible for enforcing offsets and
    /// manifest size limits before accepting the chunk.
    pub fn update_with_chunk(&mut self, chunk: &[u8]) {
        self.sha.update(chunk);
        self.cid.update(chunk);
        self.bytes_written = self.bytes_written.saturating_add(chunk.len() as u64);
    }

    /// Finalize the staged entry into the shared merkle digest plus the staging
    /// path and `created` flag the caller still needs for commit handling.
    #[must_use]
    pub fn finalize(self, rel_path: String) -> (EntryDigest, PathBuf, bool) {
        let content_sha256: [u8; 32] = self.sha.finalize().into();
        let content_id = ObjectId::content(self.cid.finalize());
        (
            EntryDigest {
                rel_path,
                size: self.bytes_written,
                content_id,
                content_sha256,
            },
            self.staging_path,
            self.created,
        )
    }
}

#[cfg(test)]
#[path = "streaming_inline_tests.rs"]
mod tests;
