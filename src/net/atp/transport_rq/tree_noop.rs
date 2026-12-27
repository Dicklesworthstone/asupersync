//! Signed zero-payload completion for regular-file RQ directory trees.

use super::{
    BTreeMap, Cx, DeferredParentSyncs, DeltaObjectRequest, DeltaWireMode, EntryDigest,
    EntryMetadata, FileKind, Frame, FrameType, Hello, Path, PathBuf, RQ_MERKLE_AUTH_EXTENSION,
    RQ_STREAM_HASH_BUFFER_SIZE, RqConfig, RqDeltaSessionContext, RqError, SecurityContext,
    TransferManifest, TransferNonce, flat_merkle_root_from_digests, hash_file_streaming,
    hex_encode, join_relative, json_frame, merkle, offer_rq_merkle_v2, read_rq_entry_metadata,
    reject_destination_symlink_prefix, rq_decode_delta_root, rq_merkle_error, rq_merkle_tag,
    safe_base_for_root_name, sign_rq_delta_control, sign_rq_delta_hello,
    verify_reused_regular_file, verify_rq_delta_control,
};

const OFFER: u16 = 0x5257;
const KEY: &[u8] = b"atp-rq-tree-noop-key-v1";
const DOMAIN: &[u8] = b"ATP-RQ-TREE-NOOP-V1\0";

/// The nonce, the tag of the handshake with this nonce, and the tag of its Merkle offer.
pub(super) const QUIET_OFFER: u16 = 0x5258;

/// Offers a signed session beside `hello`, whose frame is `frame`, and returns the handshake
/// that counts if the receiver takes it. A receiver up to 0.7.0 cannot take the offer of a
/// directory in the handshake itself without strict options. It ignores this one.
pub(super) fn offer_quietly(
    frame: &mut Frame,
    context: &SecurityContext,
    hello: &Hello,
    nonce: TransferNonce,
) -> Result<Hello, RqError> {
    let mut signed = hello.clone();
    signed.delta_transfer_nonce = Some(nonce);
    let tag = sign_rq_delta_hello(context, &signed)?;
    signed.delta_client_auth_tag = Some(tag);
    let mut signed_frame = json_frame(FrameType::Handshake, &signed)?;
    offer_rq_merkle_v2(&mut signed_frame, &signed, Some(context))?;
    let merkle_tag = rq_merkle_tag(&signed_frame)?;
    let offer = [nonce.as_bytes().as_slice(), &tag, &merkle_tag].concat();
    frame.header.extensions.insert(QUIET_OFFER, offer);
    Ok(signed)
}

/// Puts a quiet offer into the handshake beside which it stands. The caller verifies `hello`
/// and the Merkle offer of `frame` as if the sender had sent them like this.
pub(super) fn take_quiet_offer(frame: &mut Frame, hello: &mut Hello) -> Result<(), RqError> {
    let Some(offer) = frame.header.extensions.remove(&QUIET_OFFER) else {
        return Ok(());
    };
    let ([nonce, tag, merkle_tag], []) = offer.as_chunks::<32>() else {
        return Err(RqError::Authentication(
            "malformed RQ offer beside the handshake".into(),
        ));
    };
    if hello.delta_transfer_nonce.is_some() {
        return Err(RqError::Authentication(
            "an RQ handshake with two offers of a signed session".into(),
        ));
    }
    hello.delta_transfer_nonce = Some(TransferNonce::new(*nonce));
    hello.delta_client_auth_tag = Some(*tag);
    frame
        .header
        .extensions
        .insert(RQ_MERKLE_AUTH_EXTENSION, merkle_tag.to_vec());
    Ok(())
}

pub(super) fn supported(manifest: &TransferManifest) -> bool {
    manifest.is_directory
        && manifest.delta_manifest.is_none()
        && !manifest.entries.is_empty()
        && manifest.metadata.as_ref().is_some_and(|metadata| {
            metadata.entries.iter().all(|entry| {
                entry.metadata.file_kind == FileKind::Regular
                    && entry.metadata.hardlink_target.is_none()
            })
        })
}

pub(super) fn advertise(
    frame: &mut Frame,
    context: &SecurityContext,
    session: RqDeltaSessionContext,
    manifest: &TransferManifest,
) -> Result<(), RqError> {
    let tag = sign_rq_delta_control(context, KEY, DOMAIN, session, &manifest.transfer_id, 0, &())?;
    frame.header.extensions.insert(OFFER, tag.to_vec());
    Ok(())
}

pub(super) fn offered(
    frame: &Frame,
    context: &SecurityContext,
    session: RqDeltaSessionContext,
    manifest: &TransferManifest,
) -> Result<bool, RqError> {
    let Some(bytes) = frame.header.extensions.get(&OFFER) else {
        return Ok(false);
    };
    let tag = bytes
        .as_slice()
        .try_into()
        .map_err(|_| RqError::Authentication("malformed RQ directory reuse offer".into()))?;
    verify_rq_delta_control(
        context,
        KEY,
        DOMAIN,
        session,
        &manifest.transfer_id,
        0,
        &(),
        tag,
        "RQ directory reuse offer",
    )?;
    Ok(true)
}

/// Validation already checked packing and fragment groups. Each logical path
/// must be hashed exactly once, independent of its wire representation.
pub(super) fn logical_files(manifest: &TransferManifest) -> Vec<(&str, u64, &str)> {
    let mut files = Vec::new();
    for entry in &manifest.entries {
        if let Some(fragment) = &entry.fragment {
            if fragment.shard_index == 0 {
                files.push((
                    fragment.rel_path.as_str(),
                    fragment.logical_size,
                    fragment.sha256_hex.as_str(),
                ));
            }
        } else if entry.members.is_empty() {
            files.push((
                entry.rel_path.as_str(),
                entry.size,
                entry.sha256_hex.as_str(),
            ));
        } else {
            files.extend(entry.members.iter().map(|member| {
                (
                    member.rel_path.as_str(),
                    member.len,
                    member.sha256_hex.as_str(),
                )
            }));
        }
    }
    files
}

pub(super) fn file_count(manifest: &TransferManifest) -> u32 {
    u32::try_from(logical_files(manifest).len()).unwrap_or(u32::MAX)
}

pub(super) fn request(manifest: &TransferManifest) -> DeltaObjectRequest {
    DeltaObjectRequest {
        mode: DeltaWireMode::AlreadyInSync,
        fallback_reason: None,
        sender_merkle_root_hex: manifest.merkle_root_hex.clone(),
        receiver_merkle_root_hex: Some(manifest.merkle_root_hex.clone()),
        missing_bytes: 0,
        shared_chunks: 0,
        stale_chunks: 0,
        missing_chunks: Vec::new(),
    }
}

/// Inspect only paths selected by the signed manifest. Compare logical Merkle
/// roots during planning; immediately before Proof, sync and rehash the same
/// regular file descriptors against the authenticated per-file digests.
pub(super) async fn verify_destination(
    cx: &Cx,
    dest_dir: &Path,
    config: &RqConfig,
    manifest: &TransferManifest,
    root_v2: &str,
    seal: bool,
) -> Result<Option<Vec<PathBuf>>, RqError> {
    let base = safe_base_for_root_name(dest_dir, &manifest.root_name)?;
    reject_destination_symlink_prefix(&base, &base).await?;
    let Some(metadata) = &manifest.metadata else {
        return Ok(None);
    };
    let expected_files = metadata
        .entries
        .iter()
        .map(|e| (e.rel_path.as_str(), &e.metadata))
        .collect::<BTreeMap<_, _>>();
    let bare = EntryMetadata::default();
    let mut directories = vec![(
        base.clone(),
        metadata.directories.as_ref().and_then(|d| d.root.as_ref()),
    )];
    if let Some(block) = &metadata.directories {
        for entry in &block.entries {
            directories.push((
                join_relative(&base, &entry.rel_path)?,
                Some(&entry.metadata),
            ));
        }
    }
    let mut parents = DeferredParentSyncs::default();
    for (path, expected) in &directories {
        cx.checkpoint().map_err(|_| RqError::Cancelled)?;
        reject_destination_symlink_prefix(&base, path).await?;
        match crate::fs::metadata(path).await {
            Ok(stat) if stat.is_dir() => {}
            Ok(_) => return Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
        if let Some(wanted) = expected
            && read_rq_entry_metadata(path, &config.metadata_policy).await? != **wanted
        {
            return Ok(None);
        }
        if seal {
            parents.record_directory_tree(&std::path::absolute(path)?);
        }
    }

    let mut paths = Vec::new();
    let mut digests = Vec::new();
    let mut buffer = vec![0; RQ_STREAM_HASH_BUFFER_SIZE];
    for (relative, size, sha) in logical_files(manifest) {
        cx.checkpoint().map_err(|_| RqError::Cancelled)?;
        let path = join_relative(&base, relative)?;
        reject_destination_symlink_prefix(&base, &path).await?;
        match crate::fs::metadata(&path).await {
            Ok(stat) if stat.is_file() && stat.len() == size => {}
            Ok(_) => return Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        }
        if seal {
            let expected = rq_decode_delta_root(sha, "reused tree file SHA-256")?;
            verify_reused_regular_file(&path, size, expected)
                .await
                .map_err(|error| RqError::Integrity(error.into_message()))?;
            if let Some(parent) = path.parent() {
                parents.record_directory_tree(&std::path::absolute(parent)?);
            }
        } else {
            let (actual, content_id, content_sha256) = hash_file_streaming(&path, &mut buffer)
                .await
                .map_err(|error| RqError::Source(error.into_message()))?;
            if actual != size || hex_encode(&content_sha256) != sha {
                return Ok(None);
            }
            digests.push(EntryDigest {
                rel_path: relative.to_owned(),
                size,
                content_id,
                content_sha256,
            });
        }
        if read_rq_entry_metadata(&path, &config.metadata_policy).await?
            != *expected_files.get(relative).copied().unwrap_or(&bare)
        {
            return Ok(None);
        }
        paths.push(path);
    }
    if seal {
        parents
            .sync()
            .await
            .map_err(|error| RqError::Io(std::io::Error::other(error.into_message())))?;
    } else {
        if flat_merkle_root_from_digests(&digests) != manifest.merkle_root_hex {
            return Err(RqError::Integrity(
                "RQ directory reuse Merkle root mismatch".into(),
            ));
        }
        merkle::verify_root_v2(&digests, Some(root_v2)).map_err(rq_merkle_error)?;
    }
    cx.checkpoint().map_err(|_| RqError::Cancelled)?;
    Ok(Some(paths))
}
