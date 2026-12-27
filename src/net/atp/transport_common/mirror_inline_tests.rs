use super::*;

fn keep_set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|p| (*p).to_string()).collect()
}

#[cfg(unix)]
fn create_directory_link(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create directory symlink");
}

#[cfg(windows)]
fn create_directory_link(target: &Path, link: &Path) {
    std::os::windows::fs::symlink_dir(target, link).expect("create directory symlink");
}

#[cfg(unix)]
fn create_file_link(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).expect("create file symlink");
}

#[cfg(windows)]
fn create_file_link(target: &Path, link: &Path) {
    std::os::windows::fs::symlink_file(target, link).expect("create file symlink");
}

#[test]
fn expand_keep_adds_all_ancestors() {
    let keep = expand_keep_set(&keep_set(&["a/b/c.txt", "a/d.txt"]));
    assert!(keep.contains("a"));
    assert!(keep.contains("a/b"));
    assert!(keep.contains("a/b/c.txt"));
    assert!(keep.contains("a/d.txt"));
    assert!(!keep.contains("a/b/c.txt/extra"));
}

#[test]
fn expand_keep_ignores_empty_and_slashes() {
    let keep = expand_keep_set(&keep_set(&["", "/", "x//y/"]));
    assert!(keep.contains("x"));
    assert!(keep.contains("x/y"));
    assert_eq!(keep.len(), 2);
}

#[test]
fn depth_counts_components() {
    assert_eq!(depth(""), 0);
    assert_eq!(depth("a"), 1);
    assert_eq!(depth("a/b/c"), 3);
    assert_eq!(depth("a//b"), 2);
}

#[test]
fn mirror_entry_kind_labels() {
    assert_eq!(MirrorEntryKind::File.as_str(), "file");
    assert_eq!(MirrorEntryKind::Dir.as_str(), "dir");
    assert_eq!(MirrorEntryKind::Symlink.as_str(), "symlink");
}

#[test]
fn default_policy_is_dry_run() {
    let p = MirrorPolicy::default();
    assert!(!p.enabled);
    assert!(p.max_delete_fraction > 0.0 && p.max_delete_fraction <= 1.0);
}

#[cfg(windows)]
#[test]
fn windows_handle_paths_require_a_strict_component_descendant() {
    let wide = |value: &str| value.encode_utf16().collect::<Vec<_>>();
    let root = wide(r"\\?\C:\mirror\root");

    assert!(windows_final_path_is_strict_descendant(
        &root,
        &wide(r"\\?\C:\mirror\root\child.txt")
    ));
    assert!(windows_final_path_is_strict_descendant(
        &wide(r"\\?\C:\mirror\root\"),
        &wide(r"\\?\C:\mirror\root\nested\child.txt")
    ));
    assert!(!windows_final_path_is_strict_descendant(&root, &root));
    assert!(!windows_final_path_is_strict_descendant(
        &root,
        &wide(r"\\?\C:\mirror\root-sibling\child.txt")
    ));
    assert!(!windows_final_path_is_strict_descendant(
        &root,
        &wide(r"\\?\D:\mirror\root\child.txt")
    ));
}

#[cfg(windows)]
#[test]
fn windows_handle_delete_checks_containment_and_filesystem_kind() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let dest = temp.path().join("dest");
    let outside = temp.path().join("outside.txt");
    let stale_dir = dest.join("stale-dir");
    std::fs::create_dir_all(&stale_dir).expect("create stale directory");
    std::fs::write(&outside, b"outside").expect("write outside file");

    remove_mirror_entry_windows(&dest, &outside, MirrorEntryKind::File)
        .expect_err("outside handle must fail containment proof");
    assert_eq!(
        std::fs::read(&outside).expect("outside file remains"),
        b"outside"
    );

    remove_mirror_entry_windows(&dest, &stale_dir, MirrorEntryKind::File)
        .expect_err("wrong-kind directory handle must fail closed");
    assert!(stale_dir.is_dir());

    remove_mirror_entry_windows(&dest, &stale_dir, MirrorEntryKind::Dir)
        .expect("empty contained directory is deleted by handle");
    assert!(!stale_dir.exists());
}

#[test]
fn destination_keep_matching_preserves_folding_spelling_but_deletes_real_alias() {
    let keep = keep_set(&["Docs/Readme.txt"]);
    let keep_aliases = BTreeMap::from([(
        portable_path_collision_key("Docs/Readme.txt"),
        vec!["Docs/Readme.txt".to_string()],
    )]);

    let folding_destination = keep_set(&["docs/README.TXT"]);
    assert!(destination_entry_is_kept(
        "docs/README.TXT",
        &keep,
        &keep_aliases,
        &folding_destination,
    ));

    let case_sensitive_destination = keep_set(&["Docs/Readme.txt", "docs/README.TXT"]);
    assert!(destination_entry_is_kept(
        "Docs/Readme.txt",
        &keep,
        &keep_aliases,
        &case_sensitive_destination,
    ));
    assert!(!destination_entry_is_kept(
        "docs/README.TXT",
        &keep,
        &keep_aliases,
        &case_sensitive_destination,
    ));
}

#[test]
fn destination_keep_matching_uses_unicode_normalization_and_rejects_unrelated_paths() {
    let composed = "caf\u{e9}.txt";
    let decomposed = "cafe\u{301}.txt";
    let keep = keep_set(&[composed]);
    let keep_aliases = BTreeMap::from([(
        portable_path_collision_key(composed),
        vec![composed.to_string()],
    )]);
    let destination = keep_set(&[decomposed]);

    assert!(destination_entry_is_kept(
        decomposed,
        &keep,
        &keep_aliases,
        &destination,
    ));
    assert!(!destination_entry_is_kept(
        "unrelated.txt",
        &keep,
        &keep_aliases,
        &destination,
    ));
}

#[cfg(any(unix, windows))]
#[test]
fn mirror_ancestor_recheck_rejects_reparse_before_delete() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let dest = temp.path().join("dest");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&dest).expect("create destination");
    std::fs::create_dir_all(&outside).expect("create outside directory");
    let victim = outside.join("victim.txt");
    std::fs::write(&victim, b"outside").expect("write outside victim");
    let pivot = dest.join("pivot");
    create_directory_link(&outside, &pivot);

    let read_error =
        futures_lite::future::block_on(reject_mirror_reparse_ancestors(&dest, &pivot, true))
            .expect_err("reparse directory must be rejected before read_dir");
    assert!(matches!(read_error, MirrorError::ReparseAncestor(_)));

    let error = futures_lite::future::block_on(reject_mirror_reparse_ancestors(
        &dest,
        &pivot.join("victim.txt"),
        false,
    ))
    .expect_err("reparse ancestor must fail closed");
    assert!(matches!(error, MirrorError::ReparseAncestor(_)));
    assert_eq!(
        std::fs::read(&victim).expect("outside victim remains readable"),
        b"outside"
    );

    #[cfg(windows)]
    {
        let error =
            remove_mirror_entry_windows(&dest, &pivot.join("victim.txt"), MirrorEntryKind::File)
                .expect_err("resolved outside handle must fail containment proof");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(
            std::fs::read(&victim).expect("outside victim survives handle guard"),
            b"outside"
        );
    }
}

#[cfg(any(unix, windows))]
#[test]
fn mirror_deletes_link_leaf_without_touching_outside_target() {
    let cx = Cx::for_testing();
    let temp = tempfile::tempdir().expect("temporary directory");
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest).expect("create destination");
    let outside = temp.path().join("outside.txt");
    std::fs::write(&outside, b"outside").expect("write outside target");
    let link = dest.join("stale-link");
    create_file_link(&outside, &link);

    let report = futures_lite::future::block_on(mirror_dest(
        &cx,
        &dest,
        &BTreeSet::new(),
        MirrorPolicy {
            enabled: true,
            max_delete_fraction: 1.0,
        },
    ))
    .expect("mirror removes only link leaf");
    assert_eq!(report.deleted, 1);
    assert!(!link.exists());
    assert_eq!(
        std::fs::read(&outside).expect("outside target remains readable"),
        b"outside"
    );
}

#[cfg(windows)]
#[test]
fn mirror_deletes_readonly_name_without_mutating_external_hardlink() {
    let cx = Cx::for_testing();
    let temp = tempfile::tempdir().expect("temporary directory");
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(&dest).expect("create destination");
    let stale = dest.join("stale.txt");
    let external = temp.path().join("external.txt");
    std::fs::write(&stale, b"shared").expect("write stale file");
    std::fs::hard_link(&stale, &external).expect("create external hardlink");
    let mut permissions = std::fs::metadata(&stale)
        .expect("stale metadata")
        .permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&stale, permissions).expect("make shared inode read-only");

    let report = futures_lite::future::block_on(mirror_dest(
        &cx,
        &dest,
        &BTreeSet::new(),
        MirrorPolicy {
            enabled: true,
            max_delete_fraction: 1.0,
        },
    ))
    .expect("mirror deletes read-only stale name");
    assert_eq!(report.deleted, 1);
    assert!(!stale.exists());
    assert_eq!(
        std::fs::read(&external).expect("external hardlink remains readable"),
        b"shared"
    );
    assert!(
        std::fs::metadata(&external)
            .expect("external hardlink metadata")
            .permissions()
            .readonly(),
        "mirror must not clear shared READONLY attributes"
    );

    let mut permissions = std::fs::metadata(&external)
        .expect("external cleanup metadata")
        .permissions();
    permissions.set_readonly(false);
    std::fs::set_permissions(&external, permissions)
        .expect("clear external read-only attribute for cleanup");
}

/// A destination of ten entries: `keep/new.txt`, `keep/old.txt`, `old/deep/file.txt` and four
/// files next to them, with the directories `keep`, `old` and `old/deep`.
fn destination_of_ten() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().expect("temporary directory");
    let dest = temp.path().join("dest");
    std::fs::create_dir_all(dest.join("keep")).expect("create keep");
    std::fs::create_dir_all(dest.join("old/deep")).expect("create old/deep");
    for file in [
        "keep/new.txt",
        "keep/old.txt",
        "old/deep/file.txt",
        "1.txt",
        "2.txt",
        "3.txt",
        "4.txt",
    ] {
        std::fs::write(dest.join(file), file).expect("write a destination file");
    }
    (temp, dest)
}

fn mirrored(dest: &Path, keep: &[&str], request: MirrorRequest) -> MirrorSummary {
    let cx = Cx::for_testing();
    let summary =
        futures_lite::future::block_on(mirror_for_sender(&cx, dest, &keep_set(keep), request))
            .expect("not cancelled");
    summary
        .check(request)
        .expect("a summary that fits its request");
    summary
}

const MOST: [&str; 5] = ["keep/new.txt", "1.txt", "2.txt", "3.txt", "4.txt"];

#[test]
fn a_preview_lists_exactly_what_the_deletion_removes() {
    let (_temp, dest) = destination_of_ten();
    let preview = mirrored(&dest, &MOST, MirrorRequest::preview());
    assert!(preview.dry_run);
    assert_eq!((preview.dest_entries, preview.planned), (10, 4));
    assert_eq!((preview.deleted, preview.refused.as_deref()), (0, None));
    let listed = preview
        .listed
        .iter()
        .map(|entry| (entry.path.as_str(), entry.kind))
        .collect::<Vec<_>>();
    assert_eq!(
        listed,
        [
            ("old/deep/file.txt", MirrorEntryKind::File),
            ("old/deep", MirrorEntryKind::Dir),
            ("keep/old.txt", MirrorEntryKind::File),
            ("old", MirrorEntryKind::Dir),
        ]
    );
    for entry in &preview.listed {
        assert!(dest.join(&entry.path).exists(), "a preview deletes nothing");
    }

    let real = mirrored(&dest, &MOST, MirrorRequest::delete());
    assert!(!real.dry_run && !real.is_incomplete());
    assert_eq!((real.dest_entries, real.planned, real.deleted), (10, 4, 4));
    assert_eq!(real.listed, preview.listed);
    for entry in &real.listed {
        assert!(!dest.join(&entry.path).exists(), "{} is left", entry.path);
    }
    for file in MOST {
        assert!(dest.join(file).exists(), "{file} belongs to the source");
    }
    assert_eq!(mirrored(&dest, &MOST, MirrorRequest::delete()).planned, 0);
}

#[test]
fn an_empty_source_deletes_nothing_at_any_limit() {
    let (_temp, dest) = destination_of_ten();
    for request in [MirrorRequest::preview(), MirrorRequest::delete()] {
        let summary = mirrored(&dest, &[], request.with_max_delete_percent(100));
        assert_eq!(summary.refused.as_deref(), Some("the source is empty"));
        assert_eq!(summary.is_incomplete(), request.deletes());
        assert_eq!(summary.deleted, 0);
    }
    assert!(dest.join("old/deep/file.txt").exists());
}

#[test]
fn a_deletion_above_the_limit_removes_nothing() {
    let (_temp, dest) = destination_of_ten();
    let below = MirrorRequest::delete().with_max_delete_percent(39);
    let text = "4 of 10 entries are not in the source, more than the limit of 39 %";
    let refused = mirrored(&dest, &MOST, below);
    assert_eq!(refused.refused.as_deref(), Some(text));
    assert!(refused.is_incomplete());
    assert_eq!((refused.planned, refused.deleted), (4, 0));
    assert!(dest.join("old/deep/file.txt").exists());

    // The preview tells the same in advance, and is complete nevertheless.
    let preview = MirrorRequest::preview().with_max_delete_percent(39);
    let preview = mirrored(&dest, &MOST, preview);
    assert_eq!(preview.refused.as_deref(), Some(text));
    assert!(!preview.is_incomplete());

    let at_the_limit = MirrorRequest::delete().with_max_delete_percent(40);
    assert_eq!(mirrored(&dest, &MOST, at_the_limit).deleted, 4);
}

#[test]
fn a_deletion_that_stops_tells_how_much_is_gone() {
    let (_temp, dest) = destination_of_ten();
    let extra = |rel_path: &str, kind| MirrorExtra {
        rel_path: rel_path.to_string(),
        abs_path: dest.join(rel_path),
        kind,
    };
    // The file below `old/deep` is not planned, so the directory cannot go.
    let extras = [
        extra("1.txt", MirrorEntryKind::File),
        extra("old/deep", MirrorEntryKind::Dir),
        extra("2.txt", MirrorEntryKind::File),
    ];
    let cx = Cx::for_testing();
    let (deleted, result) = futures_lite::future::block_on(delete_extras(&cx, &dest, &extras));
    assert_eq!(deleted, 1);
    assert!(matches!(result, Err(MirrorError::Io(_))), "{result:?}");
    assert!(!dest.join("1.txt").exists() && dest.join("2.txt").exists());

    let text = refusal_text(&cx, &MirrorError::NonUnicode(dest.display().to_string()));
    assert!(
        !text.contains("dest/"),
        "a path of the receiver leaks: {text}"
    );
}

fn handshake_frame(kind: FrameType) -> Frame {
    Frame::empty(kind).expect("empty frame")
}

/// The frame as the other side reads it.
fn over_the_wire(frame: &Frame) -> Frame {
    use crate::codec::Decoder as _;
    let wire = frame.to_wire_bytes().expect("encode");
    let mut bytes = crate::bytes::BytesMut::new();
    bytes.extend_from_slice(&wire);
    crate::net::atp::protocol::codec::AtpFrameCodec::new()
        .decode(&mut bytes)
        .expect("decode")
        .expect("one whole frame")
}

#[test]
fn a_request_and_its_answer_keep_their_wire_format() {
    let request = MirrorRequest::delete().with_max_delete_percent(80);
    let mut hello = handshake_frame(FrameType::Handshake);
    request.offer(&mut hello);
    let hello = over_the_wire(&hello);
    assert_eq!(
        hello.header.extensions.get(&0x010A),
        Some(&vec![1, 1, 80, 0])
    );

    // The receiver's own limit is the smaller one.
    let admitted = MirrorRequest::admit(&hello, Some(25));
    let admitted = admitted.expect("a known format").expect("a request");
    assert_eq!(admitted, request.with_max_delete_percent(25));
    assert_eq!(MirrorRequest::admit(&hello, Some(90)), Ok(Some(request)));

    let mut ack = handshake_frame(FrameType::HandshakeAck);
    let grant = MirrorGrant::new(&Cx::for_testing(), admitted, None);
    grant.announce(&mut ack);
    let mut ack = over_the_wire(&ack);
    assert_eq!(ack.header.extensions.get(&0x010B), Some(&vec![1, 1, 25, 0]));
    assert_eq!(request.granted(&ack), Ok(grant));
    assert_eq!(grant.request(), admitted);
    // Not what this sender asked for.
    let preview = MirrorRequest::preview().with_max_delete_percent(80);
    assert!(preview.granted(&ack).is_err());
    assert!(request.with_max_delete_percent(24).granted(&ack).is_err());
    // Half a challenge.
    let mut answer = vec![1, 1, 25, 0];
    answer.extend([7; 16]);
    ack.header.extensions.insert(0x010B, answer);
    assert!(request.granted(&ack).is_err());

    let mut hello = handshake_frame(FrameType::Handshake);
    MirrorRequest::preview().offer(&mut hello);
    assert_eq!(
        hello.header.extensions.get(&0x010A),
        Some(&vec![1, 0, 50, 0])
    );
}

fn key(first: u8) -> SecurityContext {
    let bytes = std::array::from_fn(|index| first + u8::try_from(index).expect("32 bytes"));
    SecurityContext::new(crate::security::AuthKey::from_bytes(bytes).expect("a varied key"))
}

fn manifest_frame(payload: &[u8]) -> Frame {
    Frame::new(
        ProtocolVersion::CURRENT,
        FrameType::ObjectManifest,
        payload.to_vec(),
    )
    .expect("manifest frame")
}

#[test]
fn the_signature_of_a_manifest_keeps_its_wire_format() {
    let grant = MirrorGrant {
        request: MirrorRequest::delete().with_max_delete_percent(25),
        challenge: Some([0x5A; 32]),
    };
    let mut manifest = manifest_frame(br#"{"entries":[]}"#);
    grant.prove(&mut manifest, Some(&key(1))).expect("signed");
    let manifest = over_the_wire(&manifest);
    let proof = manifest.header.extensions.get(&0x010C).expect("a proof");
    // Computed with Python's hmac module from the bytes 1 to 32 as the key.
    assert_eq!(
        crate::net::atp::transport_common::hex_encode(proof),
        "9b50bab0b40d8cd0791b47b4e50f1cab5408edf7091af1c65828d54515f058d2"
    );
    assert_eq!(grant.check_proof(&manifest, Some(&key(1))), Ok(()));
}

#[test]
fn a_receiver_with_a_key_mirrors_only_what_that_key_signed() {
    let cx = Cx::for_testing();
    let (right, wrong) = (key(1), key(2));
    let request = MirrorRequest::delete();
    let ours = MirrorGrant::new(&cx, request, Some(&right));
    let mut ack = handshake_frame(FrameType::HandshakeAck);
    ours.announce(&mut ack);
    let theirs = request.granted(&over_the_wire(&ack)).expect("granted");
    assert_eq!(theirs, ours);

    let mut manifest = manifest_frame(br#"{"entries":["a","b"]}"#);
    let refusal = theirs.prove(&mut manifest, None).expect_err("no key");
    assert!(refusal.contains("only for a sender that has its key"));
    assert!(ours.check_proof(&manifest, Some(&right)).is_err());

    theirs.prove(&mut manifest, Some(&wrong)).expect("signed");
    assert!(ours.check_proof(&manifest, Some(&right)).is_err());
    theirs.prove(&mut manifest, Some(&right)).expect("signed");
    let manifest = over_the_wire(&manifest);
    assert_eq!(ours.check_proof(&manifest, Some(&right)), Ok(()));
    assert!(ours.check_proof(&manifest, None).is_err());

    // The same signature under another manifest, which would delete `b`.
    let mut shorter = manifest_frame(br#"{"entries":["a"]}"#);
    shorter.header.extensions = manifest.header.extensions.clone();
    assert!(ours.check_proof(&shorter, Some(&right)).is_err());
    // For another request, and for the next transfer.
    let more = MirrorGrant {
        request: request.with_max_delete_percent(100),
        ..ours
    };
    assert!(more.check_proof(&manifest, Some(&right)).is_err());
    let next = MirrorGrant::new(&cx, request, Some(&right));
    assert!(next.check_proof(&manifest, Some(&right)).is_err());

    // Without a key there is nothing to prove.
    let open = MirrorGrant::new(&cx, request, None);
    open.prove(&mut shorter, None).expect("nothing to sign");
    assert_eq!(open.check_proof(&shorter, None), Ok(()));
}

#[test]
fn only_a_receiver_that_allows_it_takes_a_request() {
    let mut hello = handshake_frame(FrameType::Handshake);
    assert_eq!(MirrorRequest::admit(&hello, None), Ok(None));
    assert_eq!(MirrorRequest::admit(&hello, Some(50)), Ok(None));
    for request in [MirrorRequest::preview(), MirrorRequest::delete()] {
        request.offer(&mut hello);
        let refusal = MirrorRequest::admit(&hello, None).expect_err("no consent");
        assert!(refusal.contains("--allow-mirror"), "{refusal}");
    }
    for unknown in [
        &[][..],
        &[1, 1, 50],
        &[1, 1, 50, 0, 0],
        &[2, 1, 50, 0],
        &[1, 2, 50, 0],
        &[1, 1, 101, 0],
        &[1, 1, 50, 1],
    ] {
        hello
            .header
            .extensions
            .insert(MIRROR_REQUEST_EXTENSION, unknown.to_vec());
        assert!(
            MirrorRequest::admit(&hello, Some(100)).is_err(),
            "{unknown:?}"
        );
    }
    // A receiver of 0.7.0 answers without the extension.
    let old = handshake_frame(FrameType::HandshakeAck);
    let refusal = MirrorRequest::preview()
        .granted(&old)
        .expect_err("old receiver");
    assert!(refusal.contains("does not know mirroring"), "{refusal}");
}

#[test]
fn a_report_that_contradicts_its_request_is_refused() {
    let (_temp, dest) = destination_of_ten();
    let real = mirrored(&dest, &MOST, MirrorRequest::delete());
    assert!(real.check(MirrorRequest::preview()).is_err());
    let broken = [
        MirrorSummary {
            deleted: 5,
            ..real.clone()
        },
        MirrorSummary {
            deleted: 3,
            ..real.clone()
        },
        MirrorSummary {
            planned: 3,
            deleted: 3,
            ..real.clone()
        },
        MirrorSummary {
            dest_entries: 3,
            ..real.clone()
        },
    ];
    for summary in broken {
        assert!(
            summary.check(MirrorRequest::delete()).is_err(),
            "{summary:?}"
        );
    }
    let frame = over_the_wire(&real.to_frame().expect("encode"));
    let json = String::from_utf8_lossy(frame.payload());
    assert!(
        json.contains(r#"{"path":"old/deep","kind":"dir"}"#),
        "{json}"
    );
    let read = MirrorSummary::from_frame(&frame, MirrorRequest::delete());
    assert_eq!(read, Ok(real));
    assert!(MirrorSummary::from_frame(&frame, MirrorRequest::preview()).is_err());
}

#[test]
fn a_very_long_list_still_fits_into_one_frame() {
    // JSON needs six bytes for each of these characters.
    let extras = (0..20_000)
        .map(|index| MirrorExtra {
            rel_path: format!("{}{index}", "\u{1}".repeat(20)),
            abs_path: PathBuf::new(),
            kind: MirrorEntryKind::Symlink,
        })
        .collect::<Vec<_>>();
    let mut summary = MirrorSummary {
        dry_run: true,
        dest_entries: 20_000,
        planned: 20_000,
        deleted: 0,
        refused: None,
        listed: Vec::new(),
    };
    summary.list(&extras);
    assert!(summary.listed.len() > 1_000 && summary.listed.len() < extras.len());
    summary
        .check(MirrorRequest::preview())
        .expect("a list may end early");
    let size = summary.to_frame().expect("one frame").payload().len();
    assert!(size < 600 * 1024, "{size} bytes");
}

#[test]
fn mirror_extension_ids_are_not_taken() {
    let mut seen = crate::net::atp::transport_common::codec::ASSIGNED_EXTENSION_IDS
        .into_iter()
        .chain([0x0104, 0x0105, 0x0106, 0x0107, 0x0108, 0x0109])
        .collect::<BTreeSet<u16>>();
    assert!(seen.insert(MIRROR_REQUEST_EXTENSION));
    assert!(seen.insert(MIRROR_ACCEPT_EXTENSION));
    assert!(seen.insert(MIRROR_PROOF_EXTENSION));
}
