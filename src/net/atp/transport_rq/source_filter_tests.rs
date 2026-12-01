//! Selected-source regressions for the RQ wire and preflight paths.
//!
//! Replay through RCH: `cargo test --lib --features test-internals
//! net::atp::transport_rq::source_filter_tests -- --nocapture`.

use super::*;
use crate::net::atp::transport_common::FilterRule;
use crate::runtime::{RootDrainOutcome, RuntimeBuilder};

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let owner = tempfile::tempdir().expect("source-filter fixture");
    // macOS temporary directories may otherwise have a symlinked ancestor.
    let root = owner.path().canonicalize().expect("canonical fixture root");
    (owner, root)
}

fn write(root: &Path, relative: &str, bytes: &[u8]) {
    let path = root.join(relative);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn exclude(patterns: &[&str]) -> FilterSet {
    FilterSet::with_rules(
        patterns
            .iter()
            .map(|pattern| FilterRule::exclude(pattern))
            .collect(),
    )
}

fn logical_digest(path: &str, bytes: &[u8]) -> EntryDigest {
    EntryDigest {
        rel_path: path.to_string(),
        size: bytes.len() as u64,
        content_id: crate::atp::object::ObjectId::content(ContentId::from_bytes(bytes)),
        content_sha256: Sha256::digest(bytes).into(),
    }
}

#[test]
fn rq_filter_prunes_source_and_metadata_walks_and_preserves_real_empty_directories() {
    let (_owner, root) = fixture();
    write(&root, "selected/file.bin", b"selected");
    write(
        &root,
        "discarded/only.tmp",
        b"excluded file is not an empty directory",
    );
    write(&root, "blocked/inside.bin", b"excluded subtree");
    std::fs::create_dir_all(root.join("selected/empty")).unwrap();
    std::fs::create_dir(root.join("cache")).unwrap();
    #[cfg(unix)]
    {
        // Neither traversal may validate a name inside a pruned subtree or
        // an explicitly excluded leaf before applying selection.
        write(&root, "blocked/invalid:name", b"must not inspect");
        write(&root, "invalid:name", b"must not select");
    }
    let filter = exclude(&["blocked/", "cache/", "*.tmp", "invalid:*"]);
    let (_, is_directory, entries, empty) =
        futures_lite::future::block_on(collect_entries_filtered(&root, &filter)).unwrap();
    assert!(is_directory);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.rel_path.as_str())
            .collect::<Vec<_>>(),
        ["selected/file.bin"]
    );
    assert_eq!(
        empty
            .iter()
            .map(|entry| entry.rel_path.as_str())
            .collect::<Vec<_>>(),
        ["selected/empty"]
    );
    let metadata = futures_lite::future::block_on(source_metadata_manifest_with_config_filtered(
        &root,
        &RqConfig::default(),
        &filter,
    ))
    .expect("both walks prune excluded paths");
    let directories = metadata.directories.expect("selected directory topology");
    assert!(
        directories
            .entries
            .iter()
            .any(|entry| entry.rel_path == "selected/empty")
    );
    assert!(
        directories
            .entries
            .iter()
            .all(|entry| { entry.rel_path == "selected" || entry.rel_path == "selected/empty" })
    );
    assert!(
        metadata
            .entries
            .iter()
            .all(|entry| entry.rel_path == "selected/file.bin")
    );
}

#[test]
fn rq_filter_requires_included_ancestors_and_does_not_match_the_transfer_root() {
    let (_owner, root) = fixture();
    write(&root, "keep/file.txt", b"chosen");
    write(&root, "other/file.txt", b"discarded");
    let filter = FilterSet::with_rules(vec![
        FilterRule::include("keep/"),
        FilterRule::include("keep/file.txt"),
        FilterRule::exclude("*"),
    ]);
    let (_, is_directory, entries, _) =
        futures_lite::future::block_on(collect_entries_filtered(&root, &filter)).unwrap();
    assert!(
        is_directory,
        "the root name is outside the selected namespace"
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rel_path, "keep/file.txt");

    let pruned = FilterSet::with_rules(vec![
        FilterRule::include("keep/file.txt"),
        FilterRule::exclude("*"),
    ]);
    let (_, _, entries, empty) =
        futures_lite::future::block_on(collect_entries_filtered(&root, &pruned)).unwrap();
    assert!(
        entries.is_empty(),
        "a leaf include cannot reopen an excluded ancestor"
    );
    assert!(empty.is_empty());
}

#[cfg(unix)]
#[test]
fn rq_filter_skips_non_unicode_leaves_before_strict_name_validation() {
    use std::os::unix::ffi::OsStringExt as _;

    let (_owner, root) = fixture();
    write(&root, "keep.bin", b"selected");
    let non_unicode = std::ffi::OsString::from_vec(b"discard-\xff.tmp".to_vec());
    std::fs::write(root.join(non_unicode), b"excluded").unwrap();
    let filter = exclude(&["*.tmp"]);
    let (_, _, entries, _) =
        futures_lite::future::block_on(collect_entries_filtered(&root, &filter)).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rel_path, "keep.bin");
    futures_lite::future::block_on(source_metadata_manifest_with_config_filtered(
        &root,
        &RqConfig::default(),
        &filter,
    ))
    .expect("metadata discovery uses the same filtered spelling");
    assert!(matches!(
        futures_lite::future::block_on(collect_entries(&root)),
        Err(RqError::Source(ref message)) if message.contains("not valid Unicode")
    ));
}

#[test]
fn rq_filter_refuses_an_excluded_single_file_before_connecting() {
    let (_owner, root) = fixture();
    write(&root, "secret.bin", b"must not be transmitted");
    let source = root.join("secret.bin");
    let filter = exclude(&["*.bin"]);
    let config = RqConfig::default().allow_unauthenticated_for_trusted_transport();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let cx = Cx::for_testing();
    let result = futures_lite::future::block_on(send_path_with_options_filtered(
        &cx,
        listener.local_addr().unwrap(),
        &source,
        config.clone(),
        "source-filter",
        RqSendOptions::new(),
        &filter,
    ));
    assert!(
        matches!(result, Err(RqError::Source(ref message)) if message.contains("excluded")),
        "single-file exclusion is a preflight refusal: {result:?}"
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert!(matches!(
        futures_lite::future::block_on(source_integrity_roots_filtered(&cx, &source, &config, &filter)),
        Err(RqError::Source(ref message)) if message.contains("excluded")
    ));
    assert!(matches!(
        futures_lite::future::block_on(source_metadata_manifest_with_config_filtered(&source, &config, &filter)),
        Err(RqError::Source(ref message)) if message.contains("excluded")
    ));
}

#[cfg(any(unix, windows))]
#[test]
fn rq_filter_resolves_hardlink_primaries_only_within_the_selected_set() {
    let (_owner, root) = fixture();
    let payload = b"selected alias owns these bytes";
    write(&root, "a-excluded", payload);
    std::fs::hard_link(root.join("a-excluded"), root.join("b-kept")).unwrap();
    let filter = exclude(&["a-excluded"]);
    let config = RqConfig {
        preserve_hardlinks: true,
        max_transfer_bytes: payload.len() as u64,
        ..RqConfig::default()
    };
    let (_, _, mut entries, _) =
        futures_lite::future::block_on(collect_entries_filtered(&root, &filter)).unwrap();
    futures_lite::future::block_on(capture_source_metadata(
        &mut entries,
        &config.metadata_policy,
        config.preserve_hardlinks,
    ))
    .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].rel_path, "b-kept");
    assert_eq!(entries[0].metadata.hardlink_target, None);
    assert_eq!(
        futures_lite::future::block_on(source_entries_total_bytes(&entries)).unwrap(),
        payload.len() as u64
    );
    let (root_hash, _) = futures_lite::future::block_on(source_integrity_roots_filtered(
        &Cx::for_testing(),
        &root,
        &config,
        &filter,
    ))
    .unwrap();
    assert_eq!(
        root_hash,
        flat_merkle_root_from_digests(&[logical_digest("b-kept", payload)])
    );
}

#[test]
fn rq_filter_precedes_pack_split_and_byte_limits_and_keeps_logical_roots() {
    let (_owner, root) = fixture();
    let a = vec![b'a'; 64];
    let b = vec![b'b'; 64];
    let large = (0..600)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    write(&root, "a.bin", &a);
    write(&root, "b.bin", &b);
    write(&root, "large.bin", &large);
    write(&root, "discard.bin", &[0xff; 4096]);
    // Generated pack/fragment names must never be interpreted as source names.
    let filter = exclude(&["discard.bin", ".atp-*"]);
    let config = RqConfig {
        symbol_size: 1,
        max_block_size: 1,
        max_transfer_bytes: 728,
        ..RqConfig::default()
    };
    let (_, _, mut entries, _) =
        futures_lite::future::block_on(collect_entries_filtered(&root, &filter)).unwrap();
    futures_lite::future::block_on(capture_source_metadata(
        &mut entries,
        &config.metadata_policy,
        config.preserve_hardlinks,
    ))
    .unwrap();
    let (packed, logical, _pack_owner) =
        futures_lite::future::block_on(pack_small_files(entries, &config)).unwrap();
    assert_eq!(packed.len(), 2);
    assert_eq!(packed[0].members.len(), 2);
    assert_eq!(packed[0].members[0].rel_path, "a.bin");
    assert_eq!(packed[0].members[1].rel_path, "b.bin");
    let split =
        futures_lite::future::block_on(split_large_entries(packed, &logical, &config)).unwrap();
    assert_eq!(split.len(), 4, "one pack and three ranged objects");
    assert_eq!(
        split
            .iter()
            .filter(|entry| entry.fragment.is_some())
            .count(),
        3
    );
    assert!(
        split
            .iter()
            .filter_map(|entry| entry.fragment.as_ref())
            .all(|fragment| fragment.rel_path == "large.bin")
    );
    let expected = flat_merkle_root_from_digests(&[
        logical_digest("a.bin", &a),
        logical_digest("b.bin", &b),
        logical_digest("large.bin", &large),
    ]);
    let (planned, _) = futures_lite::future::block_on(source_integrity_roots_filtered(
        &Cx::for_testing(),
        &root,
        &config,
        &filter,
    ))
    .expect("only selected bytes count toward the source limit");
    assert_eq!(planned, expected);
    assert_eq!(flat_merkle_root_from_digests(&logical), expected);
    assert!(matches!(
        futures_lite::future::block_on(source_integrity_roots(&Cx::for_testing(), &root, &config)),
        Err(RqError::TooLarge { .. })
    ));
}

fn native_filtered_transfer(
    source: PathBuf,
    destination: PathBuf,
    config: RqConfig,
    filter: FilterSet,
) -> (SendReport, ReceiveReport) {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let receive_config = config.clone();
    let receiver = std::thread::spawn(move || {
        let runtime = RuntimeBuilder::multi_thread()
            .worker_threads(2)
            .enable_platform_reactor(true)
            .build()
            .unwrap();
        let result = runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            ready_tx.send(listener.local_addr()?).unwrap();
            receive_once(
                &cx,
                &listener,
                "127.0.0.1",
                &destination,
                receive_config,
                "filter-receiver",
            )
            .await
        }));
        let drained = runtime.shutdown_drained(Duration::from_secs(5));
        assert_eq!(drained.outcome, RootDrainOutcome::Quiescent);
        assert_eq!(drained.live_tasks, 0);
        assert_eq!(drained.pending_obligations, 0);
        result
    });
    let addr = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("receiver bound");
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .enable_platform_reactor(true)
        .build()
        .unwrap();
    let result = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        let (planned_root, _) =
            source_integrity_roots_filtered(&cx, &source, &config, &filter).await?;
        let sent = send_path_with_options_filtered(
            &cx,
            addr,
            &source,
            config,
            "filter-sender",
            RqSendOptions::new(),
            &filter,
        )
        .await?;
        assert_eq!(
            sent.merkle_root_hex, planned_root,
            "dry-run selection and wire content agree"
        );
        Ok::<_, RqError>(sent)
    }));
    let received = receiver.join().expect("receiver thread");
    let drained = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(drained.outcome, RootDrainOutcome::Quiescent);
    assert_eq!(drained.live_tasks, 0);
    assert_eq!(drained.pending_obligations, 0);
    (
        result.expect("filtered native sender"),
        received.expect("filtered native receiver"),
    )
}

fn native_config(bytes: u64, udp: bool) -> RqConfig {
    RqConfig {
        max_block_size: 64 * 1024,
        max_transfer_bytes: bytes,
        enable_delta: false,
        round0_loss_target: if udp { 0.01 } else { 0.0 },
        round_tail_drain: Duration::from_millis(10),
        accept_timeout: Duration::from_secs(5),
        ..RqConfig::default()
    }
    .with_symbol_auth(SecurityContext::for_testing(214))
}

#[test]
fn rq_filtered_native_transfer_selects_the_same_tree_over_stream_and_fountain() {
    for udp in [false, true] {
        let (_owner, root) = fixture();
        let source = root.join("project");
        let destination = root.join("destination");
        write(&source, "keep/a.txt", b"alpha");
        write(&source, "keep/b.txt", b"bravo!");
        write(&source, "cache/huge.bin", &[0xff; 4096]);
        write(&source, "notes.tmp", b"source-only ignored bytes");
        std::fs::create_dir_all(source.join("keep/empty")).unwrap();
        std::fs::create_dir(source.join("ignored-empty")).unwrap();
        write(
            &destination,
            "project/notes.tmp",
            b"retain receiver content",
        );
        let filter = exclude(&["cache/", "ignored-empty/", "*.tmp"]);
        let config = native_config(11, udp);
        assert_eq!(control_source_stream_eligible(11, &config), !udp);
        let (sent, received) =
            native_filtered_transfer(source, destination.clone(), config, filter);
        assert!(sent.receipt.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
        assert_eq!(sent.bytes_sent, 11);
        assert_eq!(sent.files, 2);
        assert_eq!(received.bytes_received, 11);
        assert_eq!(received.files, 2);
        assert!(received.committed);
        if udp {
            assert!(sent.symbols_sent > 0 && received.symbols_accepted > 0);
        } else {
            assert_eq!(sent.symbols_sent, 0);
            assert_eq!(received.symbols_accepted, 0);
        }
        let published = destination.join("project");
        assert_eq!(
            std::fs::read(published.join("keep/a.txt")).unwrap(),
            b"alpha"
        );
        assert_eq!(
            std::fs::read(published.join("keep/b.txt")).unwrap(),
            b"bravo!"
        );
        assert!(published.join("keep/empty").is_dir());
        assert!(!published.join("cache").exists());
        assert!(!published.join("ignored-empty").exists());
        assert_eq!(
            std::fs::read(published.join("notes.tmp")).unwrap(),
            b"retain receiver content"
        );
    }
}

#[test]
fn rq_filtered_native_transfer_can_publish_an_all_excluded_directory_root() {
    let (_owner, root) = fixture();
    let source = root.join("project");
    let destination = root.join("destination");
    write(&source, "discard.bin", &[0xff; 4096]);
    std::fs::create_dir(source.join("empty")).unwrap();
    std::fs::create_dir(&destination).unwrap();
    let (sent, received) = native_filtered_transfer(
        source,
        destination.clone(),
        native_config(1, false),
        exclude(&["*"]),
    );
    assert!(sent.receipt.committed && received.committed);
    assert_eq!(sent.bytes_sent, 0);
    assert_eq!(sent.files, 0);
    assert_eq!(received.bytes_received, 0);
    assert_eq!(received.files, 0);
    assert!(destination.join("project").is_dir());
    assert_eq!(
        std::fs::read_dir(destination.join("project"))
            .unwrap()
            .count(),
        0
    );
}
