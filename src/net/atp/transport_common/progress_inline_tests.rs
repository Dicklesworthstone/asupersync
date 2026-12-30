use super::*;

#[test]
fn progress_is_monotonic_and_capped() {
    let mut p = TransferProgress::new(1000, 3);
    p.record_bytes(400);
    assert_eq!(p.bytes_done(), 400);
    p.record_bytes(400);
    assert_eq!(p.bytes_done(), 800);
    // Over-recording saturates at the total (never exceeds, never wraps).
    p.record_bytes(9999);
    assert_eq!(p.bytes_done(), 1000);
    assert!(p.is_complete());

    p.record_file();
    p.record_file();
    p.record_file();
    p.record_file(); // beyond total_files -> capped
    assert_eq!(p.files_done(), 3);
}

#[test]
fn snapshot_fraction_rate_and_eta() {
    let mut p = TransferProgress::new(1000, 4);
    p.record_bytes(250);
    let s = p.snapshot(Duration::from_secs(1));
    assert!((s.fraction - 0.25).abs() < 1e-9);
    assert!((s.rate_bytes_per_sec - 250.0).abs() < 1e-9);
    // 750 bytes left at 250 B/s -> ~3s ETA.
    let eta = s.eta.expect("eta while in flight");
    assert!((eta.as_secs_f64() - 3.0).abs() < 1e-6);
}

#[test]
fn snapshot_no_eta_when_done_or_no_time() {
    let mut p = TransferProgress::new(100, 1);
    // No elapsed time yet -> no rate, no ETA.
    assert!(p.snapshot(Duration::ZERO).eta.is_none());
    // Complete -> no ETA.
    p.record_bytes(100);
    let s = p.snapshot(Duration::from_secs(2));
    assert!(s.eta.is_none());
    assert!((s.fraction - 1.0).abs() < 1e-9);
}

#[test]
fn empty_transfer_is_fully_complete() {
    let p = TransferProgress::new(0, 0);
    let s = p.snapshot(Duration::from_secs(1));
    assert!((s.fraction - 1.0).abs() < 1e-9);
    assert!(s.eta.is_none());
    assert!(p.is_complete());
}

#[test]
fn plan_error_maps_from_streaming() {
    let e: PlanError = StreamingError::new("boom").into();
    assert!(matches!(e, PlanError::Source(m) if m.contains("boom")));
}

#[test]
fn filtered_plan_commits_only_selected_paths_and_bytes() {
    use super::super::FilterRule;

    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("target")).unwrap();
    std::fs::create_dir(root.path().join("empty")).unwrap();
    let payload = b"selected bytes";
    std::fs::write(root.path().join("keep.txt"), payload).unwrap();
    std::fs::write(root.path().join("target/large.bin"), vec![7; 8192]).unwrap();
    std::fs::write(root.path().join("scratch.tmp"), b"not selected").unwrap();
    let policy = MetadataPolicy::default();
    let filter = FilterSet::with_rules(vec![
        FilterRule::exclude("target/"),
        FilterRule::exclude("*.tmp"),
    ]);
    let cx = Cx::for_testing();
    let plan = futures_lite::future::block_on(plan_transfer_filtered(
        &cx,
        root.path(),
        3,
        &policy,
        true,
        &filter,
    ))
    .unwrap();
    assert_eq!(plan.total_bytes, payload.len() as u64);
    assert_eq!(plan.file_count, 2);
    assert_eq!(
        plan.entries
            .iter()
            .map(|entry| entry.rel_path.as_str())
            .collect::<Vec<_>>(),
        ["empty", "keep.txt"]
    );
    assert_eq!(plan.entries[0].size, 0);
    assert_eq!(
        plan.entries[1].sha256_hex,
        hex_encode(&Sha256::digest(payload))
    );
    assert_eq!(
        futures_lite::future::block_on(plan_transfer(&cx, root.path(), 3, &policy, true)).unwrap(),
        futures_lite::future::block_on(plan_transfer_filtered(
            &cx,
            root.path(),
            3,
            &policy,
            true,
            &FilterSet::new(),
        ))
        .unwrap(),
        "the original planner must retain its empty-filter behavior"
    );
    let excluded = futures_lite::future::block_on(plan_transfer_filtered(
        &cx,
        &root.path().join("scratch.tmp"),
        3,
        &policy,
        true,
        &filter,
    ))
    .unwrap_err();
    assert!(
        matches!(excluded, PlanError::Source(message) if message.contains("single-file source is excluded"))
    );
}

#[cfg(unix)]
#[test]
fn filtered_plan_chooses_hardlink_primary_after_selection() {
    use super::super::FilterRule;

    let root = tempfile::tempdir().unwrap();
    let payload = b"one selected inode";
    std::fs::write(root.path().join("a-ignored"), payload).unwrap();
    std::fs::hard_link(root.path().join("a-ignored"), root.path().join("b-kept")).unwrap();
    std::fs::hard_link(root.path().join("a-ignored"), root.path().join("c-kept")).unwrap();
    let filter = FilterSet::with_rules(vec![FilterRule::exclude("a-ignored")]);
    let plan = futures_lite::future::block_on(plan_transfer_filtered(
        &Cx::for_testing(),
        root.path(),
        4,
        &MetadataPolicy::default(),
        true,
        &filter,
    ))
    .unwrap();
    assert_eq!(plan.total_bytes, payload.len() as u64);
    assert_eq!(plan.entries.len(), 2);
    assert_eq!(plan.entries[0].rel_path, "b-kept");
    assert_eq!(plan.entries[0].size, payload.len() as u64);
    assert_eq!(plan.entries[1].rel_path, "c-kept");
    assert_eq!(plan.entries[1].size, 0);
}

#[cfg(unix)]
#[test]
fn filtered_plan_never_follows_ignored_links_or_validates_ignored_subtrees() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("ignored")).unwrap();
    std::fs::write(root.path().join("ignored/bad:name"), b"unread source").unwrap();
    std::os::unix::fs::symlink("missing", root.path().join("secret.skip")).unwrap();
    std::fs::write(root.path().join("keep.txt"), b"keep").unwrap();
    let filter = FilterSet::parse(["- ignored/", "- *.skip"]).unwrap();
    let plan = futures_lite::future::block_on(plan_transfer_filtered(
        &Cx::for_testing(),
        root.path(),
        4,
        &MetadataPolicy::portable(),
        false,
        &filter,
    ))
    .unwrap();
    assert_eq!(plan.entries.len(), 1);
    assert_eq!(plan.entries[0].rel_path, "keep.txt");
    assert_eq!(plan.total_bytes, 4);
}

#[test]
fn a_peers_text_cannot_act_on_the_terminal() {
    // ESC, DEL, the one-character CSI, a right-to-left override, an isolate.
    let hostile = "a\u{1b}[2J\u{7f}\u{9b}1m\u{202e}b\u{2066}";
    let escaped = "a\\u{1b}[2J\\u{7f}\\u{9b}1m\\u{202e}b\\u{2066}";
    assert_eq!(printable_line(hostile), escaped);
    assert_eq!(printable_text(hostile), escaped);

    let lines = "a\tb\r\nc\u{2028}d";
    assert_eq!(printable_line(lines), "a\\tb\\r\\nc\\u{2028}d");
    assert_eq!(printable_text(lines), "a\tb\\r\nc\\u{2028}d");

    for harmless in ["", "receiver: round=3 sbn=7", "größer als 1 €, שלום, 日本"] {
        assert!(matches!(printable_line(harmless), Cow::Borrowed(same) if same == harmless));
    }
}
