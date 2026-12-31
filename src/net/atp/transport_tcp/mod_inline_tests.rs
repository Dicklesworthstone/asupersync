use super::*;

#[path = "receive_outcome_inline_tests.rs"]
mod receive_outcome;

#[test]
fn filtered_single_file_refuses_before_connecting() {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("private.txt");
    std::fs::write(&source, b"must never be sent").unwrap();
    let filter = FilterSet::with_rules(vec![
        crate::net::atp::transport_common::FilterRule::exclude("private.txt"),
    ]);
    let outcome = futures_lite::future::block_on(send_path_with_options(
        &Cx::for_testing(),
        "127.0.0.1:0".parse().unwrap(),
        &source,
        TransferConfig::default(),
        "sender",
        &filter,
        SendOptions::new(),
        |_, _| {},
    ));
    assert!(
        matches!(outcome, Err(TransportError::Source(message)) if message.contains("single-file source is excluded")),
        "an excluded single-file source must fail before reaching the unusable peer"
    );
}

/// Test scratch dir whose path has no symlinked ancestors.
///
/// macOS `$TMPDIR` lives under `/var`, and `/var -> /private/var` is an
/// OS-level symlink. The ATP destination traversal defense correctly
/// rejects any symlinked ancestor, so scratch roots are canonicalized
/// before paths are handed to transfers.
fn canonical_test_root(name: &str) -> std::path::PathBuf {
    let base = std::env::temp_dir().join(format!(
        "{}-{}-{}",
        name,
        std::process::id(),
        STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create test root");
    base.canonicalize().expect("canonicalize test root")
}

#[test]
fn content_delta_accepts_only_ordinary_windows_file_attributes() {
    for attributes in [None, Some(0), Some(0x0000_0020)] {
        assert!(metadata_is_content_delta_compatible(&EntryMetadata {
            windows_attributes: attributes,
            ..EntryMetadata::default()
        }));
    }

    for attributes in [0x0000_0001, 0x0000_0002, 0x0000_0004, 0x0000_2000] {
        assert!(!metadata_is_content_delta_compatible(&EntryMetadata {
            windows_attributes: Some(attributes),
            ..EntryMetadata::default()
        }));
    }
}

#[test]
fn content_delta_accepts_committed_regular_file_metadata() {
    assert!(metadata_is_content_delta_compatible(&EntryMetadata {
        unix_mode: Some(0o644),
        mtime_unix_secs: Some(1),
        mtime_nanos: Some(2),
        uid: Some(1000),
        gid: Some(1000),
        ..EntryMetadata::default()
    }));
}

#[test]
fn content_delta_rejects_structural_or_unreplayed_metadata() {
    assert!(!metadata_is_content_delta_compatible(&EntryMetadata {
        xattrs: BTreeMap::from([("user.test".to_string(), b"value".to_vec())]),
        ..EntryMetadata::default()
    }));
    assert!(!metadata_is_content_delta_compatible(&EntryMetadata {
        hardlink_target: Some("primary.bin".to_string()),
        ..EntryMetadata::default()
    }));
    assert!(!metadata_is_content_delta_compatible(&EntryMetadata {
        file_kind: FileKind::Symlink,
        symlink_target: Some("target.bin".to_string()),
        ..EntryMetadata::default()
    }));
}

#[test]
fn unchanged_content_requires_receiver_metadata_to_match_sender() {
    let expected = EntryMetadata {
        mtime_unix_secs: Some(10),
        mtime_nanos: Some(20),
        windows_attributes: Some(0x0000_0020),
        ..EntryMetadata::default()
    };
    let entries = vec![ManifestEntry {
        index: 0,
        rel_path: "payload.bin".to_string(),
        size: 0,
        sha256_hex: hex_encode(&Sha256::digest([])),
        metadata: Some(expected.clone()),
        members: Vec::new(),
    }];
    let matching = BTreeMap::from([("payload.bin".to_string(), expected.clone())]);
    assert!(receiver_metadata_matches_sender(&entries, &matching));

    let mut changed = expected;
    changed.mtime_nanos = Some(21);
    let mismatched = BTreeMap::from([("payload.bin".to_string(), changed)]);
    assert!(!receiver_metadata_matches_sender(&entries, &mismatched));
}

#[cfg(windows)]
#[test]
fn delta_metadata_comparison_ignores_unmaterializable_unix_fields_on_windows() {
    let expected = EntryMetadata {
        unix_mode: Some(0o640),
        uid: Some(1000),
        gid: Some(1000),
        ..EntryMetadata::default()
    };
    let observed = EntryMetadata {
        windows_attributes: Some(0x0000_0020),
        ..EntryMetadata::default()
    };
    assert!(receiver_materializable_metadata_matches(
        &expected, &observed
    ));

    let expected_directories = DirectoryMetadataManifest {
        root: Some(EntryMetadata {
            file_kind: FileKind::Directory,
            unix_mode: Some(0o750),
            ..EntryMetadata::default()
        }),
        entries: Vec::new(),
    };
    assert!(receiver_directory_metadata_matches_sender(
        Some(&expected_directories),
        None
    ));
}

#[cfg(unix)]
#[test]
fn delta_metadata_comparison_ignores_unmaterializable_windows_fields_on_unix() {
    let expected = EntryMetadata {
        windows_attributes: Some(0x0000_0020),
        ..EntryMetadata::default()
    };
    let observed = EntryMetadata {
        unix_mode: Some(0o640),
        uid: Some(1000),
        gid: Some(1000),
        ..EntryMetadata::default()
    };
    assert!(receiver_materializable_metadata_matches(
        &expected, &observed
    ));

    let expected_directories = DirectoryMetadataManifest {
        root: Some(EntryMetadata {
            file_kind: FileKind::Directory,
            windows_attributes: Some(0x0000_0002),
            ..EntryMetadata::default()
        }),
        entries: Vec::new(),
    };
    assert!(receiver_directory_metadata_matches_sender(
        Some(&expected_directories),
        None
    ));
}

#[test]
fn flat_graph_is_deterministic_and_order_independent() {
    let a = vec![
        ("a.txt".to_string(), b"alpha".to_vec()),
        ("b.txt".to_string(), b"bravo".to_vec()),
    ];
    let b = vec![
        ("b.txt".to_string(), b"bravo".to_vec()),
        ("a.txt".to_string(), b"alpha".to_vec()),
    ];
    let (_, ra) = build_flat_graph(&a);
    let (_, rb) = build_flat_graph(&b);
    assert_eq!(ra, rb, "merkle root must be independent of entry order");
    assert_eq!(ra.len(), 64, "sha-256 hex root is 64 chars");
}

#[test]
fn borrowed_flat_merkle_root_matches_owned_graph_with_duplicate_content() {
    let entries = vec![
        ("b.txt".to_string(), b"same".to_vec()),
        ("a.txt".to_string(), b"same".to_vec()),
        ("c.txt".to_string(), b"different".to_vec()),
    ];
    let borrowed_root = flat_merkle_root_from_slices(
        entries
            .iter()
            .map(|(rel_path, bytes)| (rel_path.as_str(), bytes.as_slice())),
    );
    let (_, owned_root) = build_flat_graph(&entries);
    assert_eq!(
        borrowed_root, owned_root,
        "borrowed receive-side hashing must preserve the owned ObjectGraph contract"
    );
}

#[test]
fn flat_graph_detects_content_change() {
    let a = vec![("x".to_string(), b"one".to_vec())];
    let b = vec![("x".to_string(), b"two".to_vec())];
    assert_ne!(build_flat_graph(&a).1, build_flat_graph(&b).1);
}

#[test]
fn flat_graph_detects_path_change() {
    let a = vec![("x".to_string(), b"same".to_vec())];
    let b = vec![("y".to_string(), b"same".to_vec())];
    assert_ne!(build_flat_graph(&a).1, build_flat_graph(&b).1);
}

#[test]
fn data_frame_roundtrips() {
    let frame = data_frame(7, 256, b"payload-bytes").unwrap();
    let (index, offset, chunk) = parse_data_frame(&frame).unwrap();
    assert_eq!(index, 7);
    assert_eq!(offset, 256);
    assert_eq!(chunk, b"payload-bytes");
}

#[test]
fn data_frame_rejects_short_header() {
    let frame = Frame::new(
        ProtocolVersion::CURRENT,
        FrameType::ObjectData,
        vec![0, 1, 2],
    )
    .unwrap();
    assert!(parse_data_frame(&frame).is_err());
}

#[test]
fn manifest_json_roundtrips() {
    let delta_manifest = DeltaManifestWire {
        schema: ATP_DELTA_CHUNK_MANIFEST_SCHEMA.to_string(),
        tree_id: "data".to_string(),
        chunk_size: 64 * 1024,
        total_size_bytes: 9,
        merkle_root_hex: "11".repeat(32),
        chunks: vec![DeltaChunkWire {
            index: 0,
            entry_index: 0,
            rel_path: "a/b.txt".to_string(),
            entry_offset: 0,
            stream_offset: 0,
            size_bytes: 9,
            content_id_hex: "22".repeat(32),
        }],
    };
    let manifest = TransferManifest {
        transfer_id: "abc".to_string(),
        root_name: "data".to_string(),
        is_directory: true,
        total_bytes: 9,
        merkle_root_hex: "00".repeat(32),
        metadata_root_hex: None,
        directory_metadata: None,
        entries: vec![ManifestEntry {
            index: 0,
            rel_path: "a/b.txt".to_string(),
            size: 9,
            sha256_hex: "ff".repeat(32),
            metadata: None,
            members: Vec::new(),
        }],
        delta_manifest: Some(delta_manifest),
    };
    let json = serde_json::to_vec(&manifest).unwrap();
    assert!(
        !String::from_utf8_lossy(&json).contains("directory_metadata"),
        "absent directory metadata must preserve the legacy wire shape"
    );
    let back: TransferManifest = serde_json::from_slice(&json).unwrap();
    assert_eq!(manifest, back);
}

#[test]
fn optional_delta_budget_counts_escaped_paths_and_exact_json_boundary() {
    let root = tempfile::tempdir().unwrap();
    let mut sources = Vec::new();
    let mut entries = Vec::new();
    let mut total = 0u64;
    for (index, size) in [9u64, 10, 99, 100, 1000].into_iter().enumerate() {
        let path = root.path().join(format!("source-{index}"));
        std::fs::write(&path, vec![b'x'; size as usize]).unwrap();
        // The real filename is portable; the synthetic logical name exercises
        // JSON escaping without relying on platform filename support.
        let rel_path = format!("quoted-\"{index}\"-\\-name");
        sources.push(SourceEntry {
            rel_path: rel_path.clone(),
            abs_path: path,
        });
        let mut expected = entry(index as u32, size);
        expected.rel_path = rel_path;
        entries.push(expected);
        total += size;
    }
    let mut manifest = manifest_with(entries, total);
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        let limit = sender_manifest_payload_limit().unwrap();
        let delta = build_delta_manifest_from_entries(&cx, &manifest, &sources, 7, limit)
            .await
            .unwrap()
            .expect("small optional manifest fits");
        manifest.delta_manifest = Some(delta.clone());
        let actual_size = serde_json::to_vec(&manifest).unwrap().len();
        assert_eq!(serialized_json_size(&manifest).unwrap(), actual_size);
        let mut frame = sender_manifest_frame(&manifest).unwrap();
        merkle::attach_root_v2(&mut frame, &"00".repeat(32)).unwrap();
        assert!(frame.encoded_len() as u64 <= MAX_FRAME_SIZE);
        let mut bytes = BytesMut::new();
        crate::codec::Encoder::encode(&mut AtpFrameCodec::new(), frame, &mut bytes)
            .expect("admitted manifest is a real encodable wire frame");

        manifest.delta_manifest = None;
        assert_eq!(
            build_delta_manifest_from_entries(&cx, &manifest, &sources, 7, actual_size)
                .await
                .unwrap(),
            Some(delta),
            "the complete envelope fits at its exact serialized byte count"
        );
        assert!(
            build_delta_manifest_from_entries(&cx, &manifest, &sources, 7, actual_size - 1)
                .await
                .unwrap()
                .is_none(),
            "one byte below the real size must decline the entire optional manifest"
        );
    }));
}

#[test]
fn optional_delta_preflight_declines_before_open_and_preserves_source_errors() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("absent");
    let mut manifest = manifest_with(vec![entry(0, 10_000)], 10_000);
    let sources = [SourceEntry {
        rel_path: manifest.entries[0].rel_path.clone(),
        abs_path: missing,
    }];
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        let limit = sender_manifest_payload_limit().unwrap();
        assert!(
            build_delta_manifest_from_entries(&cx, &manifest, &sources, 1, limit)
                .await
                .expect("oversized geometry is declined before the absent source is opened")
                .is_none()
        );
        sender_manifest_frame(&manifest).expect("the full-transfer manifest still fits");
        manifest.total_bytes = 1;
        manifest.entries[0].size = 1;
        assert!(matches!(
            build_delta_manifest_from_entries(&cx, &manifest, &sources, 1, limit).await,
            Err(TransportError::Source(_))
        ));
    }));
}

#[test]
fn optional_delta_source_size_drift_is_not_a_budget_fallback() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("source");
    std::fs::write(&path, b"1234").unwrap();
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().unwrap();
        for expected_size in [0, 3, 5] {
            let manifest = manifest_with(vec![entry(0, expected_size)], expected_size);
            let sources = [SourceEntry {
                rel_path: manifest.entries[0].rel_path.clone(),
                abs_path: path.clone(),
            }];
            assert!(matches!(
                build_delta_manifest_from_entries(
                    &cx,
                    &manifest,
                    &sources,
                    2,
                    sender_manifest_payload_limit().unwrap(),
                )
                .await,
                Err(TransportError::Source(_))
            ));
        }
    }));
}

#[test]
fn sender_manifest_reserves_the_negotiated_header_at_the_exact_frame_limit() {
    let mut manifest = manifest_with(vec![entry(0, 1)], 1);
    let limit = sender_manifest_payload_limit().unwrap();
    let extra = limit - serialized_json_size(&manifest).unwrap();
    manifest.entries[0].rel_path.push_str(&"x".repeat(extra));
    let mut frame = sender_manifest_frame(&manifest).expect("exact payload ceiling");
    merkle::attach_root_v2(&mut frame, &"00".repeat(32)).unwrap();
    assert_eq!(frame.encoded_len() as u64, MAX_FRAME_SIZE);
    let mut bytes = BytesMut::new();
    crate::codec::Encoder::encode(&mut AtpFrameCodec::new(), frame, &mut bytes)
        .expect("exact-limit frame must encode with its offered v2 commitment");
    manifest.entries[0].rel_path.push('x');
    assert!(matches!(
        sender_manifest_frame(&manifest),
        Err(TransportError::Frame(_))
    ));
}

#[test]
fn receipt_preflight_accounts_for_destination_prefixes_and_json_escaping() {
    let manifest = manifest_with((0..512).map(|index| entry(index, 1)).collect(), 512);
    sender_manifest_frame(&manifest).expect("the source manifest fits a legacy frame");
    let destination = PathBuf::from("prefix-".repeat(310));
    assert!(matches!(
        preflight_receive_receipt(&destination, &manifest, false, None),
        Err(TransportError::Frame(message)) if message.contains("Proof") && message.contains("negotiat")
    ));
    preflight_receive_receipt(&destination, &manifest, true, Some(&"ab".repeat(32)))
        .expect("negotiated segmentation accommodates the repeated destination prefix");

    // A control character takes six JSON bytes. Its raw path length alone is
    // below the frame ceiling, so only serialized-byte accounting rejects it.
    let escaped_destination = PathBuf::from("\u{0001}".repeat(400));
    assert!(matches!(
        preflight_receive_receipt(&escaped_destination, &manifest, false, None),
        Err(TransportError::Frame(_))
    ));
    preflight_receive_receipt(&escaped_destination, &manifest, true, None).unwrap();
}

#[test]
fn receipt_preflight_enforces_the_aggregate_bound_before_publication() {
    let manifest = manifest_with((0..6144).map(|index| entry(index, 0)).collect(), 0);
    sender_manifest_frame(&manifest).expect("the mandatory source manifest still fits one frame");
    let destination = PathBuf::from("destination-prefix/".repeat(170));
    assert!(matches!(
        preflight_receive_receipt(&destination, &manifest, true, None),
        Err(TransportError::Frame(message)) if message.contains("bounded control-message limit")
    ));

    // An empty directory still publishes its root and returns that path.
    let empty = manifest_with(Vec::new(), 0);
    let oversized_root = PathBuf::from("x".repeat(control::MAX_CONTROL_BYTES));
    assert!(preflight_receive_receipt(&oversized_root, &empty, true, None).is_err());
}

#[test]
fn delta_object_request_uses_live_tcp_object_request_frame() {
    let request = DeltaObjectRequest {
        mode: DeltaWireMode::AlreadyInSync,
        fallback_reason: None,
        sender_merkle_root_hex: "33".repeat(32),
        receiver_merkle_root_hex: Some("44".repeat(32)),
        missing_bytes: 0,
        shared_chunks: 1,
        stale_chunks: 0,
        missing_chunks: Vec::new(),
    };

    let frame = json_frame(FrameType::ObjectRequest, &request).expect("frame delta request");
    assert_eq!(frame.frame_type(), FrameType::ObjectRequest);
    let decoded: DeltaObjectRequest = parse_json(&frame).expect("parse delta request frame");
    assert_eq!(decoded, request);
}

#[test]
fn json_frame_rejects_oversized_manifest_with_actionable_error() {
    let manifest = TransferManifest {
        transfer_id: "abc".to_string(),
        root_name: "x".repeat(usize::try_from(MAX_FRAME_SIZE).unwrap()),
        is_directory: true,
        total_bytes: 0,
        merkle_root_hex: "00".repeat(32),
        metadata_root_hex: None,
        directory_metadata: None,
        entries: Vec::new(),
        delta_manifest: None,
    };
    assert!(matches!(
        json_frame(FrameType::ObjectManifest, &manifest),
        Err(TransportError::Frame(msg))
            if msg.contains("ObjectManifest")
                && msg.contains("split or chunk")
                && msg.contains("max")
    ));
}

#[test]
fn transfer_config_defaults_bound_accept_and_idle_waits() {
    let cfg = TransferConfig::default();
    assert_eq!(cfg.idle_timeout, DEFAULT_IDLE_TIMEOUT);
    assert_eq!(cfg.accept_timeout, DEFAULT_ACCEPT_TIMEOUT);
    assert_eq!(cfg.max_active_connections, DEFAULT_MAX_ACTIVE_CONNECTIONS);
    assert!(!cfg.idle_timeout.is_zero());
    assert!(!cfg.accept_timeout.is_zero());
    assert!(cfg.max_active_connections > 0);
}

#[test]
fn timeout_error_names_operation_and_duration() {
    let err = TransportError::Timeout {
        operation: "receive frame",
        timeout: Duration::from_secs(60),
    };
    let rendered = err.to_string();
    assert!(rendered.contains("receive frame"));
    assert!(rendered.contains("60s"));
}

#[test]
fn send_path_rejects_zero_idle_timeout_before_connecting() {
    let cx = Cx::for_testing();
    let cfg = TransferConfig {
        idle_timeout: Duration::ZERO,
        ..TransferConfig::default()
    };
    let addr = "127.0.0.1:9".parse().unwrap();
    let result =
        futures_lite::future::block_on(send_path(&cx, addr, Path::new(file!()), cfg, "sender"));

    assert!(matches!(
        result,
        Err(TransportError::Timeout {
            operation: "connect",
            timeout,
        }) if timeout.is_zero()
    ));
}

#[test]
fn receive_task_join_error_preserves_cancellation() {
    let err = receive_task_join_error(crate::runtime::JoinError::Cancelled(
        crate::types::CancelReason::parent_cancelled(),
    ));
    assert!(matches!(err, TransportError::Cancelled));
}

/// Passes a receive's reads and writes through to its TCP stream. Once
/// `committed` exists in the destination, the receiver's next write that is
/// no keep-alive is its receipt. Before passing that write through, the
/// stream aborts the receive task the way `serve`'s stop path does. With
/// `park_receipt`, the receipt write then never completes and registers no
/// wakeup, like a socket whose peer has stopped reading.
struct AbortAtReceipt {
    stream: TcpStream,
    committed: PathBuf,
    receive: std::sync::Arc<parking_lot::Mutex<Option<ReceiveTaskHandle>>>,
    receive_cx: Cx,
    /// When the receive task had been asked to stop.
    stopped: std::sync::Arc<parking_lot::Mutex<Option<std::time::Instant>>>,
    park_receipt: bool,
}

impl crate::io::AsyncRead for AbortAtReceipt {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
        buf: &mut crate::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_read(task, buf)
    }
}

impl crate::io::AsyncWrite for AbortAtReceipt {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf == KeepAlive::new(Duration::ZERO).expect("a frame").frame {
            return std::pin::Pin::new(&mut this.stream).poll_write(task, buf);
        }
        if this.stopped.lock().is_none() && this.committed.exists() {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(receive) = this.receive.lock().as_ref() {
                    receive.abort_with_reason(crate::types::CancelReason::parent_cancelled());
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "the test never published the receive task's handle"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            if this.receive_cx.is_cancel_requested() {
                *this.stopped.lock() = Some(std::time::Instant::now());
            }
        }
        if this.park_receipt && this.stopped.lock().is_some() {
            return std::task::Poll::Pending;
        }
        std::pin::Pin::new(&mut this.stream).poll_write(task, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(task)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(task)
    }
}

/// What [`stop_at_receipt`] observed.
struct StoppedAtReceipt {
    joined: Result<Result<ReceiveReport, TransportError>, crate::runtime::JoinError>,
    /// How long the receive went on after the stop. `None` if no stop came
    /// between its commit and its receipt. What the disk needed for the
    /// commit is not in it.
    ended_after: Option<Duration>,
    sent: Result<SendReport, TransportError>,
    committed: PathBuf,
    payload: Vec<u8>,
}

/// A real sender (`send_path`) transfers one file over loopback TCP to a
/// receive task whose stream is an [`AbortAtReceipt`], which aborts the task
/// at its receipt (and, with `park_receipt`, never delivers it).
fn stop_at_receipt(label: &str, park_receipt: bool) -> StoppedAtReceipt {
    const DEADLINE: Duration = Duration::from_secs(30);
    let root = canonical_test_root(label);
    let source = root.join("payload.bin");
    let payload: Vec<u8> = (0..70_001u32)
        .map(|index| u8::try_from(index % 251).expect("below 251"))
        .collect();
    std::fs::write(&source, &payload).expect("write the source file");
    let dest = root.join("inbox");
    std::fs::create_dir_all(&dest).expect("create the destination");
    let committed = dest.join("payload.bin");

    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let sender = std::thread::spawn(move || {
        let addr = addr_rx.recv_timeout(DEADLINE).expect("receiver address");
        let runtime = crate::runtime::RuntimeBuilder::multi_thread()
            .build()
            .expect("sender runtime");
        // A sender whose receipt never comes gives up after its idle
        // timeout, so keep that short of the test's deadline.
        let config = TransferConfig {
            idle_timeout: Duration::from_secs(10),
            ..TransferConfig::default()
        };
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("sender cx");
            send_path(&cx, addr, &source, config, "sender").await
        }))
    });

    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .expect("receiver runtime");
    let committed_path = committed.clone();
    let (joined, ended_after) = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("receiver cx");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        addr_tx
            .send(listener.local_addr().expect("listener address"))
            .expect("publish the listener address");
        let (stream, peer) = with_transport_timeout(&cx, DEADLINE, "accept", listener.accept())
            .await
            .expect("accept the sender");
        let receive = std::sync::Arc::new(parking_lot::Mutex::new(None));
        let stopped = std::sync::Arc::new(parking_lot::Mutex::new(None));
        let receive_slot = std::sync::Arc::clone(&receive);
        let stop_witness = std::sync::Arc::clone(&stopped);
        let handle = cx
            .spawn(move |child| async move {
                let stream = AbortAtReceipt {
                    stream,
                    committed: committed_path,
                    receive: receive_slot,
                    receive_cx: child.clone(),
                    stopped: stop_witness,
                    park_receipt,
                };
                receive_on_transport(
                    &child,
                    FrameTransport::new(stream),
                    peer,
                    &dest,
                    TransferConfig::default(),
                    "receiver",
                )
                .await
            })
            .expect("spawn the receive task");
        *receive.lock() = Some(handle);
        let deadline = std::time::Instant::now() + DEADLINE;
        while !receive
            .lock()
            .as_ref()
            .is_some_and(crate::runtime::TaskHandle::is_finished)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "the receive task did not finish within {DEADLINE:?}"
            );
            crate::time::sleep(cx.now(), Duration::from_millis(5)).await;
        }
        let ended_after = stopped.lock().map(|stop| stop.elapsed());
        let mut handle = receive.lock().take().expect("the receive task's handle");
        (handle.join(&cx).await, ended_after)
    }));
    let sent = sender.join().expect("sender thread");
    StoppedAtReceipt {
        joined,
        ended_after,
        sent,
        committed,
        payload,
    }
}

/// A stop (the receive task's abort, as `serve` issues it) that lands after
/// the files are committed must not turn the transfer into a failure on
/// both sides: the receipt still reaches the sender, and joining the
/// receive task yields the committed report.
#[test]
fn a_stop_after_the_commit_still_sends_the_receipt_and_reports_the_transfer() {
    let run = stop_at_receipt("atp-tcp-stop-at-receipt", false);
    assert!(
        run.ended_after.is_some(),
        "the receive task must be aborted after its commit and before its receipt"
    );
    let report = match run.joined {
        Ok(Ok(report)) => report,
        other => panic!("the receive committed its files, so it must report them: {other:?}"),
    };
    assert!(report.committed);
    assert_eq!(report.committed_paths, vec![run.committed.clone()]);
    let sent = run.sent.expect("the sender holds the receiver's receipt");
    assert!(sent.receipt.committed);
    assert_eq!(
        std::fs::read(&run.committed).expect("read the committed file"),
        run.payload
    );
}

/// The receipt is sent with the stop held off, but a peer that has stopped
/// reading must not hold the stop for an idle_timeout (60 s by default) per
/// frame. The receive ends RECEIPT_STOP_GRACE after the stop, as cancelled;
/// its files stay committed.
#[test]
fn a_stop_ends_a_receipt_the_peer_does_not_read_after_the_grace() {
    let run = stop_at_receipt("atp-tcp-stop-at-unread-receipt", true);
    let ended_after = run
        .ended_after
        .expect("the receive task must be aborted after its commit and before its receipt");
    assert!(
        ended_after < RECEIPT_STOP_GRACE + Duration::from_secs(8),
        "a stop waited {ended_after:?} for an unread receipt"
    );
    assert!(
        matches!(
            run.joined,
            Ok(Err(TransportError::Cancelled)) | Err(crate::runtime::JoinError::Cancelled(_))
        ),
        "an undelivered receipt must end the receive as cancelled: {:?}",
        run.joined
    );
    assert!(
        run.sent.is_err(),
        "the sender never received the receipt: {:?}",
        run.sent
    );
    assert_eq!(
        std::fs::read(&run.committed).expect("read the committed file"),
        run.payload
    );
}

/// Passes a receive's reads and writes through to its TCP stream and
/// counts the bytes read: what actually crossed the wire to the receiver.
#[cfg(feature = "zstd")]
struct CountingStream {
    stream: TcpStream,
    read: std::sync::Arc<AtomicU64>,
}

#[cfg(feature = "zstd")]
impl crate::io::AsyncRead for CountingStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
        buf: &mut crate::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = std::pin::Pin::new(&mut this.stream).poll_read(task, buf);
        let read = (buf.filled().len() - before) as u64;
        this.read.fetch_add(read, Ordering::AcqRel);
        polled
    }
}

#[cfg(feature = "zstd")]
impl crate::io::AsyncWrite for CountingStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_write(task, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(task)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(task)
    }
}

/// What [`transfer_with_options`] observed.
#[cfg(feature = "zstd")]
struct OptionsTransfer {
    sent: Result<SendReport, TransportError>,
    received: Result<ReceiveReport, TransportError>,
    /// Bytes the receiver read off the socket.
    wire_bytes: u64,
    /// The committed file's bytes (empty if it is missing).
    committed: Vec<u8>,
}

/// Rewrites one selected frame on its way to the receiver.
type Tamper = Box<dyn FnOnce(Frame) -> Frame + Send>;

/// Hands a receive the frames read from `stream`, with the first frame of
/// `target` type replaced by `tamper`'s. The ordinary framing decoder and
/// both native endpoints still run.
struct TamperingStream<S> {
    stream: S,
    codec: AtpFrameCodec,
    incoming: BytesMut,
    outgoing: Vec<u8>,
    served: usize,
    target: FrameType,
    tamper: Option<Tamper>,
}

impl<S: crate::io::AsyncRead + Unpin> crate::io::AsyncRead for TamperingStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
        buf: &mut crate::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.served < this.outgoing.len() {
                let count = buf.remaining().min(this.outgoing.len() - this.served);
                buf.put_slice(&this.outgoing[this.served..this.served + count]);
                this.served += count;
                return std::task::Poll::Ready(Ok(()));
            }
            this.outgoing.clear();
            this.served = 0;
            while let Some(mut frame) = this
                .codec
                .decode(&mut this.incoming)
                .map_err(|error| std::io::Error::other(error.to_string()))?
            {
                if frame.frame_type() == this.target
                    && let Some(tamper) = this.tamper.take()
                {
                    frame = tamper(frame);
                }
                let bytes = frame
                    .to_wire_bytes()
                    .map_err(|error| std::io::Error::other(error.to_string()))?;
                this.outgoing.extend_from_slice(&bytes);
            }
            if !this.outgoing.is_empty() {
                continue;
            }
            let mut bytes = [0_u8; 16 * 1024];
            let mut read = crate::io::ReadBuf::new(&mut bytes);
            match std::pin::Pin::new(&mut this.stream).poll_read(task, &mut read) {
                std::task::Poll::Ready(Ok(())) if read.filled().is_empty() => {
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(Ok(())) => {
                    this.incoming.extend_from_slice(read.filled());
                }
                other => return other,
            }
        }
    }
}

impl<S: crate::io::AsyncWrite + Unpin> crate::io::AsyncWrite for TamperingStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_write(task, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(task)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        task: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().stream).poll_shutdown(task)
    }
}

/// Runs both production endpoints over TCP. A selected incoming frame can
/// be rewritten after the sender serialized it, so integrity failures reach
/// the receiver through its ordinary wire decoder and publication path.
fn run_merkle_transfer(
    source: std::path::PathBuf,
    dest: &Path,
    config: TransferConfig,
    tamper: Option<(FrameType, Tamper)>,
) -> (
    Result<SendReport, TransportError>,
    Result<ReceiveReport, TransportError>,
) {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let sender_config = config.clone();
    let sender = std::thread::spawn(move || {
        let addr = addr_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("Merkle receiver address");
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("Merkle sender runtime");
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("Merkle sender context");
            send_path_with_options(
                &cx,
                addr,
                &source,
                sender_config,
                "merkle-sender",
                &FilterSet::new(),
                SendOptions::new(),
                |_, _| {},
            )
            .await
        }))
    });
    let dest = dest.to_path_buf();
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("Merkle receiver runtime");
    let received = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("Merkle receiver context");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        addr_tx
            .send(listener.local_addr().expect("listener address"))
            .expect("publish receiver address");
        let (stream, peer) = with_transport_timeout(
            &cx,
            config.accept_timeout,
            "accept Merkle test sender",
            listener.accept(),
        )
        .await
        .expect("accept sender");
        let (target, tamper) = tamper.map_or((FrameType::ObjectManifest, None), |(ty, hook)| {
            (ty, Some(hook))
        });
        let transport = FrameTransport::new(TamperingStream {
            stream,
            codec: AtpFrameCodec::new(),
            incoming: BytesMut::new(),
            outgoing: Vec::new(),
            served: 0,
            target,
            tamper,
        });
        receive_on_transport(&cx, transport, peer, &dest, config, "merkle-receiver").await
    }));
    (sender.join().expect("Merkle sender thread"), received)
}

fn merkle_transfer_config() -> TransferConfig {
    TransferConfig {
        chunk_size: 4096,
        metadata_policy: MetadataPolicy::portable(),
        enable_delta: true,
        idle_timeout: Duration::from_secs(10),
        accept_timeout: Duration::from_secs(10),
        ..TransferConfig::default()
    }
}

#[test]
fn negotiated_v2_native_full_delta_and_noop_transfers_preserve_legacy_identity() {
    let root = canonical_test_root("atp-tcp-merkle-v2-paths");
    let source = root.join("payload.bin");
    let dest = root.join("inbox");
    std::fs::create_dir(&dest).expect("destination");
    let mut payload = vec![b'a'; 3 * 4096];
    payload[4096..8192].fill(b'x');
    payload[8192..].fill(b'c');
    std::fs::write(&source, &payload).expect("source");

    let (full, received) =
        run_merkle_transfer(source.clone(), &dest, merkle_transfer_config(), None);
    let full = full.expect("full transfer");
    assert!(received.expect("full receive").committed);
    assert_eq!(full.bytes_sent, payload.len() as u64);
    assert!(full.receipt.sha_ok && full.receipt.merkle_ok && full.receipt.committed);
    let legacy = flat_merkle_root_from_slices([("payload.bin", payload.as_slice())]);
    assert_eq!(full.merkle_root_hex, legacy);
    assert_eq!(
        full.transfer_id,
        transfer_id_hex(&legacy, payload.len() as u64, 1)
    );

    payload[4096..8192].fill(b'b');
    std::fs::write(&source, &payload).expect("changed source");
    let (delta, received) =
        run_merkle_transfer(source.clone(), &dest, merkle_transfer_config(), None);
    let delta = delta.expect("delta transfer");
    assert!(received.expect("delta receive").committed);
    assert_eq!(
        delta.bytes_sent, 4096,
        "only the changed chunk crosses the wire"
    );
    assert!(delta.receipt.sha_ok && delta.receipt.merkle_ok && delta.receipt.committed);
    assert_eq!(std::fs::read(dest.join("payload.bin")).unwrap(), payload);

    let (noop, received) = run_merkle_transfer(source, &dest, merkle_transfer_config(), None);
    let noop = noop.expect("already-in-sync transfer");
    assert!(received.expect("already-in-sync receive").committed);
    assert_eq!(noop.bytes_sent, 0);
    assert!(noop.receipt.sha_ok && noop.receipt.merkle_ok && noop.receipt.committed);
    assert_eq!(noop.transfer_id, delta.transfer_id);
    assert_eq!(std::fs::read(dest.join("payload.bin")).unwrap(), payload);
}

#[test]
fn tcp_cold_copy_reuses_content_across_entries_with_or_without_prior_files() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let source = root.join("tree");
    std::fs::create_dir_all(source.join("nested")).unwrap();
    let config = merkle_transfer_config();
    let mut payload = vec![1; config.chunk_size];
    payload.extend_from_slice(b"tail");
    for path in [source.join("a"), source.join("nested/b")] {
        std::fs::write(path, &payload).unwrap();
    }
    std::fs::write(source.join("empty"), []).unwrap();

    for prior in [false, true] {
        let dest = root.join(if prior { "disjoint" } else { "fresh" });
        std::fs::create_dir(&dest).unwrap();
        let tree = dest.join("tree");
        if prior {
            std::fs::create_dir(&tree).unwrap();
            std::fs::write(tree.join("a"), vec![3; config.chunk_size]).unwrap();
        }
        let (sent, received) = run_merkle_transfer(source.clone(), &dest, config.clone(), None);
        let sent = sent.expect("cold copy");
        let received = received.expect("committed receive");
        assert!(received.committed && sent.receipt.sha_ok && sent.receipt.merkle_ok);
        assert_eq!(sent.bytes_sent, payload.len() as u64);
        assert_eq!(sent.receipt.bytes_received, sent.bytes_sent);
        assert_eq!(received.bytes_received, sent.bytes_sent);
        for path in ["a", "nested/b"] {
            assert_eq!(std::fs::read(tree.join(path)).unwrap(), payload);
        }
        assert!(std::fs::read(tree.join("empty")).unwrap().is_empty());
    }
}

#[test]
fn tcp_delta_append_requests_repeated_new_content_only_once() {
    let root = canonical_test_root("atp-tcp-delta-repeated-append");
    let source = root.join("payload.bin");
    let dest = root.join("inbox");
    std::fs::create_dir(&dest).unwrap();
    let config = merkle_transfer_config();
    let mut payload = vec![b'a'; config.chunk_size];
    std::fs::write(dest.join("payload.bin"), &payload).unwrap();
    payload.resize(4 * config.chunk_size + 37, b'b');
    std::fs::write(&source, &payload).unwrap();

    let expected_bytes = config.chunk_size as u64 + 37;
    let (sent, received) = run_merkle_transfer(source, &dest, config, None);
    let sent = sent.expect("append transfer");
    let received = received.expect("append receive");
    assert!(received.committed && sent.receipt.committed);
    assert!(sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert_eq!(sent.bytes_sent, expected_bytes);
    assert_eq!(sent.receipt.bytes_received, expected_bytes);
    assert_eq!(received.bytes_received, expected_bytes);
    assert_eq!(std::fs::read(dest.join("payload.bin")).unwrap(), payload);
}

#[cfg(target_os = "linux")]
#[test]
fn tcp_delta_sparse_resync_preserves_holes_in_reused_and_received_chunks() {
    use std::os::unix::fs::MetadataExt as _;

    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let source = root.join("image");
    let dest = root.join("inbox");
    std::fs::create_dir(&dest).unwrap();
    let installed = dest.join("image");
    let chunk_size = 128 * 1024;
    let mut payload = vec![0; 4 * chunk_size];
    payload[..4096].fill(1);
    std::fs::write(&installed, &payload).unwrap();
    payload[chunk_size..chunk_size + 4096].fill(2);
    std::fs::write(&source, &payload).unwrap();

    let mut config = merkle_transfer_config();
    config.sparse_files = true;
    config.chunk_size = chunk_size;
    let (sent, received) = run_merkle_transfer(source, &dest, config, None);
    let sent = sent.unwrap();
    assert_eq!(sent.bytes_sent, chunk_size as u64);
    assert!(sent.receipt.sha_ok && sent.receipt.merkle_ok && received.unwrap().committed);
    assert_eq!(std::fs::read(&installed).unwrap(), payload);

    // Some filesystems allocate even a freshly truncated sparse file. Only
    // check physical allocation where the test directory implements holes.
    let probe = std::fs::File::create(root.join("hole-probe")).unwrap();
    probe.set_len(payload.len() as u64).unwrap();
    if probe.metadata().unwrap().blocks() == 0 {
        let allocated = std::fs::metadata(installed).unwrap().blocks() * 512;
        assert!(allocated < payload.len() as u64 / 2, "allocated {allocated} bytes");
    }
}

#[cfg(unix)]
#[test]
fn tcp_delta_permission_change_commits_without_resending_file_bytes() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = canonical_test_root("atp-tcp-delta-permission-change");
    let source = root.join("payload.bin");
    let dest = root.join("inbox");
    std::fs::create_dir(&dest).unwrap();
    let installed = dest.join("payload.bin");
    let payload = vec![0x37; 9000];
    for (path, mode) in [(&source, 0o640), (&installed, 0o600)] {
        std::fs::write(path, &payload).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let mut config = merkle_transfer_config();
    config.metadata_policy.preserve_unix_permissions = true;

    let (sent, received) = run_merkle_transfer(source, &dest, config, None);
    let sent = sent.expect("metadata transfer");
    let received = received.expect("metadata receive");
    assert!(received.committed && sent.receipt.committed);
    assert!(sent.receipt.sha_ok && sent.receipt.merkle_ok);
    assert_eq!(sent.bytes_sent, 0);
    assert_eq!(sent.receipt.bytes_received, 0);
    assert_eq!(received.bytes_received, 0);
    assert_eq!(
        std::fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(std::fs::read(installed).unwrap(), payload);
}

#[test]
fn close_before_object_complete_refuses_publication_in_each_tcp_transfer_mode() {
    let mut previous = vec![b'a'; 3 * 4096];
    previous[8192..].fill(b'c');
    let mut payload = previous.clone();
    payload[4096..8192].fill(b'b');
    for (mode, baseline, retry_bytes) in [
        ("full", None, payload.len() as u64),
        ("delta", Some(&previous), 4096),
        ("noop", Some(&payload), 0),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let source = root.join("payload.bin");
        let dest = root.join("inbox");
        let target = dest.join("payload.bin");
        std::fs::create_dir(&dest).unwrap();
        std::fs::write(&source, &payload).unwrap();
        if let Some(bytes) = baseline {
            std::fs::write(&target, bytes).unwrap();
        }

        // All requested data has arrived. Close ends the session but cannot
        // authorize publication in place of the sender's ObjectComplete.
        let (sent, received) = run_merkle_transfer(
            source.clone(),
            &dest,
            merkle_transfer_config(),
            Some((
                FrameType::ObjectComplete,
                Box::new(|_| Frame::empty(FrameType::Close).unwrap()),
            )),
        );
        assert!(
            matches!(
                received,
                Err(TransportError::Unexpected {
                    got: FrameType::Close,
                    ..
                })
            ),
            "{mode}: {received:?}"
        );
        assert!(sent.is_err(), "{mode}: sender received a success proof");
        assert_eq!(
            std::fs::read_dir(&dest).unwrap().count(),
            usize::from(baseline.is_some()),
            "{mode}: receive left staging or published a new file"
        );
        if let Some(bytes) = baseline {
            assert_eq!(
                &std::fs::read(&target).unwrap(),
                bytes,
                "{mode}: baseline changed"
            );
        }

        let (sent, received) = run_merkle_transfer(source, &dest, merkle_transfer_config(), None);
        assert_eq!(sent.unwrap().bytes_sent, retry_bytes, "{mode}: retry mode");
        assert!(received.unwrap().committed);
        assert_eq!(std::fs::read(&target).unwrap(), payload);
    }
}

#[test]
fn negotiated_v2_mismatch_refuses_full_delta_and_noop_publication() {
    let mut previous = vec![b'a'; 3 * 4096];
    previous[8192..].fill(b'c');
    let mut payload = previous.clone();
    payload[4096..8192].fill(b'b');
    for (label, existing) in [
        ("full", None),
        ("delta", Some(previous.clone())),
        ("noop", Some(payload.clone())),
    ] {
        let root = canonical_test_root(&format!("atp-tcp-merkle-v2-refuse-{label}"));
        let source = root.join("payload.bin");
        let dest = root.join("inbox");
        std::fs::create_dir(&dest).expect("destination");
        std::fs::write(&source, &payload).expect("source");
        let target = dest.join("payload.bin");
        if let Some(bytes) = &existing {
            std::fs::write(&target, bytes).expect("existing baseline");
        }
        let tamper: Tamper = Box::new(|mut frame| {
            let record = frame
                .header
                .extensions
                .get_mut(&merkle::MERKLE_V2_ROOT_EXTENSION)
                .expect("new endpoints negotiated v2 before the manifest");
            assert_eq!(record.len(), 34, "version, algorithm, and digest");
            *record.last_mut().unwrap() ^= 0x80;
            frame
        });
        let (sent, received) = run_merkle_transfer(
            source,
            &dest,
            merkle_transfer_config(),
            Some((FrameType::ObjectManifest, tamper)),
        );
        assert!(sent.is_err(), "{label}: false sender success");
        assert!(
            matches!(received, Err(TransportError::Integrity(ref message)) if message.contains("merkle")),
            "{label}: expected a commitment mismatch, got {received:?}",
        );
        if let Some(expected) = existing {
            assert_eq!(
                std::fs::read(&target).unwrap(),
                expected,
                "{label}: overwrote baseline"
            );
        } else {
            assert!(!target.exists(), "full receive published unverified bytes");
        }
    }
}

#[test]
fn negotiated_v2_missing_or_malformed_manifest_root_fails_before_mutation() {
    for replacement in [None, Some(vec![1, 2])] {
        let root = canonical_test_root("atp-tcp-merkle-v2-invalid-record");
        let source = root.join("payload.bin");
        let dest = root.join("inbox");
        std::fs::create_dir(&dest).expect("destination");
        std::fs::write(&source, b"must not be published").expect("source");
        let tamper: Tamper = Box::new(move |mut frame| {
            assert!(
                frame
                    .header
                    .extensions
                    .contains_key(&merkle::MERKLE_V2_ROOT_EXTENSION)
            );
            if let Some(record) = replacement {
                frame
                    .header
                    .extensions
                    .insert(merkle::MERKLE_V2_ROOT_EXTENSION, record);
            } else {
                frame
                    .header
                    .extensions
                    .remove(&merkle::MERKLE_V2_ROOT_EXTENSION);
            }
            frame
        });
        let (sent, received) = run_merkle_transfer(
            source,
            &dest,
            merkle_transfer_config(),
            Some((FrameType::ObjectManifest, tamper)),
        );
        assert!(sent.is_err());
        assert!(
            matches!(received, Err(TransportError::Frame(_))),
            "{received:?}"
        );
        assert_eq!(std::fs::read_dir(&dest).unwrap().count(), 0);
    }
}

/// A real sender (`send_path_with_options`) transfers `payload` as
/// `<root>/payload.bin` over loopback TCP to `receive_on_transport`
/// committing into `<root>/inbox`. `receiver_decode` replaces what the
/// receiver can decode; an empty capability makes it behave like a
/// receiver that predates compression, which never answers an offer.
#[cfg(feature = "zstd")]
fn transfer_with_options(
    root: &Path,
    payload: &[u8],
    options: SendOptions,
    receiver_decode: Option<DecodeCapability>,
) -> OptionsTransfer {
    transfer_through(root, payload, options, receiver_decode, None)
}

/// [`transfer_with_options`], with the sender's first data frame
/// rewritten by `tamper` on its way to the receiver.
#[cfg(feature = "zstd")]
fn transfer_through(
    root: &Path,
    payload: &[u8],
    options: SendOptions,
    receiver_decode: Option<DecodeCapability>,
    tamper: Option<Tamper>,
) -> OptionsTransfer {
    let source = root.join("payload.bin");
    std::fs::write(&source, payload).expect("write the source file");
    let dest = root.join("inbox");
    std::fs::create_dir_all(&dest).expect("create the destination");
    let (sent, received, wire_bytes, _) =
        run_options_transfer(source, &dest, options, receiver_decode, tamper);
    OptionsTransfer {
        sent,
        received,
        wire_bytes,
        committed: std::fs::read(dest.join("payload.bin")).unwrap_or_default(),
    }
}

/// One transfer of `source` (a file or a directory) into `dest` over real
/// TCP: the sender result, the receiver result, the bytes the receiver
/// read off the socket, and every progress tick the sender reported.
#[cfg(feature = "zstd")]
fn run_options_transfer(
    source: std::path::PathBuf,
    dest: &Path,
    options: SendOptions,
    receiver_decode: Option<DecodeCapability>,
    tamper: Option<Tamper>,
) -> (
    Result<SendReport, TransportError>,
    Result<ReceiveReport, TransportError>,
    u64,
    Vec<(u64, u64)>,
) {
    const DEADLINE: Duration = Duration::from_secs(60);
    let ticks = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sender_ticks = std::sync::Arc::clone(&ticks);
    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let sender = std::thread::spawn(move || {
        let addr = addr_rx.recv_timeout(DEADLINE).expect("receiver address");
        let runtime = crate::runtime::RuntimeBuilder::multi_thread()
            .build()
            .expect("sender runtime");
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().expect("sender cx");
            send_path_with_options(
                &cx,
                addr,
                &source,
                TransferConfig::default(),
                "sender",
                &FilterSet::new(),
                options,
                move |sent, total| {
                    sender_ticks
                        .lock()
                        .expect("progress ticks")
                        .push((sent, total));
                },
            )
            .await
        }))
    });

    let wire = std::sync::Arc::new(AtomicU64::new(0));
    let read = std::sync::Arc::clone(&wire);
    let dest_dir = dest.to_path_buf();
    let runtime = crate::runtime::RuntimeBuilder::multi_thread()
        .build()
        .expect("receiver runtime");
    let received = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("receiver cx");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        addr_tx
            .send(listener.local_addr().expect("listener address"))
            .expect("publish the listener address");
        let (stream, peer) = with_transport_timeout(&cx, DEADLINE, "accept", listener.accept())
            .await
            .expect("accept the sender");
        let counting = CountingStream { stream, read };
        if let Some(tamper) = tamper {
            let transport = FrameTransport::new(TamperingStream {
                stream: counting,
                codec: AtpFrameCodec::new(),
                incoming: BytesMut::new(),
                outgoing: Vec::new(),
                served: 0,
                target: FrameType::ObjectData,
                tamper: Some(tamper),
            });
            return receive_on_transport(
                &cx,
                transport,
                peer,
                &dest_dir,
                TransferConfig::default(),
                "receiver",
            )
            .await;
        }
        let mut transport = FrameTransport::new(counting);
        if let Some(decode) = receiver_decode {
            transport.decode = decode;
        }
        receive_on_transport(
            &cx,
            transport,
            peer,
            &dest_dir,
            TransferConfig::default(),
            "receiver",
        )
        .await
    }));
    let sent = sender.join().expect("sender thread");
    let ticks = ticks.lock().expect("progress ticks").clone();
    (sent, received, wire.load(Ordering::Acquire), ticks)
}

/// Text-like bytes: words from a small vocabulary, several chunks long.
#[cfg(feature = "zstd")]
fn compressible_payload(seed: u64, len: usize) -> Vec<u8> {
    const WORDS: [&str; 8] = [
        "region ",
        "obligation ",
        "cancel ",
        "scope ",
        "budget ",
        "trace ",
        "join ",
        "spawn\n",
    ];
    let mut state = seed;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.extend_from_slice(WORDS[usize::try_from(state >> 61).expect("3 bits")].as_bytes());
    }
    out.truncate(len);
    out
}

#[cfg(feature = "zstd")]
fn assert_delivered(run: &OptionsTransfer, payload: &[u8], what: &str) {
    assert!(
        run.sent.is_ok(),
        "{what}: sender failed: {:?}",
        run.sent.as_ref().err()
    );
    assert!(
        run.received.is_ok(),
        "{what}: receiver failed: {:?}",
        run.received.as_ref().err()
    );
    assert!(
        run.committed == payload,
        "{what}: committed bytes differ from the source"
    );
}

/// The receive path refuses a compressed chunk on a session that
/// negotiated no codec, before decoding anything, and passes an
/// unmarked payload through untouched.
#[test]
fn a_compressed_chunk_without_a_negotiated_codec_is_refused() {
    let mut frame = data_frame(0, 0, b"not really compressed").expect("data frame");
    let mut scratch = Vec::new();
    let (_, _, payload) = parse_data_frame(&frame).expect("parse");
    assert_eq!(
        raw_chunk(&frame, None, 100, payload, &mut scratch).expect("raw payload"),
        b"not really compressed"
    );
    frame.header.extensions.insert(
        codec::CHUNK_CODEC_EXTENSION,
        codec::ChunkCodec::new(codec::WireCodec::Zstd, 21).to_bytes(),
    );
    let (_, _, payload) = parse_data_frame(&frame).expect("parse");
    let refused = raw_chunk(&frame, None, 100, payload, &mut scratch);
    assert!(
        matches!(&refused, Err(TransportError::Frame(message)) if message.contains("without a negotiated codec")),
        "{refused:?}"
    );
    assert!(scratch.is_empty(), "nothing was decoded");
}

/// A compressed data frame is never larger on the wire than the raw frame
/// for the same chunk, whatever the chunk's size and compressibility, so
/// a chunk that fits a frame raw also fits compressed.
#[cfg(feature = "zstd")]
#[test]
fn a_compressed_frame_is_never_larger_than_the_raw_frame() {
    let offer = codec::local_offer(CompressionMode::Zstd, DEFAULT_CHUNK_SIZE).unwrap();
    let accept = codec::negotiate(
        &codec::local_decode_capability(MAX_COMPRESSED_CHUNK_RAW),
        &offer,
    )
    .unwrap();
    let mut state = 3_u64;
    let mut compressed_frames = 0;
    for len in [1_usize, 16, 17, 30, 64, 100, 300, 1000, 5000, 70_000] {
        for noise_every in [1_usize, 2, 7, 64, 1000] {
            let chunk: Vec<u8> = (0..len)
                .map(|i| {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    if i % noise_every == 0 {
                        state.to_be_bytes()[0]
                    } else {
                        u8::try_from(i % 7).unwrap()
                    }
                })
                .collect();
            let raw = data_frame(0, 0, &chunk).unwrap().to_wire_bytes().unwrap();
            let mut entry = EntryCompression::new(CompressionMode::Zstd, "chunk.bin");
            let frame = chunk_frame(Some(&accept), &mut entry, 0, 0, &chunk).unwrap();
            if frame
                .header
                .extensions
                .contains_key(&codec::CHUNK_CODEC_EXTENSION)
            {
                compressed_frames += 1;
            }
            let framed = frame.to_wire_bytes().unwrap();
            assert!(
                framed.len() <= raw.len(),
                "len {len}, noise every {noise_every}: {} > {}",
                framed.len(),
                raw.len()
            );
        }
    }
    assert!(compressed_frames > 10, "some chunks were compressed");
}

/// Runs the sender's batched first pass (br-asupersync-dfdwyt) over
/// `root`, as send_path_with_options does: the walk, the one-task
/// metadata capture, then batched hashing.
fn first_pass(
    root: &Path,
    config: &TransferConfig,
) -> (
    Vec<SourceEntry>,
    Vec<EntryMetadata>,
    Result<Vec<Option<ContentDigest>>, TransportError>,
) {
    crate::util::future::block_on(async {
        let cx = Cx::for_testing();
        let (_, _, entries) = collect_entries_with_policy(root, &config.metadata_policy)
            .await
            .expect("walk the tree");
        let metadatas = capture_entry_metadata(&cx, &entries, config)
            .await
            .expect("capture metadata");
        let mut buf = vec![0_u8; config.chunk_size.max(1)];
        let hashed = hash_content_entries(&cx, &entries, &metadatas, config, &mut buf).await;
        (entries, metadatas, hashed)
    })
}

/// The batched first pass gives every content entry the digest of its
/// bytes, across both batch bounds (more than HASH_BATCH_FILES files, one
/// file past HASH_BATCH_BYTES), and none to zero-content entries: a
/// symlink and the second name of a hardlink (br-asupersync-dfdwyt).
#[test]
fn the_batched_first_pass_hashes_every_content_entry_once() {
    let root = canonical_test_root("atp-tcp-first-pass").join("tree");
    let mut files: Vec<(String, Vec<u8>)> = (0..150_usize)
        .map(|index| {
            let len = (index * 37) % 1_500;
            let bytes = (0..len)
                .map(|byte| u8::try_from((byte * 31 + index) % 251).unwrap())
                .collect();
            (format!("d{}/f{index:03}.bin", index % 4), bytes)
        })
        .collect();
    let big: Vec<u8> = (0..(9 << 20)).map(|byte| (byte % 253) as u8).collect();
    files.push(("big.bin".to_string(), big));
    for (rel, bytes) in &files {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dirs");
        std::fs::write(&path, bytes).expect("write a tree file");
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("big.bin", root.join("link")).expect("symlink");
        std::fs::hard_link(root.join("d0/f000.bin"), root.join("zz_alias.bin")).expect("hardlink");
    }
    let config = TransferConfig {
        preserve_hardlinks: true,
        ..TransferConfig::default()
    };
    let (entries, metadatas, hashed) = first_pass(&root, &config);
    let hashed = hashed.expect("hash the tree");
    let expected: std::collections::HashMap<&str, &Vec<u8>> = files
        .iter()
        .map(|(rel, bytes)| (rel.as_str(), bytes))
        .collect();
    let mut failures = Vec::new();
    for ((entry, metadata), digest) in entries.iter().zip(&metadatas).zip(&hashed) {
        let rel = entry.rel_path.as_str();
        match (expected.get(rel), digest) {
            (Some(bytes), Some((size, content_id, sha))) => {
                let want_sha: [u8; 32] = Sha256::digest(bytes).into();
                if *size != bytes.len() as u64
                    || *sha != want_sha
                    || *content_id != ObjectId::content(ContentId::from_bytes(bytes))
                {
                    failures.push(format!("{rel}: wrong digest"));
                }
            }
            (Some(_), None) => failures.push(format!("{rel}: not hashed")),
            (None, Some(_)) => failures.push(format!("{rel}: zero-content entry hashed")),
            (None, None) => {}
        }
        if rel == "zz_alias.bin" && metadata.hardlink_target.as_deref() != Some("d0/f000.bin") {
            failures.push(format!(
                "{rel}: hardlink target {:?}",
                metadata.hardlink_target
            ));
        }
    }
    let hashed_count = hashed.iter().filter(|digest| digest.is_some()).count();
    if hashed_count != files.len() {
        failures.push(format!(
            "{hashed_count} entries hashed for {} files",
            files.len()
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The batched first pass refuses an oversized tree at the first file
/// that takes the running total past max_transfer_bytes, with that total,
/// as the per-file pass did. That file lies in the second hashing batch.
#[test]
fn the_batched_first_pass_refuses_an_oversized_tree_at_the_crossing_file() {
    let root = canonical_test_root("atp-tcp-first-pass-limit").join("tree");
    for index in 0..200_usize {
        let path = root.join(format!("f{index:03}.bin"));
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dirs");
        std::fs::write(&path, vec![7_u8; 600]).expect("write a file");
    }
    let config = TransferConfig {
        max_transfer_bytes: 600 * 100 + 1,
        ..TransferConfig::default()
    };
    let (_, _, hashed) = first_pass(&root, &config);
    assert!(
        matches!(
            hashed,
            Err(TransportError::TooLarge {
                size: 60_600,
                max: 60_001
            })
        ),
        "{hashed:?}"
    );
    // The pass opened exactly the files through the crossing one
    // (f000..=f100) and none after it.
    let mut opened: Vec<String> = FIRST_PASS_OPENS
        .lock()
        .expect("open log")
        .iter()
        .filter_map(|path| path.strip_prefix(&root).ok())
        .map(|rel| rel.to_string_lossy().into_owned())
        .collect();
    opened.sort();
    let expected: Vec<String> = (0..=100_usize)
        .map(|index| format!("f{index:03}.bin"))
        .collect();
    assert_eq!(opened, expected);
}

/// A first-pass hashing task reads at most HASH_BATCH_BYTES (plus one
/// read) even inside one large file, and the next tasks resume that file
/// where it stopped, so a dropped transfer stops reading within one task.
/// The resumed digest equals a direct one (br-asupersync-dfdwyt).
#[test]
fn a_hashing_task_stops_inside_a_large_file_and_the_next_resumes_it() {
    use crate::net::atp::transport_common::streaming::SyncFileHash;

    let root = canonical_test_root("atp-tcp-first-pass-bound");
    std::fs::create_dir_all(&root).expect("create root");
    let large: Vec<u8> = (0..(20_usize << 20))
        .map(|byte| u8::try_from((byte * 7 + byte / 4099) % 251).unwrap())
        .collect();
    std::fs::write(root.join("large.bin"), &large).expect("write the large file");
    std::fs::write(root.join("small.bin"), b"small").expect("write the small file");
    let jobs = vec![(0, root.join("large.bin")), (1, root.join("small.bin"))];
    let mut buf = vec![0_u8; 1 << 20];

    let (done, next, open) = hash_task(&jobs, 0, None, &mut buf, 0, u64::MAX).expect("first task");
    assert!(done.is_empty(), "the first task finished a file: {done:?}");
    assert_eq!(next, 0, "the first task moved past the large file");
    let open: SyncFileHash = open.expect("the first task returns the large file open");
    let first_task_bytes = open.size();
    assert!(
        (HASH_BATCH_BYTES..=HASH_BATCH_BYTES + (1 << 20)).contains(&first_task_bytes),
        "the first task read {first_task_bytes} bytes"
    );

    let (mut digests, mut next, mut open) = (Vec::new(), next, Some(open));
    let mut tasks = 1;
    while next < jobs.len() {
        let (done, after, still_open) =
            hash_task(&jobs, next, open.take(), &mut buf, 0, u64::MAX).expect("next task");
        digests.extend(done);
        next = after;
        open = still_open;
        tasks += 1;
    }
    assert_eq!(
        tasks, 3,
        "20 MiB in 8 MiB tasks, the small file in the last"
    );
    let large_sha: [u8; 32] = Sha256::digest(&large).into();
    assert_eq!(
        digests,
        vec![
            (
                0,
                (
                    large.len() as u64,
                    ObjectId::content(ContentId::from_bytes(&large)),
                    large_sha,
                ),
            ),
            (
                1,
                (
                    5,
                    ObjectId::content(ContentId::from_bytes(b"small")),
                    Sha256::digest(b"small").into(),
                ),
            ),
        ]
    );
}

/// With the default options a sender makes no offer, so its handshake is
/// byte-for-byte what senders before compression sent.
#[test]
fn default_send_options_make_no_offer() {
    assert_eq!(SendOptions::default(), SendOptions::new());
    assert_eq!(SendOptions::new().bwlimit_bps, None);
    assert_eq!(
        SendOptions::new().with_bandwidth_limit(Some(1_024)).bwlimit_bps,
        Some(1_024)
    );
    assert_eq!(
        codec::local_offer(SendOptions::new().compression, DEFAULT_CHUNK_SIZE),
        None
    );
}


mod bandwidth_tests {
    use super::*;
    use crate::time::{TimerDriverHandle, VirtualClock};
    use crate::types::{Budget, RegionId, TaskId, Time};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll, Waker};

    #[derive(Default)]
    struct WrittenData {
        bytes: Vec<u8>,
        writes: Vec<(Time, usize)>,
    }

    struct RecordingStream {
        cx: Cx,
        written: Arc<Mutex<WrittenData>>,
        max_write: usize,
    }

    impl crate::io::AsyncRead for RecordingStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _task: &mut Context<'_>,
            _buf: &mut crate::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl crate::io::AsyncWrite for RecordingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _task: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let this = self.get_mut();
            let count = bytes.len().min(this.max_write);
            let mut written = this.written.lock().unwrap();
            written.bytes.extend_from_slice(&bytes[..count]);
            written.writes.push((this.cx.now(), count));
            Poll::Ready(Ok(count))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _task: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _task: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn virtual_context() -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
        let clock = Arc::new(VirtualClock::new());
        let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(0, 1),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(driver.clone()),
            None,
        );
        (cx, clock, driver)
    }

    fn recording_transport(
        cx: &Cx,
        cap: Option<u64>,
        max_write: usize,
    ) -> (FrameTransport<RecordingStream>, Arc<Mutex<WrittenData>>) {
        let written = Arc::new(Mutex::new(WrittenData::default()));
        let mut transport = FrameTransport::new(RecordingStream {
            cx: cx.clone(),
            written: Arc::clone(&written),
            max_write,
        });
        transport.bandwidth = BandwidthLimiter::new(cap).unwrap();
        (transport, written)
    }

    fn assert_frames_paced(frames: &[Frame], max_write: usize) {
        let (cx, clock, driver) = virtual_context();
        let (mut transport, written) = recording_transport(&cx, Some(1_000), max_write);
        let expected: Vec<u8> = frames
            .iter()
            .flat_map(|frame| frame.to_wire_bytes().unwrap())
            .collect();
        let mut send = Box::pin(async {
            for frame in frames {
                transport.send_data(&cx, frame).await?;
            }
            Ok::<(), TransportError>(())
        });
        let mut task = Context::from_waker(Waker::noop());
        let mut completed = false;
        // One byte costs one millisecond. This finite virtual-time bound also
        // catches charging a compressed frame for its uncompressed file size.
        for millis in 0..=u64::try_from(expected.len()).unwrap() + 1_000 {
            clock.advance_to(Time::from_millis(millis));
            let _ = driver.process_timers();
            if let Poll::Ready(result) = send.as_mut().poll(&mut task) {
                result.unwrap();
                completed = true;
                break;
            }
        }
        assert!(completed, "paced writes must finish within their wire-byte budget");
        drop(send);
        assert_eq!(driver.pending_count(), 0);
        let written = written.lock().unwrap();
        assert_eq!(written.bytes, expected);
        assert!(written.writes.len() >= frames.len());
        let mut prior_bytes = 0_u128;
        for &(at, count) in &written.writes {
            assert!(count > 0 && count <= 100.min(max_write));
            assert!(
                u128::from(at.as_nanos()) * 1_000 >= prior_bytes * 1_000_000_000,
                "a write bypassed debt from prior writes or a prior frame"
            );
            prior_bytes += count as u128;
        }
    }

    #[test]
    fn encoded_frames_share_one_cap_and_account_for_partial_writes() {
        let frames = [
            data_frame(0, 0, &[0x11; 256]).unwrap(),
            data_frame(1, 0, &[0x22; 127]).unwrap(),
        ];
        for max_write in [usize::MAX, 37] {
            assert_frames_paced(&frames, max_write);
        }
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn compressed_data_is_charged_by_encoded_wire_size() {
        let raw = vec![b'x'; 64 * 1024];
        let offer = codec::local_offer(CompressionMode::Zstd, raw.len()).unwrap();
        let accept = codec::negotiate(
            &codec::local_decode_capability(MAX_COMPRESSED_CHUNK_RAW),
            &offer,
        )
        .unwrap();
        let (record, compressed) = codec::compress_chunk(&accept, &raw).unwrap();
        assert!(compressed.len() < raw.len() / 4);
        let frames = [
            compressed_data_frame(0, 0, record, &compressed).unwrap(),
            compressed_data_frame(0, raw.len() as u64, record, &compressed).unwrap(),
        ];
        assert_frames_paced(&frames, 37);
    }

    #[test]
    fn cancellation_stops_a_parked_data_writer_before_more_bytes() {
        let (cx, _clock, driver) = virtual_context();
        let (mut transport, written) = recording_transport(&cx, Some(1_000), usize::MAX);
        let frame = data_frame(0, 0, &[0x33; 256]).unwrap();
        let mut send = Box::pin(transport.send_data(&cx, &frame));
        let mut task = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut task).is_pending());
        assert_eq!(written.lock().unwrap().bytes.len(), 100);
        cx.set_cancel_requested(true);
        assert!(matches!(
            send.as_mut().poll(&mut task),
            Poll::Ready(Err(TransportError::Cancelled))
        ));
        drop(send);
        assert_eq!(written.lock().unwrap().bytes.len(), 100);
        assert_eq!(driver.pending_count(), 0);
    }

    #[test]
    fn pacing_does_not_extend_the_existing_whole_frame_timeout() {
        let (cx, clock, driver) = virtual_context();
        let _current = Cx::set_current(Some(cx.clone()));
        let (mut transport, written) = recording_transport(&cx, Some(1_000), usize::MAX);
        let frame = data_frame(0, 0, &[0x44; 256]).unwrap();
        let mut send = Box::pin(with_transport_timeout(
            &cx,
            Duration::from_millis(50),
            "send data frame",
            transport.send_data(&cx, &frame),
        ));
        let mut task = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut task).is_pending());
        clock.advance_to(Time::from_millis(50));
        let _ = driver.process_timers();
        assert!(matches!(
            send.as_mut().poll(&mut task),
            Poll::Ready(Err(TransportError::Timeout {
                operation: "send data frame",
                timeout,
            })) if timeout == Duration::from_millis(50)
        ));
        drop(send);
        assert_eq!(written.lock().unwrap().bytes.len(), 100);
        assert_eq!(driver.pending_count(), 0);
    }

    #[test]
    fn uncapped_data_and_control_frames_need_no_pacing_wait() {
        let cx = Cx::for_testing();
        let frame = data_frame(0, 0, &[0x55; 256]).unwrap();
        let (mut transport, written) = recording_transport(&cx, None, usize::MAX);
        let mut task = Context::from_waker(Waker::noop());
        let mut send = Box::pin(transport.send_data(&cx, &frame));
        assert!(matches!(send.as_mut().poll(&mut task), Poll::Ready(Ok(()))));
        drop(send);
        assert_eq!(written.lock().unwrap().bytes, frame.to_wire_bytes().unwrap());

        transport.bandwidth = BandwidthLimiter::new(Some(1)).unwrap();
        transport.bandwidth.record_send(cx.now(), 4_096);
        let control = Frame::empty(FrameType::ObjectComplete).unwrap();
        let mut send = Box::pin(transport.send(&control));
        assert!(matches!(send.as_mut().poll(&mut task), Poll::Ready(Ok(()))));
    }

    #[test]
    fn zero_bandwidth_limit_is_rejected_before_source_or_network_io() {
        let cx = Cx::for_testing();
        let result = futures_lite::future::block_on(send_path_with_options(
            &cx,
            "127.0.0.1:9".parse().unwrap(),
            Path::new("bandwidth-validation-does-not-read-this-path"),
            TransferConfig::default(),
            "sender",
            &FilterSet::new(),
            SendOptions::new().with_bandwidth_limit(Some(0)),
            |_, _| {},
        ));
        assert!(matches!(
            result,
            Err(TransportError::Io(error)) if error.kind() == std::io::ErrorKind::InvalidInput
        ));
    }
}

/// Compression end to end over real TCP: the same compressible file
/// crosses the wire in a fraction of its size with zstd and in full
/// without, and both commits are byte-identical (the receiver verified
/// the raw SHA-256 and merkle root before committing).
#[cfg(feature = "zstd")]
#[test]
fn zstd_chunks_shrink_the_wire_and_commit_identical_bytes() {
    // Four full chunks and a short one: enough to cross chunk boundaries,
    // small enough that the unoptimized test build does not starve the
    // wall-clock-bounded tests running beside it.
    let payload = compressible_payload(1, 4 * DEFAULT_CHUNK_SIZE + 17);
    let zstd = transfer_with_options(
        &canonical_test_root("atp-tcp-zstd-on"),
        &payload,
        SendOptions::new()
            .with_compression(CompressionMode::Zstd)
            .with_bandwidth_limit(Some(64 * 1024 * 1024)),
        None,
    );
    assert_delivered(&zstd, &payload, "zstd");
    let off = transfer_with_options(
        &canonical_test_root("atp-tcp-zstd-off"),
        &payload,
        SendOptions::new().with_bandwidth_limit(Some(64 * 1024 * 1024)),
        None,
    );
    assert_delivered(&off, &payload, "off");
    let len = payload.len() as u64;
    assert!(
        off.wire_bytes > len,
        "raw: {} wire bytes for {len}",
        off.wire_bytes
    );
    assert!(
        zstd.wire_bytes < len / 4,
        "zstd: {} wire bytes for {len}",
        zstd.wire_bytes
    );
}

/// A receiver that cannot decode (like one that predates compression)
/// sends no accept, and a sender that offered zstd then sends every
/// chunk raw.
#[cfg(feature = "zstd")]
#[test]
fn a_receiver_without_a_codec_gets_raw_chunks() {
    let payload = compressible_payload(2, 300_000);
    let run = transfer_with_options(
        &canonical_test_root("atp-tcp-zstd-old-receiver"),
        &payload,
        SendOptions::new().with_compression(CompressionMode::Zstd),
        Some(DecodeCapability::new(0, 0, 0)),
    );
    assert_delivered(&run, &payload, "receiver without a codec");
    assert!(
        run.wire_bytes > payload.len() as u64,
        "{} wire bytes",
        run.wire_bytes
    );
}

/// Chunks that do not shrink go raw on a compressed session.
#[cfg(feature = "zstd")]
#[test]
fn incompressible_chunks_go_raw_on_a_zstd_session() {
    let mut state = 9_u64;
    let payload: Vec<u8> = (0..300_000)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state.to_be_bytes()[0]
        })
        .collect();
    let run = transfer_with_options(
        &canonical_test_root("atp-tcp-zstd-noise"),
        &payload,
        SendOptions::new().with_compression(CompressionMode::Zstd),
        None,
    );
    assert_delivered(&run, &payload, "noise");
    assert!(
        run.wire_bytes > payload.len() as u64,
        "{} wire bytes",
        run.wire_bytes
    );
}

/// Chunks compressed one at a time or four at a time on the blocking
/// pool arrive the same: both runs of a multi-chunk file commit its exact
/// bytes and cross the wire compressed (br-asupersync-t1fblr.25). Six
/// chunks keep the unoptimized build's compression work small next to
/// the wall-clock-bounded tests that run beside it.
#[cfg(feature = "zstd")]
#[test]
fn parallel_compression_delivers_the_file_in_order() {
    let payload = compressible_payload(5, 5 * DEFAULT_CHUNK_SIZE + 333);
    let len = payload.len() as u64;
    for parallelism in [1, 4] {
        let run = transfer_with_options(
            &canonical_test_root(&format!("atp-tcp-zstd-parallel-{parallelism}")),
            &payload,
            SendOptions::new()
                .with_compression(CompressionMode::Zstd)
                .with_compression_parallelism(parallelism),
            None,
        );
        assert_delivered(&run, &payload, "parallel");
        assert!(
            run.wire_bytes < len / 4,
            "parallelism {parallelism}: {} wire bytes for {len}",
            run.wire_bytes
        );
    }
    assert_eq!(SendOptions::new().compression_parallelism, 4);
}

/// A tree of many small files, an empty one, noise and a multi-chunk
/// file shares one compression pipeline across files: every file
/// arrives byte-for-byte, the tree crosses compressed, and progress is
/// still one tick per file, carrying that file's size, then the total
/// (br-asupersync-t1fblr.25).
#[cfg(feature = "zstd")]
#[test]
fn a_compressed_tree_arrives_whole_with_one_progress_tick_per_file() {
    let root = canonical_test_root("atp-tcp-zstd-tree");
    let tree = root.join("tree");
    let mut files: Vec<(String, Vec<u8>)> = (0..24_u64)
        .map(|seed| {
            let len = usize::try_from(3_000 + seed * 700).unwrap();
            (
                format!("dir{}/file{seed:02}.txt", seed % 3),
                compressible_payload(seed + 10, len),
            )
        })
        .collect();
    files.push(("empty.txt".to_string(), Vec::new()));
    let mut state = 17_u64;
    let noise = (0..20_000)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state.to_be_bytes()[0]
        })
        .collect();
    files.push(("noise.bin".to_string(), noise));
    files.push((
        "big/log.txt".to_string(),
        compressible_payload(99, 2 * DEFAULT_CHUNK_SIZE + 77),
    ));
    for (rel, bytes) in &files {
        let path = tree.join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create dirs");
        std::fs::write(&path, bytes).expect("write a tree file");
    }
    let dest = root.join("inbox");
    std::fs::create_dir_all(&dest).expect("create the destination");
    let (sent, received, wire, ticks) = run_options_transfer(
        tree,
        &dest,
        SendOptions::new()
            .with_compression(CompressionMode::Zstd)
            .with_compression_parallelism(4),
        None,
        None,
    );
    assert!(sent.is_ok(), "sender failed: {:?}", sent.err());
    assert!(received.is_ok(), "receiver failed: {:?}", received.err());
    for (rel, bytes) in &files {
        let committed = std::fs::read(dest.join("tree").join(rel)).expect("committed file");
        assert!(committed == *bytes, "{rel} differs");
    }
    let total: u64 = files.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    assert!(wire < total / 2, "{wire} wire bytes for {total}");
    // One tick per file, each adding that file's size, then the total.
    assert_eq!(ticks.len(), files.len() + 1, "{ticks:?}");
    assert_eq!(ticks.last(), Some(&(total, total)));
    let mut steps: Vec<u64> = ticks[..files.len()]
        .iter()
        .scan(0, |previous, &(done, all)| {
            assert_eq!(all, total);
            assert!(done >= *previous, "progress went back: {ticks:?}");
            let step = done - *previous;
            *previous = done;
            Some(step)
        })
        .collect();
    let mut sizes: Vec<u64> = files.iter().map(|(_, bytes)| bytes.len() as u64).collect();
    steps.sort_unstable();
    sizes.sort_unstable();
    assert_eq!(steps, sizes);
}

/// Auto compresses what pays and skips what is already compressed: a
/// compressible file shrinks as it does under Zstd, while the same bytes
/// behind a gzip signature cross raw (br-asupersync-t1fblr.24).
#[cfg(feature = "zstd")]
#[test]
fn auto_compresses_text_and_sends_signed_formats_raw() {
    let payload = compressible_payload(4, 2 * DEFAULT_CHUNK_SIZE + 5);
    let auto = SendOptions::new().with_compression(CompressionMode::Auto);
    let text = transfer_with_options(
        &canonical_test_root("atp-tcp-auto-text"),
        &payload,
        auto,
        None,
    );
    assert_delivered(&text, &payload, "auto text");
    let len = payload.len() as u64;
    assert!(
        text.wire_bytes < len / 4,
        "auto text: {} wire bytes for {len}",
        text.wire_bytes
    );
    let mut gzip = payload;
    gzip[..2].copy_from_slice(&[0x1F, 0x8B]);
    let signed =
        transfer_with_options(&canonical_test_root("atp-tcp-auto-gzip"), &gzip, auto, None);
    assert_delivered(&signed, &gzip, "auto gzip");
    assert!(
        signed.wire_bytes > len,
        "auto gzip: {} wire bytes for {len}",
        signed.wire_bytes
    );
}

/// A delta resync on a compressed session: the second transfer of a
/// changed file sends only the changed chunks, compressed, and commits
/// the new bytes. The same resync without compression costs more wire.
#[cfg(feature = "zstd")]
#[test]
fn delta_chunks_are_compressed_and_commit_the_new_bytes() {
    let first = compressible_payload(3, 1024 * 1024);
    let mut second = first.clone();
    let middle = second.len() / 2;
    let changed = compressible_payload(4, 150_000);
    second[middle..middle + changed.len()].copy_from_slice(&changed);
    let mut wire = Vec::new();
    for (label, options) in [
        (
            "atp-tcp-delta-zstd",
            SendOptions::new()
                .with_compression(CompressionMode::Zstd)
                .with_bandwidth_limit(Some(64 * 1024 * 1024)),
        ),
        (
            "atp-tcp-delta-raw",
            SendOptions::new().with_bandwidth_limit(Some(64 * 1024 * 1024)),
        ),
    ] {
        let root = canonical_test_root(label);
        let initial = transfer_with_options(&root, &first, options, None);
        assert_delivered(&initial, &first, label);
        let resync = transfer_with_options(&root, &second, options, None);
        assert_delivered(&resync, &second, label);
        wire.push(resync.wire_bytes);
    }
    let (zstd, raw) = (wire[0], wire[1]);
    assert!(
        raw < second.len() as u64 / 2,
        "the raw resync was a delta: {raw}"
    );
    assert!(zstd < raw / 2, "compressed delta {zstd} vs raw delta {raw}");
}

#[cfg(feature = "zstd")]
fn tamper(rewrite: impl FnOnce(Frame) -> Frame + Send + 'static) -> Tamper {
    Box::new(rewrite)
}

/// `frame`, a data frame, with its chunk replaced by `chunk` and a codec
/// record claiming that `chunk` is zstd decoding to `raw_len` bytes.
#[cfg(feature = "zstd")]
fn claimed_chunk(frame: &Frame, raw_len: u32, chunk: &[u8]) -> Frame {
    let (index, offset, _) = parse_data_frame(frame).expect("a data frame");
    let mut claimed = data_frame(index, offset, chunk).expect("a data frame");
    claimed.header.extensions.insert(
        codec::CHUNK_CODEC_EXTENSION,
        codec::ChunkCodec::new(codec::WireCodec::Zstd, raw_len).to_bytes(),
    );
    claimed
}

/// A zstd frame of `blocks` RLE blocks of 128 KiB: a few dozen bytes
/// that decode to `blocks` times 128 KiB. Its window is
/// `1 << window_log`; it declares `content_size` when given one.
#[cfg(feature = "zstd")]
fn rle_bomb(window_log: u8, content_size: Option<u32>, blocks: u32) -> Vec<u8> {
    let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd];
    frame.push(if content_size.is_some() { 0x80 } else { 0 });
    frame.push((window_log - 10) << 3);
    if let Some(size) = content_size {
        frame.extend_from_slice(&size.to_le_bytes());
    }
    for block in 1..=blocks {
        let header = ((128 * 1024) << 3) | (1 << 1) | u32::from(block == blocks);
        frame.extend_from_slice(&header.to_le_bytes()[..3]);
        frame.push(b'a');
    }
    frame
}

/// A sender that turns hostile after the handshake. Each rewrite of its
/// first data frame is refused with its own typed error before anything
/// is committed, and the inbox is left empty: no file, no staging.
#[cfg(feature = "zstd")]
#[test]
fn a_hostile_sender_is_refused_before_anything_is_committed() {
    // One 50 000-byte chunk, which a zstd session sends compressed.
    let payload = compressible_payload(5, 50_000);
    let zstd = SendOptions::new().with_compression(CompressionMode::Zstd);
    let cases: Vec<(&str, SendOptions, Tamper, &str)> = vec![
        (
            "a bomb that declares its size",
            zstd,
            tamper(|frame| claimed_chunk(&frame, 50_000, &rle_bomb(17, Some(8 << 17), 8))),
            "content size mismatch",
        ),
        (
            "a bomb that declares the claimed size",
            zstd,
            tamper(|frame| claimed_chunk(&frame, 50_000, &rle_bomb(17, Some(50_000), 8))),
            "content size mismatch",
        ),
        (
            "a bomb that declares no size",
            zstd,
            tamper(|frame| claimed_chunk(&frame, 50_000, &rle_bomb(17, None, 8))),
            "does not declare its content size",
        ),
        (
            "a raw length past what the entry lacks",
            zstd,
            tamper(|frame| {
                let chunk = parse_data_frame(&frame).expect("a data frame").2.to_vec();
                claimed_chunk(&frame, 50_001, &chunk)
            }),
            "chunk raw length 50001 exceeds the limit 50000",
        ),
        (
            "a raw length short of the frame's content",
            zstd,
            tamper(|frame| {
                let chunk = parse_data_frame(&frame).expect("a data frame").2.to_vec();
                claimed_chunk(&frame, 49_999, &chunk)
            }),
            "content size mismatch",
        ),
        (
            "a window past the negotiated one",
            zstd,
            tamper(|frame| claimed_chunk(&frame, 50_000, &rle_bomb(19, Some(50_000), 1))),
            "window exceeds the decode limit",
        ),
        (
            "a truncated frame",
            zstd,
            tamper(|frame| {
                let chunk = parse_data_frame(&frame).expect("a data frame").2.to_vec();
                claimed_chunk(&frame, 50_000, &chunk[..chunk.len() / 2])
            }),
            "input truncated",
        ),
        (
            "garbage",
            zstd,
            tamper(|frame| claimed_chunk(&frame, 50_000, b"garbage, not a zstd frame")),
            "not a Zstandard frame",
        ),
        (
            "a record naming another codec",
            zstd,
            tamper(|mut frame| {
                let record = frame
                    .header
                    .extensions
                    .get_mut(&codec::CHUNK_CODEC_EXTENSION)
                    .expect("a compressed chunk");
                record[1] = 9;
                frame
            }),
            "does not match the negotiated codec",
        ),
        (
            "a compressed chunk on a session without a codec",
            SendOptions::new(),
            tamper(|frame| {
                let chunk = parse_data_frame(&frame).expect("a data frame").2.to_vec();
                let params = asupersync_zstd::EncodeParams::new(asupersync_zstd::Level::Fast);
                let raw_len = u32::try_from(chunk.len()).expect("one chunk");
                let compressed = asupersync_zstd::encode_all(&chunk, &params);
                claimed_chunk(&frame, raw_len, &compressed)
            }),
            "compressed chunk without a negotiated codec",
        ),
    ];
    let mut wrong = Vec::new();
    for (number, (what, options, rewrite, expected)) in cases.into_iter().enumerate() {
        let root = canonical_test_root(&format!("atp-tcp-hostile-{number}"));
        let run = transfer_through(&root, &payload, options, None, Some(rewrite));
        let left: Vec<_> = std::fs::read_dir(root.join("inbox"))
            .expect("read the inbox")
            .map(|entry| entry.expect("an inbox entry").file_name())
            .collect();
        let refused = matches!(
            &run.received,
            Err(TransportError::Frame(message)) if message.contains(expected)
        );
        if !refused || !left.is_empty() {
            wrong.push(format!("{what}: {:?}, inbox {left:?}", run.received));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A refused transfer leaves nothing in the way: the same transfer, sent
/// cleanly into the same inbox, commits.
#[cfg(feature = "zstd")]
#[test]
fn a_clean_retry_commits_after_a_refused_transfer() {
    let payload = compressible_payload(6, 50_000);
    let zstd = SendOptions::new().with_compression(CompressionMode::Zstd);
    let root = canonical_test_root("atp-tcp-refused-then-clean");
    let bomb = tamper(|frame| claimed_chunk(&frame, 50_000, &rle_bomb(17, None, 8)));
    let refused = transfer_through(&root, &payload, zstd, None, Some(bomb));
    assert!(refused.received.is_err(), "{:?}", refused.received);
    assert!(refused.committed.is_empty());
    let retry = transfer_with_options(&root, &payload, zstd, None);
    assert_delivered(&retry, &payload, "the retry");
}

/// Rejected compressed delta records cannot mutate the existing destination,
/// including when a known location carries corrupt bytes or an unchanged
/// location was never requested. A clean retry still uses the intact baseline.
#[cfg(feature = "zstd")]
#[test]
fn rejected_compressed_delta_preserves_the_baseline_and_allows_clean_resync() {
    let baseline = compressible_payload(31, 4 * DEFAULT_CHUNK_SIZE);
    let mut updated = baseline.clone();
    let middle = 2 * DEFAULT_CHUNK_SIZE;
    let changed = compressible_payload(32, 150_000);
    updated[middle..middle + changed.len()].copy_from_slice(&changed);
    let zstd = SendOptions::new().with_compression(CompressionMode::Zstd);
    let cases: Vec<(&str, Tamper, &str)> = vec![
        (
            "corrupt compressed delta",
            tamper(|frame| {
                let (_, offset, _) = parse_data_frame(&frame).expect("delta data frame");
                assert_eq!(offset, (2 * DEFAULT_CHUNK_SIZE) as u64);
                let record = codec::ChunkCodec::from_bytes(
                    frame
                        .header
                        .extensions
                        .get(&codec::CHUNK_CODEC_EXTENSION)
                        .expect("the requested delta chunk is compressed"),
                )
                .expect("valid codec record");
                claimed_chunk(&frame, record.raw_len, b"not a Zstandard frame")
            }),
            "ObjectData chunk: compressed chunk does not decode",
        ),
        (
            "unrequested compressed delta",
            tamper(|frame| {
                let (index, offset, payload) = parse_data_frame(&frame).expect("delta data frame");
                assert_eq!(offset, (2 * DEFAULT_CHUNK_SIZE) as u64);
                let record = codec::ChunkCodec::from_bytes(
                    frame
                        .header
                        .extensions
                        .get(&codec::CHUNK_CODEC_EXTENSION)
                        .expect("the requested delta chunk is compressed"),
                )
                .expect("valid codec record");
                compressed_data_frame(index, 0, record, payload).expect("unrequested chunk")
            }),
            "unexpected delta chunk for entry 0 offset 0",
        ),
    ];
    for (number, (label, rewrite, expected)) in cases.into_iter().enumerate() {
        let root = canonical_test_root(&format!("atp-tcp-delta-refusal-{number}"));
        let initial = transfer_with_options(&root, &baseline, zstd, None);
        assert_delivered(&initial, &baseline, "baseline");
        let refused = transfer_through(&root, &updated, zstd, None, Some(rewrite));
        assert!(refused.sent.is_err(), "{label}: sender accepted the refusal");
        assert!(
            matches!(
                &refused.received,
                Err(TransportError::Frame(message)) if message.contains(expected)
            ),
            "{label}: {:?}",
            refused.received
        );
        assert!(refused.committed == baseline, "{label}: baseline changed");
        let remaining: Vec<_> = std::fs::read_dir(root.join("inbox"))
            .expect("inbox after refusal")
            .map(|entry| entry.expect("inbox entry").file_name())
            .collect();
        assert_eq!(
            remaining,
            vec![std::ffi::OsString::from("payload.bin")],
            "{label}: rejected delta left staging behind"
        );

        let retry = transfer_with_options(&root, &updated, zstd, None);
        assert_delivered(&retry, &updated, label);
        assert_eq!(
            retry.sent.as_ref().unwrap().bytes_sent,
            DEFAULT_CHUNK_SIZE as u64,
            "{label}: retry should send only the changed delta chunk"
        );
    }
}

#[test]
fn metadata_apply_error_is_best_effort_not_commit_fatal() {
    let cx = Cx::for_testing();
    let meta = EntryMetadata {
        unix_mode: Some(0o600),
        ..Default::default()
    };
    let missing = Path::new("/asupersync-tcp-metadata-best-effort-missing-file");

    futures_lite::future::block_on(apply_entry_metadata_best_effort(&cx, missing, &meta));
}

#[test]
fn join_relative_rejects_traversal() {
    let base = Path::new("/tmp/inbox/data");
    assert!(join_relative(base, "../escape").is_err());
    assert!(join_relative(base, "ok/sub/file.txt").is_ok());
    assert_eq!(
        join_relative(base, "ok/sub/file.txt").unwrap(),
        Path::new("/tmp/inbox/data/ok/sub/file.txt")
    );
}

#[test]
fn safe_base_for_root_name_contains_hostile_inputs() {
    let dest = Path::new("/tmp/inbox");
    // Legitimate single-component name is preserved.
    assert_eq!(
        safe_base_for_root_name(dest, "payload").unwrap(),
        Path::new("/tmp/inbox/payload")
    );
    // Hostile names fail closed instead of being silently rewritten.
    assert!(safe_base_for_root_name(dest, "/etc/cron.d/evil").is_err());
    assert!(safe_base_for_root_name(dest, "../../etc/passwd").is_err());
    assert!(safe_base_for_root_name(dest, "").is_err());
    assert!(safe_base_for_root_name(dest, "/").is_err());
    assert!(safe_base_for_root_name(dest, "..").is_err());
    assert!(safe_base_for_root_name(dest, "NUL.txt").is_err());
}

fn manifest_with(entries: Vec<ManifestEntry>, total_bytes: u64) -> TransferManifest {
    TransferManifest {
        transfer_id: "t".to_string(),
        root_name: "r".to_string(),
        is_directory: true,
        total_bytes,
        merkle_root_hex: "0".repeat(64),
        metadata_root_hex: None,
        directory_metadata: None,
        entries,
        delta_manifest: None,
    }
}

fn refresh_manifest_metadata_commitment(manifest: &mut TransferManifest) {
    manifest.metadata_root_hex = transfer_manifest_metadata_commitment(manifest);
}

fn entry(index: u32, size: u64) -> ManifestEntry {
    ManifestEntry {
        index,
        rel_path: format!("f{index}"),
        size,
        sha256_hex: "0".repeat(64),
        metadata: None,
        members: Vec::new(),
    }
}

#[test]
fn validate_manifest_accepts_sane_bounds() {
    let m = manifest_with(vec![entry(0, 100), entry(1, 200)], 300);
    assert!(validate_manifest(&m, &TransferConfig::default()).is_ok());
}

#[test]
fn validate_manifest_rejects_noncanonical_bare_metadata_block() {
    let mut bare = entry(0, 1);
    bare.metadata = Some(EntryMetadata::default());
    assert!(matches!(
        validate_manifest(&manifest_with(vec![bare], 1), &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("non-canonical bare metadata")
    ));
}

#[test]
fn validate_manifest_rejects_entry_size_sum_overflow() {
    let manifest = manifest_with(vec![entry(0, u64::MAX), entry(1, 1)], u64::MAX);
    let config = TransferConfig {
        max_transfer_bytes: u64::MAX,
        ..TransferConfig::default()
    };
    assert!(matches!(
        validate_manifest(&manifest, &config),
        Err(TransportError::Frame(message)) if message.contains("overflow")
    ));
}

#[test]
fn validate_manifest_rejects_hardlink_metadata_that_differs_from_primary() {
    let mut primary = entry(0, 4);
    primary.rel_path = "primary.bin".to_string();
    primary.metadata = Some(EntryMetadata {
        unix_mode: Some(0o644),
        ..EntryMetadata::default()
    });
    let mut alias = entry(1, 0);
    alias.rel_path = "alias.bin".to_string();
    alias.sha256_hex = sha256_hex(b"");
    alias.metadata = Some(EntryMetadata {
        unix_mode: Some(0o644),
        hardlink_target: Some("primary.bin".to_string()),
        ..EntryMetadata::default()
    });
    let mut valid = manifest_with(vec![primary, alias], 4);
    let config = TransferConfig {
        preserve_hardlinks: true,
        ..TransferConfig::default()
    };
    refresh_manifest_metadata_commitment(&mut valid);
    validate_manifest(&valid, &config).expect("hardlink alias with primary metadata validates");

    valid.entries[1]
        .metadata
        .as_mut()
        .expect("alias metadata")
        .unix_mode = Some(0o600);
    refresh_manifest_metadata_commitment(&mut valid);
    assert!(matches!(
        validate_manifest(&valid, &config),
        Err(TransportError::Frame(message)) if message.contains("metadata different from primary")
    ));
}

#[test]
fn validate_manifest_rejects_windows_path_aliases_before_staging() {
    for rel_path in ["NUL.txt", "dir/COM1.log", "trailing.", "trailing "] {
        let mut manifest_entry = entry(0, 10);
        manifest_entry.rel_path = rel_path.to_string();
        let manifest = manifest_with(vec![manifest_entry], 10);
        assert!(
            validate_manifest(&manifest, &TransferConfig::default()).is_err(),
            "Windows-unsafe path {rel_path:?} must fail closed"
        );
    }

    let mut entries = vec![entry(0, 10), entry(1, 20)];
    entries[0].rel_path = "Docs/Readme.txt".to_string();
    entries[1].rel_path = "docs/README.TXT".to_string();
    let manifest = manifest_with(entries, 30);
    assert!(matches!(
        validate_manifest(&manifest, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("case collision")
    ));
}

#[cfg(any(unix, windows))]
#[test]
fn per_entry_guard_rejects_replaced_destination_directory_ancestor() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let outside = temp.path().join("outside");
    let pivot = temp.path().join("pivot");
    std::fs::create_dir(&outside).expect("create outside directory");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &pivot).expect("create directory symlink");
    #[cfg(windows)]
    std::os::windows::fs::symlink_dir(&outside, &pivot).expect("create directory symlink");

    let base = pivot.join("payload");
    let out_path = base.join("file.bin");
    let error = futures_lite::future::block_on(reject_entry_destination_link_prefixes(
        &base, &out_path, None, false,
    ))
    .expect_err("outer destination junction must fail closed");
    assert!(matches!(
        error,
        TransportError::Source(message) if message.contains("symlink or reparse point")
    ));
    assert!(!outside.join("payload/file.bin").exists());
}

#[cfg(unix)]
#[test]
fn regular_entry_commit_rejects_replaced_destination_directory_ancestor() {
    let temp = tempfile::tempdir().expect("temporary directory");
    // Canonical, so only the planted link can trip the guard.
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let outside = root.join("outside");
    let pivot = root.join("pivot");
    std::fs::create_dir(&outside).expect("create outside directory");
    std::os::unix::fs::symlink(&outside, &pivot).expect("create directory symlink");
    let staged = root.join("staged.part");
    std::fs::write(&staged, b"payload").expect("write staged file");

    let base = pivot.join("payload");
    let out_path = base.join("dir/file.bin");
    let mut parent_syncs = DeferredParentSyncs::default();
    let error = futures_lite::future::block_on(commit_regular_entry(
        &Cx::for_testing(),
        &base,
        &out_path,
        &staged,
        None,
        &mut parent_syncs,
    ))
    .expect_err("outer destination symlink must fail closed");
    assert!(matches!(
        error,
        TransportError::Source(message) if message.contains("symlink or reparse point")
    ));
    // Refused before its parent is created through the link.
    assert!(!outside.join("payload").exists());
    assert!(staged.exists(), "a refused commit keeps the staged file");
}

#[cfg(unix)]
#[test]
fn regular_entry_commit_installs_the_staged_file_with_its_metadata() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temporary directory");
    // Canonical, so no symlinked ancestor of the temp dir trips the guard.
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let base = root.join("dest");
    let out_path = base.join("a/b/file.bin");
    let staged = root.join("staged.part");
    std::fs::write(&staged, b"payload").expect("write staged file");
    let metadata = EntryMetadata {
        unix_mode: Some(0o640),
        mtime_unix_secs: Some(1_000_000_000),
        ..EntryMetadata::default()
    };
    let mut parent_syncs = DeferredParentSyncs::default();
    futures_lite::future::block_on(commit_regular_entry(
        &Cx::for_testing(),
        &base,
        &out_path,
        &staged,
        Some(&metadata),
        &mut parent_syncs,
    ))
    .expect("commit a plain regular file");

    assert_eq!(
        std::fs::read(&out_path).expect("read committed file"),
        b"payload"
    );
    assert!(!staged.exists(), "the staged file is renamed into place");
    let committed = std::fs::metadata(&out_path).expect("committed file metadata");
    assert_eq!(committed.permissions().mode() & 0o7777, 0o640);
    assert_eq!(
        committed.modified().expect("committed mtime"),
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000)
    );
    futures_lite::future::block_on(parent_syncs.sync()).expect("sync the recorded parent");
}

#[test]
fn a_whole_staging_file_is_written_by_one_call_and_never_replaces_a_file() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let path = temp.path().join("0");
    futures_lite::future::block_on(write_whole_staging_file(&path, b"payload"))
        .expect("stage a whole file");
    assert_eq!(
        std::fs::read(&path).expect("read the staged file"),
        b"payload"
    );

    let error = futures_lite::future::block_on(write_whole_staging_file(&path, b"other"))
        .expect_err("a staging file is always created new");
    assert!(
        matches!(&error, TransportError::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists),
        "{error:?}"
    );
    assert_eq!(
        std::fs::read(&path).expect("read the staged file"),
        b"payload"
    );
}

/// A file that fits one data frame is staged by one blocking call and a
/// longer one through its open staging file. Both commit the source's
/// bytes, on either side of the one-frame boundary.
#[cfg(feature = "zstd")]
#[test]
fn files_on_both_sides_of_the_one_frame_boundary_commit_identical_bytes() {
    for (name, len) in [
        ("small", 1000),
        ("one-frame", DEFAULT_CHUNK_SIZE),
        ("two-frames", DEFAULT_CHUNK_SIZE + 1),
    ] {
        let payload = compressible_payload(7, len);
        let run = transfer_with_options(
            &canonical_test_root(&format!("atp-tcp-whole-{name}")),
            &payload,
            SendOptions::new(),
            None,
        );
        assert_delivered(&run, &payload, name);
    }
}

/// dfdwyt DF4: plain regular files commit in batches across batch
/// boundaries, a hardlink to a batched file still finds its primary
/// committed, and every file lands with its own bytes.
#[cfg(unix)]
#[test]
fn batched_regular_commits_cross_batch_boundaries_and_flush_before_a_hardlink() {
    use std::os::unix::fs::MetadataExt;

    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let dest_dir = root.join("dest");
    let staging = root.join("staging");
    std::fs::create_dir_all(&dest_dir).expect("create the destination");
    std::fs::create_dir_all(&staging).expect("create the staging dir");
    let count = 2 * REGULAR_COMMIT_BATCH + 2;
    let rel = |index: usize| format!("d{}/f{index:03}.bin", index % 3);
    let mut entries = Vec::new();
    let mut staging_paths = Vec::new();
    for index in 0..count {
        let staged = staging.join(index.to_string());
        std::fs::write(&staged, format!("file {index}")).expect("write a staged file");
        entries.push(named_entry(
            u32::try_from(index).expect("index"),
            &rel(index),
        ));
        staging_paths.push(staged);
    }
    let mut alias = named_entry(u32::try_from(count).expect("index"), "zz_alias.bin");
    alias.metadata = Some(EntryMetadata {
        hardlink_target: Some(rel(0)),
        ..EntryMetadata::default()
    });
    entries.push(alias);
    staging_paths.push(staging.join("unused-alias-staging"));
    let manifest = manifest_with(entries, 0);

    let (committed, _) = futures_lite::future::block_on(commit_verified_staging(
        &Cx::for_testing(),
        None,
        &dest_dir,
        &manifest,
        &TransferConfig::default(),
        &staging_paths,
    ))
    .expect("commit the tree");

    assert_eq!(committed.len(), count + 1);
    let base = dest_dir.join("r");
    for index in 0..count {
        assert_eq!(
            std::fs::read_to_string(base.join(rel(index))).expect("read a committed file"),
            format!("file {index}")
        );
    }
    let primary = std::fs::metadata(base.join(rel(0))).expect("primary metadata");
    let linked = std::fs::metadata(base.join("zz_alias.bin")).expect("alias metadata");
    assert_eq!(
        primary.ino(),
        linked.ino(),
        "the alias is a hardlink to the primary"
    );
}

/// k2hshs: every file must sync before any file in its batch is published.
#[cfg(unix)]
#[test]
fn a_sync_failure_prevents_every_regular_commit_in_its_batch() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let base = root.join("dest");
    let file = |name: &str, staged: Option<&[u8]>| {
        let staging_path = root.join(format!("{name}.part"));
        if let Some(bytes) = staged {
            std::fs::write(&staging_path, bytes).expect("write a staged file");
        }
        RegularCommit {
            out_path: base.join(name),
            staging_path,
            metadata: None,
        }
    };
    let files = vec![
        file("a.bin", Some(b"a")),
        file("b.bin", None),
        file("c.bin", Some(b"c")),
    ];
    let mut parent_syncs = DeferredParentSyncs::default();
    let mut committed = Vec::new();

    let error = futures_lite::future::block_on(commit_regular_entries(
        &Cx::for_testing(),
        &base,
        files,
        &mut parent_syncs,
        &mut committed,
    ))
    .expect_err("b.bin has no staged file");

    assert!(
        error.to_string().contains("wrong filesystem kind"),
        "{error}"
    );
    assert!(committed.is_empty(), "a sync failure publishes no prefix");
    assert!(!base.join("a.bin").exists());
    assert!(root.join("a.bin.part").exists());
    assert!(
        !base.join("c.bin").exists(),
        "a file after the failure is not committed"
    );
    assert!(
        root.join("c.bin.part").exists(),
        "its staged file is untouched"
    );
    futures_lite::future::block_on(parent_syncs.sync()).expect("sync the recorded parent");
}

/// Publication still stops at its first failure and records its prefix.
#[cfg(unix)]
#[test]
fn a_regular_commit_batch_stops_at_its_first_publication_failure() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical temp dir");
    let (base, files) = regular_commit_test_files(&root, 3);
    std::fs::create_dir_all(base.join("001.bin")).expect("unreplaceable destination");
    let mut parent_syncs = DeferredParentSyncs::default();
    let mut committed = Vec::new();
    let error = futures_lite::future::block_on(commit_regular_entries(
        &Cx::for_testing(),
        &base,
        files,
        &mut parent_syncs,
        &mut committed,
    ))
    .expect_err("a directory cannot be replaced by a regular file");
    assert!(error.to_string().contains("real directory"), "{error}");
    assert_eq!(committed, vec![base.join("000.bin")]);
    assert_eq!(std::fs::read(base.join("000.bin")).unwrap(), b"file 0");
    assert!(root.join("001.part").exists());
    assert!(root.join("002.part").exists());
    assert!(!base.join("002.bin").exists());
    futures_lite::future::block_on(parent_syncs.sync()).expect("sync the committed prefix");
}

#[cfg(unix)]
#[test]
fn empty_root_and_topology_only_trees_sync_before_restrictive_directory_metadata() {
    use std::os::unix::fs::PermissionsExt as _;

    for topology_only in [false, true] {
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = temp.path().canonicalize().expect("canonical root");
        let destination = root.join("new/receive");
        let directory_metadata = EntryMetadata {
            file_kind: FileKind::Directory,
            unix_mode: Some(0),
            ..EntryMetadata::default()
        };
        let entries = if topology_only {
            let mut empty = named_entry(0, "a/b/empty");
            empty.metadata = Some(directory_metadata.clone());
            vec![empty]
        } else {
            Vec::new()
        };
        let mut manifest = manifest_with(entries, 0);
        manifest.directory_metadata = Some(DirectoryMetadataManifest {
            root: Some(directory_metadata.clone()),
            entries: if topology_only {
                ["a", "a/b"]
                    .into_iter()
                    .map(|rel_path| DirectoryMetadataEntry {
                        rel_path: rel_path.to_string(),
                        metadata: directory_metadata.clone(),
                    })
                    .collect()
            } else {
                Vec::new()
            },
        });
        let staged = if topology_only {
            vec![root.join("unused-topology-staging")]
        } else {
            Vec::new()
        };
        let (committed, _) = futures_lite::future::block_on(commit_verified_staging(
            &Cx::for_testing(),
            None,
            &destination,
            &manifest,
            &TransferConfig::default(),
            &staged,
        ))
        .expect("empty-directory commit syncs before restrictive metadata");
        let base = destination.join("r");
        let leaf = if topology_only {
            base.join("a/b/empty")
        } else {
            base.clone()
        };
        assert_eq!(committed, vec![leaf.clone()]);
        let paths = if topology_only {
            vec![base.clone(), base.join("a"), base.join("a/b"), leaf.clone()]
        } else {
            vec![base]
        };
        // Restore parents before inspecting descendants, so this also
        // exercises the non-root case where mode 000 blocks traversal.
        for path in paths {
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
                0
            );
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(std::fs::read_dir(leaf).unwrap().count(), 0);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn empty_directory_commit_paths_refuse_success_when_directory_sync_fails() {
    let temp = tempfile::tempdir().expect("temporary directory");
    for topology in 0..3 {
        let directory_metadata = EntryMetadata {
            file_kind: FileKind::Directory,
            ..EntryMetadata::default()
        };
        let mut manifest = manifest_with(Vec::new(), 0);
        manifest.root_name = "sys".to_string();
        if topology == 1 {
            manifest.directory_metadata = Some(DirectoryMetadataManifest {
                root: None,
                entries: vec![DirectoryMetadataEntry {
                    rel_path: "net".to_string(),
                    metadata: directory_metadata.clone(),
                }],
            });
        } else if topology == 2 {
            let mut entry = named_entry(0, "net");
            entry.metadata = Some(directory_metadata);
            manifest.entries.push(entry);
        }
        let staged = if topology == 2 {
            vec![temp.path().join("unused-topology-staging")]
        } else {
            Vec::new()
        };
        // These directories already exist. No procfs files or metadata
        // are changed; its unsupported fsync must prevent success first.
        let error = futures_lite::future::block_on(commit_verified_staging(
            &Cx::for_testing(),
            None,
            Path::new("/proc"),
            &manifest,
            &TransferConfig::default(),
            &staged,
        ))
        .expect_err("an empty-directory transfer cannot acknowledge an unsynced name");
        let expected = if topology == 0 {
            "/proc/sys:"
        } else {
            "/proc/sys/net:"
        };
        assert!(
            error.to_string().contains(expected),
            "case {topology}: {error}"
        );
        assert!(error.to_string().contains("sync committed directory"));
    }
}

fn directory_metadata_entry(rel_path: &str) -> DirectoryMetadataEntry {
    DirectoryMetadataEntry {
        rel_path: rel_path.to_string(),
        metadata: EntryMetadata {
            file_kind: FileKind::Directory,
            unix_mode: Some(0o755),
            ..EntryMetadata::default()
        },
    }
}

#[test]
fn validate_manifest_accepts_nested_directory_metadata_without_counting_it_as_files() {
    let mut payload = named_entry(0, "a/b/payload.bin");
    payload.sha256_hex = sha256_hex(b"");
    let mut manifest = manifest_with(vec![payload], 0);
    manifest.directory_metadata = Some(DirectoryMetadataManifest {
        root: Some(EntryMetadata {
            file_kind: FileKind::Directory,
            unix_mode: Some(0o755),
            ..EntryMetadata::default()
        }),
        entries: vec![
            directory_metadata_entry("a"),
            directory_metadata_entry("a/b"),
        ],
    });
    refresh_manifest_metadata_commitment(&mut manifest);

    validate_manifest(&manifest, &TransferConfig::default())
        .expect("nested directory metadata must validate");
    assert_eq!(manifest.entries.len(), 1);
}

#[test]
fn validate_manifest_rejects_noncanonical_empty_directory_metadata_block() {
    let mut manifest = manifest_with(Vec::new(), 0);
    manifest.directory_metadata = Some(DirectoryMetadataManifest::default());
    assert!(matches!(
        validate_manifest(&manifest, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("non-canonical empty")
    ));
}

#[test]
fn validate_manifest_rejects_unsafe_or_non_directory_directory_metadata() {
    let mut payload = named_entry(0, "a/b/payload.bin");
    payload.sha256_hex = sha256_hex(b"");
    let mut valid = manifest_with(vec![payload], 0);
    valid.directory_metadata = Some(DirectoryMetadataManifest {
        root: Some(EntryMetadata {
            file_kind: FileKind::Directory,
            unix_mode: Some(0o755),
            ..EntryMetadata::default()
        }),
        entries: vec![
            directory_metadata_entry("a"),
            directory_metadata_entry("a/b"),
        ],
    });
    refresh_manifest_metadata_commitment(&mut valid);

    let mut no_fidelity = valid.clone();
    no_fidelity
        .directory_metadata
        .as_mut()
        .and_then(|metadata| metadata.root.as_mut())
        .expect("root metadata")
        .unix_mode = None;
    refresh_manifest_metadata_commitment(&mut no_fidelity);
    assert!(matches!(
        validate_manifest(&no_fidelity, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("no fidelity fields")
    ));

    let mut wrong_root_kind = valid.clone();
    wrong_root_kind
        .directory_metadata
        .as_mut()
        .and_then(|metadata| metadata.root.as_mut())
        .expect("root metadata")
        .file_kind = FileKind::Regular;
    refresh_manifest_metadata_commitment(&mut wrong_root_kind);
    assert!(matches!(
        validate_manifest(&wrong_root_kind, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("non-directory kind")
    ));

    let mut unsorted = valid.clone();
    unsorted
        .directory_metadata
        .as_mut()
        .expect("directory metadata")
        .entries
        .reverse();
    refresh_manifest_metadata_commitment(&mut unsorted);
    assert!(matches!(
        validate_manifest(&unsorted, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("strictly increasing")
    ));

    let mut case_alias = valid.clone();
    case_alias
        .directory_metadata
        .as_mut()
        .expect("directory metadata")
        .entries[0]
        .rel_path = "A".to_string();
    refresh_manifest_metadata_commitment(&mut case_alias);
    assert!(matches!(
        validate_manifest(&case_alias, &TransferConfig::default()),
        Err(TransportError::Frame(message))
            if message.contains("not represented") || message.contains("case-colliding")
    ));

    let mut file_alias = valid.clone();
    file_alias
        .directory_metadata
        .as_mut()
        .expect("directory metadata")
        .entries
        .push(directory_metadata_entry("a/b/payload.bin"));
    refresh_manifest_metadata_commitment(&mut file_alias);
    assert!(matches!(
        validate_manifest(&file_alias, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("aliases logical content")
    ));

    let mut explicit_directory = entry(0, 0);
    explicit_directory.rel_path = "empty".to_string();
    explicit_directory.sha256_hex = sha256_hex(b"");
    explicit_directory.metadata = Some(directory_metadata_entry("empty").metadata);
    let mut duplicate_explicit = manifest_with(vec![explicit_directory], 0);
    duplicate_explicit.directory_metadata = Some(DirectoryMetadataManifest {
        root: Some(EntryMetadata {
            file_kind: FileKind::Directory,
            unix_mode: Some(0o755),
            ..EntryMetadata::default()
        }),
        entries: vec![directory_metadata_entry("empty")],
    });
    refresh_manifest_metadata_commitment(&mut duplicate_explicit);
    assert!(matches!(
        validate_manifest(&duplicate_explicit, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("aliases logical content")
    ));

    let mut orphan = valid;
    orphan
        .directory_metadata
        .as_mut()
        .expect("directory metadata")
        .entries
        .push(directory_metadata_entry("orphan"));
    refresh_manifest_metadata_commitment(&mut orphan);
    assert!(matches!(
        validate_manifest(&orphan, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("not represented")
    ));
}

#[test]
fn directory_metadata_tamper_breaks_the_shared_metadata_commitment() {
    let mut payload = named_entry(0, "nested/payload.bin");
    payload.sha256_hex = sha256_hex(b"");
    let mut manifest = manifest_with(vec![payload], 0);
    manifest.directory_metadata = Some(DirectoryMetadataManifest {
        root: Some(EntryMetadata {
            file_kind: FileKind::Directory,
            windows_attributes: Some(0x0000_0002),
            ..EntryMetadata::default()
        }),
        entries: vec![directory_metadata_entry("nested")],
    });
    refresh_manifest_metadata_commitment(&mut manifest);
    validate_manifest(&manifest, &TransferConfig::default())
        .expect("untampered directory metadata validates");

    manifest
        .directory_metadata
        .as_mut()
        .and_then(|metadata| metadata.root.as_mut())
        .expect("root metadata")
        .windows_attributes = Some(0x0000_0003);
    assert!(matches!(
        validate_manifest(&manifest, &TransferConfig::default()),
        Err(TransportError::Frame(message)) if message.contains("commitment mismatch")
    ));
}

#[test]
fn directory_metadata_apply_rejects_a_stable_regular_file_leaf() {
    let mut payload = named_entry(0, "nested/payload.bin");
    payload.sha256_hex = sha256_hex(b"");
    let mut manifest = manifest_with(vec![payload], 0);
    manifest.directory_metadata = Some(DirectoryMetadataManifest {
        root: None,
        entries: vec![directory_metadata_entry("nested")],
    });
    refresh_manifest_metadata_commitment(&mut manifest);
    validate_manifest(&manifest, &TransferConfig::default()).expect("directory metadata manifest");

    let base = canonical_test_root("atp-directory-kind-guard");
    let wrong_kind = base.join("nested");
    std::fs::write(&wrong_kind, b"must remain a regular file")
        .expect("write wrong-kind destination leaf");

    let error = futures_lite::future::block_on(apply_directory_metadata_best_effort(
        &Cx::for_testing(),
        &base,
        &manifest,
    ))
    .expect_err("directory metadata must not be applied to a regular file");
    assert!(matches!(
        error,
        TransportError::Source(message) if message.contains("not a directory")
    ));
    assert_eq!(
        std::fs::read(&wrong_kind).expect("read preserved regular file"),
        b"must remain a regular file"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn validate_manifest_rejects_lying_entry_size() {
    // total_bytes is small but a single entry declares u64::MAX — the
    // pre-fix code would `Vec::with_capacity(u64::MAX as usize)` and abort.
    let m = manifest_with(vec![entry(0, u64::MAX)], 10);
    assert!(matches!(
        validate_manifest(&m, &TransferConfig::default()),
        Err(TransportError::TooLarge { .. })
    ));
}

fn symlink_entry(index: u32, rel: &str, target: &str) -> ManifestEntry {
    ManifestEntry {
        index,
        rel_path: rel.to_string(),
        size: 0,
        sha256_hex: sha256_hex(b""),
        metadata: Some(EntryMetadata {
            file_kind: FileKind::Symlink,
            symlink_target: Some(target.to_string()),
            symlink_target_info: Some(SymlinkTargetInfo {
                kind: Some(SymlinkTargetKind::File),
                semantics: SymlinkTargetSemantics::PortableRelative,
            }),
            ..Default::default()
        }),
        members: Vec::new(),
    }
}

#[test]
fn validate_manifest_enforces_symlink_containment_and_receiver_policy() {
    let mut contained = manifest_with(vec![symlink_entry(0, "dir/link", "../target")], 0);
    refresh_manifest_metadata_commitment(&mut contained);
    validate_manifest(&contained, &TransferConfig::default())
        .expect("contained portable symlink validates");

    for target in ["../../escape", "/rooted", r"C:\escape", r"..\escape"] {
        let mut rejected = manifest_with(vec![symlink_entry(0, "dir/link", target)], 0);
        refresh_manifest_metadata_commitment(&mut rejected);
        assert!(
            matches!(
                validate_manifest(&rejected, &TransferConfig::default()),
                Err(TransportError::Frame(ref message))
                    if message.contains("invalid metadata")
            ),
            "unsafe symlink target {target:?} must fail before staging"
        );
    }

    let portable_receiver = TransferConfig {
        metadata_policy: MetadataPolicy::portable(),
        ..TransferConfig::default()
    };
    assert!(matches!(
        validate_manifest(&contained, &portable_receiver),
        Err(TransportError::Frame(ref message))
            if message.contains("denied by receiver metadata policy")
    ));
}

fn named_entry(index: u32, rel: &str) -> ManifestEntry {
    ManifestEntry {
        index,
        rel_path: rel.to_string(),
        size: 0,
        sha256_hex: "0".repeat(64),
        metadata: None,
        members: Vec::new(),
    }
}

#[test]
fn reject_symlink_traversal_blocks_entries_nested_under_a_symlink() {
    // A file written through a manifest-declared symlink would escape dest.
    let bad = manifest_with(
        vec![symlink_entry(0, "x", "/etc"), named_entry(1, "x/payload")],
        0,
    );
    assert!(
        matches!(
            reject_symlink_traversal(&bad),
            Err(TransportError::Source(_))
        ),
        "entry nested under a symlink must be rejected"
    );

    // Nested symlink-under-symlink is also rejected.
    let bad2 = manifest_with(
        vec![symlink_entry(0, "a", "/x"), symlink_entry(1, "a/b", "/y")],
        0,
    );
    assert!(reject_symlink_traversal(&bad2).is_err());
}

#[test]
fn reject_symlink_traversal_allows_siblings_and_links_without_nesting() {
    // "xy" is a sibling of symlink "x", not nested under it; a normal link
    // with no entries beneath it is fine.
    let ok = manifest_with(
        vec![
            symlink_entry(0, "x", "data.txt"),
            named_entry(1, "xy"),
            named_entry(2, "data.txt"),
        ],
        0,
    );
    assert!(reject_symlink_traversal(&ok).is_ok());
    // No symlinks at all: trivially ok.
    let plain = manifest_with(vec![entry(0, 10), entry(1, 20)], 30);
    assert!(reject_symlink_traversal(&plain).is_ok());
}

#[test]
fn validate_manifest_rejects_declared_sum_over_limit() {
    let cfg = TransferConfig {
        max_transfer_bytes: 1000,
        ..TransferConfig::default()
    };
    let m = manifest_with(vec![entry(0, 600), entry(1, 600)], 1200);
    assert!(matches!(
        validate_manifest(&m, &cfg),
        Err(TransportError::TooLarge { .. })
    ));
}

#[test]
fn validate_manifest_rejects_single_file_with_multiple_entries() {
    let mut m = manifest_with(vec![entry(0, 10), entry(1, 20)], 30);
    m.is_directory = false;
    assert!(matches!(
        validate_manifest(&m, &TransferConfig::default()),
        Err(TransportError::Frame(msg)) if msg.contains("single-file transfer")
    ));
}

#[test]
fn validate_manifest_rejects_duplicate_relative_paths() {
    let mut entries = vec![entry(0, 10), entry(1, 20)];
    entries[1].rel_path = entries[0].rel_path.clone();
    let m = manifest_with(entries, 30);
    assert!(matches!(
        validate_manifest(&m, &TransferConfig::default()),
        Err(TransportError::Frame(msg)) if msg.contains("duplicate manifest rel_path")
    ));
}

#[test]
fn validate_manifest_rejects_nonsequential_indexes() {
    let m = manifest_with(vec![entry(0, 10), entry(7, 20)], 30);
    assert!(matches!(
        validate_manifest(&m, &TransferConfig::default()),
        Err(TransportError::Frame(msg)) if msg.contains("does not match position")
    ));
}

#[test]
fn validate_manifest_rejects_unsafe_relative_paths() {
    for rel_path in [
        "",
        "/abs",
        "../escape",
        "a/../escape",
        "a//b",
        "a\\b",
        "c:drive",
    ] {
        let mut e = entry(0, 10);
        e.rel_path = rel_path.to_string();
        let m = manifest_with(vec![e], 10);
        assert!(
            matches!(
                validate_manifest(&m, &TransferConfig::default()),
                Err(TransportError::Source(msg)) if msg.contains("unsafe manifest rel_path")
            ),
            "rel_path {rel_path:?} should fail closed"
        );
    }
}

#[test]
fn sha256_hex_is_lowercase_64() {
    let h = sha256_hex(b"hello world");
    assert_eq!(h.len(), 64);
    assert!(
        h.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    // Known SHA-256("hello world").
    assert_eq!(
        h,
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
}

#[test]
fn empty_directory_metadata_is_deferred_until_after_update_mirror_cleanup() {
    fn directory_metadata(readonly: bool, mtime_unix_secs: i64) -> EntryMetadata {
        let mut metadata = EntryMetadata {
            file_kind: FileKind::Directory,
            mtime_unix_secs: Some(mtime_unix_secs),
            mtime_nanos: Some(0),
            ..EntryMetadata::default()
        };
        #[cfg(unix)]
        {
            metadata.unix_mode = Some(if readonly { 0o555 } else { 0o755 });
        }
        #[cfg(windows)]
        {
            const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
            metadata.windows_attributes = Some(if readonly { FILE_ATTRIBUTE_READONLY } else { 0 });
        }
        metadata
    }

    let base = canonical_test_root("atp-directory-mirror-order");
    let dest_dir = base.join("dest");
    let transfer_root = dest_dir.join("r");
    let empty_dir = transfer_root.join("empty");
    let stale_child = empty_dir.join("stale.txt");

    let mut empty_entry = entry(0, 0);
    empty_entry.rel_path = "empty".to_string();
    empty_entry.sha256_hex = sha256_hex(b"");
    empty_entry.metadata = Some(directory_metadata(false, 1_700_010_000));
    let mut manifest = manifest_with(vec![empty_entry], 0);
    manifest.directory_metadata = Some(DirectoryMetadataManifest {
        root: Some(directory_metadata(false, 1_700_010_100)),
        entries: Vec::new(),
    });
    refresh_manifest_metadata_commitment(&mut manifest);
    let config = TransferConfig {
        metadata_policy: MetadataPolicy::full_preservation(),
        mirror_policy: MirrorPolicy {
            enabled: true,
            max_delete_fraction: 1.0,
        },
        ..TransferConfig::default()
    };
    validate_manifest(&manifest, &config).expect("initial empty-directory manifest");

    let (first_committed, _) = futures_lite::future::block_on(commit_verified_staging(
        &Cx::for_testing(),
        None,
        &dest_dir,
        &manifest,
        &config,
        &[base.join("unused-first-staging")],
    ))
    .expect("initial empty-directory commit");
    assert_eq!(first_committed, vec![empty_dir.clone()]);
    std::fs::write(&stale_child, b"delete on update").expect("create stale child");

    manifest.entries[0].metadata = Some(directory_metadata(true, 1_700_020_000));
    manifest
        .directory_metadata
        .as_mut()
        .expect("root directory metadata")
        .root = Some(directory_metadata(true, 1_700_020_100));
    refresh_manifest_metadata_commitment(&mut manifest);
    validate_manifest(&manifest, &config).expect("updated empty-directory manifest");

    let (second_committed, _) = futures_lite::future::block_on(commit_verified_staging(
        &Cx::for_testing(),
        None,
        &dest_dir,
        &manifest,
        &config,
        &[base.join("unused-second-staging")],
    ))
    .expect("mirror must remove stale child before applying readonly metadata");
    assert_eq!(second_committed, vec![empty_dir.clone()]);
    assert!(
        !stale_child.exists(),
        "stale child must be removed during the update pass"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::symlink_metadata(&empty_dir)
                .expect("empty directory metadata")
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
        assert_ne!(
            std::fs::symlink_metadata(&empty_dir)
                .expect("empty directory metadata")
                .file_attributes()
                & FILE_ATTRIBUTE_READONLY,
            0
        );
    }

    let writable = directory_metadata(false, 1_700_020_100);
    futures_lite::future::block_on(async {
        apply_entry_metadata(&empty_dir, &writable)
            .await
            .expect("restore empty-directory metadata");
        apply_entry_metadata(&transfer_root, &writable)
            .await
            .expect("restore root-directory metadata");
    });
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn staging_dir_guard_reclaims_on_hard_drop_unless_disarmed() {
    let base = std::env::temp_dir().join(format!("atp-staging-guard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);

    // An armed guard reclaims the staging dir when dropped without a
    // cooperative cleanup (the hard-future-drop backstop path).
    let armed = base.join("armed");
    std::fs::create_dir_all(&armed).expect("create armed staging dir");
    drop(StagingDirGuard::new(armed.clone()));
    assert!(
        !armed.exists(),
        "armed StagingDirGuard must reclaim the staging dir on drop"
    );

    // A disarmed guard leaves the directory in place (the cooperative path
    // already removed it asynchronously, so the backstop must not run).
    let disarmed = base.join("disarmed");
    std::fs::create_dir_all(&disarmed).expect("create disarmed staging dir");
    let mut guard = StagingDirGuard::new(disarmed.clone());
    guard.disarm();
    drop(guard);
    assert!(
        disarmed.exists(),
        "disarmed StagingDirGuard must leave the staging dir in place"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn staging_create_results_own_cleanup_before_async_delivery() {
    let base = std::env::temp_dir().join(format!(
        "atp-staging-create-guard-{}-{}",
        std::process::id(),
        STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create staging guard test root");

    let dir = base.join("owned-dir");
    let dir_guard = StagingDirGuard::create(dir.clone()).expect("create guarded staging dir");
    assert!(dir.is_dir());
    drop(dir_guard);
    assert!(
        !dir.exists(),
        "an undelivered directory-create result must reclaim its directory"
    );

    let file = base.join("owned-file");
    let file_guard = StagingFileGuard::create(file.clone()).expect("create guarded staging file");
    assert!(file.is_file());
    drop(file_guard);
    assert!(
        !file.exists(),
        "an undelivered file-create result must reclaim its file"
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn directory_metadata_preserves_root_and_nested_windows_attributes_and_mtime_on_update() {
    use std::os::windows::fs::MetadataExt as _;
    use std::time::UNIX_EPOCH;

    const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
    const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
    const ATTRIBUTE_MASK: u32 = FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN;

    fn metadata(attributes: u32, mtime_unix_secs: i64) -> EntryMetadata {
        EntryMetadata {
            file_kind: FileKind::Directory,
            mtime_unix_secs: Some(mtime_unix_secs),
            mtime_nanos: Some(0),
            windows_attributes: Some(attributes),
            ..EntryMetadata::default()
        }
    }

    fn assert_directory_metadata(path: &Path, attributes: u32, mtime_unix_secs: u64) {
        let observed = std::fs::symlink_metadata(path).expect("directory metadata");
        assert!(
            observed.is_dir(),
            "{} must remain a directory",
            path.display()
        );
        assert_eq!(observed.file_attributes() & ATTRIBUTE_MASK, attributes);
        assert_eq!(
            observed
                .modified()
                .expect("directory modified time")
                .duration_since(UNIX_EPOCH)
                .expect("post-epoch directory modified time")
                .as_secs(),
            mtime_unix_secs
        );
    }

    let base = std::env::temp_dir().join(format!(
        "atp-windows-directory-metadata-{}-{}",
        std::process::id(),
        STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create directory metadata test root");
    let source_root = base.join("source-r");
    let source_nested = source_root.join("nested");
    let source_file = source_nested.join("payload.bin");
    std::fs::create_dir_all(&source_nested).expect("create source directory tree");
    let dest_dir = base.join("dest");
    let root = dest_dir.join("r");
    let nested = root.join("nested");
    let destination_file = nested.join("payload.bin");
    let config = TransferConfig {
        metadata_policy: MetadataPolicy::full_preservation(),
        ..TransferConfig::default()
    };

    let first_bytes = b"first directory metadata pass";
    std::fs::write(&source_file, first_bytes).expect("write first source file");
    futures_lite::future::block_on(async {
        apply_entry_metadata(
            &source_nested,
            &metadata(
                FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN,
                1_700_000_100,
            ),
        )
        .await
        .expect("set initial nested source metadata");
        apply_entry_metadata(
            &source_root,
            &metadata(
                FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN,
                1_700_000_000,
            ),
        )
        .await
        .expect("set initial root source metadata");
    });
    let first_directory_metadata = futures_lite::future::block_on(
        capture_directory_metadata_manifest(&source_root, &config.metadata_policy),
    )
    .expect("capture initial source directory metadata");
    let mut payload = named_entry(0, "nested/payload.bin");
    payload.size = u64::try_from(first_bytes.len()).expect("payload length");
    payload.sha256_hex = sha256_hex(first_bytes);
    let mut manifest = manifest_with(vec![payload], first_bytes.len() as u64);
    manifest.directory_metadata = Some(first_directory_metadata);
    refresh_manifest_metadata_commitment(&mut manifest);
    validate_manifest(&manifest, &config).expect("initial directory metadata manifest");

    let first_staging = base.join("first-staging");
    std::fs::write(&first_staging, first_bytes).expect("write first staging file");
    let (first_committed, _) = futures_lite::future::block_on(commit_verified_staging(
        &Cx::for_testing(),
        None,
        &dest_dir,
        &manifest,
        &config,
        &[first_staging],
    ))
    .expect("commit initial directory metadata");
    assert_eq!(first_committed, vec![destination_file.clone()]);
    assert_eq!(
        std::fs::read(&destination_file).expect("first payload"),
        first_bytes
    );
    assert_directory_metadata(
        &root,
        FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN,
        1_700_000_000,
    );
    assert_directory_metadata(
        &nested,
        FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN,
        1_700_000_100,
    );

    let second_bytes = b"updated directory metadata pass";
    std::fs::write(&source_file, second_bytes).expect("write updated source file");
    futures_lite::future::block_on(async {
        apply_entry_metadata(
            &source_nested,
            &metadata(FILE_ATTRIBUTE_HIDDEN, 1_700_001_100),
        )
        .await
        .expect("set updated nested source metadata");
        apply_entry_metadata(
            &source_root,
            &metadata(FILE_ATTRIBUTE_HIDDEN, 1_700_001_000),
        )
        .await
        .expect("set updated root source metadata");
    });
    manifest.entries[0].size = u64::try_from(second_bytes.len()).expect("payload length");
    manifest.entries[0].sha256_hex = sha256_hex(second_bytes);
    manifest.total_bytes = second_bytes.len() as u64;
    manifest.directory_metadata = Some(
        futures_lite::future::block_on(capture_directory_metadata_manifest(
            &source_root,
            &config.metadata_policy,
        ))
        .expect("capture updated source directory metadata"),
    );
    refresh_manifest_metadata_commitment(&mut manifest);
    validate_manifest(&manifest, &config).expect("updated directory metadata manifest");

    let second_staging = base.join("second-staging");
    std::fs::write(&second_staging, second_bytes).expect("write second staging file");
    let (second_committed, _) = futures_lite::future::block_on(commit_verified_staging(
        &Cx::for_testing(),
        None,
        &dest_dir,
        &manifest,
        &config,
        &[second_staging],
    ))
    .expect("commit updated directory metadata");
    assert_eq!(second_committed, vec![destination_file.clone()]);
    assert_eq!(
        std::fs::read(&destination_file).expect("updated payload"),
        second_bytes
    );
    assert_directory_metadata(&root, FILE_ATTRIBUTE_HIDDEN, 1_700_001_000);
    assert_directory_metadata(&nested, FILE_ATTRIBUTE_HIDDEN, 1_700_001_100);

    let clear = metadata(0, 1_700_001_100);
    futures_lite::future::block_on(async {
        apply_entry_metadata(&nested, &clear)
            .await
            .expect("clear nested attributes");
        apply_entry_metadata(&root, &clear)
            .await
            .expect("clear root attributes");
        apply_entry_metadata(&source_nested, &clear)
            .await
            .expect("clear source nested attributes");
        apply_entry_metadata(&source_root, &clear)
            .await
            .expect("clear source root attributes");
    });
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn fifo_opt_in_does_not_replace_existing_file_on_windows() {
    let base = std::env::temp_dir().join(format!(
        "atp-windows-fifo-preserve-{}-{}",
        std::process::id(),
        STAGING_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&base);
    let dest_dir = base.join("dest");
    let existing = dest_dir.join("r").join("fifo");
    std::fs::create_dir_all(existing.parent().expect("existing file parent"))
        .expect("create destination root");
    std::fs::write(&existing, b"keep-existing-bytes").expect("write existing destination");

    let mut fifo = entry(0, 0);
    fifo.rel_path = "fifo".to_string();
    fifo.metadata = Some(EntryMetadata {
        file_kind: FileKind::Fifo,
        unix_mode: Some(0o644),
        ..EntryMetadata::default()
    });
    let manifest = manifest_with(vec![fifo], 0);
    let config = TransferConfig {
        allow_special_files: true,
        ..TransferConfig::default()
    };
    let staging_paths = vec![base.join("unused-staging")];
    let cx = Cx::for_testing();

    let (committed, _) = futures_lite::future::block_on(commit_verified_staging(
        &cx,
        None,
        &dest_dir,
        &manifest,
        &config,
        &staging_paths,
    ))
    .expect("unsupported FIFO must be skipped without a commit error");

    assert!(committed.is_empty());
    assert_eq!(
        std::fs::read(&existing).expect("read preserved destination"),
        b"keep-existing-bytes"
    );
    let metadata = std::fs::metadata(&existing).expect("preserved destination metadata");
    assert!(metadata.is_file());

    let _ = std::fs::remove_dir_all(&base);
}

/// The sender picks the delta chunk size, so a receiver bounds how many chunks
/// it splits its existing destination into: past its budget it falls back to
/// a full transfer before building the chunks (asupersync-9avoui F1).
#[test]
fn a_baseline_finer_than_the_chunk_budget_falls_back_to_a_full_transfer() {
    let root = canonical_test_root("delta-baseline-budget");
    std::fs::write(root.join("data"), vec![7u8; 100]).expect("write the existing destination");
    let manifest = TransferManifest {
        transfer_id: "budget".to_string(),
        root_name: "data".to_string(),
        is_directory: false,
        total_bytes: 100,
        merkle_root_hex: "00".repeat(32),
        metadata_root_hex: None,
        directory_metadata: None,
        entries: Vec::new(),
        delta_manifest: None,
    };
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("test runtime");
    let scan = |chunk_size: usize| {
        let (root, manifest) = (root.clone(), manifest.clone());
        runtime.block_on(runtime.handle().spawn(async move {
            let delta = DeltaManifestWire {
                schema: ATP_DELTA_CHUNK_MANIFEST_SCHEMA.to_string(),
                tree_id: "data".to_string(),
                chunk_size,
                total_size_bytes: 100,
                merkle_root_hex: "11".repeat(32),
                chunks: Vec::new(),
            };
            let config = TransferConfig::default();
            build_receiver_delta_baseline(&root, &manifest, &delta, &config, 8, false)
                .await
                .expect("scan the existing destination")
                .map(|baseline| baseline.manifest.chunks.len())
        }))
    };
    // 100 one-byte chunks exceed a budget of 8: no baseline, a full transfer.
    assert_eq!(scan(1), None);
    // The final partial chunk must fit, and the exact budget is admissible.
    assert_eq!(scan(12), None);
    assert_eq!(scan(13), Some(8));
    // Two 64-byte chunks fit.
    assert_eq!(scan(64), Some(2));
}

/// Exercise the production admission boundary with the real hash future.
/// A rejected file must leave that future unpolled (asupersync-9avoui F1).
#[test]
fn delta_baseline_preflight_checks_remaining_capacity_before_hashing() {
    let root = canonical_test_root("delta-baseline-preflight");
    let path = root.join("data");
    let empty_path = root.join("empty");
    std::fs::write(&path, b"123456789").expect("write the existing destination");
    std::fs::write(&empty_path, b"").expect("write an empty destination");
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("test runtime");

    runtime.block_on(runtime.handle().spawn(async move {
        for (path, chunk_size, chunks, max_chunks, expected_size) in [
            (&path, 1, 0, 8, None),
            (&path, 0, 0, 8, None),
            (&path, 0, 0, 9, Some(9)),
            (&path, 4, 1, 3, None),
            (&path, 4, 1, 4, Some(9)),
            (&path, 4, 5, 4, None),
            (&path, 1, u64::MAX, u64::MAX, None),
            (&path, usize::MAX, u64::MAX - 1, u64::MAX, Some(9)),
            (&empty_path, 1, 0, 0, Some(0)),
            (&empty_path, 1, u64::MAX, u64::MAX, Some(0)),
        ] {
            let hash_started = AtomicU64::new(0);
            let hash = async {
                hash_started.fetch_add(1, Ordering::Relaxed);
                let mut read_buf = [0u8; 16];
                hash_file_streaming(path, &mut read_buf).await
            };
            let digest = hash_receiver_delta_entry(path, chunk_size, chunks, max_chunks, hash)
                .await
                .expect("admit or decline the existing destination");
            assert_eq!(
                digest.map(|digest| digest.0),
                expected_size,
                "chunk_size={chunk_size}, used={chunks}, limit={max_chunks}"
            );
            assert_eq!(
                hash_started.load(Ordering::Relaxed),
                u64::from(expected_size.is_some()),
                "a declined baseline must not poll its content hash"
            );
        }
    }));
}

#[test]
fn delta_baseline_preflight_rechecks_files_that_grow_during_hashing() {
    let root = canonical_test_root("delta-baseline-preflight-growth");
    let path = root.join("data");
    let empty_path = root.join("empty");
    std::fs::write(&path, b"x").expect("write the existing destination");
    std::fs::write(&empty_path, b"").expect("write an empty destination");
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("test runtime");

    runtime.block_on(runtime.handle().spawn(async move {
        for (path, grown_bytes, chunk_size, chunks, max_chunks) in [
            (&path, &b"123456789"[..], 4, 1, 3),
            (&empty_path, &b"x"[..], 1, u64::MAX, u64::MAX),
        ] {
            let hash = async {
                // This future is first polled after the metadata admission.
                std::fs::write(path, grown_bytes).expect("grow the admitted destination");
                let mut read_buf = [0u8; 16];
                hash_file_streaming(path, &mut read_buf).await
            };
            let digest = hash_receiver_delta_entry(path, chunk_size, chunks, max_chunks, hash)
                .await
                .expect("recheck the bytes actually hashed");
            assert!(
                digest.is_none(),
                "a file that outgrows the remaining budget must decline delta"
            );
            assert_eq!(
                std::fs::metadata(path).expect("stat the grown file").len(),
                grown_bytes.len() as u64,
                "the hash future must run after the initial size was admitted"
            );
        }
    }));
}

#[cfg(unix)]
fn regular_commit_test_files(root: &Path, count: usize) -> (PathBuf, Vec<RegularCommit>) {
    let base = root.join("dest");
    let files = (0..count)
        .map(|index| {
            let staging_path = root.join(format!("{index:03}.part"));
            std::fs::write(&staging_path, format!("file {index}")).expect("stage test file");
            RegularCommit {
                out_path: base.join(format!("{index:03}.bin")),
                staging_path,
                metadata: None,
            }
        })
        .collect();
    (base, files)
}

#[cfg(unix)]
#[derive(Default)]
struct RegularCommitTestGate {
    released: parking_lot::Mutex<bool>,
    changed: parking_lot::Condvar,
}

#[cfg(unix)]
impl RegularCommitTestGate {
    fn wait(&self) {
        let mut released = self.released.lock();
        while !*released {
            self.changed.wait(&mut released);
        }
    }

    fn release(&self) {
        *self.released.lock() = true;
        self.changed.notify_all();
    }
}

// Release parked workers even when an assertion fails, before the pool drops.
#[cfg(unix)]
struct ReleaseRegularCommitGate(Arc<RegularCommitTestGate>);

#[cfg(unix)]
impl Drop for ReleaseRegularCommitGate {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[cfg(unix)]
fn wait_for_regular_commit_event<F, T>(
    future: &mut std::pin::Pin<Box<F>>,
    event: &std::sync::mpsc::Receiver<T>,
) -> T
where
    F: Future<Output = Result<(), TransportError>>,
{
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = std::task::Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut task = std::task::Context::from_waker(&waker);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(message) = event.try_recv() {
            return message;
        }
        assert!(
            future.as_mut().poll(&mut task).is_pending(),
            "commit finished before its probe"
        );
        if let Ok(message) = event.try_recv() {
            return message;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "commit worker never reached its probe"
        );
        std::thread::park_timeout(remaining);
    }
}

#[cfg(unix)]
#[test]
fn regular_commit_syncs_overlap_with_at_most_sixteen_open_files() {
    use crate::net::atp::transport_common::metadata::StagedFileSync;
    use crate::runtime::BlockingPool;
    use crate::sync::atomic::AtomicUsize;

    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical root");
    let (base, files) = regular_commit_test_files(&root, REGULAR_COMMIT_BATCH);
    // A seventeenth available worker makes exceeding the per-batch cap observable.
    let pool = BlockingPool::new(REGULAR_SYNC_CONCURRENCY + 1, REGULAR_SYNC_CONCURRENCY + 1);
    let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
    let gate = Arc::new(RegularCommitTestGate::default());
    let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
    let open = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let mut parents = DeferredParentSyncs::default();
    let mut committed = Vec::new();
    let caller = std::thread::current().id();
    let mut commit = Box::pin(commit_regular_entries_with(
        &cx,
        &base,
        files,
        &mut parents,
        &mut committed,
        {
            let gate = Arc::clone(&gate);
            let open = Arc::clone(&open);
            let peak = Arc::clone(&peak);
            let completed = Arc::clone(&completed);
            move |path| {
                assert_ne!(
                    std::thread::current().id(),
                    caller,
                    "sync runs off the polling thread"
                );
                let pending = StagedFileSync::from_file(
                    path.to_path_buf(),
                    std::fs::File::open(path).expect("open staging descriptor"),
                )
                .expect("regular staging file");
                let active = open.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(active, Ordering::SeqCst);
                started_tx
                    .send(path.to_path_buf())
                    .expect("report open descriptor");
                gate.wait();
                let synced = pending.sync_sync();
                open.fetch_sub(1, Ordering::SeqCst);
                completed.fetch_add(1, Ordering::SeqCst);
                synced.map_err(|error| StreamingError::new(error.to_string()))
            }
        },
        move |_| {
            assert_ne!(
                std::thread::current().id(),
                caller,
                "publication also runs off worker"
            )
        },
    ));
    assert!(
        commit
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    for _ in 0..REGULAR_SYNC_CONCURRENCY {
        started_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("all sixteen sync workers overlap");
    }
    assert_eq!(open.load(Ordering::SeqCst), REGULAR_SYNC_CONCURRENCY);
    assert_eq!(peak.load(Ordering::SeqCst), REGULAR_SYNC_CONCURRENCY);
    assert_eq!(
        pool.pending_count(),
        0,
        "one bounded slice per worker, not 64 jobs"
    );
    assert!(!base.exists(), "no publication while a sync is parked");
    gate.release();
    futures_lite::future::block_on(commit).expect("commit the synced batch");
    assert_eq!(open.load(Ordering::SeqCst), 0);
    assert_eq!(completed.load(Ordering::SeqCst), REGULAR_COMMIT_BATCH);
    assert_eq!(peak.load(Ordering::SeqCst), REGULAR_SYNC_CONCURRENCY);
    assert_eq!(committed.len(), REGULAR_COMMIT_BATCH);
    for index in 0..REGULAR_COMMIT_BATCH {
        assert_eq!(
            std::fs::read_to_string(base.join(format!("{index:03}.bin"))).unwrap(),
            format!("file {index}")
        );
    }
    futures_lite::future::block_on(parents.sync()).expect("sync published parents");
    assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
}

#[cfg(unix)]
#[test]
fn regular_commit_reports_the_first_manifest_sync_error_after_all_jobs_complete() {
    use crate::runtime::BlockingPool;
    use crate::sync::atomic::AtomicUsize;

    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical root");
    let (base, files) = regular_commit_test_files(&root, 3);
    let pool = BlockingPool::new(3, 3);
    let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
    let gate = Arc::new(RegularCommitTestGate::default());
    let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
    let completed = Arc::new(AtomicUsize::new(0));
    let (later_tx, later_rx) = std::sync::mpsc::channel();
    let mut parents = DeferredParentSyncs::default();
    let mut committed = Vec::new();
    let mut commit = Box::pin(commit_regular_entries_with(
        &cx,
        &base,
        files,
        &mut parents,
        &mut committed,
        {
            let gate = Arc::clone(&gate);
            let completed = Arc::clone(&completed);
            move |path| {
                let result = match path.file_stem().unwrap().to_str().unwrap() {
                    "000" => {
                        gate.wait();
                        Err(StreamingError::new("first manifest sync failed"))
                    }
                    "001" => {
                        later_tx.send(()).expect("later error happens first");
                        Err(StreamingError::new("second manifest sync failed"))
                    }
                    _ => sync_staged_regular_file_sync(path),
                };
                completed.fetch_add(1, Ordering::SeqCst);
                result
            }
        },
        |_| panic!("a sync failure must prevent every rename"),
    ));
    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(commit.as_mut().poll(&mut task).is_pending());
    later_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("later sync failed");
    assert!(
        commit.as_mut().poll(&mut task).is_pending(),
        "an outstanding sync must finish before returning an error"
    );
    gate.release();
    let error = futures_lite::future::block_on(commit)
        .expect_err("both failing syncs are reported in manifest order");
    assert!(
        error.to_string().contains("first manifest sync failed"),
        "{error}"
    );
    assert_eq!(completed.load(Ordering::SeqCst), 3);
    assert!(committed.is_empty());
    assert!(!base.exists());
    for index in 0..3 {
        assert!(root.join(format!("{index:03}.part")).exists());
    }
    assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
}

#[cfg(unix)]
#[test]
fn cancelling_or_dropping_regular_syncs_never_publishes_their_batch() {
    use crate::runtime::BlockingPool;
    use crate::sync::atomic::AtomicUsize;

    for drop_future in [false, true] {
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = temp.path().canonicalize().expect("canonical root");
        let (base, files) = regular_commit_test_files(&root, 3);
        let pool = BlockingPool::new(3, 3);
        let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
        let gate = Arc::new(RegularCommitTestGate::default());
        let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
        let completed = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let mut parents = DeferredParentSyncs::default();
        let mut committed = Vec::new();
        let mut commit = Box::pin(commit_regular_entries_with(
            &cx,
            &base,
            files,
            &mut parents,
            &mut committed,
            {
                let gate = Arc::clone(&gate);
                let completed = Arc::clone(&completed);
                move |path| {
                    started_tx.send(()).expect("report started sync");
                    gate.wait();
                    let result = sync_staged_regular_file_sync(path);
                    completed.fetch_add(1, Ordering::SeqCst);
                    result
                }
            },
            |_| panic!("cancelled syncs cannot start publication"),
        ));
        let mut task = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(commit.as_mut().poll(&mut task).is_pending());
        for _ in 0..3 {
            started_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("sync started");
        }
        if drop_future {
            drop(commit);
            gate.release();
        } else {
            cx.set_cancel_requested(true);
            assert!(
                commit.as_mut().poll(&mut task).is_pending(),
                "cancellation waits for started syncs"
            );
            gate.release();
            assert!(matches!(
                futures_lite::future::block_on(commit),
                Err(TransportError::Cancelled)
            ));
            assert_eq!(
                completed.load(Ordering::SeqCst),
                3,
                "all sync calls completed before cancellation returned"
            );
        }
        assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
        assert_eq!(completed.load(Ordering::SeqCst), 3);
        assert!(committed.is_empty());
        assert!(!base.exists());
        for index in 0..3 {
            assert!(root.join(format!("{index:03}.part")).exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn cancelling_or_dropping_publication_fences_its_next_rename_and_keeps_the_prefix() {
    use crate::runtime::BlockingPool;

    for drop_future in [false, true] {
        for stopped_before in [0, 1] {
            let temp = tempfile::tempdir().expect("temporary directory");
            let root = temp.path().canonicalize().expect("canonical root");
            let (base, files) = regular_commit_test_files(&root, 3);
            let pool = BlockingPool::new(2, 2);
            let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
            let gate = Arc::new(RegularCommitTestGate::default());
            let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
            let (reached_tx, reached_rx) = std::sync::mpsc::channel();
            let caller = std::thread::current();
            let mut parents = DeferredParentSyncs::default();
            let mut committed = Vec::new();
            let mut commit = Box::pin(commit_regular_entries_with(
                &cx,
                &base,
                files,
                &mut parents,
                &mut committed,
                sync_staged_regular_file_sync,
                {
                    let gate = Arc::clone(&gate);
                    move |index| {
                        if index == stopped_before {
                            reached_tx.send(()).expect("report publication boundary");
                            caller.unpark();
                            gate.wait();
                        }
                    }
                },
            ));
            wait_for_regular_commit_event(&mut commit, &reached_rx);
            if drop_future {
                drop(commit);
                gate.release();
            } else {
                cx.set_cancel_requested(true);
                let mut task = std::task::Context::from_waker(std::task::Waker::noop());
                assert!(
                    commit.as_mut().poll(&mut task).is_pending(),
                    "acknowledged cancellation still waits for the running publication"
                );
                // A mask installed after acknowledgement must not revive
                // the worker's permission to publish its next entry.
                let result = cx.masked(|| {
                    gate.release();
                    futures_lite::future::block_on(commit)
                });
                assert!(matches!(result, Err(TransportError::Cancelled)));
                assert_eq!(committed.len(), stopped_before);
                futures_lite::future::block_on(parents.sync()).expect("sync the committed prefix");
            }
            assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
            for index in 0..3 {
                let out = base.join(format!("{index:03}.bin"));
                let staged = root.join(format!("{index:03}.part"));
                if index < stopped_before {
                    assert_eq!(
                        std::fs::read_to_string(out).unwrap(),
                        format!("file {index}")
                    );
                    assert!(!staged.exists());
                } else {
                    assert!(!out.exists(), "entry {index} was fenced before rename");
                    assert!(staged.exists());
                }
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn regular_commit_uses_the_explicit_owners_pool_and_never_falls_back_inline() {
    use crate::runtime::BlockingPool;

    let foreign_pool = BlockingPool::new(0, 1);
    foreign_pool.shutdown();
    let foreign = Cx::for_testing().with_blocking_pool_handle(Some(foreign_pool.handle()));
    let _ambient = Cx::set_current(Some(foreign));
    let caller = std::thread::current().id();
    for closed_owner_pool in [false, true] {
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = temp.path().canonicalize().expect("canonical root");
        let (base, files) = regular_commit_test_files(&root, 2);
        let owner = Cx::for_testing()
            .with_blocking_pool_handle(closed_owner_pool.then(|| foreign_pool.handle()));
        let mut parents = DeferredParentSyncs::default();
        let mut committed = Vec::new();
        let result = futures_lite::future::block_on(commit_regular_entries_with(
            &owner,
            &base,
            files,
            &mut parents,
            &mut committed,
            move |path| {
                assert!(!closed_owner_pool, "refused work must never execute");
                assert_ne!(std::thread::current().id(), caller);
                sync_staged_regular_file_sync(path)
            },
            move |_| assert_ne!(std::thread::current().id(), caller),
        ));
        if closed_owner_pool {
            assert!(matches!(result, Err(TransportError::Io(_))));
            assert!(committed.is_empty());
            assert!(!base.exists());
        } else {
            result.expect("an owner with no pool uses bounded off-worker fallback");
            assert_eq!(committed.len(), 2);
        }
    }
}

#[cfg(unix)]
#[test]
fn regular_commit_dispatch_refusal_still_waits_for_accepted_syncs() {
    use crate::runtime::{
        BlockingAdmissionPolicy, BlockingPool, BlockingPoolOptions, BlockingQueuePolicy,
    };

    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical root");
    let (base, files) = regular_commit_test_files(&root, 4);
    let pool = BlockingPool::with_config_and_policies(
        1,
        1,
        BlockingPoolOptions::default(),
        BlockingQueuePolicy::Fifo,
        BlockingAdmissionPolicy::Bounded {
            max_queued: std::num::NonZeroUsize::new(1).unwrap(),
        },
    );
    let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
    let gate = Arc::new(RegularCommitTestGate::default());
    let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let mut parents = DeferredParentSyncs::default();
    let mut committed = Vec::new();
    let mut commit = Box::pin(commit_regular_entries_with(
        &cx,
        &base,
        files,
        &mut parents,
        &mut committed,
        {
            let gate = Arc::clone(&gate);
            move |path| {
                started_tx.send(()).expect("accepted sync started");
                gate.wait();
                sync_staged_regular_file_sync(path)
            }
        },
        |_| panic!("dispatch refusal prevents publication"),
    ));
    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(commit.as_mut().poll(&mut task).is_pending());
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("one sync is running");
    // Fill the sole queue slot after the first job is definitely running.
    assert!(commit.as_mut().poll(&mut task).is_pending());
    assert_eq!(pool.pending_count(), 1);
    pool.shutdown();
    assert!(
        commit.as_mut().poll(&mut task).is_pending(),
        "refused submissions cannot abandon the accepted sync"
    );
    gate.release();
    assert!(matches!(
        futures_lite::future::block_on(commit),
        Err(TransportError::Io(_))
    ));
    assert!(committed.is_empty());
    assert!(!base.exists());
    assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
}

#[cfg(unix)]
#[test]
fn regular_commit_rejects_oversized_batches_before_starting_any_work() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical root");
    let (base, files) = regular_commit_test_files(&root, REGULAR_COMMIT_BATCH + 1);
    let mut parents = DeferredParentSyncs::default();
    let mut committed = Vec::new();
    let error = futures_lite::future::block_on(commit_regular_entries_with(
        &Cx::for_testing(),
        &base,
        files,
        &mut parents,
        &mut committed,
        |_| panic!("oversized batch cannot start sync work"),
        |_| panic!("oversized batch cannot publish"),
    ))
    .expect_err("private batch bound is enforced");
    assert!(error.to_string().contains("exceeds 64 files"));
    assert!(committed.is_empty());
    assert!(!base.exists());
}

#[cfg(unix)]
#[derive(Default)]
struct RegularCommitWakeCount(crate::sync::atomic::AtomicUsize);

#[cfg(unix)]
impl std::task::Wake for RegularCommitWakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[cfg(unix)]
fn regular_commit_capacity_one_pool() -> crate::runtime::BlockingPool {
    crate::runtime::BlockingPool::with_config_and_policies(
        1,
        1,
        crate::runtime::BlockingPoolOptions::default(),
        crate::runtime::BlockingQueuePolicy::Fifo,
        crate::runtime::BlockingAdmissionPolicy::Bounded {
            max_queued: std::num::NonZeroUsize::new(1).unwrap(),
        },
    )
}

#[cfg(unix)]
#[test]
fn queued_regular_syncs_cancel_or_drop_without_waiting_for_unrelated_capacity() {
    use crate::sync::atomic::AtomicUsize;

    for drop_future in [false, true] {
        let temp = tempfile::tempdir().expect("temporary directory");
        let root = temp.path().canonicalize().expect("canonical root");
        let (base, files) = regular_commit_test_files(&root, 4);
        let pool = regular_commit_capacity_one_pool();
        let gate = Arc::new(RegularCommitTestGate::default());
        let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
        let (occupied_tx, occupied_rx) = std::sync::mpsc::channel();
        let occupier = pool.spawn({
            let gate = Arc::clone(&gate);
            move || {
                occupied_tx.send(()).expect("occupy the only worker");
                gate.wait();
            }
        });
        occupied_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("worker occupied");
        let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
        let calls = Arc::new(AtomicUsize::new(0));
        let wakes = Arc::new(RegularCommitWakeCount::default());
        let waker = std::task::Waker::from(Arc::clone(&wakes));
        let mut task = std::task::Context::from_waker(&waker);
        let mut parents = DeferredParentSyncs::default();
        let mut committed = Vec::new();
        let mut commit = Box::pin(commit_regular_entries_with(
            &cx,
            &base,
            files,
            &mut parents,
            &mut committed,
            {
                let calls = Arc::clone(&calls);
                move |path| {
                    calls.fetch_add(1, Ordering::SeqCst);
                    sync_staged_regular_file_sync(path)
                }
            },
            |_| panic!("unstarted cancelled work cannot publish"),
        ));
        assert!(commit.as_mut().poll(&mut task).is_pending());
        assert_eq!(
            pool.pending_count(),
            1,
            "one queued sync, three waiting for admission"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        if !drop_future {
            let before_cancel = wakes.0.load(Ordering::SeqCst);
            cx.cancel_fast(crate::types::CancelKind::User);
            assert!(
                wakes.0.load(Ordering::SeqCst) > before_cancel,
                "owner cancellation wakes the parked capacity wait"
            );
            assert!(
                matches!(
                    commit.as_mut().poll(&mut task),
                    std::task::Poll::Ready(Err(TransportError::Cancelled))
                ),
                "cancellation must return before the unrelated occupier is released"
            );
        }
        drop(commit);
        assert!(committed.is_empty());
        assert!(!base.exists());
        gate.release();
        occupier.wait();
        assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "a queued or admission-waiting sync must remain fenced after capacity returns"
        );
        for index in 0..4 {
            assert!(root.join(format!("{index:03}.part")).exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn regular_sync_cancellation_drains_only_the_job_that_already_started() {
    use crate::sync::atomic::AtomicUsize;

    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical root");
    let (base, files) = regular_commit_test_files(&root, 4);
    let pool = regular_commit_capacity_one_pool();
    let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
    let gate = Arc::new(RegularCommitTestGate::default());
    let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
    let calls = Arc::new(AtomicUsize::new(0));
    let completed = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let mut parents = DeferredParentSyncs::default();
    let mut committed = Vec::new();
    let mut commit = Box::pin(commit_regular_entries_with(
        &cx,
        &base,
        files,
        &mut parents,
        &mut committed,
        {
            let gate = Arc::clone(&gate);
            let calls = Arc::clone(&calls);
            let completed = Arc::clone(&completed);
            move |path| {
                calls.fetch_add(1, Ordering::SeqCst);
                started_tx
                    .send(path.to_path_buf())
                    .expect("report started sync");
                gate.wait();
                let result = sync_staged_regular_file_sync(path);
                completed.fetch_add(1, Ordering::SeqCst);
                result
            }
        },
        |_| panic!("cancelled sync batch cannot publish"),
    ));
    let mut task = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(commit.as_mut().poll(&mut task).is_pending());
    assert_eq!(
        started_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
        root.join("000.part")
    );
    assert!(commit.as_mut().poll(&mut task).is_pending());
    assert_eq!(pool.pending_count(), 1);
    cx.cancel_fast(crate::types::CancelKind::User);
    assert!(
        commit.as_mut().poll(&mut task).is_pending(),
        "the one started sync still has to finish"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(completed.load(Ordering::SeqCst), 0);
    gate.release();
    assert!(matches!(
        futures_lite::future::block_on(commit),
        Err(TransportError::Cancelled)
    ));
    assert_eq!(
        completed.load(Ordering::SeqCst),
        1,
        "started I/O completed before cancellation returned"
    );
    assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "queued and unadmitted jobs never ran"
    );
    assert!(committed.is_empty());
    assert!(!base.exists());
    for index in 0..4 {
        assert!(root.join(format!("{index:03}.part")).exists());
    }
}

#[cfg(unix)]
#[test]
fn regular_publication_cancellation_does_not_wait_for_unrelated_capacity() {
    let temp = tempfile::tempdir().expect("temporary directory");
    let root = temp.path().canonicalize().expect("canonical root");
    let (base, files) = regular_commit_test_files(&root, 1);
    let pool = regular_commit_capacity_one_pool();
    let cx = Cx::for_testing().with_blocking_pool_handle(Some(pool.handle()));
    let gate = Arc::new(RegularCommitTestGate::default());
    let _release = ReleaseRegularCommitGate(Arc::clone(&gate));
    let (occupied_tx, occupied_rx) = std::sync::mpsc::channel();
    let wakes = Arc::new(RegularCommitWakeCount::default());
    let waker = std::task::Waker::from(Arc::clone(&wakes));
    let mut task = std::task::Context::from_waker(&waker);
    let mut parents = DeferredParentSyncs::default();
    let mut committed = Vec::new();
    let mut commit = Box::pin(commit_regular_entries_with(
        &cx,
        &base,
        files,
        &mut parents,
        &mut committed,
        {
            let gate = Arc::clone(&gate);
            let pool = pool.handle();
            move |path| {
                let synced = sync_staged_regular_file_sync(path)?;
                // Run this occupier immediately after the single sync job,
                // before the async owner can admit its publication job.
                let gate = Arc::clone(&gate);
                let occupied_tx = occupied_tx.clone();
                let _occupier = pool.spawn(move || {
                    occupied_tx.send(()).expect("occupy publication capacity");
                    gate.wait();
                });
                Ok(synced)
            }
        },
        |_| panic!("cancelled publication must never reach a rename"),
    ));
    assert!(commit.as_mut().poll(&mut task).is_pending());
    occupied_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("sync finished and unrelated work owns the only worker");
    assert!(commit.as_mut().poll(&mut task).is_pending());
    assert_eq!(
        pool.pending_count(),
        1,
        "publication is queued behind unrelated work"
    );
    let before_cancel = wakes.0.load(Ordering::SeqCst);
    cx.cancel_fast(crate::types::CancelKind::User);
    assert!(wakes.0.load(Ordering::SeqCst) > before_cancel);
    assert!(
        matches!(
            commit.as_mut().poll(&mut task),
            std::task::Poll::Ready(Err(TransportError::Cancelled))
        ),
        "unstarted publication must not wait for unrelated pool work"
    );
    drop(commit);
    gate.release();
    assert!(pool.shutdown_and_wait(Duration::from_secs(10)));
    assert!(committed.is_empty());
    assert!(!base.exists());
    assert_eq!(std::fs::read(root.join("000.part")).unwrap(), b"file 0");
}

#[test]
fn forbidden_blocking_pool_refuses_the_link_check_and_an_open_pool_runs_it() {
    let root = tempfile::tempdir().expect("temporary directory");
    let file = root.path().join("plain.bin");
    std::fs::write(&file, b"plain").unwrap();

    let forbidden = crate::runtime::BlockingPool::with_config_and_policies(
        0,
        1,
        crate::runtime::blocking_pool::BlockingPoolOptions::default(),
        crate::runtime::BlockingQueuePolicy::Fifo,
        crate::runtime::BlockingAdmissionPolicy::Forbidden,
    );
    let refused = {
        let cx = crate::cx::Cx::for_testing().with_blocking_pool_handle(Some(forbidden.handle()));
        let _current = crate::cx::Cx::set_current(Some(cx));
        futures_lite::future::block_on(reject_existing_link_or_reparse(&file))
    };
    match refused {
        Err(TransportError::Source(message)) => assert!(
            message.contains("forbidden by this runtime's blocking admission policy"),
            "{message}"
        ),
        other => panic!("a forbidden pool must refuse with a source error, got {other:?}"),
    }
    forbidden.shutdown();

    // Remove the plant: the same check over an ordinary pool runs and accepts a plain file.
    let open = crate::runtime::BlockingPool::new(1, 1);
    let accepted = {
        let cx = crate::cx::Cx::for_testing().with_blocking_pool_handle(Some(open.handle()));
        let _current = crate::cx::Cx::set_current(Some(cx));
        futures_lite::future::block_on(reject_existing_link_or_reparse(&file))
    };
    assert!(accepted.is_ok(), "{accepted:?}");
    assert!(open.shutdown_and_wait(Duration::from_secs(5)));
}

#[test]
fn supplied_duplex_sender_preflights_then_verifies_a_real_transfer() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let source = root.join("payload");
    let missing = root.join("missing");
    let destination = root.join("received");
    std::fs::create_dir(&destination).unwrap();
    let content = vec![0x2a; 96 * 1024];
    std::fs::write(&source, &content).unwrap();
    let (sender, receiver) = crate::io::duplex(4096);
    let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
    let dest = destination.clone();
    let worker = std::thread::spawn(move || {
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().unwrap();
            receive_stream_with_outcome(
                &cx,
                receiver,
                peer,
                &dest,
                merkle_transfer_config(),
                "receiver",
            )
            .await
        }))
    });
    let runtime = crate::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    let report = runtime
        .block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().unwrap();
            let mut polled = false;
            let unexpected = async {
                polled = true;
                Ok((crate::io::duplex(1).0, peer))
            };
            assert!(
                send_path_with_connector(
                    &cx,
                    unexpected,
                    &missing,
                    merkle_transfer_config(),
                    "sender",
                    &FilterSet::new(),
                    SendOptions::new(),
                    |_, _| {}
                )
                .await
                .is_err()
            );
            assert!(!polled);
            send_path_with_connector(
                &cx,
                async move { Ok((sender, peer)) },
                &source,
                merkle_transfer_config(),
                "sender",
                &FilterSet::new(),
                SendOptions::new(),
                |_, _| {},
            )
            .await
        }))
        .unwrap();
    assert_eq!(report.peer, peer);
    assert!(report.receipt.sha_ok && report.receipt.merkle_ok);
    let outcome = worker.join().unwrap().unwrap();
    assert!(outcome.report.committed);
    assert_eq!(outcome.report.transfer_id, report.transfer_id);
    assert_eq!(outcome.report.peer, peer);
    assert_eq!(outcome.report.bytes_received, report.bytes_sent);
    assert!(outcome.receipt_error.is_none());
    assert_eq!(std::fs::read(destination.join("payload")).unwrap(), content);
}

/// [`serve_with_limit`] with connections on loopback, each scenario with one and with two workers.
mod limited {
    use super::*;
    use crate::channel::mpsc;
    use crate::net::atp::transport_common::admission::MAX_ARRIVALS_PER_SOURCE;
    use crate::runtime::{RuntimeBuilder, TaskHandle, yield_now};
    use crate::time::timeout;
    use std::time::Instant;

    const PATIENCE: Duration = Duration::from_secs(60);

    fn on_runtime<F, T>(scenario: F)
    where
        F: Fn(Cx, PathBuf) -> T + Copy + Send + 'static,
        T: Future<Output = ()> + Send + 'static,
    {
        for workers in [1, 2] {
            let files = tempfile::tempdir().expect("folder");
            let path = files.path().canonicalize().expect("folder");
            let runtime = RuntimeBuilder::multi_thread()
                .worker_threads(workers)
                .build()
                .expect("runtime");
            runtime.block_on(runtime.handle().spawn(async move {
                Box::pin(scenario(Cx::current().expect("context"), path)).await;
            }));
            let ended = Instant::now();
            while !runtime.is_quiescent() {
                assert!(ended.elapsed() < PATIENCE, "a task is left over");
                runtime.block_on(yield_now());
            }
            assert!(runtime.shutdown_timeout(PATIENCE));
        }
    }

    /// A running [`serve_with_limit`] and what it has reported.
    struct Receiver {
        address: SocketAddr,
        inbox: PathBuf,
        events: mpsc::UnboundedReceiver<TcpListenEvent>,
        task: TaskHandle<Result<(), TransportError>>,
    }

    impl Receiver {
        async fn start(
            cx: &Cx,
            files: &Path,
            config: TransferConfig,
            limit: &TransferLimit,
        ) -> Self {
            let inbox = files.join("inbox");
            std::fs::create_dir(&inbox).expect("inbox");
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let address = listener.local_addr().expect("address");
            let (report, events) = mpsc::unbounded_channel();
            let (to, limit) = (inbox.clone(), limit.clone());
            let task = cx
                .spawn(move |cx| async move {
                    let on_event = move |event| drop(report.send(event));
                    let peer_id = "receiver".to_string();
                    serve_with_limit(&cx, listener, to, config, peer_id, limit, on_event).await
                })
                .expect("listener task");
            Self {
                address,
                inbox,
                events,
                task,
            }
        }

        async fn event(&mut self, cx: &Cx) -> TcpListenEvent {
            let event = timeout(cx.now(), PATIENCE, self.events.recv(cx)).await;
            event.expect("an event in time").expect("the listener runs")
        }

        async fn finished(&mut self, cx: &Cx) -> Result<ReceiveReport, TransportError> {
            match self.event(cx).await {
                TcpListenEvent::Finished { result, .. } => {
                    result.and_then(ReceiveOutcome::into_result)
                }
                other => panic!("no transfer has ended: {other:?}"),
            }
        }

        async fn refused(&mut self, cx: &Cx) -> TransferRefusal {
            match self.event(cx).await {
                TcpListenEvent::Refused { reason, .. } => reason,
                other => panic!("nobody was refused: {other:?}"),
            }
        }

        /// Sends a file of its own to the receiver, which has to store it.
        async fn takes_a_file(&mut self, cx: &Cx, files: &Path, name: &str) {
            let file = source(files, name);
            let sent = send_file(cx, self.address, &file).await;
            assert!(sent.expect("sent").receipt.committed);
            self.finished(cx).await.expect("received");
            let received = std::fs::read(self.inbox.join(name)).expect("received file");
            assert!(received == std::fs::read(&file).expect("source file"));
        }

        /// Cancels the listener and returns the number of events that it still reports. All of
        /// them are ends of connections.
        async fn end(mut self, cx: &Cx) -> usize {
            self.task.abort();
            let ended = timeout(cx.now(), PATIENCE, self.task.join(cx)).await;
            let ended = ended.expect("the listener ends in time");
            assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
            let rest: Vec<_> = std::iter::from_fn(|| self.events.try_recv().ok()).collect();
            for event in &rest {
                let cut_short = matches!(
                    event,
                    TcpListenEvent::Finished { result: Err(_), .. }
                        | TcpListenEvent::Failed(TransportError::Cancelled)
                );
                assert!(cut_short, "{event:?}");
            }
            rest.len()
        }
    }

    fn source(files: &Path, name: &str) -> PathBuf {
        let path = files.join(name);
        std::fs::write(&path, name.repeat(50_000)).expect("source file");
        path
    }

    async fn send_file(cx: &Cx, to: SocketAddr, path: &Path) -> Result<SendReport, TransportError> {
        let path = path.to_path_buf();
        let mut sending = cx
            .spawn(move |cx| async move {
                send_path(&cx, to, &path, TransferConfig::default(), "sender").await
            })
            .expect("sender task");
        sending.join(cx).await.expect("the sender's task ends")
    }

    async fn connect(to: SocketAddr) -> FrameTransport<TcpStream> {
        FrameTransport::new(TcpStream::connect(to).await.expect("connect"))
    }

    /// Says Hello and returns the answer.
    async fn hello(cx: &Cx, client: &mut FrameTransport<TcpStream>) -> HelloAck {
        let hello = Hello {
            protocol: ATP_TCP_PROTOCOL,
            role: "sender".to_string(),
            peer_id: "client".to_string(),
        };
        let hello = json_frame(FrameType::Handshake, &hello).expect("Hello");
        client.send(&hello).await.expect("Hello sent");
        let answer = timeout(cx.now(), PATIENCE, client.recv()).await;
        let answer = answer.expect("an answer in time").expect("an answer");
        parse_json(&answer).expect("a readable answer")
    }

    #[test]
    fn a_client_above_the_limit_is_told_that_the_receiver_is_busy() {
        on_runtime(|cx, files| async move {
            let limit = TransferLimit::new(1, 1);
            let config = TransferConfig::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            // Its transfer has started, and nothing of it follows.
            let mut first = connect(receiver.address).await;
            assert!(hello(&cx, &mut first).await.accepted);
            assert_eq!(limit.running(), 1);

            let file = source(&files, "refused");
            let refused = send_file(&cx, receiver.address, &file).await;
            assert!(
                matches!(&refused, Err(TransportError::HandshakeRejected(reason))
                    if reason == "busy: too many transfers at a time"),
                "{refused:?}"
            );
            assert_eq!(receiver.refused(&cx).await, TransferRefusal::Busy);
            assert!(!receiver.inbox.join("refused").exists());

            drop(first);
            receiver.finished(&cx).await.expect_err("no transfer");
            receiver.takes_a_file(&cx, &files, "next").await;
            assert_eq!(limit.running(), 0);
            assert_eq!(receiver.end(&cx).await, 0);
        });
    }

    #[test]
    fn a_transfer_at_another_listener_counts() {
        on_runtime(|cx, files| async move {
            let limit = TransferLimit::new(2, 1);
            let config = TransferConfig::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            let elsewhere = limit.place(&cx, receiver.address).await.expect("a place");

            let file = source(&files, "refused");
            let refused = send_file(&cx, receiver.address, &file).await;
            assert!(
                matches!(&refused, Err(TransportError::HandshakeRejected(reason))
                    if reason == "busy: too many transfers from this source at a time"),
                "{refused:?}"
            );
            assert_eq!(receiver.refused(&cx).await, TransferRefusal::SourceBusy);

            drop(elsewhere);
            receiver.takes_a_file(&cx, &files, "next").await;
            assert_eq!(receiver.end(&cx).await, 0);
        });
    }

    #[test]
    fn a_closed_limit_ends_the_listener_after_its_last_transfer() {
        on_runtime(|cx, files| async move {
            let limit = TransferLimit::default();
            let config = TransferConfig::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            let address = receiver.address;
            // It is connected before the sender, and it never says Hello.
            let mut silent = connect(address).await;

            let folder = files.join("folder");
            std::fs::create_dir(&folder).expect("source folder");
            let sources = [source(&folder, "first"), source(&folder, "second")];
            let closing = limit.clone();
            let mut sending = cx
                .spawn(move |cx| async move {
                    let filter = FilterSet::new();
                    let config = TransferConfig::default();
                    let close_midway = move |sent: u64, total: u64| {
                        if sent < total {
                            closing.close();
                        }
                    };
                    send_path_filtered(
                        &cx,
                        address,
                        &folder,
                        config,
                        "sender",
                        &filter,
                        close_midway,
                    )
                    .await
                })
                .expect("sender task");
            let sent = sending.join(&cx).await.expect("the sender's task ends");
            assert!(sent.expect("sent").receipt.committed);
            assert!(
                limit.is_closed(),
                "the limit was closed during the transfer"
            );
            for file in sources {
                let name = file.file_name().expect("file name");
                let received = receiver.inbox.join("folder").join(name);
                let received = std::fs::read(received).expect("received file");
                assert!(received == std::fs::read(&file).expect("source file"));
            }

            // Nobody cancels it.
            let ended = timeout(cx.now(), PATIENCE, receiver.task.join(&cx)).await;
            let ended = ended.expect("the listener ends in time");
            assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
            let received = std::iter::from_fn(|| receiver.events.try_recv().ok())
                .filter(|event| matches!(event, TcpListenEvent::Finished { result: Ok(_), .. }))
                .count();
            assert_eq!(received, 1);
            assert!(TcpStream::connect(address).await.is_err());
            let answer = timeout(cx.now(), PATIENCE, silent.recv()).await;
            assert!(answer.expect("an end in time").is_err());
        });
    }

    #[test]
    fn a_listener_with_a_closed_limit_waits_for_a_transfer_at_another_one() {
        on_runtime(|cx, files| async move {
            let limit = TransferLimit::default();
            let config = TransferConfig::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            let elsewhere = limit.place(&cx, receiver.address).await.expect("a place");
            limit.close();
            // The socket closes at once, and not at the end of the accept wait of a minute.
            let closed = Instant::now();
            while TcpStream::connect(receiver.address).await.is_ok() {
                assert!(closed.elapsed() < PATIENCE / 2, "the socket is still open");
                crate::time::sleep(cx.now(), Duration::from_millis(5)).await;
            }
            assert!(!receiver.task.is_finished());

            drop(elsewhere);
            let ended = timeout(cx.now(), PATIENCE / 2, receiver.task.join(&cx)).await;
            let ended = ended.expect("the listener ends in time");
            assert!(matches!(ended, Ok(Ok(()))), "{ended:?}");
        });
    }

    #[test]
    fn clients_without_a_hello_hold_up_nobody() {
        on_runtime(|cx, files| async move {
            let limit = TransferLimit::new(1, 1);
            let config = TransferConfig::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            let mut silent = Vec::new();
            for _ in 0..MAX_ARRIVALS_PER_SOURCE - 1 {
                silent.push(connect(receiver.address).await);
            }
            for number in 0..5 {
                let name = format!("file-{number}");
                receiver.takes_a_file(&cx, &files, &name).await;
            }

            // One more fits, and the next one does not.
            silent.push(connect(receiver.address).await);
            let mut one_more = connect(receiver.address).await;
            assert_eq!(receiver.refused(&cx).await, TransferRefusal::SourceBusy);
            let answer = timeout(cx.now(), PATIENCE, one_more.recv()).await;
            assert!(answer.expect("an end in time").is_err());

            drop(silent.pop());
            receiver.finished(&cx).await.expect_err("no transfer");
            receiver.takes_a_file(&cx, &files, "last").await;
            assert_eq!(receiver.end(&cx).await, silent.len());
        });
    }

    #[test]
    fn a_client_without_a_hello_is_disconnected() {
        on_runtime(|cx, files| async move {
            let config = TransferConfig {
                idle_timeout: Duration::from_millis(300),
                ..TransferConfig::default()
            };
            let limit = TransferLimit::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            let mut silent = connect(receiver.address).await;
            let ended = receiver.finished(&cx).await;
            assert!(
                matches!(
                    ended,
                    Err(TransportError::Timeout {
                        operation: "receive handshake",
                        ..
                    })
                ),
                "{ended:?}"
            );
            let answer = timeout(cx.now(), PATIENCE, silent.recv()).await;
            assert!(answer.expect("an end in time").is_err());
            assert_eq!(receiver.end(&cx).await, 0);
        });
    }

    /// br-asupersync-nnm3gw: the connection just ended, and the sender could not say why.
    #[test]
    fn a_sender_learns_why_its_manifest_is_refused() {
        on_runtime(|cx, files| async move {
            let config = TransferConfig {
                max_transfer_bytes: 1_000,
                ..TransferConfig::default()
            };
            let limit = TransferLimit::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            let file = source(&files, "too-large");
            let refused = send_file(&cx, receiver.address, &file).await;
            assert!(
                matches!(&refused, Err(TransportError::Integrity(reason))
                    if reason == "receiver refused the manifest: transfer exceeds maximum size \
                                  (450000 > 1000 bytes)"),
                "{refused:?}"
            );
            let ended = receiver.finished(&cx).await;
            assert!(
                matches!(
                    ended,
                    Err(TransportError::TooLarge {
                        size: 450_000,
                        max: 1_000
                    })
                ),
                "{ended:?}"
            );
            let left = std::fs::read_dir(&receiver.inbox).expect("inbox").count();
            assert_eq!(left, 0);
            assert_eq!(receiver.end(&cx).await, 0);
        });
    }

    /// The receiver's own trouble ends the transfer too. The sender learns that it was the
    /// receiver, and no path of that machine.
    #[cfg(unix)]
    #[test]
    fn a_sender_learns_that_the_receiver_could_not_prepare_the_transfer() {
        on_runtime(|cx, files| async move {
            let limit = TransferLimit::default();
            let config = TransferConfig::default();
            let mut receiver = Receiver::start(&cx, &files, config, &limit).await;
            let in_the_way = receiver.inbox.join("blocked");
            nix::unistd::mkfifo(&in_the_way, nix::sys::stat::Mode::S_IRWXU).expect("a pipe");
            let file = source(&files, "blocked");
            let refused = send_file(&cx, receiver.address, &file).await;
            assert!(
                matches!(&refused, Err(TransportError::Integrity(reason))
                    if reason == "receiver could not prepare the transfer"),
                "{refused:?}"
            );
            let ended = receiver.finished(&cx).await.expect_err("no transfer");
            let path = in_the_way.display().to_string();
            assert!(ended.to_string().contains(&path), "{ended}");

            receiver.takes_a_file(&cx, &files, "next").await;
            assert_eq!(receiver.end(&cx).await, 0);
        });
    }
}

/// Mirrors on request of the sender, over an in-memory stream between two runtimes.
mod mirror_on_request {
    use super::*;
    use crate::io::DuplexStream;
    use crate::net::atp::transport_common::MirrorEntryKind;
    use crate::net::atp::transport_common::mirror::MIRROR_REQUEST_EXTENSION;

    type Sent = Result<MirrorSent<SendReport>, TransportError>;
    type Received = Result<ReceiveOutcome, TransportError>;

    fn peer() -> SocketAddr {
        "127.0.0.1:9000".parse().unwrap()
    }

    pub(super) fn on_runtime<F, Fut, T>(scenario: F) -> T
    where
        F: FnOnce(Cx) -> Fut + Send + 'static,
        Fut: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let runtime = crate::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(
            runtime
                .handle()
                .spawn(async move { scenario(Cx::current().unwrap()).await }),
        )
    }

    fn send(stream: DuplexStream, source: PathBuf, request: MirrorRequest) -> Sent {
        on_runtime(move |cx| async move {
            send_path_mirrored_with_connector(
                &cx,
                async move { Ok((stream, peer())) },
                &source,
                merkle_transfer_config(),
                "sender",
                SendOptions::new(),
                request,
                |_, _| {},
            )
            .await
        })
    }

    /// A source `site` with two files. The receiver has a `site` with one of them, another file
    /// and an empty directory, and a file next to it.
    struct Trees {
        _scratch: tempfile::TempDir,
        source: PathBuf,
        received: PathBuf,
    }

    impl Trees {
        fn new() -> Self {
            let scratch = tempfile::tempdir().unwrap();
            let root = scratch.path().canonicalize().unwrap();
            let trees = Self {
                source: root.join("source/site"),
                received: root.join("received"),
                _scratch: scratch,
            };
            for file in [
                "source/site/index.html",
                "source/site/img/new.png",
                "received/site/index.html",
                "received/site/img/old.png",
                "received/other.txt",
            ] {
                let path = root.join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, path.file_name().unwrap().to_str().unwrap()).unwrap();
            }
            std::fs::create_dir(trees.received.join("site/drafts")).unwrap();
            trees
        }

        fn has(&self, file: &str) -> bool {
            self.received.join(file).exists()
        }

        /// The files of the receiver that are not in the source, and are not to be touched
        /// without a granted deletion.
        fn is_untouched(&self) -> bool {
            self.has("site/img/old.png") && self.has("site/drafts")
        }

        fn mirror(&self, options: ReceiveOptions, request: MirrorRequest) -> (Sent, Received) {
            let (near, far) = crate::io::duplex(4096);
            let received = self.received.clone();
            let receiver = std::thread::spawn(move || {
                on_runtime(move |cx| async move {
                    receive_stream_with_options_and_outcome(
                        &cx,
                        far,
                        peer(),
                        &received,
                        merkle_transfer_config(),
                        "receiver",
                        options,
                    )
                    .await
                })
            });
            let sent = send(near, self.source.clone(), request);
            (sent, receiver.join().unwrap())
        }
    }

    #[test]
    fn the_preview_lists_what_the_deletion_removes() {
        let trees = Trees::new();
        let allowed = ReceiveOptions::new().with_mirror_allowed(50);
        let (sent, received) = trees.mirror(allowed, MirrorRequest::preview());
        let preview = sent.expect("a preview").mirror;
        assert_eq!(received.unwrap().mirror.as_ref(), Some(&preview));
        assert!(preview.dry_run && preview.refused.is_none());
        assert_eq!((preview.planned, preview.dest_entries), (2, 5));
        assert_eq!(preview.deleted, 0);
        let listed = preview.listed.iter();
        let listed = listed.map(|entry| (entry.path.as_str(), entry.kind));
        assert_eq!(
            listed.collect::<Vec<_>>(),
            [
                ("img/old.png", MirrorEntryKind::File),
                ("drafts", MirrorEntryKind::Dir)
            ]
        );
        // The files are transferred, and nothing is deleted.
        assert!(trees.has("site/img/new.png") && trees.is_untouched());

        let (sent, received) = trees.mirror(allowed, MirrorRequest::delete());
        let real = sent.expect("a mirror");
        assert!(real.report.receipt.committed);
        assert_eq!(received.unwrap().mirror.as_ref(), Some(&real.mirror));
        assert_eq!(real.mirror.listed, preview.listed);
        assert_eq!((real.mirror.deleted, real.mirror.refused), (2, None));
        assert!(!trees.has("site/img/old.png") && !trees.has("site/drafts"));
        assert!(trees.has("site/index.html") && trees.has("site/img/new.png"));
        assert!(trees.has("other.txt"), "it is not below the sent directory");

        // The receiver has every file by now, which is another path through the commit.
        std::fs::write(trees.received.join("site/planted.txt"), b"planted").unwrap();
        let (sent, _) = trees.mirror(allowed, MirrorRequest::delete());
        let again = sent.expect("a mirror without new files").mirror;
        assert_eq!((again.planned, again.deleted), (1, 1));
        assert_eq!(again.listed[0].path, "planted.txt");
        assert!(!trees.has("site/planted.txt"));
    }

    #[test]
    fn a_receiver_that_did_not_agree_gets_no_file_and_deletes_none() {
        for request in [MirrorRequest::preview(), MirrorRequest::delete()] {
            let trees = Trees::new();
            let (sent, received) = trees.mirror(ReceiveOptions::new(), request);
            for result in [sent.map(|_| ()), received.map(|_| ())] {
                match result {
                    Err(TransportError::HandshakeRejected(reason)) => {
                        assert!(reason.contains("--allow-mirror"), "{reason}");
                    }
                    other => panic!("a refusal in the handshake, not {other:?}"),
                }
            }
            assert!(trees.is_untouched() && !trees.has("site/img/new.png"));
        }
    }

    #[test]
    fn the_receiver_never_deletes_more_than_its_own_limit() {
        let trees = Trees::new();
        let strict = ReceiveOptions::new().with_mirror_allowed(39);
        let request = MirrorRequest::delete().with_max_delete_percent(100);
        let (sent, received) = trees.mirror(strict, request);
        let summary = sent.expect("the files arrive nevertheless").mirror;
        assert!(summary.is_incomplete());
        assert_eq!(
            summary.refused.as_deref(),
            Some("2 of 5 entries are not in the source, more than the limit of 39 %")
        );
        assert_eq!(received.unwrap().mirror, Some(summary));
        assert!(trees.is_untouched() && trees.has("site/img/new.png"));
    }

    #[test]
    fn consent_alone_deletes_nothing() {
        let trees = Trees::new();
        let (near, far) = crate::io::duplex(4096);
        let (source, received) = (trees.source.clone(), trees.received.clone());
        let sender = std::thread::spawn(move || {
            on_runtime(move |cx| async move {
                send_path_with_connector(
                    &cx,
                    async move { Ok((near, peer())) },
                    &source,
                    merkle_transfer_config(),
                    "sender",
                    &FilterSet::new(),
                    SendOptions::new(),
                    |_, _| {},
                )
                .await
            })
        });
        let outcome = on_runtime(move |cx| async move {
            let options = ReceiveOptions::new().with_mirror_allowed(100);
            let config = merkle_transfer_config();
            receive_stream_with_options_and_outcome(
                &cx,
                far,
                peer(),
                &received,
                config,
                "receiver",
                options,
            )
            .await
        });
        assert!(sender.join().unwrap().is_ok());
        assert_eq!(outcome.expect("an ordinary transfer").mirror, None);
        assert!(trees.is_untouched() && trees.has("site/img/new.png"));
    }

    #[test]
    fn an_older_receiver_gets_nothing_but_the_handshake() {
        let trees = Trees::new();
        let (near, far) = crate::io::duplex(4096);
        // Receivers up to 0.7.0 accept, and say nothing about an extension they do not know.
        let older = std::thread::spawn(move || {
            on_runtime(move |_| async move {
                let mut transport = FrameTransport::new(far);
                let hello = transport.recv().await.unwrap();
                let ack = HelloAck {
                    accepted: true,
                    peer_id: "older".to_string(),
                    reason: None,
                };
                let ack = json_frame(FrameType::HandshakeAck, &ack).unwrap();
                transport.send(&ack).await.unwrap();
                (hello, transport.recv().await)
            })
        });
        match send(near, trees.source, MirrorRequest::delete()) {
            Err(TransportError::HandshakeRejected(reason)) => {
                assert!(reason.contains("does not know mirroring"), "{reason}");
            }
            other => panic!("a refusal by the sender, not {other:?}"),
        }
        let (hello, next) = older.join().unwrap();
        assert!(
            hello
                .header
                .extensions
                .contains_key(&MIRROR_REQUEST_EXTENSION)
        );
        assert!(next.is_err(), "the sender went on with {next:?}");
    }

    #[test]
    fn a_source_that_cannot_be_mirrored_reaches_no_receiver() {
        let trees = Trees::new();
        let empty = trees.source.with_file_name("empty");
        std::fs::create_dir(&empty).unwrap();
        for source in [
            trees.source.join("index.html"),
            empty,
            trees.source.join("missing"),
        ] {
            let (near, far) = crate::io::duplex(4096);
            let sent = send(near, source.clone(), MirrorRequest::delete());
            assert!(
                matches!(sent, Err(TransportError::Source(_) | TransportError::Io(_))),
                "{}: {sent:?}",
                source.display()
            );
            let hello = on_runtime(move |_| async move { FrameTransport::new(far).recv().await });
            assert!(hello.is_err(), "{hello:?}");
        }
    }

    #[test]
    fn a_receiver_that_is_still_deleting_keeps_its_sender_waiting() {
        on_runtime(|cx| async move {
            let (near, far) = crate::io::duplex(4096);
            let (mut sender, mut receiver) = (FrameTransport::new(near), FrameTransport::new(far));
            receiver.keep_alive = Some(KeepAlive::new(Duration::from_millis(100)).unwrap());
            let config = TransferConfig::default();
            // Work that ends once the sender has heard from the receiver.
            let patience = Duration::from_secs(30);
            let work = with_transport_timeout(&cx, patience, "keep-alive", sender.recv());
            let first = while_sender_waits(&cx, &mut receiver, work).await;
            assert_eq!(first.unwrap().frame_type(), FrameType::KeepAlive);

            let request = MirrorRequest::preview();
            let summary = serde_json::json!({
                "dry_run": true, "dest_entries": 3, "planned": 1, "deleted": 0,
                "listed": [{"path": "old.png", "kind": "file", "size": 7}], "elapsed_ms": 9,
            });
            for frame in [
                Frame::empty(FrameType::KeepAlive).unwrap(),
                json_frame(FrameType::Control, &summary).unwrap(),
                Frame::empty(FrameType::Close).unwrap(),
            ] {
                receiver.send(&frame).await.unwrap();
            }
            // Fields that a newer receiver adds are no error.
            let told = recv_mirror_summary(&cx, &mut sender, &config, request).await;
            assert_eq!(told.unwrap().unwrap().listed[0].path, "old.png");
            // Another frame than the summary is left for the next receive.
            let told = recv_mirror_summary(&cx, &mut sender, &config, request).await;
            assert_eq!(told.unwrap(), None);
            let next = sender.recv().await.unwrap();
            assert_eq!(next.frame_type(), FrameType::Close);
        });
    }
}

/// A receiver that works on its disk tells its waiting sender that it is alive
/// (br-asupersync-bi2462.326).
mod slow_receiver {
    use super::mirror_on_request::on_runtime;
    use super::*;
    use crate::io::DuplexStream;
    use crate::runtime::{Runtime, RuntimeBuilder};
    use std::thread::JoinHandle;
    use std::time::Instant;

    /// The sender gives up when it hears nothing for this long.
    const PATIENCE: Duration = Duration::from_secs(4);
    /// How long the tests hold up the receiver's work.
    const STALL: Duration = Duration::from_millis(4500);
    const DEADLINE: Duration = Duration::from_secs(60);

    type Sent = Result<SendReport, TransportError>;

    fn config(idle_timeout: Duration) -> TransferConfig {
        TransferConfig {
            idle_timeout,
            accept_timeout: DEADLINE,
            ..merkle_transfer_config()
        }
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:9000".parse().unwrap()
    }

    /// Waits for a state that the test has to see before it goes on.
    fn until(state: &str, reached: impl Fn() -> bool) {
        let deadline = Instant::now() + DEADLINE;
        while !reached() {
            assert!(Instant::now() < deadline, "never seen: {state}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    struct Files {
        _scratch: tempfile::TempDir,
        source: PathBuf,
        dest: PathBuf,
        payload: Vec<u8>,
    }

    impl Files {
        fn new() -> Self {
            let scratch = tempfile::tempdir().unwrap();
            let root = scratch.path().canonicalize().unwrap();
            let files = Self {
                source: root.join("payload.bin"),
                dest: root.join("received"),
                // No two chunks are alike, so a new file crosses the network as it is.
                payload: (0..150_000u32).flat_map(u32::to_le_bytes).collect(),
                _scratch: scratch,
            };
            std::fs::create_dir(&files.dest).unwrap();
            std::fs::write(&files.source, &files.payload).unwrap();
            files
        }

        /// Holds up every transfer that wants to publish into the destination.
        fn hold_turn(&self) -> crate::sync::OwnedSemaphorePermit {
            let cx = Cx::for_testing();
            let begin = publication::begin(&cx, &self.dest, "payload.bin");
            futures_lite::future::block_on(begin).unwrap()
        }

        /// Waits until the receiver has every byte and wants to publish, and then for longer than
        /// the sender does.
        fn stall_the_commit(&self) {
            until("the receiver wants to publish", || {
                publication::turns_wanted(&self.dest, "payload.bin") == 2
            });
            std::thread::sleep(STALL);
        }

        fn assert_received(&self, sent: Sent, step: &str) {
            let received = std::fs::read(self.dest.join("payload.bin")).unwrap();
            assert!(received == self.payload, "{step}: the file is not in place");
            match sent {
                Ok(report) => assert!(report.receipt.committed, "{step}"),
                Err(error) => panic!("{step}: the file is in place, and the sender says {error}"),
            }
        }
    }

    fn listen(runtime: &Runtime) -> TcpListener {
        runtime.block_on(
            runtime
                .handle()
                .spawn(async { TcpListener::bind("127.0.0.1:0").await.unwrap() }),
        )
    }

    /// Sends the file over loopback TCP to a receiver in `runtime`.
    fn transfer(
        runtime: Runtime,
        listener: TcpListener,
        files: &Files,
    ) -> (
        JoinHandle<Sent>,
        JoinHandle<Result<ReceiveReport, TransportError>>,
    ) {
        let address = listener.local_addr().unwrap();
        let (source, dest) = (files.source.clone(), files.dest.clone());
        let receiver = std::thread::spawn(move || {
            runtime.block_on(runtime.handle().spawn(async move {
                let cx = Cx::current().unwrap();
                receive_once(&cx, &listener, &dest, config(DEADLINE), "receiver").await
            }))
        });
        let sender = std::thread::spawn(move || {
            on_runtime(move |cx| async move {
                send_path(&cx, address, &source, config(PATIENCE), "sender").await
            })
        });
        (sender, receiver)
    }

    #[test]
    fn a_sender_waits_while_its_receiver_commits() {
        let mut files = Files::new();
        let everything = files.payload.len() as u64;
        for (step, sizes) in [
            ("a new file", everything..=everything),
            ("a changed file", 1..=everything - 1),
            ("an unchanged file", 0..=0),
        ] {
            if step == "a changed file" {
                files.payload[400_000] ^= 1;
                std::fs::write(&files.source, &files.payload).unwrap();
            }
            let turn = files.hold_turn();
            let runtime = RuntimeBuilder::multi_thread().build().unwrap();
            let listener = listen(&runtime);
            let (sender, receiver) = transfer(runtime, listener, &files);
            files.stall_the_commit();
            drop(turn);
            let (sent, received) = (sender.join().unwrap(), receiver.join().unwrap());
            files.assert_received(sent, step);
            let received = received.unwrap();
            assert!(received.committed, "{step}");
            assert!(
                sizes.contains(&received.bytes_received),
                "{step}: {} bytes came",
                received.bytes_received
            );
        }
    }

    #[test]
    fn a_sender_waits_while_its_receiver_reads_the_destination() {
        let files = Files::new();
        std::fs::write(files.dest.join("payload.bin"), b"an older version").unwrap();
        // The only thread for file access is busy, so every access of the receiver has to wait.
        let runtime = RuntimeBuilder::multi_thread()
            .blocking_threads(1, 1)
            .build()
            .unwrap();
        let listener = listen(&runtime);
        let (release, held) = std::sync::mpsc::channel::<()>();
        let busy = runtime.spawn_blocking(move || {
            let _ = held.recv();
        });
        let pool = runtime.blocking_handle().unwrap();
        until("the thread is busy", || {
            pool.busy_threads() == 1 && pool.pending_count() == 0
        });

        let (sender, receiver) = transfer(runtime, listener, &files);
        until("the receiver wants to read", || pool.pending_count() > 0);
        std::thread::sleep(STALL);
        drop(release);
        let (sent, received) = (sender.join().unwrap(), receiver.join().unwrap());
        files.assert_received(sent, "a slow disk");
        assert!(received.unwrap().committed);
        drop(busy);
    }

    fn send_over_stream(stream: DuplexStream, source: PathBuf, idle_timeout: Duration) -> Sent {
        on_runtime(move |cx| async move {
            send_path_with_connector(
                &cx,
                async move { Ok((stream, peer())) },
                &source,
                config(idle_timeout),
                "sender",
                &FilterSet::new(),
                SendOptions::new(),
                |_, _| {},
            )
            .await
        })
    }

    /// Passes frames on, up to and with the first one of type `last`, and counts the keep-alives.
    async fn pass_on(
        from: &mut FrameTransport<DuplexStream>,
        to: &mut FrameTransport<DuplexStream>,
        last: FrameType,
    ) -> usize {
        let mut keep_alives = 0;
        loop {
            let frame = from.recv().await.unwrap();
            to.send(&frame).await.unwrap();
            if frame.frame_type() == last {
                return keep_alives;
            }
            keep_alives += usize::from(frame.frame_type() == FrameType::KeepAlive);
        }
    }

    #[test]
    fn only_a_sender_that_accepts_keep_alives_gets_them() {
        for accepts in [true, false] {
            let files = Files::new();
            let turn = files.hold_turn();
            let (sender_end, near) = crate::io::duplex(1 << 16);
            let (far, receiver_end) = crate::io::duplex(1 << 16);
            let source = files.source.clone();
            let sender = std::thread::spawn(move || send_over_stream(sender_end, source, DEADLINE));
            let dest = files.dest.clone();
            let receiver = std::thread::spawn(move || {
                on_runtime(move |cx| async move {
                    let config = config(PATIENCE);
                    receive_stream_with_outcome(
                        &cx,
                        receiver_end,
                        peer(),
                        &dest,
                        config,
                        "receiver",
                    )
                    .await
                })
            });
            let between = std::thread::spawn(move || {
                on_runtime(move |_| async move {
                    let mut near = FrameTransport::new(near);
                    let mut far = FrameTransport::new(far);
                    let mut hello = near.recv().await.unwrap();
                    let offers = &mut hello.header.extensions;
                    assert!(offers.contains_key(&control::KEEP_ALIVE_OFFER_EXTENSION));
                    if !accepts {
                        // What is left is the hello of a sender up to 0.7.0.
                        offers.remove(&control::KEEP_ALIVE_OFFER_EXTENSION);
                    }
                    far.send(&hello).await.unwrap();
                    pass_on(&mut far, &mut near, FrameType::HandshakeAck).await;
                    pass_on(&mut near, &mut far, FrameType::ObjectManifest).await;
                    let early = pass_on(&mut far, &mut near, FrameType::ObjectRequest).await;
                    pass_on(&mut near, &mut far, FrameType::ObjectComplete).await;
                    early + pass_on(&mut far, &mut near, FrameType::Proof).await
                })
            });
            files.stall_the_commit();
            drop(turn);
            files.assert_received(sender.join().unwrap(), "through the middle");
            assert!(receiver.join().unwrap().unwrap().report.committed);
            let keep_alives = between.join().unwrap();
            assert_eq!(keep_alives > 0, accepts, "{keep_alives} keep-alives");
        }
    }

    #[test]
    fn a_receiver_that_falls_silent_ends_the_wait() {
        let files = Files::new();
        let (near, far) = crate::io::duplex(1 << 16);
        let receiver = std::thread::spawn(move || {
            on_runtime(move |_| async move {
                let mut transport = FrameTransport::new(far);
                transport.recv().await.unwrap();
                let ack = HelloAck {
                    accepted: true,
                    peer_id: "receiver".to_string(),
                    reason: None,
                };
                let ack = json_frame(FrameType::HandshakeAck, &ack).unwrap();
                transport.send(&ack).await.unwrap();
                let manifest = transport.recv().await.unwrap();
                assert_eq!(manifest.frame_type(), FrameType::ObjectManifest);
                let alive = Frame::empty(FrameType::KeepAlive).unwrap();
                transport.send(&alive).await.unwrap();
                // The connection stays open until the sender ends it.
                transport.recv().await.expect_err("nothing more to say");
            })
        });
        let sent = send_over_stream(near, files.source.clone(), PATIENCE);
        assert!(
            matches!(
                sent,
                Err(TransportError::Timeout {
                    operation: "receive object request",
                    timeout: PATIENCE,
                })
            ),
            "{sent:?}"
        );
        receiver.join().unwrap();
    }

    #[test]
    fn a_keep_alive_that_nobody_reads_holds_up_no_work_and_is_not_cut() {
        on_runtime(|cx| async move {
            let (near, far) = crate::io::duplex(3);
            let mut receiver = FrameTransport::new(far);
            receiver.keep_alive = Some(KeepAlive::new(Duration::from_millis(10)).unwrap());
            // Several steps, so that the first keep-alive is due before the last one also on a
            // machine that wakes everything late.
            let work = async {
                for _ in 0..5 {
                    crate::time::sleep(cx.now(), Duration::from_millis(40)).await;
                }
            };
            while_sender_waits(&cx, &mut receiver, Box::pin(work)).await;
            let keep_alive = receiver.keep_alive.as_ref().unwrap();
            let unsent = keep_alive.unsent.as_ref().expect("room for 3 bytes only");
            assert_eq!(unsent.as_slice(), &keep_alive.frame[3..]);

            let mut sender = FrameTransport::new(near);
            let close = Frame::empty(FrameType::Close).unwrap();
            let heard = async {
                let first = sender.recv().await.unwrap().frame_type();
                (first, sender.recv().await.unwrap().frame_type())
            };
            let (sent, heard) = futures_lite::future::zip(receiver.send(&close), heard).await;
            sent.unwrap();
            assert_eq!(heard, (FrameType::KeepAlive, FrameType::Close));
        });
    }

    /// Writing to a TCP stream acknowledges a stop. A receiver in the middle of its commit must
    /// neither do that nor fall silent, because the files may still come into place.
    #[test]
    fn a_stop_is_left_to_the_work_and_ends_no_keep_alives() {
        let runtime = RuntimeBuilder::multi_thread().build().unwrap();
        let listener = listen(&runtime);
        runtime.block_on(runtime.handle().spawn(async move {
            let cx = Cx::current().unwrap();
            let address = listener.local_addr().unwrap();
            let sender = TcpStream::connect(address).await.unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let finish = std::sync::Arc::new(crate::sync::atomic::AtomicBool::new(false));
            let seen = std::sync::Arc::new(parking_lot::Mutex::new(None));
            let (finished, report) = (finish.clone(), seen.clone());
            let mut receive = cx
                .spawn(move |child| async move {
                    let mut transport = FrameTransport::new(stream);
                    let pause = Duration::from_millis(20);
                    transport.keep_alive = Some(KeepAlive::new(pause).unwrap());
                    // A disk access that no stop interrupts. Only the keep-alives poll it again.
                    let work = std::future::poll_fn(|_| {
                        if finished.load(Ordering::Acquire) {
                            std::task::Poll::Ready(())
                        } else {
                            std::task::Poll::Pending
                        }
                    });
                    let mut wait = Box::pin(while_sender_waits(&child, &mut transport, work));
                    let mut acknowledged = false;
                    std::future::poll_fn(|task| {
                        let polled = wait.as_mut().poll(task);
                        // The scheduler takes an acknowledgement back after every poll.
                        acknowledged |= child.inner.read().cancel_acknowledged;
                        polled
                    })
                    .await;
                    *report.lock() = Some((child.is_cancel_requested(), acknowledged));
                })
                .unwrap();
            let mut sender = FrameTransport::new(sender);
            for heard in 0..25 {
                if heard == 5 {
                    receive.abort();
                }
                let frame =
                    with_transport_timeout(&cx, DEADLINE, "receive keep-alive", sender.recv())
                        .await
                        .unwrap();
                assert_eq!(frame.frame_type(), FrameType::KeepAlive);
            }
            finish.store(true, Ordering::Release);
            let _ = receive.join(&cx).await;
            let (requested, acknowledged) = seen.lock().expect("the work came to its end");
            assert!(requested && !acknowledged, "{requested} {acknowledged}");
        }));
    }
}
