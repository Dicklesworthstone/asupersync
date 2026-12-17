use super::*;
use futures_lite::future::block_on;

#[test]
fn test_tcptls_config_default() {
    let config = TcpTlsConfig::default();
    assert_eq!(config.tls_config.min_tls_version, TlsVersion::Tls12);
    assert_eq!(config.connection_config.no_delay, true);
    assert!(config.fallback_config.enable_warnings);
}

#[test]
fn test_tcptls_connection_lifecycle() {
    block_on(async {
        let mut adapter = TcpTlsAdapter::new(TcpTlsConfig::default());
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([1; 32]));

        // Connect
        let connection_id = adapter
            .connect(object_id, "server.example.com:443")
            .await
            .unwrap();
        assert_eq!(adapter.stats.active_connections, 1);

        // Send frame
        let data = b"ATP frame over TCP/TLS";
        adapter.send_frame(&connection_id, data).await.unwrap();

        // Receive frame
        let inbound = b"ATP response over TCP/TLS".to_vec();
        adapter
            .queue_inbound_frame(&connection_id, inbound.clone())
            .unwrap();
        let received = adapter.receive_frame(&connection_id).await.unwrap();
        assert_eq!(received, inbound);

        // Close connection
        adapter.close_connection(&connection_id).await.unwrap();
        assert_eq!(adapter.stats.active_connections, 0);
    });
}

#[test]
fn test_tcptls_negotiation() {
    block_on(async {
        let adapter = TcpTlsAdapter::new(TcpTlsConfig::default());
        let trace_id = TraceId::from_parts(1, 1);

        let negotiation = adapter.negotiate(trace_id).await.unwrap();
        assert_eq!(negotiation.selected_adapter, AdapterType::TcpTlsFallback);

        // TCP/TLS should have significant performance caveats
        assert!(!negotiation.performance_caveats.is_empty());
        let has_hol_blocking = negotiation
            .performance_caveats
            .iter()
            .any(|c| matches!(c, PerformanceCaveat::HeadOfLineBlocking));
        assert!(has_hol_blocking);
    });
}

#[test]
fn tcptls_rejects_unwired_insecure_cert_validation_modes() {
    for mode in [
        TlsCertValidation::SkipHostname,
        TlsCertValidation::AcceptSelfSigned,
        TlsCertValidation::Disabled,
    ] {
        let mut config = TcpTlsConfig::default();
        config.tls_config.cert_validation = mode;
        let mut adapter = TcpTlsAdapter::new(config);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([2; 32]));

        let connect_err = block_on(adapter.connect(object_id, "server.example.com:443"))
            .expect_err("unwired weak certificate-validation mode must fail closed");
        assert_eq!(connect_err.kind(), ErrorKind::ConfigError);
        let message = connect_err
            .message()
            .expect("fail-closed config error should explain the unwired TLS verifier path");
        assert!(
            message.contains("cert_validation") && message.contains(&format!("{mode:?}")),
            "unexpected connect error message for {mode:?}: {message}"
        );

        let negotiation_err = block_on(adapter.negotiate(TraceId::from_parts(2, 2)))
            .expect_err("negotiation must not advertise unwired weak cert validation");
        assert_eq!(negotiation_err.kind(), ErrorKind::ConfigError);
        let message = negotiation_err
            .message()
            .expect("negotiation config error should explain the unwired TLS verifier path");
        assert!(
            message.contains("real TLS verifier"),
            "unexpected negotiation error message for {mode:?}: {message}"
        );
    }
}

#[test]
fn test_hol_blocking_detection() {
    block_on(async {
        let mut config = TcpTlsConfig::default();
        config
            .fallback_config
            .performance_thresholds
            .hol_blocking_threshold = Duration::from_millis(1);
        let mut adapter = TcpTlsAdapter::new(config);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([1; 32]));
        let connection_id = adapter
            .connect(object_id, "server.example.com:443")
            .await
            .unwrap();

        // Send large frame that should trigger HOL blocking warning
        let large_data = vec![0xAA; 128 * 1024]; // 128KB frame
        adapter
            .send_frame(&connection_id, &large_data)
            .await
            .unwrap();

        // Check that HOL blocking was detected
        let connection = adapter.connections.get(&connection_id).unwrap();
        assert!(connection.stats.hol_blocking_events > 0);
        assert!(!adapter.warnings().is_empty());
        assert!(adapter.stats.hol_blocking_warnings > 0);
    });
}

#[test]
fn test_empty_receive_reports_channel_empty() {
    block_on(async {
        let mut adapter = TcpTlsAdapter::new(TcpTlsConfig::default());
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([1; 32]));
        let connection_id = adapter
            .connect(object_id, "server.example.com:443")
            .await
            .unwrap();

        let result = adapter.receive_frame(&connection_id).await;

        assert!(matches!(
            result,
            Err(err) if err.kind() == ErrorKind::ChannelEmpty
        ));
    });
}

fn controlled_clock(
    initial: SystemTime,
) -> (
    std::sync::Arc<std::sync::Mutex<SystemTime>>,
    impl Fn() -> SystemTime + Send + Sync + 'static,
) {
    let clock = std::sync::Arc::new(std::sync::Mutex::new(initial));
    let reader = std::sync::Arc::clone(&clock);
    (clock, move || *reader.lock().expect("clock lock"))
}

#[test]
fn tcptls_same_instant_same_object_two_endpoints_isolated_and_live_counts_exact() {
    block_on(async {
        let fixed_instant = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_000);
        let (_clock, clock_fn) = controlled_clock(fixed_instant);
        let mut adapter = TcpTlsAdapter::with_clock(TcpTlsConfig::default(), clock_fn);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([7; 32]));

        let conn_a = adapter
            .connect(object_id.clone(), "edge-a.example.com:443")
            .await
            .unwrap();
        let conn_b = adapter
            .connect(object_id, "edge-b.example.com:443")
            .await
            .unwrap();

        assert_ne!(conn_a, conn_b);
        assert_eq!(adapter.active_connection_count(), 2);
        assert_eq!(adapter.stats().active_connections, 2);
        assert_eq!(adapter.stats().total_connections, 2);

        adapter.send_frame(&conn_a, b"out-a").await.unwrap();
        adapter.send_frame(&conn_b, b"out-b").await.unwrap();
        adapter
            .queue_inbound_frame(&conn_a, b"in-a".to_vec())
            .unwrap();
        adapter
            .queue_inbound_frame(&conn_b, b"in-b".to_vec())
            .unwrap();

        // Close handle A; handle B must retain its endpoint and queued data.
        adapter.close_connection(&conn_a).await.unwrap();
        assert_eq!(adapter.active_connection_count(), 1);
        assert_eq!(adapter.stats().active_connections, 1);
        assert!(adapter.connection(&conn_a).is_none());

        let live_b = adapter
            .connection(&conn_b)
            .expect("conn_b must remain live");
        assert_eq!(live_b.remote_endpoint, "edge-b.example.com:443");
        assert_eq!(
            live_b.outbound_frames.front().map(Vec::as_slice),
            Some(b"out-b".as_slice())
        );
        assert_eq!(adapter.receive_frame(&conn_b).await.unwrap(), b"in-b");

        adapter.close_connection(&conn_b).await.unwrap();
        assert_eq!(adapter.active_connection_count(), 0);
        assert_eq!(adapter.stats().active_connections, 0);
    });
}

#[test]
fn tcptls_pre_epoch_backward_clock_stale_handle_collision_and_exhaustion() {
    block_on(async {
        let pre_epoch_1 = SystemTime::UNIX_EPOCH - Duration::from_secs(120);
        let pre_epoch_back = SystemTime::UNIX_EPOCH - Duration::from_secs(240);
        let (clock, clock_fn) = controlled_clock(pre_epoch_1);
        let mut adapter = TcpTlsAdapter::with_clock(TcpTlsConfig::default(), clock_fn);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([9; 32]));

        // Pre-epoch connect must not panic and records the observed timestamp.
        let first = adapter
            .connect(object_id.clone(), "alpha.example.com:443")
            .await
            .unwrap();
        assert_eq!(adapter.connection(&first).unwrap().created_at, pre_epoch_1);
        adapter
            .queue_inbound_frame(&first, b"first-payload".to_vec())
            .unwrap();

        // Backward clock jump must not panic on connect, send, receive, or close.
        *clock.lock().unwrap() = pre_epoch_back;
        let second = adapter
            .connect(object_id.clone(), "beta.example.com:443")
            .await
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(
            adapter.connection(&second).unwrap().created_at,
            pre_epoch_back
        );
        adapter
            .send_frame(&second, b"backward-frame")
            .await
            .unwrap();

        // Close first and open a replacement for the exact same object and endpoint.
        adapter.close_connection(&first).await.unwrap();
        let replacement = adapter
            .connect(object_id.clone(), "alpha.example.com:443")
            .await
            .unwrap();
        assert_ne!(first, replacement);
        adapter
            .queue_inbound_frame(&replacement, b"replacement-payload".to_vec())
            .unwrap();

        // Stale old handle must fail closed on delivery and close without affecting replacement.
        assert_eq!(
            adapter
                .send_frame(&first, b"stale")
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(
            adapter.receive_frame(&first).await.unwrap_err().kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(
            adapter
                .queue_inbound_frame(&first, b"stale".to_vec())
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(
            adapter.close_connection(&first).await.unwrap_err().kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(adapter.active_connection_count(), 2);
        assert_eq!(adapter.stats().active_connections, 2);
        assert_eq!(
            adapter.receive_frame(&replacement).await.unwrap(),
            b"replacement-payload"
        );

        // Collision refusal preserves existing entry, counters, and warnings.
        let colliding_id = format!("tcptls-{object_id}-{:016x}", 10_u64);
        let existing_conn = adapter.connection(&replacement).unwrap().clone();
        adapter.connections.insert(
            colliding_id.clone(),
            TcpTlsConnection {
                connection_id: colliding_id.clone(),
                inbound_frames: VecDeque::from([b"sentinel".to_vec()]),
                ..existing_conn
            },
        );
        adapter.stats.active_connections = adapter.connections.len() as u64;
        adapter.id_allocator.set_next(Some(10));
        let stats_before = adapter.stats().clone();
        let warnings_before = adapter.warnings().len();
        let collision_err = adapter
            .connect(object_id.clone(), "gamma.example.com:443")
            .await
            .expect_err("occupied slot must refuse without overwriting");
        assert_eq!(collision_err.kind(), ErrorKind::Internal);
        assert_eq!(
            adapter.stats().total_connections,
            stats_before.total_connections
        );
        assert_eq!(
            adapter.stats().active_connections,
            stats_before.active_connections
        );
        assert_eq!(adapter.warnings().len(), warnings_before);
        assert_eq!(
            adapter
                .connection(&colliding_id)
                .unwrap()
                .inbound_frames
                .front()
                .map(Vec::as_slice),
            Some(b"sentinel".as_slice())
        );

        // Allocator exhaustion: u64::MAX succeeds, subsequent connect fails cleanly.
        adapter.id_allocator.set_next(Some(u64::MAX));
        let final_id = adapter
            .connect(object_id.clone(), "max.example.com:443")
            .await
            .unwrap();
        assert!(final_id.ends_with("ffffffffffffffff"));
        let stats_at_max = adapter.stats().clone();
        let live_at_max = adapter.active_connection_count();

        let exhausted_err = adapter
            .connect(object_id, "overflow.example.com:443")
            .await
            .expect_err("exhausted allocator must fail cleanly");
        assert_eq!(exhausted_err.kind(), ErrorKind::Internal);
        assert_eq!(adapter.active_connection_count(), live_at_max);
        assert_eq!(
            adapter.stats().active_connections,
            stats_at_max.active_connections
        );
        assert_eq!(
            adapter.stats().total_connections,
            stats_at_max.total_connections
        );
        assert!(adapter.connection(&final_id).is_some());
    });
}
