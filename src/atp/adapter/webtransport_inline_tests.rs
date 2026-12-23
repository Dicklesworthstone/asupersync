use super::*;
use futures_lite::future::block_on;

#[test]
fn test_webtransport_config_default() {
    let config = WebTransportConfig::default();
    assert_eq!(config.session_config.max_bidirectional_streams, 100);
    assert_eq!(config.datagram_config.max_datagram_size, 1200);
    assert!(
        config
            .security_policy
            .feature_permissions
            .webtransport_enabled
    );
}

#[test]
fn test_webtransport_session_lifecycle() {
    block_on(async {
        let mut adapter = WebTransportAdapter::new(WebTransportConfig::default());
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([1; 32]));

        // Start session
        let session_id = adapter
            .start_session(object_id, "https://example.com")
            .await
            .unwrap();
        assert_eq!(adapter.stats.active_sessions, 1);

        // Create stream
        let stream_id = adapter.create_stream(&session_id, 128).await.unwrap();
        assert_eq!(stream_id, 0); // First stream should be ID 0

        // Send frame
        let data = b"ATP frame data";
        adapter
            .send_frame(&session_id, stream_id, data)
            .await
            .unwrap();

        // Send datagram
        let datagram_data = b"ATP datagram";
        adapter
            .send_datagram(&session_id, datagram_data)
            .await
            .unwrap();

        // Close session
        adapter.close_session(&session_id).await.unwrap();
        assert_eq!(adapter.stats.active_sessions, 0);
    });
}

#[test]
fn test_webtransport_negotiation() {
    block_on(async {
        let adapter = WebTransportAdapter::new(WebTransportConfig::default());
        let trace_id = TraceId::from_parts(1, 1);

        let negotiation = adapter.negotiate(trace_id).await.unwrap();
        assert_eq!(negotiation.selected_adapter, AdapterType::WebTransport);
        assert_eq!(
            negotiation.feature_parity.object_support,
            FeatureSupport::Full
        );
        assert_eq!(
            negotiation.feature_parity.proof_support,
            FeatureSupport::Partial
        );
    });
}

#[test]
fn webtransport_rejects_unwired_cert_validation_policies() {
    for mode in [
        CertValidationPolicy::AllowSelfSigned,
        CertValidationPolicy::CustomValidation,
    ] {
        let mut config = WebTransportConfig::default();
        config.security_policy.cert_validation = mode;
        let mut adapter = WebTransportAdapter::new(config);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([3; 32]));

        let session_err = block_on(adapter.start_session(object_id, "https://example.com"))
            .expect_err("unwired WebTransport cert policy must fail closed");
        assert_eq!(session_err.kind(), ErrorKind::ConfigError);
        let message = session_err
            .message()
            .expect("fail-closed config error should explain the unwired verifier path");
        assert!(
            message.contains("cert_validation") && message.contains(&format!("{mode:?}")),
            "unexpected session error message for {mode:?}: {message}"
        );

        let negotiation_err = block_on(adapter.negotiate(TraceId::from_parts(3, 3)))
            .expect_err("negotiation must not advertise unwired cert validation");
        assert_eq!(negotiation_err.kind(), ErrorKind::ConfigError);
        let message = negotiation_err
            .message()
            .expect("negotiation config error should explain the unwired verifier path");
        assert!(
            message.contains("browser certificate verifier"),
            "unexpected negotiation error message for {mode:?}: {message}"
        );
    }
}

#[test]
fn test_stream_limits() {
    block_on(async {
        let config = WebTransportConfig {
            session_config: WebTransportSessionConfig {
                max_bidirectional_streams: 1, // Limit to 1 stream
                max_unidirectional_streams: 1,
                session_timeout: Duration::from_secs(300),
                close_timeout: Duration::from_secs(5),
            },
            ..Default::default()
        };

        let mut adapter = WebTransportAdapter::new(config);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([1; 32]));
        let session_id = adapter
            .start_session(object_id, "https://example.com")
            .await
            .unwrap();

        // First stream should succeed
        adapter.create_stream(&session_id, 128).await.unwrap();

        // Second stream should fail due to limit
        let result = adapter.create_stream(&session_id, 128).await;
        assert!(result.is_err());
    });
}

#[test]
fn test_stream_frame_and_datagram_queues() {
    block_on(async {
        let mut adapter = WebTransportAdapter::new(WebTransportConfig::default());
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([1; 32]));
        let session_id = adapter
            .start_session(object_id, "https://example.com/atp")
            .await
            .unwrap();
        let stream_id = adapter.create_stream(&session_id, 128).await.unwrap();

        adapter
            .send_frame(&session_id, stream_id, b"stream-frame")
            .await
            .unwrap();
        adapter
            .send_datagram(&session_id, b"datagram")
            .await
            .unwrap();

        let session = adapter.sessions.get(&session_id).unwrap();
        let stream = session.active_streams.get(&stream_id).unwrap();
        assert_eq!(stream.outbound_frames, vec![b"stream-frame".to_vec()]);
        assert_eq!(session.outbound_datagrams, vec![b"datagram".to_vec()]);
    });
}

#[test]
fn test_invalid_webtransport_url_is_rejected() {
    block_on(async {
        let mut adapter = WebTransportAdapter::new(WebTransportConfig::default());
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([1; 32]));

        let result = adapter.start_session(object_id, "http://example.com").await;

        assert!(matches!(
            result,
            Err(err) if err.kind() == ErrorKind::InvalidInput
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
fn webtransport_same_instant_same_object_two_endpoints_isolated_and_live_counts_exact() {
    block_on(async {
        let fixed_instant = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_000);
        let (_clock, clock_fn) = controlled_clock(fixed_instant);
        let mut adapter = WebTransportAdapter::with_clock(WebTransportConfig::default(), clock_fn);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([11; 32]));

        let sess_a = adapter
            .start_session(object_id.clone(), "https://edge-a.example.com/atp")
            .await
            .unwrap();
        let sess_b = adapter
            .start_session(object_id, "https://edge-b.example.com/atp")
            .await
            .unwrap();

        assert_ne!(sess_a, sess_b);
        assert_eq!(adapter.active_session_count(), 2);
        assert_eq!(adapter.stats().active_sessions, 2);
        assert_eq!(adapter.stats().total_sessions, 2);

        let stream_a = adapter.create_stream(&sess_a, 100).await.unwrap();
        let stream_b = adapter.create_stream(&sess_b, 200).await.unwrap();
        adapter
            .send_frame(&sess_a, stream_a, b"wt-frame-a")
            .await
            .unwrap();
        adapter
            .send_frame(&sess_b, stream_b, b"wt-frame-b")
            .await
            .unwrap();
        adapter.send_datagram(&sess_a, b"wt-dgram-a").await.unwrap();
        adapter.send_datagram(&sess_b, b"wt-dgram-b").await.unwrap();

        adapter.close_session(&sess_a).await.unwrap();
        assert_eq!(adapter.active_session_count(), 1);
        assert_eq!(adapter.stats().active_sessions, 1);
        assert!(adapter.session(&sess_a).is_none());
        assert_eq!(adapter.session_url(&sess_a), None);

        let live_b = adapter.session(&sess_b).expect("sess_b must remain live");
        assert_eq!(
            adapter.session_url(&sess_b),
            Some("https://edge-b.example.com/atp")
        );
        assert_eq!(
            live_b
                .active_streams
                .get(&stream_b)
                .unwrap()
                .outbound_frames,
            vec![b"wt-frame-b".to_vec()]
        );
        assert_eq!(live_b.outbound_datagrams, vec![b"wt-dgram-b".to_vec()]);

        adapter.close_session(&sess_b).await.unwrap();
        assert_eq!(adapter.active_session_count(), 0);
        assert_eq!(adapter.stats().active_sessions, 0);
    });
}

#[test]
fn webtransport_pre_epoch_backward_clock_stale_handle_collision_and_exhaustion() {
    block_on(async {
        let pre_epoch_1 = SystemTime::UNIX_EPOCH - Duration::from_secs(90);
        let pre_epoch_back = SystemTime::UNIX_EPOCH - Duration::from_secs(180);
        let (clock, clock_fn) = controlled_clock(pre_epoch_1);
        let mut adapter = WebTransportAdapter::with_clock(WebTransportConfig::default(), clock_fn);
        let object_id = ObjectId::Content(crate::atp::object::ContentId::new([13; 32]));

        let first = adapter
            .start_session(object_id.clone(), "https://alpha.example.com/atp")
            .await
            .unwrap();
        assert_eq!(adapter.session(&first).unwrap().created_at, pre_epoch_1);
        let first_stream = adapter.create_stream(&first, 64).await.unwrap();

        // Jump clock backward (still pre-epoch) and close first; duration saturates to zero.
        *clock.lock().unwrap() = pre_epoch_back;
        adapter.close_session(&first).await.unwrap();
        assert_eq!(adapter.stats().avg_session_duration, Duration::ZERO);

        // Open replacement session for the exact same object & endpoint.
        let replacement = adapter
            .start_session(object_id.clone(), "https://alpha.example.com/atp")
            .await
            .unwrap();
        assert_ne!(first, replacement);
        let rep_stream = adapter.create_stream(&replacement, 64).await.unwrap();
        adapter
            .send_frame(&replacement, rep_stream, b"live-frame")
            .await
            .unwrap();
        adapter
            .send_datagram(&replacement, b"live-dgram")
            .await
            .unwrap();

        // Stale old handle must be safely refused on every delivery/close operation.
        assert_eq!(
            adapter.create_stream(&first, 64).await.unwrap_err().kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(
            adapter
                .send_frame(&first, first_stream, b"stale")
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(
            adapter
                .send_datagram(&first, b"stale")
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(
            adapter.close_session(&first).await.unwrap_err().kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(adapter.active_session_count(), 1);
        assert_eq!(adapter.stats().active_sessions, 1);
        assert_eq!(
            adapter.session(&replacement).unwrap().outbound_datagrams,
            vec![b"live-dgram".to_vec()]
        );

        // Collision refusal preserves existing entry and counters.
        let colliding_id = format!("wt-{object_id}-{:016x}", 10_u64);
        let existing_sess = adapter.session(&replacement).unwrap().clone();
        adapter.sessions.insert(
            colliding_id.clone(),
            WebTransportSession {
                session_id: colliding_id.clone(),
                outbound_datagrams: vec![b"sentinel-wt".to_vec()],
                ..existing_sess
            },
        );
        adapter.stats.active_sessions = adapter.sessions.len() as u64;
        adapter.id_allocator.set_next(Some(10));
        let stats_before = adapter.stats().clone();
        let collision_err = adapter
            .start_session(object_id.clone(), "https://gamma.example.com/atp")
            .await
            .expect_err("occupied slot must refuse without overwriting");
        assert_eq!(collision_err.kind(), ErrorKind::Internal);
        assert_eq!(adapter.stats().total_sessions, stats_before.total_sessions);
        assert_eq!(
            adapter.stats().active_sessions,
            stats_before.active_sessions
        );
        assert_eq!(
            adapter.session(&colliding_id).unwrap().outbound_datagrams,
            vec![b"sentinel-wt".to_vec()]
        );

        // Allocator exhaustion: u64::MAX succeeds, subsequent start_session fails cleanly.
        adapter.id_allocator.set_next(Some(u64::MAX));
        let final_id = adapter
            .start_session(object_id.clone(), "https://max.example.com/atp")
            .await
            .unwrap();
        assert!(final_id.ends_with("ffffffffffffffff"));
        let stats_at_max = adapter.stats().clone();
        let live_at_max = adapter.active_session_count();

        let exhausted_err = adapter
            .start_session(object_id, "https://overflow.example.com/atp")
            .await
            .expect_err("exhausted allocator must fail cleanly");
        assert_eq!(exhausted_err.kind(), ErrorKind::Internal);
        assert_eq!(adapter.active_session_count(), live_at_max);
        assert_eq!(
            adapter.stats().active_sessions,
            stats_at_max.active_sessions
        );
        assert_eq!(adapter.stats().total_sessions, stats_at_max.total_sessions);
        assert!(adapter.session(&final_id).is_some());
    });
}
