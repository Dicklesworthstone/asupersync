use super::*;
use crate::atp::object::{ContentId, ObjectId};
use futures_lite::future::block_on;
use std::collections::HashMap;

fn test_object_id(label: &str) -> ObjectId {
    ObjectId::content(ContentId::from_bytes(label.as_bytes()))
}

fn adapter_specific_config(max_concurrent: usize) -> AdapterSpecificConfig {
    AdapterSpecificConfig {
        connection_timeout: Duration::from_secs(10),
        max_concurrent,
        feature_flags: HashMap::new(),
        performance_config: PerformanceConfig {
            buffer_sizes: BufferSizes {
                send_buffer: 64 * 1024,
                recv_buffer: 64 * 1024,
                max_frame_size: 16 * 1024,
            },
            retry_policy: RetryPolicy {
                max_attempts: 3,
                base_delay: Duration::from_millis(100),
                max_delay: Duration::from_secs(5),
                backoff_factor: 2.0,
            },
            keep_alive: KeepAliveConfig {
                interval: Duration::from_secs(30),
                timeout: Duration::from_secs(60),
                enabled: true,
            },
        },
    }
}

#[test]
fn test_adapter_parity_matrix() {
    let manager = AdapterManager::new(AdapterConfig::default());

    // Native QUIC should have full support
    let native_parity = manager.get_adapter_parity(AdapterType::NativeQuic).unwrap();
    assert_eq!(native_parity.object_support, FeatureSupport::Full);
    assert_eq!(native_parity.stream_support, FeatureSupport::Full);

    // TCP fallback should have limited datagram support
    let tcp_parity = manager
        .get_adapter_parity(AdapterType::TcpTlsFallback)
        .unwrap();
    assert_eq!(tcp_parity.datagram_support, FeatureSupport::Unsupported);
    assert_eq!(tcp_parity.stream_support, FeatureSupport::Downgraded);
}

#[test]
fn test_feature_requirements() {
    let manager = AdapterManager::new(AdapterConfig::default());
    let tcp_parity = manager
        .get_adapter_parity(AdapterType::TcpTlsFallback)
        .unwrap();

    // Object verification should be supported
    assert!(manager.check_feature_requirement(tcp_parity, &RequiredFeature::ObjectVerification));

    // Stream protocol should be supported (even if downgraded)
    assert!(manager.check_feature_requirement(tcp_parity, &RequiredFeature::StreamProtocol));
}

#[test]
fn test_adapter_negotiation() {
    block_on(async {
        let mut manager = AdapterManager::new(AdapterConfig::default());
        let requirements = vec![RequiredFeature::ObjectVerification];
        let trace_id = TraceId::from_parts(1, 1);

        let negotiation = manager
            .negotiate_adapter(&requirements, trace_id)
            .await
            .unwrap();
        assert_eq!(negotiation.selected_adapter, AdapterType::NativeQuic);
    });
}

#[test]
fn adapter_negotiation_skips_unmet_feature_requirements() {
    block_on(async {
        let mut manager = AdapterManager::new(AdapterConfig::default());
        manager.config.preferred_adapters =
            vec![AdapterType::NativeQuic, AdapterType::WebTransport];
        manager
            .parity_matrix
            .get_mut(&AdapterType::NativeQuic)
            .expect("native parity")
            .object_support = FeatureSupport::Unsupported;

        let negotiation = manager
            .negotiate_adapter(
                &[RequiredFeature::ObjectVerification],
                TraceId::from_parts(1, 1),
            )
            .await
            .expect("compatible fallback should be selected");

        assert_eq!(negotiation.selected_adapter, AdapterType::WebTransport);
        assert!(
            negotiation.downgrade_reasons.is_empty(),
            "selected adapter should satisfy the requested features"
        );
    });
}

#[test]
fn adapter_config_required_features_are_enforced() {
    block_on(async {
        let config = AdapterConfig {
            preferred_adapters: vec![AdapterType::NativeQuic, AdapterType::WebTransport],
            required_features: vec![RequiredFeature::ObjectVerification],
            ..Default::default()
        };
        let mut manager = AdapterManager::new(config);
        manager
            .parity_matrix
            .get_mut(&AdapterType::NativeQuic)
            .expect("native parity")
            .object_support = FeatureSupport::Unsupported;

        let negotiation = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 1))
            .await
            .expect("configured requirement should force compatible fallback");

        assert_eq!(negotiation.selected_adapter, AdapterType::WebTransport);
    });
}

#[test]
fn negotiation_does_not_count_as_started_session() {
    block_on(async {
        let mut manager = AdapterManager::new(AdapterConfig::default());
        let negotiation = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 1))
            .await
            .expect("negotiation should succeed");

        assert_eq!(
            manager
                .metrics()
                .sessions_by_adapter
                .get(&negotiation.selected_adapter),
            None
        );
    });
}

#[test]
fn start_session_generates_unique_ids_and_preserves_sessions() {
    block_on(async {
        let mut manager = AdapterManager::new(AdapterConfig::default());
        let negotiation = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 1))
            .await
            .expect("negotiation should succeed");
        let object_id = test_object_id("session-id-collision-regression");

        let first = manager
            .start_session(negotiation.clone(), object_id.clone())
            .await
            .expect("first session should start");
        let second = manager
            .start_session(negotiation.clone(), object_id)
            .await
            .expect("second session should start without replacing the first");

        assert_ne!(first, second);
        assert!(manager.active_sessions.contains_key(&first));
        assert!(manager.active_sessions.contains_key(&second));
        assert_eq!(manager.active_sessions.len(), 2);
        assert_eq!(
            manager
                .metrics()
                .sessions_by_adapter
                .get(&negotiation.selected_adapter),
            Some(&2)
        );
    });
}

#[test]
fn only_a_session_on_an_observed_route_is_live() {
    block_on(async {
        let observed = ObservedProviderCapabilities {
            adapter_type: AdapterType::WebTransport,
            provenance: ExecutionProvenance::LiveProvider,
            availability: RouteAvailability::Available,
            provider_name: "observed".to_string(),
            local_endpoint: None,
            remote_endpoint: Some("192.0.2.1:443".to_string()),
            negotiated_protocol: None,
            negotiated_cipher_suite: None,
            negotiated_alpn: None,
            peer_cert_sha256: None,
            supports_streams: true,
            supports_datagrams: true,
            observed_max_frame_bytes: None,
            diagnostics: Vec::new(),
        };
        let mut manager = AdapterManager::new(AdapterConfig::default());
        let route = manager
            .negotiate_from_observed_providers(&[observed], &[], TraceId::from_parts(1, 1))
            .expect("the observed route is eligible");

        // The same negotiation, started without the word of a provider, is a model.
        let model = manager
            .start_session(route.negotiation().clone(), test_object_id("model"))
            .await
            .expect("model session");
        let live = manager
            .start_live_session(route, test_object_id("live"))
            .expect("live session");
        for session in [&model, &live] {
            manager
                .record_session_activity(session, 500, 20)
                .expect("active session");
        }

        assert_eq!(
            manager.session_provenance(&model),
            Some(ExecutionProvenance::SimulatedModel)
        );
        assert_eq!(
            manager.session_byte_accounting(&model),
            Some(AdapterByteAccounting {
                queued_bytes: 500,
                ..AdapterByteAccounting::default()
            })
        );
        assert_eq!(
            manager.session_provenance(&live),
            Some(ExecutionProvenance::LiveProvider)
        );
        // Nobody told the manager about an acknowledgement or a commit receipt.
        assert_eq!(
            manager.session_byte_accounting(&live),
            Some(AdapterByteAccounting {
                accepted_bytes: 500,
                written_bytes: 500,
                ..AdapterByteAccounting::default()
            })
        );

        manager.close_session(&live).expect("close");
        assert_eq!(manager.session_provenance(&live), None);
        assert_eq!(manager.session_byte_accounting(&live), None);
    });
}

#[test]
fn start_session_enforces_adapter_concurrency_limit() {
    block_on(async {
        let mut adapter_configs = HashMap::new();
        adapter_configs.insert(AdapterType::NativeQuic, adapter_specific_config(1));
        let config = AdapterConfig {
            adapter_configs,
            ..Default::default()
        };
        let mut manager = AdapterManager::new(config);
        let negotiation = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 1))
            .await
            .expect("negotiation should succeed");

        manager
            .start_session(
                negotiation.clone(),
                test_object_id("session-capacity-first"),
            )
            .await
            .expect("first session should fit configured capacity");
        let err = manager
            .start_session(negotiation, test_object_id("session-capacity-second"))
            .await
            .expect_err("second session should exceed configured capacity");

        assert_eq!(err.kind(), ErrorKind::AdmissionDenied);
        assert_eq!(manager.active_sessions.len(), 1);
    });
}

#[test]
fn caveat_reporting_flags_filter_reported_caveats() {
    block_on(async {
        let config = AdapterConfig {
            preferred_adapters: vec![AdapterType::TcpTlsFallback],
            caveat_reporting: CaveatReporting {
                report_performance: false,
                report_hol_blocking: false,
                report_diagnostic_limits: false,
                include_timing: false,
            },
            ..Default::default()
        };
        let mut manager = AdapterManager::new(config);

        let negotiation = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 1))
            .await
            .expect("TCP fallback should still negotiate");

        assert!(negotiation.performance_caveats.is_empty());
    });
}

#[test]
fn test_adapter_display() {
    assert_eq!(format!("{}", AdapterType::NativeQuic), "native-quic");
    assert_eq!(format!("{}", AdapterType::WebTransport), "webtransport");
    assert_eq!(
        format!("{}", AdapterType::MasqueConnectUdp),
        "masque-connect-udp"
    );
    assert_eq!(format!("{}", AdapterType::TcpTlsFallback), "tcp-tls-443");
}

#[test]
fn test_feature_support_display() {
    assert_eq!(format!("{}", FeatureSupport::Full), "full");
    assert_eq!(format!("{}", FeatureSupport::Partial), "partial");
    assert_eq!(format!("{}", FeatureSupport::Downgraded), "downgraded");
    assert_eq!(format!("{}", FeatureSupport::Unsupported), "unsupported");
}

fn controlled_clock(
    initial: SystemTime,
) -> (
    Arc<std::sync::Mutex<SystemTime>>,
    impl Fn() -> SystemTime + Send + Sync + 'static,
) {
    let clock = Arc::new(std::sync::Mutex::new(initial));
    let reader = Arc::clone(&clock);
    (clock, move || *reader.lock().expect("clock lock"))
}

#[test]
fn manager_same_instant_two_endpoints_pre_epoch_backward_clock_stale_and_exhaustion() {
    block_on(async {
        let fixed_instant = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_000);
        let (clock, clock_fn) = controlled_clock(fixed_instant);
        let mut manager = AdapterManager::with_clock(AdapterConfig::default(), clock_fn);
        let object_id = test_object_id("manager-same-instant-regression");

        let mut neg_a = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 1))
            .await
            .unwrap();
        neg_a.adapter_metadata.path_info.remote_endpoint = "edge-a.example.com:443".to_string();
        let mut neg_b = manager
            .negotiate_adapter(&[], TraceId::from_parts(1, 2))
            .await
            .unwrap();
        neg_b.adapter_metadata.path_info.remote_endpoint = "edge-b.example.com:443".to_string();

        let sess_a = manager
            .start_session(neg_a.clone(), object_id.clone())
            .await
            .unwrap();
        let sess_b = manager
            .start_session(neg_b, object_id.clone())
            .await
            .unwrap();
        assert_ne!(sess_a, sess_b);
        assert_eq!(manager.active_session_count(), 2);

        manager.record_session_activity(&sess_a, 111, 222).unwrap();
        manager.record_session_activity(&sess_b, 333, 444).unwrap();

        // Close session A; session B retains its endpoint and stats.
        let closed_a = manager.close_session(&sess_a).unwrap();
        assert_eq!(closed_a.stats.bytes_sent, 111);
        assert_eq!(manager.active_session_count(), 1);
        let live_b = manager.session(&sess_b).expect("sess_b must remain live");
        assert_eq!(
            live_b
                .negotiation
                .adapter_metadata
                .path_info
                .remote_endpoint,
            "edge-b.example.com:443"
        );
        assert_eq!(live_b.stats.bytes_sent, 333);
        assert_eq!(live_b.stats.bytes_received, 444);

        // Pre-epoch + backward clock jump for replacement session.
        let pre_epoch_1 = SystemTime::UNIX_EPOCH - Duration::from_secs(60);
        let pre_epoch_back = SystemTime::UNIX_EPOCH - Duration::from_secs(120);
        *clock.lock().unwrap() = pre_epoch_1;
        let neg_rep = manager
            .negotiate_adapter(&[], TraceId::from_parts(2, 1))
            .await
            .unwrap();
        assert_eq!(neg_rep.negotiated_at, pre_epoch_1);
        let replacement = manager
            .start_session(neg_rep, object_id.clone())
            .await
            .unwrap();
        assert_ne!(sess_a, replacement);
        manager
            .record_session_activity(&replacement, 555, 666)
            .unwrap();

        // Stale old handle cannot modify or close the replacement session.
        assert_eq!(
            manager
                .record_session_activity(&sess_a, 1, 1)
                .unwrap_err()
                .kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(
            manager.close_session(&sess_a).unwrap_err().kind(),
            ErrorKind::ConnectionLost
        );
        assert_eq!(manager.active_session_count(), 2);
        assert_eq!(manager.session(&replacement).unwrap().stats.bytes_sent, 555);

        // Close replacement after backward clock jump (must not panic).
        *clock.lock().unwrap() = pre_epoch_back;
        manager.close_session(&replacement).unwrap();
        assert_eq!(manager.active_session_count(), 1);

        // Collision refusal preserves existing entry and metrics.
        let object_hex = object_id.as_hex();
        let prefix = object_hex.get(..16).unwrap_or(object_hex.as_str());
        let colliding_id = format!(
            "adapter-{}-{:016x}-{prefix}",
            neg_a.selected_adapter, 10_u64
        );
        let mut sentinel_session = manager.session(&sess_b).unwrap().clone();
        sentinel_session.session_id = colliding_id.clone();
        sentinel_session.stats.bytes_sent = 9999;
        manager
            .active_sessions
            .insert(colliding_id.clone(), sentinel_session);
        manager.id_allocator.set_next(Some(10));
        let started_before = *manager
            .metrics()
            .sessions_by_adapter
            .get(&neg_a.selected_adapter)
            .unwrap();
        let collision_err = manager
            .start_session(neg_a.clone(), object_id.clone())
            .await
            .expect_err("occupied session slot must refuse cleanly");
        assert_eq!(collision_err.kind(), ErrorKind::Internal);
        assert_eq!(
            manager
                .metrics()
                .sessions_by_adapter
                .get(&neg_a.selected_adapter),
            Some(&started_before)
        );
        assert_eq!(
            manager.session(&colliding_id).unwrap().stats.bytes_sent,
            9999
        );

        // Allocator exhaustion: u64::MAX succeeds, subsequent start_session fails cleanly.
        manager.id_allocator.set_next(Some(u64::MAX));
        let final_id = manager
            .start_session(neg_a.clone(), object_id.clone())
            .await
            .unwrap();
        assert!(final_id.contains("ffffffffffffffff"));
        let started_at_max = *manager
            .metrics()
            .sessions_by_adapter
            .get(&neg_a.selected_adapter)
            .unwrap();
        let live_at_max = manager.active_session_count();

        let exhausted_err = manager
            .start_session(neg_a, object_id)
            .await
            .expect_err("exhausted session allocator must fail cleanly");
        assert_eq!(exhausted_err.kind(), ErrorKind::Internal);
        assert_eq!(manager.active_session_count(), live_at_max);
        assert_eq!(
            manager
                .metrics()
                .sessions_by_adapter
                .get(&AdapterType::NativeQuic),
            Some(&started_at_max)
        );
        assert!(manager.session(&final_id).is_some());
    });
}
