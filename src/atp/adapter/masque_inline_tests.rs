use super::*;
use futures_lite::future::block_on;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn test_masque_adapter_creation() {
    let config = MasqueConfig::default();
    let adapter = MasqueAdapter::new(config);

    assert_eq!(adapter.stats.active_tunnels, 0);
    assert_eq!(adapter.stats.total_tunnels_created, 0);
    assert!(adapter.tunnels.is_empty());
}

#[test]
fn test_tunnel_establishment() {
    block_on(async {
        let mut adapter = MasqueAdapter::new(MasqueConfig::default());
        let cx = Cx::for_testing();
        let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 8080);

        let tunnel_id = adapter.establish_tunnel(&cx, target_addr).await.unwrap();

        assert!(!tunnel_id.is_empty());
        assert_eq!(adapter.stats.active_tunnels, 1);
        assert_eq!(adapter.stats.total_tunnels_created, 1);
        assert!(adapter.tunnels.contains_key(&tunnel_id));
    });
}

#[test]
fn test_datagram_size_limits() {
    block_on(async {
        let mut adapter = MasqueAdapter::new(MasqueConfig {
            max_datagram_size: 1000,
            ..Default::default()
        });
        let cx = Cx::for_testing();
        let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 8080);

        let tunnel_id = adapter.establish_tunnel(&cx, target_addr).await.unwrap();

        // Test payload within limits
        let small_payload = vec![0u8; 500];
        assert!(
            adapter
                .send_datagram(&cx, &tunnel_id, &small_payload)
                .await
                .is_ok()
        );

        // Test payload exceeding limits
        let large_payload = vec![0u8; 1500];
        let result = adapter.send_datagram(&cx, &tunnel_id, &large_payload).await;
        assert!(matches!(result, Err(MasqueError::DatagramTooLarge { .. })));
    });
}

#[test]
fn test_tunnel_lifecycle() {
    block_on(async {
        let mut adapter = MasqueAdapter::new(MasqueConfig::default());
        let cx = Cx::for_testing();
        let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 8080);

        // Establish tunnel
        let tunnel_id = adapter.establish_tunnel(&cx, target_addr).await.unwrap();
        assert_eq!(adapter.stats.active_tunnels, 1);

        // Send some data
        let payload = vec![0u8; 100];
        adapter
            .send_datagram(&cx, &tunnel_id, &payload)
            .await
            .unwrap();

        // Close tunnel
        adapter.close_tunnel(&cx, &tunnel_id).await.unwrap();
        assert_eq!(adapter.stats.active_tunnels, 0);
        assert_eq!(adapter.stats.total_tunnels_closed, 1);
        assert!(!adapter.tunnels.contains_key(&tunnel_id));
    });
}

#[test]
fn test_tunnel_not_found_error() {
    block_on(async {
        let mut adapter = MasqueAdapter::new(MasqueConfig::default());
        let cx = Cx::for_testing();

        let result = adapter.send_datagram(&cx, "nonexistent", &[]).await;
        assert!(matches!(result, Err(MasqueError::TunnelNotFound { .. })));
    });
}

#[test]
fn test_health_check() {
    block_on(async {
        let adapter = MasqueAdapter::new(MasqueConfig::default());
        let cx = Cx::for_testing();

        let health = adapter.health_check(&cx).await.unwrap();

        assert!(health.proxy_reachable);
        assert!(!health.auth_valid); // No auth configured in default
        assert!(health.avg_latency > Duration::ZERO);
        assert_eq!(health.active_tunnels, 0);
    });
}

#[test]
fn test_overhead_tracking() {
    block_on(async {
        let mut adapter = MasqueAdapter::new(MasqueConfig::default());
        let cx = Cx::for_testing();
        let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 8080);

        let tunnel_id = adapter.establish_tunnel(&cx, target_addr).await.unwrap();

        // Send data and verify overhead tracking
        let payload = vec![0u8; 1000];
        adapter
            .send_datagram(&cx, &tunnel_id, &payload)
            .await
            .unwrap();

        assert!(adapter.stats.total_payload_bytes > 0);
        assert!(adapter.stats.total_overhead_bytes > 0);
        assert!(adapter.stats.current_overhead_ratio > 0.0);
        assert!(adapter.stats.current_overhead_ratio < 1.0);
    });
}

#[test]
fn test_receive_reads_queued_proxy_datagram() {
    block_on(async {
        let mut adapter = MasqueAdapter::new(MasqueConfig::default());
        let cx = Cx::for_testing();
        let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 8080);
        let tunnel_id = adapter.establish_tunnel(&cx, target_addr).await.unwrap();
        let inbound = vec![1, 2, 3, 4, 5];

        adapter
            .queue_inbound_datagram(&tunnel_id, inbound.clone())
            .unwrap();
        let received = adapter.receive_datagram(&cx, &tunnel_id).await.unwrap();

        assert_eq!(received, inbound);
        assert!(adapter.stats.total_payload_bytes >= 5);
    });
}

#[test]
fn test_receive_reports_empty_tunnel_queue() {
    block_on(async {
        let mut adapter = MasqueAdapter::new(MasqueConfig::default());
        let cx = Cx::for_testing();
        let target_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 8080);
        let tunnel_id = adapter.establish_tunnel(&cx, target_addr).await.unwrap();

        let result = adapter.receive_datagram(&cx, &tunnel_id).await;

        assert!(matches!(
            result,
            Err(MasqueError::NoDatagramAvailable { .. })
        ));
    });
}

#[test]
fn test_authentication_config() {
    block_on(async {
        let config = MasqueConfig {
            proxy_auth: Some(MasqueAuth::Bearer {
                token: "test-token".to_string(),
            }),
            ..Default::default()
        };

        let adapter = MasqueAdapter::new(config);
        let cx = Cx::for_testing();

        let health = adapter.health_check(&cx).await.unwrap();
        assert!(health.auth_valid);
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
fn masque_repeated_target_same_instant_and_two_endpoints_isolated() {
    block_on(async {
        let fixed_instant = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_000);
        let (_clock, clock_fn) = controlled_clock(fixed_instant);
        let mut adapter = MasqueAdapter::with_clock(MasqueConfig::default(), clock_fn);
        let cx = Cx::for_testing();
        let target_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 443);
        let target_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 8443);

        let t1 = adapter.establish_tunnel(&cx, target_a).await.unwrap();
        let t2 = adapter.establish_tunnel(&cx, target_a).await.unwrap();
        let t3 = adapter.establish_tunnel(&cx, target_b).await.unwrap();

        assert_ne!(t1, t2);
        assert_ne!(t1, t3);
        assert_ne!(t2, t3);
        assert_eq!(adapter.active_tunnel_count(), 3);
        assert_eq!(adapter.stats().active_tunnels, 3);
        assert_eq!(adapter.stats().total_tunnels_created, 3);

        adapter.send_datagram(&cx, &t1, b"out-1").await.unwrap();
        adapter.send_datagram(&cx, &t2, b"out-2").await.unwrap();
        adapter.send_datagram(&cx, &t3, b"out-3").await.unwrap();
        adapter
            .queue_inbound_datagram(&t1, b"in-1".to_vec())
            .unwrap();
        adapter
            .queue_inbound_datagram(&t2, b"in-2".to_vec())
            .unwrap();
        adapter
            .queue_inbound_datagram(&t3, b"in-3".to_vec())
            .unwrap();

        // Close tunnel 1; tunnel 2 (same target) and tunnel 3 (different target) stay intact.
        adapter.close_tunnel(&cx, &t1).await.unwrap();
        assert_eq!(adapter.active_tunnel_count(), 2);
        assert_eq!(adapter.stats().active_tunnels, 2);
        assert!(adapter.tunnel(&t1).is_none());

        assert_eq!(adapter.tunnel(&t2).unwrap().target_addr(), target_a);
        assert_eq!(adapter.tunnel(&t2).unwrap().outbound_frames().len(), 1);
        assert_eq!(adapter.receive_datagram(&cx, &t2).await.unwrap(), b"in-2");
        assert_eq!(adapter.tunnel(&t3).unwrap().target_addr(), target_b);
        assert_eq!(adapter.receive_datagram(&cx, &t3).await.unwrap(), b"in-3");
    });
}

#[test]
fn masque_pre_epoch_backward_clock_stale_handle_collision_and_exhaustion() {
    block_on(async {
        let pre_epoch_1 = SystemTime::UNIX_EPOCH - Duration::from_secs(45);
        let pre_epoch_back = SystemTime::UNIX_EPOCH - Duration::from_secs(90);
        let (clock, clock_fn) = controlled_clock(pre_epoch_1);
        let config = MasqueConfig {
            keepalive_interval: Duration::from_secs(10),
            ..Default::default()
        };
        let mut adapter = MasqueAdapter::with_clock(config, clock_fn);
        let cx = Cx::for_testing();
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 9000);

        let first = adapter.establish_tunnel(&cx, target).await.unwrap();
        assert_eq!(
            adapter.tunnel(&first).unwrap().established_at(),
            pre_epoch_1
        );

        // Backward clock jump must not panic or falsely idle-evict the live tunnel.
        *clock.lock().unwrap() = pre_epoch_back;
        adapter.cleanup_idle_tunnels(&cx).await;
        assert_eq!(adapter.active_tunnel_count(), 1);

        // Close first and establish a replacement for the exact same target.
        adapter.close_tunnel(&cx, &first).await.unwrap();
        let replacement = adapter.establish_tunnel(&cx, target).await.unwrap();
        assert_ne!(first, replacement);
        adapter
            .queue_inbound_datagram(&replacement, b"rep-datagram".to_vec())
            .unwrap();

        // Stale old handle must be safely refused on delivery and close.
        assert!(matches!(
            adapter.send_datagram(&cx, &first, b"stale").await,
            Err(MasqueError::TunnelNotFound { .. })
        ));
        assert!(matches!(
            adapter.receive_datagram(&cx, &first).await,
            Err(MasqueError::TunnelNotFound { .. })
        ));
        assert!(matches!(
            adapter.queue_inbound_datagram(&first, b"stale".to_vec()),
            Err(MasqueError::TunnelNotFound { .. })
        ));
        assert!(matches!(
            adapter.close_tunnel(&cx, &first).await,
            Err(MasqueError::TunnelNotFound { .. })
        ));
        assert_eq!(adapter.active_tunnel_count(), 1);
        assert_eq!(adapter.stats().active_tunnels, 1);
        assert_eq!(
            adapter.receive_datagram(&cx, &replacement).await.unwrap(),
            b"rep-datagram"
        );

        // Collision refusal preserves existing tunnel and counters.
        let colliding_id = format!("masque-{target}-{:016x}", 10_u64);
        let connect_request = ConnectUdpRequest::build(&adapter.config, target).unwrap();
        let proxy_stream_id = connect_request.context_id();
        adapter.tunnels.insert(
            colliding_id.clone(),
            MasqueTunnel {
                tunnel_id: colliding_id.clone(),
                target_addr: target,
                proxy_stream_id,
                connect_request,
                outbound_frames: VecDeque::new(),
                inbound_datagrams: VecDeque::from([b"sentinel-masque".to_vec()]),
                established_at: pre_epoch_back,
                last_activity: pre_epoch_back,
                bytes_sent: 0,
                bytes_received: 0,
                overhead_ratio: 0.15,
            },
        );
        adapter.stats.active_tunnels = adapter.tunnels.len();
        adapter.id_allocator.set_next(Some(10));
        let stats_before = adapter.stats().clone();
        let collision_err = adapter
            .establish_tunnel(&cx, target)
            .await
            .expect_err("occupied slot must refuse without overwriting");
        assert!(matches!(
            collision_err,
            MasqueError::TunnelEstablishmentFailed { .. }
        ));
        assert_eq!(
            adapter.stats().total_tunnels_created,
            stats_before.total_tunnels_created
        );
        assert_eq!(adapter.stats().active_tunnels, stats_before.active_tunnels);
        assert_eq!(
            adapter.stats().proxy_connection_failures,
            stats_before.proxy_connection_failures
        );
        assert_eq!(
            adapter
                .tunnel(&colliding_id)
                .unwrap()
                .inbound_datagrams()
                .front()
                .map(Vec::as_slice),
            Some(b"sentinel-masque".as_slice())
        );

        // Allocator exhaustion: u64::MAX succeeds, subsequent establish fails cleanly.
        adapter.id_allocator.set_next(Some(u64::MAX));
        let final_id = adapter.establish_tunnel(&cx, target).await.unwrap();
        assert!(final_id.ends_with("ffffffffffffffff"));
        let stats_at_max = adapter.stats().clone();
        let live_at_max = adapter.active_tunnel_count();

        let exhausted_err = adapter
            .establish_tunnel(&cx, target)
            .await
            .expect_err("exhausted allocator must fail cleanly");
        assert!(matches!(
            exhausted_err,
            MasqueError::TunnelEstablishmentFailed { .. }
        ));
        assert_eq!(adapter.active_tunnel_count(), live_at_max);
        assert_eq!(adapter.stats().active_tunnels, stats_at_max.active_tunnels);
        assert_eq!(
            adapter.stats().total_tunnels_created,
            stats_at_max.total_tunnels_created
        );
        assert_eq!(
            adapter.stats().proxy_connection_failures,
            stats_at_max.proxy_connection_failures
        );
        assert!(adapter.tunnel(&final_id).is_some());
    });
}
