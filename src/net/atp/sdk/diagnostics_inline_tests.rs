use super::*;
use crate::net::atp::sdk::{AtpSdk, SessionConfig};
use futures_lite::future::block_on;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

#[test]
fn path_diagnosis_basic() {
    crate::test_utils::init_test_logging();

    let cx = crate::cx::Cx::for_testing();

    block_on(async {
        let config = SessionConfig::default();
        let sdk = AtpSdk::new_in_process(config);

        let target_peer = PeerId::from_label("target_peer");
        let diagnosis = sdk.path_diagnose(&cx, target_peer).await.unwrap();

        assert_eq!(diagnosis.peer_id, target_peer);
        assert!(!diagnosis.path_candidates.is_empty());
        assert!(diagnosis.timestamp_nanos > 0);
    });

    crate::test_complete!("path_diagnosis_basic");
}

#[test]
fn path_quality_scoring() {
    let good_quality = PathQuality {
        rtt_ms: 20.0,
        packet_loss_percent: 0.1,
        bandwidth_bps: 100_000_000,
        jitter_ms: 1.0,
        reliability_score: 0.95,
    };

    let poor_quality = PathQuality {
        rtt_ms: 300.0,
        packet_loss_percent: 10.0,
        bandwidth_bps: 1_000_000,
        jitter_ms: 50.0,
        reliability_score: 0.5,
    };

    assert!(good_quality.overall_score() > poor_quality.overall_score());
    assert!(good_quality.is_acceptable());
    assert!(!poor_quality.is_acceptable());
}

#[test]
fn nat_traversal_assessment() {
    let nat_result = NatTraversalResult {
        local_nat_type: NatType::FullCone,
        remote_nat_type: Some(NatType::Symmetric),
        hole_punching_feasible: false,
        success_probability: 0.2,
        recommended_strategies: vec![NatStrategy::TurnRelay],
    };

    assert_eq!(nat_result.local_nat_type, NatType::FullCone);
    assert!(!nat_result.hole_punching_feasible);
    assert!(nat_result.success_probability < 0.5);
}

#[test]
fn diagnostic_warning_severity() {
    let info = DiagnosticWarning {
        severity: WarningSeverity::Info,
        category: WarningCategory::Performance,
        message: "Suboptimal path selected".to_string(),
        suggested_action: Some("Try alternative path".to_string()),
    };

    let critical = DiagnosticWarning {
        severity: WarningSeverity::Critical,
        category: WarningCategory::Connectivity,
        message: "No paths available".to_string(),
        suggested_action: Some("Check network configuration".to_string()),
    };

    assert!(critical.severity > info.severity);
}

#[test]
fn transfer_strategy_defaults() {
    let strategy = TransferStrategy::default();

    assert_eq!(strategy.primary_method, TransferMethod::DirectP2P);
    assert!(strategy.fallback_methods.contains(&TransferMethod::Relay));
    assert!(strategy.enable_compression);
    assert_eq!(strategy.parallel_streams, 1);
}

#[test]
fn path_monitoring() {
    crate::test_utils::init_test_logging();

    let cx = crate::cx::Cx::for_testing();

    block_on(async {
        use crate::net::atp::protocol::{
            CapabilityAction, CapabilityGrant, CapabilityGrantId, CapabilityScope,
            SessionContextKind,
        };

        let config = SessionConfig::default();
        let local_peer = config.local_peer;
        let sdk = AtpSdk::new_in_process(config);

        let peer = PeerId::from_label("test_peer");
        let session_options = crate::net::atp::sdk::SessionOptions::direct(peer).with_grants(vec![
            CapabilityGrant::new(
                CapabilityGrantId::from_label("path-monitoring"),
                peer,
                local_peer,
                [CapabilityAction::Read, CapabilityAction::Write],
                CapabilityScope::for_context(SessionContextKind::Direct),
            ),
        ]);
        let session = sdk.open_session(&cx, session_options).await.unwrap();

        let monitor = session.start_path_monitoring(&cx, 100).await.unwrap();
        assert!(monitor.last_diagnosis().is_none());
    });

    crate::test_complete!("path_monitoring");
}

/// What a [`version_1_server`] did.
struct Served {
    received: u32,
    answered: u32,
    /// Shortest time between the arrival of a packet and its answer.
    shortest_hold: Duration,
}

/// Answers QUIC packets like a server that speaks only version 1, `delay` after their arrival.
/// Every `lose`-th packet disappears before the server sees it.
fn version_1_server(delay: Duration, lose: Option<u32>) -> (SocketAddr, impl FnOnce() -> Served) {
    use crate::net::quic_core::{ConnectionId, encode_version_negotiation};

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind server");
    socket
        .set_read_timeout(Some(Duration::from_millis(1)))
        .expect("read timeout");
    let address = socket.local_addr().expect("server address");
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        let mut served = Served {
            received: 0,
            answered: 0,
            shortest_hold: Duration::MAX,
        };
        let mut arrivals = 0u32;
        let mut waiting = VecDeque::new();
        let mut buffer = [0u8; 2048];
        while !stopped.load(Ordering::SeqCst) {
            if let Ok((len, client)) = socket.recv_from(&mut buffer) {
                arrivals += 1;
                if lose.is_none_or(|every| arrivals % every != 0) {
                    served.received += 1;
                    let ids = |from: usize| ConnectionId::new(&buffer[from..from + 8]).unwrap();
                    assert_eq!((len, buffer[5], buffer[14]), (1200, 8, 8));
                    let mut answer = Vec::new();
                    encode_version_negotiation(ids(15), ids(6), &[1], &mut answer);
                    waiting.push_back((Instant::now(), client, answer));
                }
            }
            while waiting
                .front()
                .is_some_and(|(arrival, ..): &(Instant, _, _)| arrival.elapsed() >= delay)
            {
                let (arrival, client, answer) = waiting.pop_front().unwrap();
                served.shortest_hold = served.shortest_hold.min(arrival.elapsed());
                socket.send_to(&answer, client).expect("send answer");
                served.answered += 1;
            }
        }
        served
    });
    (address, move || {
        stop.store(true, Ordering::SeqCst);
        server.join().expect("server thread")
    })
}

fn measure(target: SocketAddr, config: &PathProbeConfig) -> PathMeasurement {
    let cx = Cx::for_testing();
    let sdk = AtpSdk::new_in_process(SessionConfig::default());
    let peer = PeerId::from_label("probed");
    match block_on(sdk.path_diagnose_addr_with(&cx, peer, target, config)) {
        AtpOutcome::Ok(measurement) => {
            assert_eq!((measurement.peer_id, measurement.target), (peer, target));
            measurement
        }
        other => panic!("expected a measurement, got {other:?}"),
    }
}

/// An address on which nothing listens any more.
fn closed_udp_port() -> SocketAddr {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    socket.local_addr().expect("address")
}

#[test]
fn delay_and_loss_of_a_path_are_measured() {
    let delay = Duration::from_millis(200);
    let (address, stop) = version_1_server(delay, None);
    let started = Instant::now();
    let measured = measure(address, &PathProbeConfig::quic());
    let elapsed = started.elapsed();
    let served = stop();

    assert_eq!(
        measured.reachability.value,
        Some(PathReachability::Answered)
    );
    assert_eq!(
        measured.reachability.method,
        PathProbeMethod::QuicVersionNegotiation
    );
    assert_eq!(measured.rtt.samples.sent, 5);
    assert_eq!(measured.rtt.samples.answered, served.answered);
    let rtt = measured.rtt.value.expect("round trips");
    assert!(rtt.min >= served.shortest_hold && served.shortest_hold >= delay);
    assert!(rtt.min <= rtt.median && rtt.median <= rtt.max && rtt.max <= elapsed);
    assert_eq!(measured.loss_percent.value, Some(0.0));

    let (address, stop) = version_1_server(Duration::ZERO, Some(10));
    let config = PathProbeConfig::quic()
        .with_packets(NonZeroU16::new(100).unwrap())
        .with_interval(Duration::from_millis(1))
        .with_answer_timeout(Duration::from_secs(3));
    let measured = measure(address, &config);
    let served = stop();
    let samples = measured.loss_percent.samples;
    assert_eq!((samples.sent, samples.answered), (100, served.answered));
    assert_eq!(served.answered, served.received);
    assert!(served.received <= 90, "every tenth packet was lost");
    assert_eq!(
        measured.loss_percent.value,
        Some(f64::from(100 - served.received))
    );
}

#[test]
fn silence_and_a_closed_port_are_told_apart() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let config = PathProbeConfig::quic().with_answer_timeout(Duration::from_millis(50));
    let measured = measure(silent.local_addr().unwrap(), &config);
    assert_eq!(
        measured.reachability.value,
        Some(PathReachability::NoAnswer)
    );
    assert_eq!(measured.reachability.samples.sent, 5);
    assert_eq!(measured.rtt.value, None);
    assert_eq!(measured.loss_percent.value, None);
    assert_eq!(measured.rtt.detail.as_deref(), Some("no answer"));

    for config in [PathProbeConfig::quic(), PathProbeConfig::tcp()] {
        let measured = measure(closed_udp_port(), &config);
        assert_eq!(
            measured.reachability.value,
            Some(PathReachability::NothingListens),
            "{config:?}"
        );
        assert_eq!(measured.rtt.value, None);
        assert_eq!(measured.loss_percent.value, None);
    }
}

#[test]
fn what_cannot_be_sent_is_not_measured() {
    // Without special permission nobody may send to the broadcast address.
    let nowhere = SocketAddr::from((Ipv4Addr::BROADCAST, 9));
    for config in [PathProbeConfig::quic(), PathProbeConfig::tcp()] {
        let config = config.with_stun_server(nowhere).with_relay(nowhere);
        let measured = measure(nowhere, &config);
        assert_eq!(measured.reachability.value, None);
        assert_eq!(measured.rtt.value, None);
        assert_eq!(measured.loss_percent.value, None);
        assert_eq!(measured.public_addr.value, None);
        assert_eq!(measured.relay.value, None);
        assert_eq!(measured.relay_rtt.value, None);
        for (samples, detail) in [
            (measured.rtt.samples, &measured.rtt.detail),
            (measured.public_addr.samples, &measured.public_addr.detail),
            (measured.relay.samples, &measured.relay.detail),
        ] {
            assert_eq!(samples, ProbeSamples::default());
            assert!(detail.is_some());
        }
    }
}

#[test]
fn a_tcp_probe_measures_no_loss_and_asks_only_named_servers() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let target = listener.local_addr().unwrap();
    let measured = measure(target, &PathProbeConfig::tcp());
    assert_eq!(
        measured.reachability.value,
        Some(PathReachability::Answered)
    );
    assert!(measured.rtt.value.is_some());
    assert_eq!(measured.loss_percent.value, None);
    assert_eq!(measured.public_addr.value, None);
    assert_eq!(measured.relay.value, None);

    // The first request is lost, the second one is answered with a public address.
    let public = SocketAddr::from(([203, 0, 113, 7], 4433));
    let stun = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    let stun_address = stun.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut request = [0u8; 64];
        stun.recv_from(&mut request).expect("first request");
        let (len, client) = stun.recv_from(&mut request).expect("second request");
        assert_eq!(len, 20);
        let cookie = [0x21, 0x12, 0xa4, 0x42];
        let mut answer = vec![0x01, 0x01, 0, 12];
        answer.extend_from_slice(&request[4..20]);
        answer.extend_from_slice(&[0x00, 0x20, 0, 8, 0, 1]);
        answer.extend_from_slice(&(public.port() ^ 0x2112).to_be_bytes());
        answer.extend([203u8, 0, 113, 7].iter().zip(cookie).map(|(a, b)| a ^ b));
        stun.send_to(&answer, client).expect("answer");
    });
    let relay = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let config = PathProbeConfig::tcp()
        .with_stun_server(stun_address)
        .with_relay(relay.local_addr().unwrap())
        .with_answer_timeout(Duration::from_secs(30));
    let measured = measure(target, &config);
    server.join().expect("STUN server");
    assert_eq!(measured.public_addr.value, Some(public));
    assert_eq!(measured.public_addr.samples.answered, 1);
    assert!(measured.public_addr.samples.sent >= 2);
    assert_eq!(measured.relay.value, Some(PathReachability::Answered));
    assert!(measured.relay_rtt.value.is_some());
}

#[test]
fn a_probe_accepts_only_its_own_answers() {
    use crate::net::quic_core::{ConnectionId, encode_version_negotiation};

    let cx = Cx::for_testing();
    let probe = QuicProbe::new(&cx);
    let packet = probe.packet(3);
    assert_eq!(packet.len(), QUIC_PROBE_LEN);
    let ProtectedHeaderPrefix::Long(header) = ProtectedHeaderPrefix::decode(&packet, 0).unwrap()
    else {
        panic!("expected a long header");
    };
    assert_eq!(header.packet_len(packet.len()), Ok(QUIC_PROBE_LEN));
    assert_eq!(probe.version & 0x0f0f_0f0f, 0x0a0a_0a0a);
    assert_eq!(packet[1..5], probe.version.to_be_bytes());

    let id = |bytes: &[u8]| ConnectionId::new(bytes).unwrap();
    let answer = |to: ConnectionId, from: ConnectionId| {
        let mut answer = Vec::new();
        encode_version_negotiation(to, from, &[1], &mut answer);
        probe.answered_by(&answer)
    };
    let (sent_to, sent_from) = (id(&packet[6..14]), id(&packet[15..23]));
    assert_eq!(answer(sent_from, sent_to), Some(3));
    assert_eq!(answer(sent_to, sent_from), None);
    assert_eq!(answer(id(&[0; 8]), sent_to), None);
    assert_eq!(answer(id(&[]), sent_to), None);
    assert_eq!(probe.answered_by(&packet), None);
    assert_eq!(probe.answered_by(&[]), None);
}

fn probe_runtime() -> crate::runtime::Runtime {
    crate::runtime::RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .enable_platform_reactor(true)
        .build()
        .expect("runtime")
}

#[test]
fn a_cancelled_probe_leaves_no_socket() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    silent
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("read timeout");
    let target = silent.local_addr().unwrap();
    let runtime = probe_runtime();
    let client = runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("task context");
        let mut probe = cx
            .spawn(move |cx| async move {
                let config = PathProbeConfig::quic().with_answer_timeout(Duration::from_secs(600));
                AtpSdk::new_in_process(SessionConfig::default())
                    .path_diagnose_addr_with(&cx, PeerId::from_label("silent"), target, &config)
                    .await
            })
            .expect("spawn probe");
        // All five packets have arrived, so the probe waits for answers now.
        let client = crate::runtime::spawn_blocking(move || {
            let mut buffer = [0u8; 2048];
            let mut client = None;
            for _ in 0..5 {
                client = Some(silent.recv_from(&mut buffer).expect("probe packet").1);
            }
            client.expect("client address")
        })
        .await;
        probe.abort();
        let outcome = probe.join(&cx).await;
        assert!(
            matches!(outcome, Ok(AtpOutcome::Cancelled(_))),
            "{outcome:?}"
        );
        client
    }));
    std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, client.port()))
        .expect("the port of the cancelled probe is free again");
}

fn monitor(target: SocketAddr, interval: Duration) -> PathAddrMonitor {
    PathAddrMonitor {
        peer_id: PeerId::from_label("monitored"),
        target,
        config: PathProbeConfig::tcp(),
        interval,
        last: None,
    }
}

#[test]
fn monitoring_repeats_the_probe_until_it_is_stopped_or_cancelled() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let target = listener.local_addr().unwrap();
    let cx = Cx::for_testing();
    let mut monitored = monitor(target, Duration::from_millis(1));
    assert!(monitored.last().is_none());
    let mut seen = Vec::new();
    let outcome = block_on(monitored.run(&cx, |measurement| {
        seen.push(measurement.clone());
        if seen.len() == 3 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }));
    assert!(matches!(outcome, AtpOutcome::Ok(())), "{outcome:?}");
    assert_eq!(seen.len(), 3);
    assert_eq!(monitored.last(), seen.last());
    assert!(
        seen.iter()
            .all(|measured| measured.reachability.value == Some(PathReachability::Answered))
    );

    let runtime = probe_runtime();
    let (measured, first) = std::sync::mpsc::channel();
    runtime.block_on(runtime.handle().spawn(async move {
        let cx = Cx::current().expect("task context");
        let mut task = cx
            .spawn(move |cx| async move {
                monitor(target, Duration::from_secs(3600))
                    .run(&cx, |_| {
                        measured.send(()).expect("test waits");
                        ControlFlow::Continue(())
                    })
                    .await
            })
            .expect("spawn monitor");
        crate::runtime::spawn_blocking(move || first.recv().expect("first measurement")).await;
        task.abort();
        let outcome = task.join(&cx).await;
        assert!(
            matches!(outcome, Ok(AtpOutcome::Cancelled(_))),
            "{outcome:?}"
        );
    }));
}
