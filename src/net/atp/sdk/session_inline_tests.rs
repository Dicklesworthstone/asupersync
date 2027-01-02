use super::*;
use crate::cx::Cx;
use crate::net::atp::protocol::{CapabilityGrantId, CapabilityScope};
use futures_lite::future::block_on;

fn grant_for_direct_peer(issuer: PeerId, subject: PeerId, label: &str) -> CapabilityGrant {
    CapabilityGrant::new(
        CapabilityGrantId::from_label(label),
        issuer,
        subject,
        [CapabilityAction::Read, CapabilityAction::Write],
        CapabilityScope::for_context(SessionContextKind::Direct),
    )
}

fn granted_direct_options(local_peer: PeerId, remote_peer: PeerId, label: &str) -> SessionOptions {
    SessionOptions::direct(remote_peer).with_grants(vec![grant_for_direct_peer(
        remote_peer,
        local_peer,
        label,
    )])
}

fn reachable_daemon_endpoint() -> (std::net::TcpListener, String) {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback daemon placeholder");
    let endpoint = listener
        .local_addr()
        .expect("read loopback daemon placeholder address")
        .to_string();
    (listener, endpoint)
}

async fn in_process_session(cx: &Cx, label: &str) -> AtpSession {
    let config = SessionConfig::default();
    let local_peer = config.local_peer;
    let sdk = AtpSdk::new_in_process(config);
    let peer = PeerId::from_label(label);
    sdk.open_session(cx, granted_direct_options(local_peer, peer, label))
        .await
        .unwrap()
}

#[test]
fn session_options_construction() {
    let peer = PeerId::from_label("test_peer");

    let direct = SessionOptions::direct(peer);
    assert_eq!(direct.context, SessionContextKind::Direct);
    assert!(
        direct
            .required_capabilities
            .contains(&CapabilityAction::Write)
    );

    let relay = SessionOptions::relay(peer);
    assert_eq!(relay.context, SessionContextKind::Relay);
    assert!(
        relay
            .required_capabilities
            .contains(&CapabilityAction::Relay)
    );

    let mailbox = SessionOptions::mailbox(peer);
    assert_eq!(mailbox.context, SessionContextKind::Mailbox);
    assert!(
        mailbox
            .required_capabilities
            .contains(&CapabilityAction::Mailbox)
    );

    let swarm = SessionOptions::swarm(peer);
    assert_eq!(swarm.context, SessionContextKind::Swarm);
    assert!(
        swarm
            .required_capabilities
            .contains(&CapabilityAction::Seed)
    );
}

#[test]
fn session_options_with_manifest() {
    let peer = PeerId::from_label("test_peer");
    let manifest_root = [42u8; 32];

    let options = SessionOptions::direct(peer).with_manifest_root(manifest_root);
    assert_eq!(options.manifest_root, Some(manifest_root));
}

#[test]
fn transfer_nonce_uses_full_context_entropy() {
    let cx = Cx::for_testing();
    let nonce = generate_transfer_nonce(&cx);

    let mut weak_expansion = [0u8; 32];
    let weak_seed = cx.random_u64();
    for (i, byte) in weak_expansion.iter_mut().enumerate() {
        *byte = weak_seed.wrapping_add(i as u64) as u8;
    }

    assert!(!nonce.is_zero());
    assert_ne!(nonce.as_bytes(), &weak_expansion);
    assert_ne!(nonce, generate_transfer_nonce(&cx));
}

#[test]
fn in_process_session_creation() {
    block_on(async {
        let config = SessionConfig::default();
        let local_peer = config.local_peer;
        let sdk = AtpSdk::new_in_process(config);

        let cx = Cx::for_testing();
        let peer = PeerId::from_label("remote_peer");
        let options = granted_direct_options(local_peer, peer, "sdk-session-grant");

        let session = sdk.open_session(&cx, options).await;
        assert!(session.is_ok());

        if let AtpOutcome::Ok(session) = session {
            assert_eq!(session.remote_peer(), peer);
            assert_eq!(session.context(), SessionContextKind::Direct);
            assert_eq!(session.session.accepted_grants.len(), 1);
            assert_ne!(session.session.transcript_hash.0, [0u8; 32]);
            assert_ne!(session.proof().transcript_hash, "0000000000000000");
        }
    });
}

/// br-asupersync-t1fblr.1: no transport compresses, so the default
/// `enable_compression = true` must not make the session claim it.
#[test]
fn in_process_session_does_not_claim_unimplemented_compression() {
    block_on(async {
        assert!(SessionConfig::default().enable_compression);
        let cx = Cx::for_testing();
        let session = in_process_session(&cx, "no-compression-claim").await;
        assert!(!session.has_feature(AtpFeature::Compression));
        assert!(session.has_feature(AtpFeature::EncryptionPolicy));
        assert!(session.has_feature(AtpFeature::ProofBundles));
    });
}

#[test]
fn in_process_session_rejects_empty_grants() {
    block_on(async {
        let config = SessionConfig::default();
        let sdk = AtpSdk::new_in_process(config);

        let cx = Cx::for_testing();
        let peer = PeerId::from_label("remote_peer");
        let result = sdk.open_session(&cx, SessionOptions::direct(peer)).await;

        match result {
            AtpOutcome::Err(AtpError::Protocol(_)) => {}
            other => panic!("empty grants must not negotiate a session: {other:?}"),
        }
    });
}

#[test]
fn daemon_session_creation_fails() {
    block_on(async {
        let config = SessionConfig::default();
        let sdk = AtpSdk::new_daemon_delegated(
            config,
            "localhost:8080".to_string(),
            Some("token".to_string()),
        );

        let cx = Cx::for_testing();
        let peer = PeerId::from_label("remote_peer");
        let options = SessionOptions::direct(peer);

        let session = sdk.open_session(&cx, options).await;
        assert!(session.is_err()); // No daemon service is listening for this test endpoint.
    });
}

#[test]
fn daemon_session_creation_reachable_stub_uses_asup_e701() {
    block_on(async {
        let (_listener, endpoint) = reachable_daemon_endpoint();
        let config = SessionConfig::default();
        let sdk = AtpSdk::new_daemon_delegated(config, endpoint, Some("token".to_string()));

        let cx = Cx::for_testing();
        let peer = PeerId::from_label("remote_peer");
        let options = SessionOptions::direct(peer);

        let session = sdk.open_session(&cx, options).await;
        match session {
            AtpOutcome::Err(AtpError::Protocol(ProtocolError::NotImplemented)) => {}
            other => panic!(
                "reachable daemon-delegated session stub must fail closed with ASUP-E701: {other:?}"
            ),
        }
    });
}

/// The public calls of `source` that take a context and answer with an
/// [`AtpOutcome`], as `Type::function`.
fn calls_with_a_context(source: &str) -> std::collections::BTreeSet<String> {
    let mut calls = std::collections::BTreeSet::new();
    for block in source.split("\nimpl").skip(1) {
        let owner = block
            .split_once('{')
            .map_or(block, |(header, _)| header)
            .trim();
        for item in block.split("\n    pub ").skip(1) {
            let signature = item.split_once('{').map_or(item, |(head, _)| head);
            let Some(function) = signature
                .trim_start_matches("const ")
                .trim_start_matches("async ")
                .strip_prefix("fn ")
            else {
                continue;
            };
            if signature.contains("cx: &Cx") && signature.contains("-> AtpOutcome<") {
                let name = function
                    .split(['(', '<'])
                    .next()
                    .expect("a function has a name");
                calls.insert(format!("{owner}::{name}"));
            }
        }
    }
    calls
}

/// br-asupersync-bi2462.358: a call that is made with a cancelled context says
/// that it was cancelled, and why. Seven of these calls answered "operating
/// system error", and a bonded transfer always gave the same made-up reason.
///
/// Every public call of the SDK modules has to be here. `object.rs` has its own
/// test, `filesystem_object_store_cancelled_context_has_no_effects`.
#[test]
fn every_call_with_a_cancelled_context_reports_its_reason() {
    use crate::net::atp::sdk::{
        BondedTransfer, PathProbeConfig, StreamConfig, TransferDestination, TransferId,
        TransferOptions, TransferRequest, TransferSource,
    };
    use crate::types::CancelReason;
    use std::ops::ControlFlow;
    use std::time::Duration;

    /// These never look at their context.
    const NOT_CANCELLABLE: &[(&str, &str)] = &[(
        "AtpSdk::path_diagnose",
        "an estimate from the local interfaces, without any waiting",
    )];

    const REASON: &str = "the caller of the SDK stopped";

    fn said<T>(outcome: AtpOutcome<T>) -> String {
        match outcome {
            AtpOutcome::Ok(_) => "ok".to_string(),
            AtpOutcome::Err(error) => format!("error {error:?}"),
            AtpOutcome::Cancelled(reason) if reason == CancelReason::user(REASON) => {
                "the reason".to_string()
            }
            AtpOutcome::Cancelled(reason) => format!("another reason {reason:?}"),
            AtpOutcome::Panicked(payload) => format!("panic {payload:?}"),
        }
    }

    let directory = tempfile::tempdir().expect("directory for the transfers");
    let file = directory.path().join("payload.bin");
    std::fs::write(&file, b"payload").expect("write the payload");
    let target: std::net::SocketAddr = "127.0.0.1:9".parse().expect("loopback address");
    let options = TransferOptions::default;
    let destination = || TransferDestination::File {
        path: directory.path().join("received.bin"),
    };
    let bonded = |transfer: BondedTransfer| {
        transfer
            .allow_unauthenticated_lab(true)
            .udp_bind("127.0.0.1")
    };

    let live = Cx::for_testing();
    let cx = Cx::for_testing();
    cx.set_cancel_reason(CancelReason::user(REASON));
    assert!(cx.checkpoint().is_err(), "the context is cancelled");

    let daemon = SdkMode::DaemonDelegated {
        daemon_endpoint: target.to_string(),
        auth_token: None,
    };
    let mut answers = Vec::new();
    block_on(async {
        for mode in [SdkMode::InProcess, daemon] {
            let mut sdk = AtpSdk::new_in_process(SessionConfig::default());
            sdk.mode = mode.clone();
            let mut session = in_process_session(&live, "cancelled-calls").await;
            session.mode = mode.clone();
            let peer = session.remote_peer();
            let mut answer = |call: &'static str, said: String| {
                answers.push((call, format!("{mode:?}"), said));
            };

            answer(
                "AtpSdk::open_session",
                said(sdk.open_session(&cx, SessionOptions::direct(peer)).await),
            );
            answer("AtpSession::close", said(session.close(&cx).await));

            answer(
                "AtpSession::create_writer",
                said(session.create_writer(&cx, StreamConfig::default()).await),
            );
            answer(
                "AtpSession::create_reader",
                said(session.create_reader(&cx, StreamConfig::default()).await),
            );

            let request = TransferRequest {
                source: TransferSource::File { path: file.clone() },
                destination: destination(),
                options: options(),
            };
            answer(
                "AtpSession::send_object",
                said(session.send_object(&cx, request).await),
            );
            answer(
                "AtpSession::receive_object",
                said(session.receive_object(&cx, destination(), options()).await),
            );
            answer(
                "AtpSession::sync_tree",
                said(
                    session
                        .sync_tree(&cx, directory.path(), "remote", options())
                        .await,
                ),
            );
            answer(
                "AtpSession::stream_large_buffer",
                said(
                    session
                        .stream_large_buffer(&cx, vec![1; 8], destination(), options())
                        .await,
                ),
            );
            answer(
                "AtpSession::verify_object",
                said(session.verify_object(&cx, &file, None).await),
            );
            let id = TransferId::new("transfer");
            answer(
                "AtpSession::resume_transfer",
                said(session.resume_transfer(&cx, &id, "checkpoint").await),
            );
            answer(
                "AtpSession::cancel_transfer",
                said(session.cancel_transfer(&cx, &id, None).await),
            );

            answer(
                "AtpSdk::path_diagnose_addr",
                said(sdk.path_diagnose_addr(&cx, peer, target).await),
            );
            let probes = PathProbeConfig::default();
            answer(
                "AtpSdk::path_diagnose_addr_with",
                said(
                    sdk.path_diagnose_addr_with(&cx, peer, target, &probes)
                        .await,
                ),
            );
            answer(
                "AtpSession::start_path_monitoring",
                said(session.start_path_monitoring(&cx, 0).await),
            );
            let mut monitor = session
                .start_path_monitoring(&live, 0)
                .await
                .expect("a live context starts the estimate");
            answer("PathMonitor::tick", said(monitor.tick(&cx).await));
            answer(
                "PathMonitor::run_until_stopped",
                said(monitor.run_until_stopped(&cx).await),
            );
            let mut monitor =
                session.start_path_monitoring_addr(target, probes, Duration::from_millis(1));
            answer("PathAddrMonitor::tick", said(monitor.tick(&cx).await));
            answer(
                "PathAddrMonitor::run",
                said(monitor.run(&cx, |_| ControlFlow::Break(())).await),
            );

            let received = directory.path().join("received");
            let receive = bonded(BondedTransfer::receive(&received, &file));
            answer("BondedTransfer::run", said(receive.run(&cx).await));
            let donate = bonded(BondedTransfer::donate(&file, target));
            answer("BondedTransfer::run", said(donate.run(&cx).await));
            // No runtime accepts this task, because its caller is cancelled.
            let receive = bonded(BondedTransfer::receive(&received, &file));
            answer("BondedTransfer::spawn", said(receive.spawn(&cx)));
        }
    });

    let wrong: Vec<_> = answers
        .iter()
        .filter(|(_, _, said)| said != "the reason")
        .collect();
    assert!(wrong.is_empty(), "calls that hide the reason: {wrong:#?}");

    let listed: std::collections::BTreeSet<String> = answers
        .iter()
        .map(|(call, _, _)| (*call).to_string())
        .chain(NOT_CANCELLABLE.iter().map(|(call, _)| (*call).to_string()))
        .collect();
    let mut existing = std::collections::BTreeSet::new();
    for source in [
        include_str!("bonded.rs"),
        include_str!("diagnostics.rs"),
        include_str!("session.rs"),
        include_str!("stream.rs"),
        include_str!("transfer.rs"),
    ] {
        existing.extend(calls_with_a_context(source));
    }
    assert_eq!(
        listed, existing,
        "every public call that takes a context belongs into this test"
    );
}

#[test]
fn daemon_session_close_distinguishes_offline_from_unwired_stub() {
    block_on(async {
        let cx = Cx::for_testing();
        let (offline_listener, offline_endpoint) = reachable_daemon_endpoint();
        drop(offline_listener);
        let mut offline_session = in_process_session(&cx, "daemon-close-offline").await;
        offline_session.mode = SdkMode::DaemonDelegated {
            daemon_endpoint: offline_endpoint,
            auth_token: Some("token".to_string()),
        };
        match offline_session.close(&cx).await {
            AtpOutcome::Err(AtpError::Daemon(
                crate::net::atp::protocol::DaemonError::DaemonOffline,
            )) => {}
            other => panic!("offline daemon close must report DaemonOffline: {other:?}"),
        }

        let (_listener, endpoint) = reachable_daemon_endpoint();
        let mut reachable_session = in_process_session(&cx, "daemon-close-reachable").await;
        reachable_session.mode = SdkMode::DaemonDelegated {
            daemon_endpoint: endpoint,
            auth_token: Some("token".to_string()),
        };
        match reachable_session.close(&cx).await {
            AtpOutcome::Err(AtpError::Protocol(ProtocolError::NotImplemented)) => {}
            other => panic!(
                "reachable daemon-delegated close stub must fail closed with ASUP-E701: {other:?}"
            ),
        }
    });
}
