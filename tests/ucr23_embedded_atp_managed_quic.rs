//! FrankenOS UCR-23 qualification suite:
//! Embeddable, caller-budgeted ATP transfers on a shared `ManagedQuicEndpoint`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use asupersync::cx::Cx;
use asupersync::net::atp::embedded::{
    ATP_EMBEDDED_PROTOCOL_V1, CallerTransferBudget, EmbeddedAtpEndpoint, EmbeddedAtpError,
    EmbeddedPeerId, ExternalTransferSigner, HmacManifestSigner, PeerGrant, ProtocolVersionRange,
    RetirementOwner, TransferTerminalOutcome,
};
use asupersync::net::quic_core::ConnectionId;
use asupersync::net::quic_native::{ManagedEndpointConfig, ManagedQuicEndpoint};
use asupersync::runtime::RuntimeBuilder;

fn loopback_any() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn synthetic_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i.wrapping_mul(29) ^ (i >> 2)) as u8))
        .collect()
}

#[test]
fn ucr23_two_peers_one_endpoint_refused_version_and_oversize_grant_isolation() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let task = runtime.handle().spawn(async {
        let cx = Cx::current().expect("runtime task Cx");
        let signing_key = [0xA5u8; 32];

        // Shared hub endpoint serving TWO peers on ONE ManagedQuicEndpoint.
        let hub_quic = ManagedQuicEndpoint::bind(
            &cx,
            loopback_any(),
            ManagedEndpointConfig {
                is_server: true,
                max_connections: 8,
                packet_batch_size: 32,
                ..ManagedEndpointConfig::default()
            },
        )
        .await
        .expect("bind hub ManagedQuicEndpoint");

        // Peer 1 and Peer 2 endpoints.
        let peer1_quic = ManagedQuicEndpoint::bind(
            &cx,
            loopback_any(),
            ManagedEndpointConfig {
                is_server: false,
                max_connections: 4,
                packet_batch_size: 32,
                ..ManagedEndpointConfig::default()
            },
        )
        .await
        .expect("bind peer1 ManagedQuicEndpoint");
        let peer2_quic = ManagedQuicEndpoint::bind(
            &cx,
            loopback_any(),
            ManagedEndpointConfig {
                is_server: false,
                max_connections: 4,
                packet_batch_size: 32,
                ..ManagedEndpointConfig::default()
            },
        )
        .await
        .expect("bind peer2 ManagedQuicEndpoint");

        let hub_budget = CallerTransferBudget {
            total_memory_budget_bytes: 4096,
            per_transfer_overhead_bytes: 512,
            max_send_queue_depth: 16,
            max_concurrent_transfers: 4,
            max_chunk_payload_bytes: 512,
        };
        assert_eq!(hub_budget.max_accepted_transfer_bytes(), 3584);

        let mut hub = EmbeddedAtpEndpoint::new(
            hub_quic,
            HmacManifestSigner::new("hub-signer", signing_key),
            ProtocolVersionRange::default(),
            hub_budget.clone(),
        )
        .expect("create hub embedded endpoint");
        assert_eq!(hub.retirement_owner(), RetirementOwner::CallerDriven);

        let mut peer1 = EmbeddedAtpEndpoint::new(
            peer1_quic,
            HmacManifestSigner::new("peer1-signer", signing_key),
            ProtocolVersionRange::default(),
            hub_budget.clone(),
        )
        .expect("create peer1 embedded endpoint");
        let mut peer2 = EmbeddedAtpEndpoint::new(
            peer2_quic,
            HmacManifestSigner::new("peer2-signer", signing_key),
            ProtocolVersionRange::default(),
            hub_budget,
        )
        .expect("create peer2 embedded endpoint");

        let hub_addr = hub.local_addr();
        let peer1_addr = peer1.local_addr();
        let peer2_addr = peer2.local_addr();

        // 1. Refused protocol version fails closed BEFORE creating route or allocating state.
        let bad_versions = ProtocolVersionRange::new(9, 10).expect("v9..=10");
        let refused = hub
            .register_peer(
                &cx,
                EmbeddedPeerId(99),
                ConnectionId::new(&[9, 9, 9, 9]).expect("cid"),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 65000),
                bad_versions,
                PeerGrant {
                    max_bytes: 2048,
                    max_inflight_transfers: 2,
                },
            )
            .await;
        assert!(matches!(
            refused,
            Err(EmbeddedAtpError::VersionRefused { .. })
        ));
        assert_eq!(
            hub.managed_endpoint().connection_stats().active_connections,
            0
        );
        assert_eq!(hub.budget_snapshot().reserved_bytes, 0);

        // 2. Register TWO peers on the SAME ManagedQuicEndpoint with isolated grants.
        let grant_each = PeerGrant {
            max_bytes: 2048,
            max_inflight_transfers: 2,
        };
        let v1 = hub
            .register_peer(
                &cx,
                EmbeddedPeerId(1),
                ConnectionId::new(&[1, 1, 1, 1]).expect("cid1"),
                peer1_addr,
                ProtocolVersionRange::default(),
                grant_each,
            )
            .await
            .expect("register peer 1");
        let v2 = hub
            .register_peer(
                &cx,
                EmbeddedPeerId(2),
                ConnectionId::new(&[2, 2, 2, 2]).expect("cid2"),
                peer2_addr,
                ProtocolVersionRange::default(),
                grant_each,
            )
            .await
            .expect("register peer 2");
        assert_eq!(v1, ATP_EMBEDDED_PROTOCOL_V1);
        assert_eq!(v2, ATP_EMBEDDED_PROTOCOL_V1);
        assert_eq!(
            hub.managed_endpoint().connection_stats().active_connections,
            2
        );

        peer1
            .register_peer(
                &cx,
                EmbeddedPeerId(100),
                ConnectionId::new(&[1, 1, 1, 1]).expect("cid1"),
                hub_addr,
                ProtocolVersionRange::default(),
                grant_each,
            )
            .await
            .expect("peer1 register hub");
        peer2
            .register_peer(
                &cx,
                EmbeddedPeerId(100),
                ConnectionId::new(&[2, 2, 2, 2]).expect("cid2"),
                hub_addr,
                ProtocolVersionRange::default(),
                grant_each,
            )
            .await
            .expect("peer2 register hub");

        // 3. Oversize transfer above caller-derived ceiling (3584 bytes) MUST fail
        // closed without allocating state or consuming peer 2's grant!
        let oversize = synthetic_bytes(0xEE, hub.max_accepted_transfer_bytes() + 1);
        let oversize_err = hub.start_send(&cx, EmbeddedPeerId(1), &oversize);
        assert!(matches!(
            oversize_err,
            Err(EmbeddedAtpError::ExceedsCallerCeiling { .. })
        ));
        assert_eq!(hub.budget_snapshot().reserved_bytes, 0);
        assert_eq!(hub.budget_snapshot().active_transfers, 0);
        assert_eq!(
            hub.peer_budget_snapshot(EmbeddedPeerId(1))
                .expect("p1 snap")
                .reserved_bytes,
            0
        );
        assert_eq!(
            hub.peer_budget_snapshot(EmbeddedPeerId(2))
                .expect("p2 snap")
                .reserved_bytes,
            0
        );

        // Also reject payload exceeding peer 1's isolated grant (2048 - 512 = 1536 bytes)
        // without touching peer 2's grant.
        let peer1_over_grant = synthetic_bytes(0xDD, 1600);
        let grant_err = hub.start_send(&cx, EmbeddedPeerId(1), &peer1_over_grant);
        assert!(matches!(
            grant_err,
            Err(EmbeddedAtpError::BudgetExhausted { .. })
        ));
        assert_eq!(
            hub.peer_budget_snapshot(EmbeddedPeerId(2))
                .expect("p2 snap")
                .reserved_bytes,
            0
        );

        // 4. Both peers complete live real-UDP transfers through the ONE shared ManagedQuicEndpoint.
        let msg_1 = synthetic_bytes(0x11, 1024);
        let msg_2 = synthetic_bytes(0x22, 900);
        let h1 = hub
            .start_send(&cx, EmbeddedPeerId(1), &msg_1)
            .expect("start send to peer 1");
        let h2 = hub
            .start_send(&cx, EmbeddedPeerId(2), &msg_2)
            .expect("start send to peer 2");
        let t1 = h1.transfer_id();
        let t2 = h2.transfer_id();

        // Caller-driven turns pump real UDP datagrams on ManagedQuicEndpoint.
        for _ in 0..8 {
            hub.drive_once(&cx, 16, 16).await.expect("hub drive");
            peer1.drive_once(&cx, 16, 16).await.expect("peer1 drive");
            peer2.drive_once(&cx, 16, 16).await.expect("peer2 drive");
            if hub.transfer_outcome(t1).is_some() && hub.transfer_outcome(t2).is_some() {
                break;
            }
        }

        // Verify real UDP packets actually flowed on the shared ManagedQuicEndpoint.
        let hub_metrics = hub.managed_endpoint().udp_metrics();
        assert!(
            hub_metrics
                .packets_sent
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 6
        );
        assert!(
            hub_metrics
                .packets_received
                .load(std::sync::atomic::Ordering::Relaxed)
                >= 2
        );

        assert!(matches!(
            hub.transfer_outcome(t1),
            Some(TransferTerminalOutcome::Completed {
                bytes_transferred: 1024,
                ..
            })
        ));
        assert!(matches!(
            hub.transfer_outcome(t2),
            Some(TransferTerminalOutcome::Completed {
                bytes_transferred: 900,
                ..
            })
        ));
        assert_eq!(hub.terminal_outcome_count(t1), 1);
        assert_eq!(hub.terminal_outcome_count(t2), 1);

        // Peer 1 and Peer 2 received exact verified payloads.
        let p1_ids = peer1.completed_inbound_ids();
        let p2_ids = peer2.completed_inbound_ids();
        assert_eq!(p1_ids.len(), 1);
        assert_eq!(p2_ids.len(), 1);
        assert_eq!(
            peer1
                .take_completed_inbound(p1_ids[0])
                .expect("p1 payload")
                .payload,
            msg_1
        );
        assert_eq!(
            peer2
                .take_completed_inbound(p2_ids[0])
                .expect("p2 payload")
                .payload,
            msg_2
        );

        // Capacity MUST remain held until explicit retirement!
        assert!(hub.budget_snapshot().pending_retirement_bytes > 0);
        h1.disarm();
        h2.disarm();
        hub.retire_transfer(t1).expect("retire t1");
        hub.retire_transfer(t2).expect("retire t2");
        assert_eq!(hub.budget_snapshot().reserved_bytes, 0);
        assert_eq!(hub.budget_snapshot().pending_retirement_transfers, 0);

        peer1.drain_retired();
        peer2.drain_retired();
        assert_eq!(peer1.budget_snapshot().reserved_bytes, 0);
        assert_eq!(peer2.budget_snapshot().reserved_bytes, 0);

        hub.shutdown(&cx).await.expect("hub shutdown");
        peer1.shutdown(&cx).await.expect("peer1 shutdown");
        peer2.shutdown(&cx).await.expect("peer2 shutdown");
    });
    runtime.block_on(task);
}

#[test]
fn ucr23_full_queue_dropped_completion_declined_signature_and_cancelled_retirement() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    let task = runtime.handle().spawn(async {
        let cx = Cx::current().expect("runtime task Cx");
        let key = [0x5Au8; 32];

        // 1. Full bounded send queue + dropped completion + cancelled transfer.
        let quic = ManagedQuicEndpoint::bind(
            &cx,
            loopback_any(),
            ManagedEndpointConfig {
                is_server: false,
                max_connections: 4,
                packet_batch_size: 16,
                ..ManagedEndpointConfig::default()
            },
        )
        .await
        .expect("bind quic");
        let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 64123);

        // Tight send queue: 3 packets total (manifest + 2 chunks for a 512-byte payload @ 256B chunks).
        let budget = CallerTransferBudget {
            total_memory_budget_bytes: 8192,
            per_transfer_overhead_bytes: 256,
            max_send_queue_depth: 3,
            max_concurrent_transfers: 4,
            max_chunk_payload_bytes: 256,
        };
        let mut ep = EmbeddedAtpEndpoint::new(
            quic,
            HmacManifestSigner::new("strict-signer", key).with_max_signed_payload_bytes(700),
            ProtocolVersionRange::default(),
            budget,
        )
        .expect("create ep");
        ep.register_peer(
            &cx,
            EmbeddedPeerId(1),
            ConnectionId::new(&[7, 7, 7, 7]).expect("cid"),
            peer_addr,
            ProtocolVersionRange::default(),
            PeerGrant {
                max_bytes: 8192,
                max_inflight_transfers: 4,
            },
        )
        .await
        .expect("register peer");

        // Fill the 3-slot send queue with transfer 1 (1 manifest + 2 chunks = 3 packets).
        let h_drop = ep
            .start_send(&cx, EmbeddedPeerId(1), &synthetic_bytes(0x01, 512))
            .expect("admit transfer 1");
        let t_drop = h_drop.transfer_id();
        assert_eq!(ep.budget_snapshot().available_send_slots, 0);

        // 1a. Full queue MUST reject transfer 2 before charging any budget!
        let reserved_before = ep.budget_snapshot().reserved_bytes;
        let full_err = ep.start_send(&cx, EmbeddedPeerId(1), &synthetic_bytes(0x02, 128));
        assert!(matches!(
            full_err,
            Err(EmbeddedAtpError::SendQueueFull { .. })
        ));
        assert_eq!(ep.budget_snapshot().reserved_bytes, reserved_before);

        // 1b. Drop completion handle WITHOUT disarming -> drive_once transitions to
        // DroppedCompletion, purges unsent packets, and HOLDS capacity until retirement!
        drop(h_drop);
        let turn = ep.drive_once(&cx, 8, 8).await.expect("drive after drop");
        assert_eq!(turn.newly_terminal, 1);
        assert_eq!(
            turn.packets_sent, 0,
            "dropped transfer must not flush unsent packets"
        );
        assert!(matches!(
            ep.transfer_outcome(t_drop),
            Some(TransferTerminalOutcome::DroppedCompletion { .. })
        ));
        assert_eq!(ep.terminal_outcome_count(t_drop), 1);
        // Capacity MUST NOT have returned yet!
        assert_eq!(ep.budget_snapshot().reserved_bytes, 512 + 256);
        assert_eq!(ep.budget_snapshot().pending_retirement_bytes, 512 + 256);
        assert_eq!(ep.budget_snapshot().pending_retirement_transfers, 1);

        // Second cancel on already-terminal dropped transfer MUST NOT produce a second outcome!
        ep.cancel_transfer(t_drop, "late cancel")
            .expect("idempotent cancel on terminal transfer");
        assert_eq!(ep.terminal_outcome_count(t_drop), 1);
        assert!(matches!(
            ep.transfer_outcome(t_drop),
            Some(TransferTerminalOutcome::DroppedCompletion { .. })
        ));

        // Retire explicitly -> capacity returns!
        let retired_drop = ep.retire_transfer(t_drop).expect("retire dropped transfer");
        assert!(matches!(
            retired_drop,
            TransferTerminalOutcome::DroppedCompletion { .. }
        ));
        assert_eq!(ep.budget_snapshot().reserved_bytes, 0);
        assert_eq!(ep.budget_snapshot().pending_retirement_transfers, 0);
        assert!(
            ep.retire_transfer(t_drop).is_err(),
            "double retire must fail"
        );

        // 2. Cancelled transfer: admit, cancel before send, verify capacity held until retirement.
        let h_cancel = ep
            .start_send(&cx, EmbeddedPeerId(1), &synthetic_bytes(0x03, 256))
            .expect("admit transfer to cancel");
        let t_cancel = h_cancel.transfer_id();
        ep.cancel_transfer(t_cancel, "caller cancelled")
            .expect("cancel transfer");
        assert!(matches!(
            ep.transfer_outcome(t_cancel),
            Some(TransferTerminalOutcome::Cancelled { .. })
        ));
        assert_eq!(ep.terminal_outcome_count(t_cancel), 1);
        // Capacity MUST stay held until retirement!
        assert_eq!(ep.budget_snapshot().reserved_bytes, 256 + 256);
        assert_eq!(ep.budget_snapshot().pending_retirement_bytes, 256 + 256);
        // Even dropping h_cancel now must not produce a second terminal outcome.
        drop(h_cancel);
        ep.drive_once(&cx, 8, 8).await.expect("drive after cancel");
        assert_eq!(ep.terminal_outcome_count(t_cancel), 1);
        assert!(matches!(
            ep.transfer_outcome(t_cancel),
            Some(TransferTerminalOutcome::Cancelled { .. })
        ));
        let retired_cancel = ep.retire_transfer(t_cancel).expect("retire cancelled");
        assert!(matches!(
            retired_cancel,
            TransferTerminalOutcome::Cancelled { .. }
        ));
        assert_eq!(ep.budget_snapshot().reserved_bytes, 0);

        // 3. Declined signature: use a declining external signer on a fresh endpoint.
        let quic2 = ManagedQuicEndpoint::bind(
            &cx,
            loopback_any(),
            ManagedEndpointConfig {
                is_server: false,
                max_connections: 4,
                packet_batch_size: 16,
                ..ManagedEndpointConfig::default()
            },
        )
        .await
        .expect("bind quic2");
        let mut ep_decline = EmbeddedAtpEndpoint::new(
            quic2,
            HmacManifestSigner::declining("declining-policy", key),
            ProtocolVersionRange::default(),
            CallerTransferBudget {
                total_memory_budget_bytes: 4096,
                per_transfer_overhead_bytes: 256,
                max_send_queue_depth: 8,
                max_concurrent_transfers: 2,
                max_chunk_payload_bytes: 512,
            },
        )
        .expect("create declining ep");
        assert_eq!(ep_decline.signer().signer_id(), "declining-policy");
        ep_decline
            .register_peer(
                &cx,
                EmbeddedPeerId(1),
                ConnectionId::new(&[8, 8, 8, 8]).expect("cid"),
                peer_addr,
                ProtocolVersionRange::default(),
                PeerGrant {
                    max_bytes: 4096,
                    max_inflight_transfers: 2,
                },
            )
            .await
            .expect("register peer");

        let h_declined = ep_decline
            .start_send(&cx, EmbeddedPeerId(1), &synthetic_bytes(0x04, 300))
            .expect("admit declined transfer");
        let t_declined = h_declined.transfer_id();
        assert!(matches!(
            ep_decline.transfer_outcome(t_declined),
            Some(TransferTerminalOutcome::DeclinedBySigner { .. })
        ));
        assert_eq!(ep_decline.terminal_outcome_count(t_declined), 1);
        assert_eq!(ep_decline.budget_snapshot().queued_send_packets, 0);
        // Reserved capacity MUST stay held until explicit retirement!
        assert_eq!(ep_decline.budget_snapshot().reserved_bytes, 300 + 256);
        assert_eq!(
            ep_decline.budget_snapshot().pending_retirement_bytes,
            300 + 256
        );
        h_declined.disarm();
        let retired_declined = ep_decline
            .retire_transfer(t_declined)
            .expect("retire declined");
        assert!(matches!(
            retired_declined,
            TransferTerminalOutcome::DeclinedBySigner { .. }
        ));
        assert_eq!(ep_decline.budget_snapshot().reserved_bytes, 0);
        assert_eq!(ep_decline.terminal_outcome_count(t_declined), 1);

        ep.shutdown(&cx).await.expect("shutdown ep");
        ep_decline.shutdown(&cx).await.expect("shutdown ep_decline");
    });
    runtime.block_on(task);
}
