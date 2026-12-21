//! Standalone public-interface consumer for FrankenOS UCR-23 (embeddable,
//! caller-budgeted ATP transfers on a shared `ManagedQuicEndpoint`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;

use asupersync::cx::Cx;
use asupersync::net::atp::embedded::{
    CallerTransferBudget, EmbeddedAtpEndpoint, EmbeddedAtpError, EmbeddedPeerId,
    HmacManifestSigner, PeerGrant, ProtocolVersionRange, RetirementOwner, TransferTerminalOutcome,
};
use asupersync::net::quic_core::ConnectionId;
use asupersync::net::quic_native::{ManagedEndpointConfig, ManagedQuicEndpoint};
use asupersync::runtime::RuntimeBuilder;

fn loopback_any() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn main() -> ExitCode {
    let failing_control = std::env::args().any(|arg| arg == "--failing-control");
    let runtime = match RuntimeBuilder::current_thread().build() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("UCR23_FAIL runtime={err}");
            return ExitCode::FAILURE;
        }
    };

    let task = runtime.handle().spawn(async move {
        let Some(cx) = Cx::current() else {
            eprintln!("UCR23_FAIL missing_runtime_cx");
            return ExitCode::FAILURE;
        };
        let key = [0x42u8; 32];
        let budget = CallerTransferBudget {
            total_memory_budget_bytes: 2048,
            per_transfer_overhead_bytes: 256,
            max_send_queue_depth: 8,
            max_concurrent_transfers: 2,
            max_chunk_payload_bytes: 512,
        };

        let hub_quic = match ManagedQuicEndpoint::bind(
            &cx,
            loopback_any(),
            ManagedEndpointConfig {
                is_server: true,
                max_connections: 4,
                packet_batch_size: 16,
                ..ManagedEndpointConfig::default()
            },
        )
        .await
        {
            Ok(ep) => ep,
            Err(err) => {
                eprintln!("UCR23_FAIL bind_hub={err}");
                return ExitCode::FAILURE;
            }
        };
        let peer_quic = match ManagedQuicEndpoint::bind(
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
        {
            Ok(ep) => ep,
            Err(err) => {
                eprintln!("UCR23_FAIL bind_peer={err}");
                return ExitCode::FAILURE;
            }
        };

        let mut hub = match EmbeddedAtpEndpoint::new(
            hub_quic,
            HmacManifestSigner::new("ucr23-consumer-signer", key),
            ProtocolVersionRange::default(),
            budget.clone(),
        ) {
            Ok(ep) => ep,
            Err(err) => {
                eprintln!("UCR23_FAIL hub_init={err}");
                return ExitCode::FAILURE;
            }
        };
        let mut peer = match EmbeddedAtpEndpoint::new(
            peer_quic,
            HmacManifestSigner::new("ucr23-consumer-peer", key),
            ProtocolVersionRange::default(),
            budget,
        ) {
            Ok(ep) => ep,
            Err(err) => {
                eprintln!("UCR23_FAIL peer_init={err}");
                return ExitCode::FAILURE;
            }
        };

        if hub.retirement_owner() != RetirementOwner::CallerDriven {
            eprintln!("UCR23_FAIL wrong_retirement_owner");
            return ExitCode::FAILURE;
        }

        let grant = PeerGrant {
            max_bytes: 1536,
            max_inflight_transfers: 2,
        };
        let cid = match ConnectionId::new(&[1, 2, 3, 4]) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("UCR23_FAIL cid={err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = hub
            .register_peer(
                &cx,
                EmbeddedPeerId(1),
                cid,
                peer.local_addr(),
                ProtocolVersionRange::default(),
                grant,
            )
            .await
        {
            eprintln!("UCR23_FAIL register_peer={err}");
            return ExitCode::FAILURE;
        }
        if let Err(err) = peer
            .register_peer(
                &cx,
                EmbeddedPeerId(1),
                cid,
                hub.local_addr(),
                ProtocolVersionRange::default(),
                grant,
            )
            .await
        {
            eprintln!("UCR23_FAIL register_hub={err}");
            return ExitCode::FAILURE;
        }

        if failing_control {
            // Negative control: attempt a transfer strictly exceeding the caller-derived ceiling.
            let oversize = vec![0xABu8; hub.max_accepted_transfer_bytes() + 64];
            match hub.start_send(&cx, EmbeddedPeerId(1), &oversize) {
                Err(EmbeddedAtpError::ExceedsCallerCeiling {
                    payload_bytes,
                    max_accepted_bytes,
                }) => {
                    println!(
                        "UCR23_NEGATIVE_CONTROL_REJECTED_OVERSIZE payload_bytes={payload_bytes} max_accepted_bytes={max_accepted_bytes} reserved_bytes={}",
                        hub.budget_snapshot().reserved_bytes
                    );
                    let _ = hub.shutdown(&cx).await;
                    let _ = peer.shutdown(&cx).await;
                    return ExitCode::FAILURE;
                }
                other => {
                    eprintln!("UCR23_FAIL expected_oversize_rejection got={other:?}");
                    return ExitCode::SUCCESS;
                }
            }
        }

        let payload: Vec<u8> = (0..768u32).map(|i| (i.wrapping_mul(13) & 0xFF) as u8).collect();
        let handle = match hub.start_send(&cx, EmbeddedPeerId(1), &payload) {
            Ok(h) => h,
            Err(err) => {
                eprintln!("UCR23_FAIL start_send={err}");
                return ExitCode::FAILURE;
            }
        };
        let tid = handle.transfer_id();
        for _ in 0..8 {
            if let Err(err) = hub.drive_once(&cx, 8, 8).await {
                eprintln!("UCR23_FAIL hub_drive={err}");
                return ExitCode::FAILURE;
            }
            if let Err(err) = peer.drive_once(&cx, 8, 8).await {
                eprintln!("UCR23_FAIL peer_drive={err}");
                return ExitCode::FAILURE;
            }
            if hub.transfer_outcome(tid).is_some() {
                break;
            }
        }
        let completed = matches!(
            hub.transfer_outcome(tid),
            Some(TransferTerminalOutcome::Completed {
                bytes_transferred: 768,
                ..
            })
        );
        let held_before_retire = hub.budget_snapshot().pending_retirement_bytes;
        handle.disarm();
        let retired = hub.retire_transfer(tid).is_ok();
        let reserved_after_retire = hub.budget_snapshot().reserved_bytes;
        let peer_ids = peer.completed_inbound_ids();
        let peer_ok = peer_ids.len() == 1
            && peer
                .take_completed_inbound(peer_ids[0])
                .is_some_and(|c| c.payload == payload);
        let _ = peer.drain_retired();
        let _ = hub.shutdown(&cx).await;
        let _ = peer.shutdown(&cx).await;

        if !completed || !retired || held_before_retire == 0 || reserved_after_retire != 0 || !peer_ok {
            eprintln!("UCR23_FAIL postconditions completed={completed} retired={retired} held={held_before_retire} after={reserved_after_retire} peer_ok={peer_ok}");
            return ExitCode::FAILURE;
        }
        println!(
            "UCR23_STANDALONE_CONSUMER_PASS max_accepted_bytes={} held_before_retire={} reserved_after_retire={} outcome_count=1",
            hub.max_accepted_transfer_bytes(),
            held_before_retire,
            reserved_after_retire
        );
        ExitCode::SUCCESS
    });
    runtime.block_on(task)
}
