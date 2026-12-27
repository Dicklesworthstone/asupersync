//! Standalone public-interface consumer for FrankenOS UCR-23: a host service
//! that receives ATP transfers from two peers on one shared
//! `ManagedQuicEndpoint`, within a budget of its own.
//!
//! Run it from this directory:
//!
//! ```text
//! cargo run                         # prints UCR23_STANDALONE_CONSUMER_PASS, exit 0
//! cargo run -- --failing-control    # a payload above the ceiling: exit 1
//! ```

use std::error::Error;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::ExitCode;
use std::task::{Context, Poll};
use std::time::Duration;

use asupersync::bytes::Bytes;
use asupersync::cx::Cx;
use asupersync::net::atp::embedded::{
    CallerTransferBudget, DriveTurnReport, EmbeddedAtpEndpoint, EmbeddedAtpError, EmbeddedPeerId,
    HmacManifestSigner, PeerGrant, ProtocolVersionRange, TransferTerminalOutcome,
};
use asupersync::net::quic_core::{ConnectionId, TransportParameters};
use asupersync::net::quic_native::handshake_driver::{
    QuicHandshakeDriver, client_config, server_config,
};
use asupersync::net::quic_native::{
    ManagedEndpointConfig, ManagedQuicEndpoint, NativeQuicConnectionConfig,
    NativeQuicUdpConnection, QuicUdpEndpoint, QuicUdpEndpointConfig,
};
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::{Sleep, sleep_until};
use futures_lite::future::{or, zip};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

type Failure = Box<dyn Error + Send + Sync>;
type Embedded = EmbeddedAtpEndpoint<HmacManifestSigner>;

const ALPN: &[u8] = b"ucr23-consumer";
const KEY: [u8; 32] = [0x42; 32];
const SERVICE: EmbeddedPeerId = EmbeddedPeerId(0);
const PAYLOAD_BYTES: [usize; 2] = [300_000, 40_000];
const OVERHEAD: usize = 256;
const GRANT: PeerGrant = PeerGrant {
    max_bytes: 512 << 10,
    max_inflight_transfers: 2,
};

/// A QUIC endpoint and the transfers on its connections.
struct Node {
    quic: ManagedQuicEndpoint,
    atp: Embedded,
    /// Wakes the node when the next transfer deadline is due.
    deadline: Option<Pin<Box<Sleep>>>,
}

fn transfers() -> Result<Embedded, EmbeddedAtpError> {
    let budget = CallerTransferBudget {
        total_memory_budget_bytes: 1 << 20,
        per_transfer_overhead_bytes: OVERHEAD,
        max_send_queue_depth: 1024,
        max_concurrent_transfers: 4,
        max_chunk_payload_bytes: 4096,
    };
    EmbeddedAtpEndpoint::new(
        HmacManifestSigner::new("ucr23-consumer", KEY),
        ProtocolVersionRange::default(),
        budget,
        Duration::from_secs(30),
    )
}

/// What this side lets the other send, in the form that TLS carries.
fn transport_parameters() -> Result<Vec<u8>, Failure> {
    let config = NativeQuicConnectionConfig::default();
    let mut encoded = Vec::new();
    TransportParameters {
        max_udp_payload_size: Some(1200),
        initial_max_data: Some(config.connection_recv_limit),
        initial_max_stream_data_bidi_local: Some(config.recv_window),
        initial_max_stream_data_bidi_remote: Some(config.recv_window),
        initial_max_stream_data_uni: Some(config.recv_window),
        initial_max_streams_bidi: Some(config.max_local_bidi),
        initial_max_streams_uni: Some(config.max_local_uni),
        ..TransportParameters::default()
    }
    .encode(&mut encoded)?;
    Ok(encoded)
}

/// A self-signed certificate for `localhost`, so it is its own authority.
fn certificate() -> Result<CertificateDer<'static>, Failure> {
    let pem = include_bytes!("../../tls/server.crt");
    Ok(CertificateDer::from_pem_slice(pem)?)
}

impl Node {
    async fn service(cx: &Cx) -> Result<Self, Failure> {
        let config = ManagedEndpointConfig {
            is_server: true,
            max_connections: 4,
            ..ManagedEndpointConfig::default()
        };
        let mut quic = ManagedQuicEndpoint::bind(cx, "127.0.0.1:0".parse()?, config).await?;
        quic.set_authenticated_accept_limit(2)?;
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("../../tls/server.key"))?;
        let tls = server_config(vec![certificate()?], key, vec![ALPN.to_vec()])?;
        quic.configure_authenticated_server(cx, tls, transport_parameters()?, ALPN)?;
        Ok(Self {
            quic,
            atp: transfers()?,
            deadline: None,
        })
    }

    async fn peer(cx: &Cx, service: SocketAddr) -> Result<Self, Failure> {
        let mut ids = [0; 16];
        cx.random_bytes(&mut ids);
        let socket =
            QuicUdpEndpoint::bind(cx, "127.0.0.1:0".parse()?, QuicUdpEndpointConfig::default())
                .await?;
        let tls = client_config(vec![certificate()?], vec![ALPN.to_vec()])?;
        let name = ServerName::try_from("localhost")?;
        let connection = NativeQuicUdpConnection::connect(
            cx,
            socket,
            service,
            QuicHandshakeDriver::client(tls, name, transport_parameters()?)?,
            ConnectionId::new(&ids[..8])?,
            ConnectionId::new(&ids[8..])?,
            NativeQuicConnectionConfig::default(),
            ALPN,
        )
        .await?;
        let mut atp = transfers()?;
        atp.register_peer(cx, SERVICE, connection.local_connection_id(), GRANT)?;
        // The refusal carries the connection back; this program only names it.
        let quic = connection
            .into_managed(cx, ManagedEndpointConfig::default())
            .map_err(|refusal| refusal.to_string())?;
        Ok(Self {
            quic,
            atp,
            deadline: None,
        })
    }

    /// Move packets and transfers until `finished` returns a value.
    async fn run<T>(
        &mut self,
        cx: &Cx,
        mut finished: impl FnMut(
            &Cx,
            &mut ManagedQuicEndpoint,
            &mut Embedded,
        ) -> Result<Option<T>, Failure>,
    ) -> Result<T, Failure> {
        let Self {
            quic,
            atp,
            deadline,
        } = self;
        quic.run_event_loop_with_application(cx, |cx, quic, task| {
            loop {
                if let Some(end) = finished(cx, quic, atp).transpose() {
                    return Poll::Ready(Ok(end));
                }
                match atp.drive_managed(cx, quic) {
                    // Nothing left to do before a packet or a deadline comes.
                    Ok(report) if report == DriveTurnReport::default() => {
                        if !is_due(deadline, atp, task) {
                            return Poll::Pending;
                        }
                    }
                    Ok(_) => {}
                    Err(error) => return Poll::Ready(Ok(Err(error.into()))),
                }
            }
        })
        .await?
    }
}

/// Packets wake the event loop by themselves; deadlines need a timer.
fn is_due(timer: &mut Option<Pin<Box<Sleep>>>, atp: &Embedded, task: &mut Context<'_>) -> bool {
    let Some(next) = atp.next_deadline() else {
        *timer = None;
        return false;
    };
    if timer.as_ref().is_none_or(|timer| timer.deadline() != next) {
        *timer = Some(Box::pin(sleep_until(next)));
    }
    timer
        .as_mut()
        .is_some_and(|timer| timer.as_mut().poll(task).is_ready())
}

fn payload(length: usize) -> Bytes {
    Bytes::from(
        (0..length)
            .map(|index| (index * 13 % 251) as u8)
            .collect::<Vec<_>>(),
    )
}

/// Send one payload and wait for the service's acknowledgement.
async fn send(cx: &Cx, service: SocketAddr, length: usize) -> Result<(), Failure> {
    let mut node = Node::peer(cx, service).await?;
    let handle = node.atp.start_send(cx, SERVICE, payload(length))?;
    let id = handle.transfer_id();
    let outcome = node
        .run(cx, |_, _, atp| Ok(atp.outbound_outcome(id).cloned()))
        .await?;
    handle.disarm();
    node.atp.retire_outbound(id)?;
    let reserved = node.atp.budget_snapshot().reserved_bytes;
    match outcome {
        TransferTerminalOutcome::Completed {
            bytes_transferred, ..
        } if bytes_transferred == length as u64 && reserved == 0 => Ok(()),
        other => Err(format!("{length} bytes ended as {other:?}, {reserved} reserved").into()),
    }
}

/// Name each accepted connection. A service with client certificates would
/// take the name from the handshake.
fn accept(
    cx: &Cx,
    quic: &mut ManagedQuicEndpoint,
    atp: &mut Embedded,
    peers: &mut u32,
) -> Result<(), Failure> {
    while let Some((_, accepted)) = quic.take_authenticated_accept_result_with_id() {
        *peers += 1;
        atp.register_peer(cx, EmbeddedPeerId(*peers), accepted?, GRANT)?;
    }
    Ok(())
}

async fn two_peers_one_service(cx: &Cx) -> Result<String, Failure> {
    let mut service = Node::service(cx).await?;
    let address = service.quic.local_addr();
    let mut peers = 0;
    // The service runs until both peers have their acknowledgements.
    let serve = service.run::<()>(cx, |cx, quic, atp| {
        accept(cx, quic, atp, &mut peers)?;
        Ok(None)
    });
    let send_both = async {
        let [first, second] = PAYLOAD_BYTES;
        let (first, second) = zip(send(cx, address, first), send(cx, address, second)).await;
        first.and(second)
    };
    or(serve, send_both).await?;

    let atp = &mut service.atp;
    let held = atp.budget_snapshot().reserved_bytes;
    let expected = PAYLOAD_BYTES.iter().sum::<usize>() + 2 * OVERHEAD;
    if held != expected {
        return Err(format!("{held} bytes reserved before retirement, not {expected}").into());
    }
    let mut lengths = Vec::new();
    for retired in atp.drain_retired() {
        let received = retired.unclaimed.ok_or("an outcome without a payload")?;
        if received.payload[..] != payload(received.payload.len())[..] {
            return Err("a payload arrived changed".into());
        }
        lengths.push(received.payload.len());
    }
    lengths.sort_unstable_by(|one, other| other.cmp(one));
    if lengths != PAYLOAD_BYTES {
        return Err(format!("received {lengths:?}, not {PAYLOAD_BYTES:?}").into());
    }
    let left = atp.budget_snapshot().reserved_bytes;
    if left != 0 {
        return Err(format!("{left} bytes still reserved after retirement").into());
    }
    let ceiling = atp.max_accepted_transfer_bytes();
    service.quic.shutdown(cx).await?;
    Ok(format!(
        "max_accepted_bytes={ceiling} peers={peers} held_before_retire={held} \
         reserved_after_retire={left} outcome_count={}",
        lengths.len()
    ))
}

/// A payload above the ceiling is refused before anything is reserved.
async fn send_oversized(cx: &Cx, service: SocketAddr) -> Result<String, Failure> {
    let mut node = Node::peer(cx, service).await?;
    let length = node.atp.max_accepted_transfer_bytes() + 1;
    let answer = node.atp.start_send(cx, SERVICE, payload(length));
    let reserved = node.atp.budget_snapshot().reserved_bytes;
    match answer {
        Err(EmbeddedAtpError::ExceedsCallerCeiling {
            payload_bytes,
            max_accepted_bytes,
        }) if reserved == 0 => Ok(format!(
            "payload_bytes={payload_bytes} max_accepted_bytes={max_accepted_bytes} \
             reserved_bytes={reserved}"
        )),
        other => Err(format!("oversize ended as {other:?}, {reserved} reserved").into()),
    }
}

async fn oversized(cx: &Cx) -> Result<String, Failure> {
    let mut service = Node::service(cx).await?;
    let address = service.quic.local_addr();
    let mut peers = 0;
    let serve = service.run(cx, |cx, quic, atp| {
        accept(cx, quic, atp, &mut peers)?;
        Ok(None)
    });
    or(serve, send_oversized(cx, address)).await
}

fn main() -> ExitCode {
    let failing_control = std::env::args().any(|argument| argument == "--failing-control");
    let run = || -> Result<Result<String, Failure>, Failure> {
        let runtime = RuntimeBuilder::current_thread()
            .with_reactor(asupersync::runtime::reactor::create_reactor()?)
            .build()?;
        let task = runtime.handle().spawn(async move {
            let cx = Cx::current().ok_or("no Cx inside the runtime")?;
            if failing_control {
                oversized(&cx).await
            } else {
                two_peers_one_service(&cx).await
            }
        });
        Ok(runtime.block_on(task))
    };
    match run().and_then(|result| result) {
        Ok(report) if failing_control => {
            println!("UCR23_NEGATIVE_CONTROL_REJECTED_OVERSIZE {report}");
            ExitCode::FAILURE
        }
        Ok(report) => {
            println!("UCR23_STANDALONE_CONSUMER_PASS {report}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("UCR23_FAIL {failure}");
            // Whoever runs the control expects 1, so a control that fails says 2.
            ExitCode::from(if failing_control { 2 } else { 1 })
        }
    }
}
