//! Native health-to-routing journeys, including parked transport retirement.
#![allow(clippy::pedantic, clippy::nursery, clippy::future_not_send)]

use super::*;
use crate::bytes::BytesMut;
use crate::channel::oneshot;
use crate::codec::Decoder as _;
use crate::grpc::{Channel, Code, DiscoveredChannel, DiscoveredGrpcClient};
use crate::http::h2::connection::{CLIENT_PREFACE, ReceivedFrame};
use crate::http::h2::{Connection, FrameCodec, Header, Settings};
use crate::runtime::{Runtime, RuntimeBuilder};
use crate::service::{
    AsyncHealthConfig, AsyncHealthDiscovery, AsyncHealthDiscoveryError, Discover,
    EndpointHealthStatus, StaticList,
};
use crate::time::{TimerDriverHandle, VirtualClock};
use crate::types::{Budget, CancelReason, RegionId, TaskId, Time};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::task::{Context, Waker};
use std::time::{Duration, Instant};

const WATCHDOG: Duration = Duration::from_secs(10);

fn runtime() -> Runtime {
    RuntimeBuilder::current_thread()
        .with_reactor(crate::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap()
}

fn context(native: &Cx, timer: TimerDriverHandle, task: u32, budget: Budget) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(task, 0),
        budget,
        None,
        native.io_driver_handle(),
        None,
        Some(timer),
        None,
    )
}

fn fixture() -> (Runtime, Arc<VirtualClock>, Cx) {
    let runtime = runtime();
    let native = runtime.request_cx_with_budget(Budget::INFINITE);
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
    let cx = context(
        &native,
        TimerDriverHandle::with_virtual_clock(clock.clone()),
        110,
        Budget::INFINITE,
    );
    (runtime, clock, cx)
}

fn builder(address: SocketAddr) -> ChannelBuilder {
    Channel::builder("http://catalog.internal:50051")
        .dial_addr(address)
        .connect_timeout(WATCHDOG)
        .timeout(WATCHDOG)
        .reuse_connections(1)
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    let mut watchdog = pin!(crate::time::Sleep::with_wall_clock(
        crate::time::raw_wall_now() + WATCHDOG,
    ));
    let mut future = pin!(future);
    poll_fn(|task| {
        assert!(
            watchdog.as_mut().poll_deadline(task).is_pending(),
            "native gRPC health test watchdog"
        );
        future.as_mut().poll(task)
    })
    .await
}

fn immediate<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("local health refusal opened asynchronous work"),
    }
}

#[derive(Debug)]
struct Observation {
    headers: Vec<Header>,
    body: Bytes,
}

impl Observation {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|header| header.name == name).map(|header| header.value.as_str())
    }

    fn payload(&self) -> &[u8] {
        assert!(self.body.len() >= 5);
        assert_eq!(self.body[0], 0);
        let length = u32::from_be_bytes(self.body[1..5].try_into().unwrap()) as usize;
        assert_eq!(length, self.body.len() - 5);
        &self.body[5..]
    }
}

#[derive(Debug)]
enum Reply {
    Messages(Vec<Bytes>, Option<&'static str>),
    Hold,
}

fn message(bytes: &'static [u8]) -> Reply {
    Reply::Messages(vec![Bytes::from_static(bytes)], Some("0"))
}

struct Step {
    observed: oneshot::Receiver<Observation>,
    reply: mpsc::SyncSender<Reply>,
}

fn flush(socket: &mut TcpStream, connection: &mut Connection) {
    let mut bytes = BytesMut::new();
    while let Some(frame) = connection.next_frame() {
        frame.encode(&mut bytes).unwrap();
    }
    socket.write_all(&bytes).unwrap();
}

fn wait_closed(socket: &mut TcpStream) {
    let mut bytes = [0; 4096];
    loop {
        match socket.read(&mut bytes) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
            error => panic!("health check retained its native socket: {error:?}"),
        }
    }
}

// Each check owns a fresh native connection. The peer verifies its retirement
// before accepting the next one, including when reuse was configured by the
// application factory. All waits have independent wall-clock watchdogs.
fn peer(
    listener: &TcpListener,
    calls: usize,
) -> (Vec<Step>, oneshot::Receiver<()>, std::thread::JoinHandle<()>) {
    listener.set_nonblocking(true).unwrap();
    let listener = listener.try_clone().unwrap();
    let mut steps = Vec::new();
    let mut script = Vec::new();
    for _ in 0..calls {
        let (seen, observed) = oneshot::channel();
        let (reply, command) = mpsc::sync_channel(1);
        steps.push(Step { observed, reply });
        script.push((seen, command));
    }
    let (retired, closed) = oneshot::channel();
    let thread = std::thread::spawn(move || {
        for (seen, command) in script {
            let until = Instant::now() + WATCHDOG;
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < until, "health peer accept watchdog");
                        std::thread::park_timeout(Duration::from_millis(1));
                    }
                    error => panic!("health peer accept: {error:?}"),
                }
            };
            socket.set_nonblocking(false).unwrap();
            socket.set_read_timeout(Some(WATCHDOG)).unwrap();
            socket.set_write_timeout(Some(WATCHDOG)).unwrap();
            let mut connection = Connection::server(Settings::server());
            connection.queue_initial_settings();
            flush(&mut socket, &mut connection);
            let mut preface = [0; 24];
            socket.read_exact(&mut preface).unwrap();
            assert_eq!(&preface, CLIENT_PREFACE);
            let mut decoder = FrameCodec::new();
            let mut incoming = BytesMut::new();
            let mut headers = Vec::new();
            let mut body = BytesMut::new();
            let stream = 'request: loop {
                while let Some(frame) = decoder.decode(&mut incoming).unwrap() {
                    match connection.process_frame(frame).unwrap() {
                        Some(ReceivedFrame::Headers { stream_id, headers: received, end_stream }) => {
                            headers.extend(received);
                            if end_stream { break 'request stream_id; }
                        }
                        Some(ReceivedFrame::Data { stream_id, data, end_stream }) => {
                            assert!(body.len() + data.len() <= 8192);
                            body.extend_from_slice(&data);
                            if end_stream { break 'request stream_id; }
                        }
                        _ => {}
                    }
                }
                flush(&mut socket, &mut connection);
                let mut bytes = [0; 4096];
                let read = socket.read(&mut bytes).unwrap();
                assert_ne!(read, 0, "health caller closed before completing its request");
                incoming.extend_from_slice(&bytes[..read]);
            };
            flush(&mut socket, &mut connection);
            seen.send_blocking(Observation { headers, body: body.freeze() }).unwrap();
            match command.recv_timeout(WATCHDOG).expect("health peer response gate") {
                Reply::Hold => {}
                Reply::Messages(messages, status) => {
                    connection.send_headers(stream, vec![
                        Header::new(":status", "200"),
                        Header::new("content-type", "application/grpc"),
                    ], false).unwrap();
                    let mut bytes = BytesMut::new();
                    for payload in messages {
                        bytes.extend_from_slice(&[0]);
                        bytes.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
                        bytes.extend_from_slice(&payload);
                    }
                    if !bytes.is_empty() {
                        connection.send_data(stream, bytes.freeze(), false).unwrap();
                    }
                    let trailers = status.map_or_else(
                        || vec![Header::new("x-complete", "missing-status")],
                        |status| vec![Header::new("grpc-status", status)],
                    );
                    connection.send_headers(stream, trailers, true).unwrap();
                    flush(&mut socket, &mut connection);
                }
            }
            wait_closed(&mut socket);
        }
        retired.send_blocking(()).unwrap();
    });
    (steps, closed, thread)
}

fn assert_no_connection(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock));
}

async fn observe_pending<F: Future + ?Sized>(
    mut future: Pin<&mut F>,
    step: &mut Step,
    harness: &Cx,
    owner: Option<&Cx>,
) -> Observation {
    let mut observed = pin!(step.observed.recv(harness));
    within(poll_fn(|task| {
        {
            let _current = owner.map(|owner| owner.clone().set_current_restricted());
            assert!(future.as_mut().poll(task).is_pending());
        }
        observed.as_mut().poll(task)
    }))
    .await
    .unwrap()
}

#[test]
fn configuration_bounds_auth_metadata_and_never_calls_factory() {
    let called = AtomicUsize::new(0);
    let factory = |_: SocketAddr| {
        called.fetch_add(1, Ordering::SeqCst);
        Channel::builder("http://127.0.0.1:50051")
    };
    assert_eq!(GrpcHealthProbe::new("x".repeat(257), &factory).unwrap_err().code(), Code::InvalidArgument);
    assert_eq!(GrpcHealthProbe::new("é".repeat(129), &factory).unwrap_err().code(), Code::InvalidArgument);
    let probe = GrpcHealthProbe::new("", &factory).unwrap();
    assert!(probe.service().is_empty());
    assert!(probe.request.is_empty());
    let mut auth = Metadata::new();
    assert!(auth.insert("authorization", "Bearer deployment-secret"));
    let probe = probe.with_metadata(auth).unwrap();
    assert!(!format!("{probe:?}").contains("deployment-secret"));
    for field in ["grpc-timeout", "grpc-status", "content-type", "host", "connection"] {
        let mut metadata = Metadata::new();
        assert!(metadata.insert(field, "override"));
        assert_eq!(probe.clone().with_metadata(metadata).unwrap_err().code(), Code::InvalidArgument);
    }
    let mut metadata = Metadata::new();
    for _ in 0..33 { assert!(metadata.insert("x-health", "x")); }
    assert_eq!(probe.clone().with_metadata(metadata).unwrap_err().code(), Code::ResourceExhausted);
    let mut metadata = Metadata::new();
    assert!(metadata.insert_bin("authorization-bin", Bytes::from(vec![0; 6144])));
    assert_eq!(probe.with_metadata(metadata).unwrap_err().code(), Code::ResourceExhausted);
    assert_eq!(called.load(Ordering::SeqCst), 0);
}

#[test]
fn precancelled_factory_cancelled_and_expired_owners_never_dial() {
    for cause in 0..4 {
        let (_runtime, clock, base) = fixture();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let budget = if cause == 3 { Budget::INFINITE.with_deadline(Time::from_secs(11)) } else { Budget::INFINITE };
        let cx = context(&base, base.timer_driver().unwrap(), 111, budget);
        let ambient = context(&base, base.timer_driver().unwrap(), 112, Budget::INFINITE);
        let called = AtomicUsize::new(0);
        let probe = GrpcHealthProbe::new("svc", |endpoint| {
            called.fetch_add(1, Ordering::SeqCst);
            match cause {
                1 => cx.cancel_with_reason(CancelReason::user("factory cancelled caller")),
                2 => ambient.cancel_with_reason(CancelReason::user("factory cancelled ambient")),
                3 => { clock.advance(1_000_000_000); }
                _ => {}
            }
            builder(endpoint)
        }).unwrap();
        if cause == 0 { cx.cancel_with_reason(CancelReason::user("already cancelled")); }
        let _current = ambient.clone().set_current_restricted();
        assert_eq!(immediate(probe.probe(cx.clone(), address, HealthProbeKind::Grpc)), ProbeOutcome::Unhealthy);
        assert_eq!(called.load(Ordering::SeqCst), usize::from(cause != 0));
        assert_no_connection(&listener);
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    }
}

#[test]
fn native_probe_preserves_named_service_authority_and_authentication() {
    let runtime = runtime();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (mut steps, mut closed, thread) = peer(&listener, 1);
    let mut serving_at_limit = vec![0x08, 0x01, 0x12, 0xfb, 0x1f];
    serving_at_limit.extend_from_slice(&vec![b'x'; 4091]);
    assert_eq!(serving_at_limit.len(), 4096);
    steps[0].reply.send(Reply::Messages(vec![Bytes::from(serving_at_limit)], Some("0"))).unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let mut metadata = Metadata::new();
        assert!(metadata.insert("authorization", "Bearer deployment-owned"));
        let probe = GrpcHealthProbe::new("catalog.Catalog", |address| builder(address).max_send_message_size(1)).unwrap().with_metadata(metadata).unwrap();
        assert_eq!(within(probe.probe(cx.clone(), address, HealthProbeKind::Grpc)).await, ProbeOutcome::Healthy);
        let observed = within(steps[0].observed.recv(&cx)).await.unwrap();
        assert_eq!(observed.header(":path"), Some("/grpc.health.v1.Health/Check"));
        assert_eq!(observed.header(":authority"), Some("catalog.internal:50051"));
        assert_eq!(observed.header("authorization"), Some("Bearer deployment-owned"));
        assert_eq!(observed.payload(), b"\x0a\x0fcatalog.Catalog");
        within(closed.recv(&cx)).await.unwrap();
    });
    thread.join().unwrap();
}

#[test]
fn native_probe_requires_one_bounded_serving_message_and_successful_trailers() {
    // This is a valid SERVING protobuf with an unknown length-delimited field,
    // so refusal proves the byte limit rather than merely malformed decoding.
    let mut oversized = vec![0x08, 0x01, 0x12, 0xfc, 0x1f];
    oversized.extend_from_slice(&vec![b'x'; 4092]);
    assert_eq!(oversized.len(), 4097);
    let replies = vec![
        message(b""),                         // UNKNOWN default.
        message(b"\x08\x02"),                // NOT_SERVING.
        message(b"\x08\x03"),                // SERVICE_UNKNOWN.
        message(b"\x08\x63"),                // Unknown enum.
        message(b"\x08\x80"),                // Truncated protobuf.
        Reply::Messages(vec![], Some("0")),   // No response message.
        Reply::Messages(vec![Bytes::from_static(b"\x08\x01"); 2], Some("0")),
        Reply::Messages(vec![Bytes::from_static(b"\x08\x01")], Some("14")),
        Reply::Messages(vec![Bytes::from_static(b"\x08\x01")], Some("16")),
        Reply::Messages(vec![Bytes::from_static(b"\x08\x01")], None),
        Reply::Messages(vec![Bytes::from(oversized)], Some("0")),
    ];
    let runtime = runtime();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (steps, mut closed, thread) = peer(&listener, replies.len());
    for (step, reply) in steps.iter().zip(replies) { step.reply.send(reply).unwrap(); }
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let probe = GrpcHealthProbe::new("", |address| builder(address).max_recv_message_size(usize::MAX)).unwrap();
        for _ in &steps {
            assert_eq!(within(probe.probe(cx.clone(), address, HealthProbeKind::Grpc)).await, ProbeOutcome::Unhealthy);
        }
        within(closed.recv(&cx)).await.unwrap();
    });
    thread.join().unwrap();
}

#[test]
fn invalid_transport_and_wrong_probe_kind_never_fake_readiness() {
    let runtime = runtime();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        for uri in ["http://loopback:50051", "https://catalog.internal:50051"] {
            let probe = GrpcHealthProbe::new("svc", |_| Channel::builder(uri).dial_addr(address)).unwrap();
            assert_eq!(immediate(probe.probe(cx.clone(), address, HealthProbeKind::Grpc)), ProbeOutcome::Unhealthy);
        }
        let called = AtomicUsize::new(0);
        let probe = GrpcHealthProbe::new("svc", |endpoint| {
            called.fetch_add(1, Ordering::SeqCst);
            builder(endpoint)
        }).unwrap();
        for kind in [HealthProbeKind::Tcp, HealthProbeKind::Http { path: "/ready".into() }] {
            assert!(!probe.supports_kind(&kind));
            assert_eq!(immediate(probe.probe(cx.clone(), address, kind)), ProbeOutcome::Unhealthy);
        }
        assert_eq!(called.load(Ordering::SeqCst), 0);
        assert_no_connection(&listener);
    });
}

#[test]
fn native_readiness_withdraws_and_restores_discovered_grpc_routes() {
    let runtime = runtime();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (mut steps, mut closed, thread) = peer(&listener, 5);
    for (step, reply) in steps.iter().zip([
        message(b"\x08\x01"), message(b"application one"), message(b"\x08\x02"),
        message(b"\x08\x01"), message(b"application two"),
    ]) { step.reply.send(reply).unwrap(); }
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let probe = GrpcHealthProbe::new("svc", builder).unwrap();
        let health = AsyncHealthDiscovery::new(&cx, StaticList::new(vec![address]), AsyncHealthConfig::new(HealthProbeKind::Grpc), probe).unwrap();
        let routes = DiscoveredChannel::new();
        let client = DiscoveredGrpcClient::new(routes.clone());
        let channel = |address| async move {
            // Application calls use their own channel. Dedicated application
            // exchanges make each ownership boundary observable by this peer.
            Channel::builder("http://catalog.internal:50051").dial_addr(address)
                .timeout(WATCHDOG).connect().await.map_err(|error| error.into_status())
        };
        assert!(health.endpoints().is_empty());
        assert_eq!(within(health.refresh(&cx)).await.unwrap().healthy, 1);
        routes.refresh_from_discover(&cx, &health, channel).await.unwrap();
        assert_eq!(within(client.unary(&cx, "/catalog.Catalog/Lookup", Request::new(Bytes::new()))).await.unwrap().into_inner(), Bytes::from_static(b"application one"));
        health.invalidate();
        assert_eq!(within(health.refresh(&cx)).await.unwrap().healthy, 0);
        routes.refresh_from_discover(&cx, &health, channel).await.unwrap();
        assert!(routes.is_empty());
        assert_eq!(client.unary(&cx, "/catalog.Catalog/Lookup", Request::new(Bytes::new())).await.unwrap_err().code(), Code::Unavailable);
        health.invalidate();
        assert_eq!(within(health.refresh(&cx)).await.unwrap().healthy, 1);
        routes.refresh_from_discover(&cx, &health, channel).await.unwrap();
        assert_eq!(within(client.unary(&cx, "/catalog.Catalog/Lookup", Request::new(Bytes::new()))).await.unwrap().into_inner(), Bytes::from_static(b"application two"));
        for (index, step) in steps.iter_mut().enumerate() {
            let observed = within(step.observed.recv(&cx)).await.unwrap();
            assert_eq!(observed.header(":path"), Some(if index == 1 || index == 4 { "/catalog.Catalog/Lookup" } else { CHECK_PATH }));
        }
        within(closed.recv(&cx)).await.unwrap();
    });
    thread.join().unwrap();
}

#[test]
fn parked_native_probe_drop_and_cancellation_preserve_health_and_retire_io() {
    for cancel in [false, true] {
        let (runtime, _clock, cx) = fixture();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (mut steps, mut closed, thread) = peer(&listener, 1);
        steps[0].reply.send(Reply::Hold).unwrap();
        runtime.block_on(async {
            let harness = Cx::current().unwrap();
            let probe = GrpcHealthProbe::new("svc", builder).unwrap();
            let health = AsyncHealthDiscovery::new(&cx, StaticList::new(vec![address]), AsyncHealthConfig::new(HealthProbeKind::Grpc), probe).unwrap();
            let mut refresh = Box::pin(health.refresh(&cx));
            observe_pending(refresh.as_mut(), &mut steps[0], &harness, None).await;
            if cancel {
                cx.cancel_with_reason(CancelReason::user("stop native readiness"));
                assert!(matches!(within(refresh.as_mut()).await, Err(AsyncHealthDiscoveryError::Cancelled)));
            }
            drop(refresh);
            within(closed.recv(&harness)).await.unwrap();
            let state = health.endpoint_health(&address).unwrap();
            assert_eq!(state.status, EndpointHealthStatus::Unknown);
            assert_eq!(state.probe_count, 0);
            assert_eq!(state.next_probe_at, None);
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        });
        thread.join().unwrap();
    }
}

#[test]
fn native_probe_timeout_retires_io_and_records_real_failure_backoff() {
    let (runtime, clock, cx) = fixture();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (mut steps, mut closed, thread) = peer(&listener, 1);
    steps[0].reply.send(Reply::Hold).unwrap();
    runtime.block_on(async {
        let harness = Cx::current().unwrap();
        let probe = GrpcHealthProbe::new("svc", builder).unwrap();
        let health = AsyncHealthDiscovery::new(&cx, StaticList::new(vec![address]), AsyncHealthConfig::new(HealthProbeKind::Grpc), probe).unwrap();
        let mut refresh = Box::pin(health.refresh(&cx));
        observe_pending(refresh.as_mut(), &mut steps[0], &harness, None).await;
        clock.advance(3_000_000_000);
        assert!(cx.timer_driver().unwrap().process_timers() > 0);
        let report = within(refresh.as_mut()).await.unwrap();
        drop(refresh);
        assert_eq!((report.probed, report.timed_out, report.healthy), (1, 1, 0));
        within(closed.recv(&harness)).await.unwrap();
        let state = health.endpoint_health(&address).unwrap();
        assert_eq!(state.status, EndpointHealthStatus::Unhealthy);
        assert_eq!(state.probe_count, 1);
        assert_eq!(state.next_probe_at, Some(Time::from_secs(14)));
        assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
    });
    thread.join().unwrap();
}

#[test]
fn direct_native_probe_retains_initial_ambient_and_later_polling_owners() {
    for cancel_initial in [false, true] {
        let (runtime, _clock, cx) = fixture();
        let ambient = context(&cx, cx.timer_driver().unwrap(), 113, Budget::INFINITE);
        let poller = context(&cx, cx.timer_driver().unwrap(), 114, Budget::INFINITE);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (mut steps, mut closed, thread) = peer(&listener, 1);
        steps[0].reply.send(Reply::Hold).unwrap();
        runtime.block_on(async {
            let harness = Cx::current().unwrap();
            let probe = GrpcHealthProbe::new("svc", builder).unwrap();
            let mut pending = {
                let _current = ambient.clone().set_current_restricted();
                probe.probe(cx.clone(), address, HealthProbeKind::Grpc)
            };
            // Initial construction and first polling deliberately have
            // different owners; both retain their cancellation authority.
            observe_pending(pending.as_mut(), &mut steps[0], &harness, Some(&poller)).await;
            if cancel_initial {
                ambient.cancel_with_reason(CancelReason::user("initial readiness owner stopped"));
            } else {
                poller.cancel_with_reason(CancelReason::user("polling readiness owner stopped"));
            }
            let outcome = within(poll_fn(|task| {
                let _current = poller.clone().set_current_restricted();
                pending.as_mut().poll(task)
            })).await;
            assert_eq!(outcome, ProbeOutcome::Unhealthy);
            drop(pending);
            within(closed.recv(&harness)).await.unwrap();
            assert!(!cx.is_cancel_requested());
            assert!(!harness.is_cancel_requested());
            assert_eq!(cx.timer_driver().unwrap().pending_count(), 0);
        });
        thread.join().unwrap();
    }
}

#[test]
fn direct_probe_factory_retains_initial_ambient_capabilities_after_migration() {
    use crate::cx::cap::{CapSet, CapSetRuntimeMask};

    type IoTime = CapSet<false, true, false, true, false>;
    for same_inner in [false, true] {
        let (_runtime, _clock, cx) = fixture();
        let ambient = if same_inner {
            cx.clone()
        } else {
            context(&cx, cx.timer_driver().unwrap(), 115, Budget::INFINITE)
        };
        assert_eq!(Arc::ptr_eq(&cx.inner, &ambient.inner), same_inner);
        let called = AtomicUsize::new(0);
        let probe = GrpcHealthProbe::new("svc", |_: SocketAddr| {
            let current = Cx::current().expect("factory receives its caller context");
            assert_eq!(current.runtime_mask, IoTime::MASK);
            let capabilities = current.capabilities();
            assert!(capabilities.io && capabilities.time);
            assert!(!capabilities.spawn && !capabilities.remote && !capabilities.entropy);
            assert!(current.io_driver_handle().is_some());
            assert!(current.timer_driver().is_some());
            called.fetch_add(1, Ordering::SeqCst);
            // Local refusal after observing authority keeps this regression
            // independent of a network peer or worker scheduling.
            Channel::builder("http://loopback:50051")
        }).unwrap();
        let pending = {
            let _initial = ambient.restrict::<IoTime>().set_current_restricted();
            probe.probe(cx.clone(), "127.0.0.1:50051".parse().unwrap(), HealthProbeKind::Grpc)
        };
        let _poller = cx.clone().set_current_restricted();
        let before = Cx::current().unwrap().capabilities();
        assert!(before.spawn && before.remote && before.entropy);
        assert_eq!(immediate(pending), ProbeOutcome::Unhealthy);
        assert_eq!(called.load(Ordering::SeqCst), 1);
        assert_eq!(Cx::current().unwrap().capabilities(), before);
    }
}
