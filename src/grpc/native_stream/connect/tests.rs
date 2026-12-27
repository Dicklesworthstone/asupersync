//! Connection setup deadlines, authority and native TCP ownership.
//! br-asupersync-server-stack-hardening-eeexl1.10; fixed wire/virtual fixtures.

use super::*;
use crate::bytes::Bytes;
use crate::grpc::codec::IdentityCodec;
use crate::grpc::status::Code;
use crate::grpc::streaming::Metadata;
use crate::http::h2::{Frame, HpackDecoder};
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::runtime::RuntimeBuilder;
use crate::time::VirtualClock;
use crate::types::{Budget, CancelKind, RegionId, TaskId};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Wake, Waker};

fn virtual_cx() -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
    let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(1, 0),
        TaskId::new_for_test(1, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    );
    (cx, clock, timer)
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("expected immediate fixture completion"),
    }
}

fn ready_within_two_polls<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    for _ in 0..2 {
        if let Poll::Ready(value) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            return value;
        }
    }
    panic!("expected fixture completion within two polls")
}

#[test]
fn setup_uses_one_inclusive_deadline_across_stages_and_rejects_late_values() {
    let (cx, clock, timer) = virtual_cx();
    let mut setup = Setup::new(cx.clone(), timer, Time::from_secs(12));
    assert_eq!(ready(setup.run(async { Ok(17) })).unwrap(), 17);
    clock.advance_to(Time::from_secs(11));
    assert_eq!(setup.remaining(), Duration::from_secs(1));
    assert_eq!(ready(setup.run(async { Ok(18) })).unwrap(), 18);
    let called = AtomicBool::new(false);
    clock.advance_to(Time::from_secs(12));
    assert_eq!(
        ready(setup.run(async {
            called.store(true, Ordering::SeqCst);
            Ok(19)
        }))
        .unwrap_err()
        .code(),
        Code::DeadlineExceeded
    );
    assert!(!called.load(Ordering::SeqCst));
    assert!(!cx.is_cancel_requested());

    let (cx, clock, timer) = virtual_cx();
    let drops = Arc::new(AtomicUsize::new(0));
    struct Value(Arc<AtomicUsize>);
    impl Drop for Value {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let mut setup = Setup::new(cx.clone(), timer, Time::from_secs(12));
    let result = ready(setup.run(async {
        clock.advance_to(Time::from_secs(12));
        Ok(Value(Arc::clone(&drops)))
    }));
    assert_eq!(result.err().unwrap().code(), Code::DeadlineExceeded);
    assert_eq!(
        drops.load(Ordering::SeqCst),
        1,
        "late transport/result is retired"
    );
    assert!(!cx.is_cancel_requested());
}

#[test]
fn setup_cancellation_wakes_pending_stage_and_preserves_original_cause() {
    struct Counter(AtomicUsize);
    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    for (kind, expected) in [
        (CancelKind::User, Code::Cancelled),
        (CancelKind::Deadline, Code::DeadlineExceeded),
        (CancelKind::CostBudget, Code::ResourceExhausted),
    ] {
        let (cx, _, timer) = virtual_cx();
        let mut setup = Setup::new(cx.clone(), timer, Time::from_secs(20));
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));
        let mut task = Context::from_waker(&waker);
        let mut future = Box::pin(setup.run(std::future::pending::<Result<(), Status>>()));
        assert!(future.as_mut().poll(&mut task).is_pending());
        cx.cancel_with(kind, Some("setup fixture"));
        assert!(
            counter.0.load(Ordering::SeqCst) > 0,
            "cancel wakes a parked setup stage"
        );
        match future.as_mut().poll(&mut task) {
            Poll::Ready(Err(status)) => assert_eq!(status.code(), expected),
            _ => panic!("expected exact cancellation status"),
        }
        drop(future);
        drop(setup);
        assert_eq!(cx.cancel_reason().unwrap().kind, kind);
    }
}

#[test]
fn setup_installs_only_its_explicit_context_per_poll() {
    let (cx, _, timer) = virtual_cx();
    let unrelated = Cx::for_testing();
    let _ambient = Cx::set_current(Some(unrelated.clone()));
    let mut setup = Setup::new(cx.clone(), timer, Time::from_secs(20));
    ready(setup.run(async {
        assert_eq!(Cx::current().unwrap().task_id(), cx.task_id());
        assert!(Cx::current().unwrap().timer_driver().is_some());
        Ok(())
    }))
    .unwrap();
    assert_eq!(Cx::current().unwrap().task_id(), unrelated.task_id());
    assert!(!unrelated.is_cancel_requested());
}

struct IdleIo(Arc<AtomicUsize>);
impl Drop for IdleIo {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
impl AsyncRead for IdleIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        panic!("construction must not perform I/O")
    }
}
impl AsyncWrite for IdleIo {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        panic!("construction must not perform I/O")
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("construction must not perform I/O")
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        panic!("construction must not perform I/O")
    }
}

#[test]
fn admitted_call_keeps_original_deadline_and_forwards_only_remaining_time() {
    let (cx, clock, _) = virtual_cx();
    let config = NativeStreamConfig {
        timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let admitted = CallDeadline::capture(&cx, &Metadata::new(), config.timeout).unwrap();
    clock.advance_to(Time::from_secs(14)); // time spent connecting, not a new call
    let drops = Arc::new(AtomicUsize::new(0));
    let mut stream = NativeServerStream::new_admitted(
        &cx,
        IdleIo(Arc::clone(&drops)),
        "localhost",
        "/test.Service/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
        config,
        Some(admitted),
    )
    .unwrap();
    assert_eq!(stream.deadline, Some(Time::from_secs(20)));
    let connection = stream.connection.as_mut().unwrap();
    assert!(matches!(connection.next_frame(), Some(Frame::Settings(_))));
    let Some(Frame::Headers(head)) = connection.next_frame() else {
        panic!("request HEADERS")
    };
    let headers = HpackDecoder::new()
        .decode(&mut head.header_block.clone())
        .unwrap();
    assert_eq!(
        headers
            .iter()
            .find(|head| head.name == "grpc-timeout")
            .unwrap()
            .value,
        "6S"
    );
    drop(stream);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(!cx.is_cancel_requested());
}

#[test]
fn expired_admission_drops_transport_without_codec_or_wire_work() {
    let (cx, clock, _) = virtual_cx();
    let admitted =
        CallDeadline::capture(&cx, &Metadata::new(), Some(Duration::from_secs(1))).unwrap();
    clock.advance_to(Time::from_secs(11));
    let drops = Arc::new(AtomicUsize::new(0));
    let result = NativeServerStream::new_admitted(
        &cx,
        IdleIo(Arc::clone(&drops)),
        "localhost",
        "/test.Service/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
        NativeStreamConfig::default(),
        Some(admitted),
    );
    assert_eq!(result.unwrap_err().code(), Code::DeadlineExceeded);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

// A transport whose writes park, like a socket whose send buffer is full, and
// whose reads return the server's bytes that are already in flight.
struct ParkedWrites {
    inbound: Vec<u8>,
    read: usize,
}
impl AsyncRead for ParkedWrites {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = self.read;
        let count = buf.remaining().min(self.inbound.len() - read);
        if count == 0 {
            return Poll::Pending;
        }
        buf.put_slice(&self.inbound[read..read + count]);
        self.read += count;
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ParkedWrites {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// The server answers before it reads the request, while the client's request
// write is parked: response HEADERS, then two full DATA frames of 64-byte
// messages. With a 64-byte max_recv_message_size, the body may retain only one
// frame before it is decoded, so setup must end at the response HEADERS and
// leave the DATA to message(), which decodes it.
#[test]
fn setup_ends_at_the_response_headers_while_the_request_write_is_parked() {
    let (cx, _clock, _) = virtual_cx();
    let config = NativeStreamConfig {
        max_recv_message_size: 64,
        ..Default::default()
    };
    let mut inbound = vec![0, 0, 0, 4, 0, 0, 0, 0, 0];
    inbound.extend(peer_frame(
        1,
        4,
        &[(":status", "200"), ("content-type", "application/grpc")],
        &[],
    ));
    let mut packed = Vec::new();
    for _ in 0..256 {
        packed.extend_from_slice(&[0, 0, 0, 0, 59]);
        packed.extend_from_slice(&[7; 59]);
    }
    assert_eq!(packed.len(), 16 * 1024);
    inbound.extend(peer_frame(0, 0, &[], &packed));
    inbound.extend(peer_frame(0, 0, &[], &packed));
    let mut stream = NativeServerStream::new_admitted(
        &cx,
        ParkedWrites { inbound, read: 0 },
        "localhost",
        "/test.Service/Watch",
        Request::new(Bytes::new()),
        IdentityCodec,
        config,
        None,
    )
    .unwrap();
    ready(stream.establish()).expect("setup ends once the server has answered");
    assert!(stream.initial_metadata().is_some());
    for index in 0..512 {
        // message() yields once after a run of ready messages; the bytes are
        // all in memory, so a second poll completes it.
        let message = ready_within_two_polls(stream.message())
            .unwrap_or_else(|status| panic!("message {index}: {status:?}"))
            .unwrap_or_else(|| panic!("message {index} missing"));
        assert_eq!(message.as_ref(), &[7; 59][..], "message {index}");
    }
    assert!(!cx.is_cancel_requested());
}

#[test]
fn endpoint_refuses_downgrade_invalid_routes_and_missing_explicit_authority() {
    let address = "127.0.0.1:50051".parse().unwrap();
    for authority in ["", "user@host", "host/path", "host\n", "host?x"] {
        assert!(NativeStreamEndpoint::new(address, authority, Duration::from_secs(1)).is_err());
    }
    assert!(NativeStreamEndpoint::new(address, "localhost", Duration::ZERO).is_err());
    let endpoint = NativeStreamEndpoint::new(address, "localhost", Duration::from_secs(1)).unwrap();
    let (cx, _, _) = virtual_cx(); // timer only: unrelated ambient authority cannot grant I/O
    let config = NativeStreamConfig {
        scheme: "https",
        ..Default::default()
    };
    assert_eq!(
        ready(endpoint.connect_tcp(
            &cx,
            "/svc/Watch",
            Request::new(Bytes::new()),
            IdentityCodec,
            config
        ))
        .unwrap_err()
        .code(),
        Code::InvalidArgument
    );
    assert_eq!(
        ready(endpoint.connect_tcp(
            &cx,
            "/svc/Watch",
            Request::new(Bytes::new()),
            IdentityCodec,
            NativeStreamConfig::default()
        ))
        .unwrap_err()
        .code(),
        Code::FailedPrecondition
    );
}

#[test]
fn hostname_endpoint_rejects_invalid_names_before_resolution() {
    for host in [
        "",
        ".",
        "a..b",
        "-host",
        "host-",
        "localhost:80",
        "a/b",
        "a b",
        "[::1]",
        "café.example",
    ] {
        assert_eq!(
            NativeStreamEndpoint::from_host(host, 80, "service", Duration::from_secs(1))
                .unwrap_err()
                .code(),
            Code::InvalidArgument,
            "{host}"
        );
    }
    for host in [
        "localhost",
        "service.example.",
        "xn--caf-dma.example",
        "127.0.0.1",
        "::1",
    ] {
        assert!(
            NativeStreamEndpoint::from_host(host, 80, "logical.service", Duration::from_secs(1))
                .is_ok(),
            "{host}"
        );
    }
    assert!(
        NativeStreamEndpoint::from_host("localhost", 0, "service", Duration::from_secs(1)).is_err()
    );
    assert!(NativeStreamEndpoint::from_host("localhost", 80, "service", Duration::ZERO).is_err());

    let endpoint = NativeStreamEndpoint::from_host(
        "service.invalid",
        80,
        "logical.service",
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(endpoint.connect_policy(), ConnectPolicy::Sequential);
    let racing = endpoint.clone().with_happy_eyeballs();
    assert_eq!(racing.connect_policy(), ConnectPolicy::HappyEyeballs);
    assert_eq!(racing.authority, endpoint.authority);
    assert_eq!(racing.setup_timeout, endpoint.setup_timeout);
    assert_eq!(
        racing
            .with_connect_policy(ConnectPolicy::Sequential)
            .connect_policy(),
        ConnectPolicy::Sequential
    );
}

#[test]
fn duplex_admission_retains_whole_call_deadline_across_setup() {
    let (cx, clock, _) = virtual_cx();
    let config = NativeStreamConfig {
        timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    };
    let admitted = CallDeadline::capture(&cx, &Metadata::new(), config.timeout).unwrap();
    clock.advance_to(Time::from_secs(14));
    let drops = Arc::new(AtomicUsize::new(0));
    let mut stream = NativeDuplexStream::new_admitted(
        &cx,
        IdleIo(Arc::clone(&drops)),
        "localhost",
        "/test.Service/Upload",
        Request::new(()),
        IdentityCodec,
        config,
        Some(admitted),
    )
    .unwrap();
    clock.advance_to(Time::from_secs(20));
    assert_eq!(
        ready(stream.next_event()).unwrap_err().code(),
        Code::DeadlineExceeded
    );
    assert_eq!(stream.status().unwrap().code(), Code::DeadlineExceeded);
    assert_eq!(
        drops.load(Ordering::SeqCst),
        1,
        "elapsed call closes transport before I/O"
    );
    assert!(!cx.is_cancel_requested());
}

fn runtime_case<F, Fut>(multithread: bool, test: F)
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let runtime = if multithread {
        RuntimeBuilder::new().worker_threads(2).build().unwrap()
    } else {
        RuntimeBuilder::current_thread().build().unwrap()
    };
    let finished = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&finished);
    runtime.block_on(runtime.handle().spawn(async move {
        test(Cx::current().expect("native context")).await;
        finished.store(true, Ordering::Release);
    }));
    assert!(
        observed.load(Ordering::Acquire),
        "native setup assertions did not finish"
    );
}

#[test]
fn native_driver_admission_respects_runtime_io_restriction() {
    for multithread in [false, true] {
        runtime_case(multithread, |mut cx| async move {
            assert!(
                cx.io_driver_handle().is_some(),
                "native reactor is explicit"
            );
            assert!(
                !cx.has_io(),
                "native contexts need no generic IoCap adapter"
            );
            let endpoint = NativeStreamEndpoint::new(
                "127.0.0.1:9".parse().unwrap(),
                "localhost",
                Duration::from_secs(1),
            )
            .unwrap();
            let request = Request::new(Bytes::new());
            assert!(
                endpoint
                    .admit(&cx, "/svc/Watch", &request, &NativeStreamConfig::default())
                    .is_ok()
            );
            cx.runtime_mask = crate::cx::cap::CapMask::none();
            assert!(
                cx.io_driver_handle().is_some(),
                "restriction retains the physical driver"
            );
            let error = endpoint
                .admit(&cx, "/svc/Watch", &request, &NativeStreamConfig::default())
                .err()
                .expect("a retained driver must not bypass the runtime mask");
            assert_eq!(error.code(), Code::FailedPrecondition);
        });
    }
}

#[test]
fn a_grpc_timeout_rewritten_after_the_call_started_cannot_extend_its_deadline() {
    // GrpcClient captures the call deadline before its interceptors run. An
    // interceptor that rewrites grpc-timeout to a longer value must not move
    // the deadline that endpoint admission gives the connected stream.
    for multithread in [false, true] {
        runtime_case(multithread, |cx| async move {
            let endpoint = NativeStreamEndpoint::new(
                "127.0.0.1:9".parse().unwrap(),
                "localhost",
                Duration::from_secs(30),
            )
            .unwrap();
            let started =
                CallDeadline::capture(&cx, &Metadata::new(), Some(Duration::from_secs(5))).unwrap();
            let original = started.at.expect("a five-second call has a deadline");
            let mut request = Request::new(Bytes::new());
            assert!(
                request
                    .metadata_mut()
                    .insert_or_replace("grpc-timeout", "50S")
            );
            let rewritten = CallDeadline::capture(&cx, request.metadata(), None)
                .unwrap()
                .at
                .expect("the rewritten grpc-timeout is a deadline");
            assert!(
                rewritten > original,
                "the rewritten grpc-timeout must ask for more time than the call has"
            );
            let (admitted, setup) = endpoint
                .admit_started(
                    &cx,
                    "/svc/Watch",
                    &request,
                    &NativeStreamConfig::default(),
                    Some(started),
                )
                .expect("the call is admitted within its original deadline");
            assert_eq!(
                admitted.at,
                Some(original),
                "the connected stream's deadline"
            );
            assert_eq!(setup.until, original, "the setup deadline");
            assert!(!cx.is_cancel_requested());
        });
    }
}

#[test]
fn native_endpoint_dials_health_watch_and_closes_its_owned_connection() {
    use crate::grpc::health::{HealthAuthMode, HealthService, ServingStatus};
    use crate::grpc::server::{Server, ServerStreamingConfig};
    use crate::http::h1::server::HostPolicy;
    use crate::server::shutdown::ShutdownSignal;
    use std::num::NonZeroUsize;
    struct Stop(ShutdownSignal);
    impl Drop for Stop {
        fn drop(&mut self) {
            self.0.trigger_immediate();
        }
    }
    for multithread in [false, true] {
        let runtime = if multithread {
            RuntimeBuilder::new().worker_threads(2).build().unwrap()
        } else {
            RuntimeBuilder::current_thread().build().unwrap()
        };
        let handle = runtime.handle().clone();
        let done = Arc::new(AtomicBool::new(false));
        let observed = Arc::clone(&done);
        runtime.block_on(runtime.handle().spawn(async move {
            let health =
                HealthService::with_auth_mode(HealthAuthMode::bearer_token("endpoint-secret"));
            health.set_status("svc", ServingStatus::Serving);
            let rpc = health.rpc_service(1);
            let registry = rpc.clone();
            let server = Arc::new(Server::builder().add_service(rpc).build());
            let listener = server
                .bind_registered_streaming_http2(
                    "127.0.0.1:0",
                    HostPolicy::allow_all(),
                    ServerStreamingConfig {
                        frame_capacity: NonZeroUsize::new(2).unwrap(),
                        max_frame_bytes: NonZeroUsize::new(1024).unwrap(),
                        max_trailer_bytes: 1024,
                        terminal_timeout: Duration::from_secs(1),
                    },
                )
                .await
                .unwrap();
            let endpoint = NativeStreamEndpoint::new(
                listener.local_addr().unwrap(),
                "localhost",
                Duration::from_secs(3),
            )
            .unwrap();
            let stop = Stop(listener.shutdown_signal());
            let requests = listener.in_flight_requests();
            let client = handle.spawn(async move {
                let _stop = stop;
                let cx = Cx::current().unwrap();
                assert!(!cx.has_io(), "native task must not need a virtual IoCap");
                assert!(cx.io_driver_handle().is_some(), "actual native reactor");
                let mut request = Request::new(Bytes::from_static(b"\x0a\x03svc"));
                assert!(
                    request
                        .metadata_mut()
                        .insert("authorization", "Bearer endpoint-secret")
                );
                let mut stream = endpoint
                    .connect_tcp(
                        &cx,
                        "/grpc.health.v1.Health/Watch",
                        request,
                        IdentityCodec,
                        NativeStreamConfig {
                            timeout: Some(Duration::from_secs(10)),
                            ..Default::default()
                        },
                    )
                    .await
                    .unwrap();
                assert!(stream.headers().await.is_ok());
                assert!(stream.initial_metadata().is_some());
                assert_eq!(
                    stream.message().await.unwrap().unwrap().as_ref(),
                    b"\x08\x01"
                );
                health.set_status("svc", ServingStatus::NotServing);
                assert_eq!(
                    stream.message().await.unwrap().unwrap().as_ref(),
                    b"\x08\x02"
                );
                stream.cancel();
                assert_eq!(stream.status().unwrap().code(), Code::Cancelled);
                let timer = cx.timer_driver().unwrap();
                crate::time::timeout(timer.now(), Duration::from_secs(3), async {
                    while registry.active_watches() != 0 {
                        crate::runtime::yield_now().await;
                    }
                })
                .await
                .expect("server retired watch before listener shutdown");
                assert!(!cx.is_cancel_requested());
                done.store(true, Ordering::Release);
            });
            listener.run_produced(&handle).await.unwrap();
            let _ = client.await;
            assert_eq!(requests.load(Ordering::Acquire), 0);
        }));
        assert!(observed.load(Ordering::Acquire));
    }
}

// What the scripted peer does once it has read the client preface.
#[derive(Clone, Copy)]
enum PeerScript {
    // Withholds the rest of its SETTINGS frame after four header bytes, so
    // the HTTP/2 handshake never completes.
    Silent,
    // Sends SETTINGS and never responds.
    SettingsOnly,
    // Sends SETTINGS, then after the delay one message "hi" and OK trailers,
    // with no earlier response headers: grpc-go's shape for a Watch whose
    // first event is slow.
    LazyResponse(Duration),
}

// HPACK literals without indexing, so no dynamic table is involved.
fn peer_frame(kind: u8, flags: u8, fields: &[(&str, &str)], data: &[u8]) -> Vec<u8> {
    let mut payload = data.to_vec();
    for (name, value) in fields {
        assert!(name.len() < 127 && value.len() < 127);
        payload.extend_from_slice(&[0, u8::try_from(name.len()).unwrap()]);
        payload.extend_from_slice(name.as_bytes());
        payload.push(u8::try_from(value.len()).unwrap());
        payload.extend_from_slice(value.as_bytes());
    }
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend_from_slice(&[kind, flags, 0, 0, 0, 1]);
    frame.extend_from_slice(&payload);
    frame
}

// The atomic witness is set when the preface has been read, BEFORE any peer
// bytes can wake the client, so a Pending seen after it belongs to setup.
fn scripted_peer(script: PeerScript) -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    scripted_peer_on(listener, script)
}

fn scripted_peer_on(
    listener: std::net::TcpListener,
    script: PeerScript,
) -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let reached = Arc::new(AtomicBool::new(false));
    let observed = Arc::clone(&reached);
    let peer = std::thread::spawn(move || {
        let until = std::time::Instant::now() + Duration::from_secs(5);
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < until, "peer accept watchdog");
                    std::thread::park_timeout(Duration::from_millis(1));
                }
                Err(error) => panic!("accept: {error}"),
            }
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, crate::http::h2::connection::CLIENT_PREFACE);
        observed.store(true, Ordering::Release);
        // A silent peer sends only the first four bytes of its SETTINGS frame
        // header: they wake the client, which cannot complete the handshake.
        let settings = [0, 0, 0, 4, 0, 0, 0, 0, 0];
        let sent = if matches!(script, PeerScript::Silent) {
            4
        } else {
            settings.len()
        };
        socket.write_all(&settings[..sent]).unwrap();
        if let PeerScript::LazyResponse(delay) = script {
            std::thread::sleep(delay);
            let mut response = peer_frame(
                1,
                4,
                &[(":status", "200"), ("content-type", "application/grpc")],
                &[],
            );
            response.extend(peer_frame(0, 0, &[], &[0, 0, 0, 0, 2, b'h', b'i']));
            response.extend(peer_frame(1, 5, &[("grpc-status", "0")], &[]));
            socket.write_all(&response).unwrap();
        }
        let mut bytes = [0; 4096];
        for _ in 0..128 {
            match socket.read(&mut bytes) {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return,
                Err(error) => panic!("owned setup transport did not close: {error}"),
            }
        }
        panic!("bounded setup peer did not observe transport closure");
    });
    (address, reached, peer)
}

/// br-asupersync-1aqha7: real Linux SYN black hole followed by a live address
/// for the same hostname and port. No DNS override or simulated connector is
/// involved. This fixture is unsupported when localhost has only one family.
#[cfg(test)]
#[cfg(target_os = "linux")]
fn blackholed_localhost() -> Option<(
    socket2::Socket,
    Vec<std::net::TcpStream>,
    std::net::TcpListener,
)> {
    use std::net::ToSocketAddrs;

    let resolved: Vec<_> = ("localhost", 0)
        .to_socket_addrs()
        .expect("resolve localhost fixture")
        .collect();
    let Some((first, second)) = resolved.first().and_then(|first| {
        resolved
            .iter()
            .find(|address| address.is_ipv4() != first.is_ipv4())
            .map(|second| (*first, *second))
    }) else {
        eprintln!("unsupported gRPC hostname race fixture: localhost resolves to {resolved:?}");
        return None;
    };
    assert!(resolved.iter().all(|address| address.ip().is_loopback()));
    let blackhole = socket2::Socket::new(
        socket2::Domain::for_address(first),
        socket2::Type::STREAM,
        None,
    )
    .unwrap();
    if first.is_ipv6() {
        blackhole.set_only_v6(true).unwrap();
    }
    blackhole
        .bind(&SocketAddr::new(first.ip(), 0).into())
        .unwrap();
    blackhole.listen(0).unwrap();
    let address = blackhole.local_addr().unwrap().as_socket().unwrap();
    let live = std::net::TcpListener::bind(SocketAddr::new(second.ip(), address.port()))
        .expect("bind live peer on the other loopback family");
    live.set_nonblocking(true).unwrap();
    let queued = (0..4)
        .filter_map(|_| {
            std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).ok()
        })
        .collect();
    // A refused connect is not this failure mode. Witness that the full
    // accept queue actually drops SYNs before exercising either gRPC dialer.
    let probe = std::net::TcpStream::connect_timeout(&address, Duration::from_millis(300));
    assert!(
        matches!(&probe, Err(error) if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)),
        "first resolved address must black-hole connections: {probe:?}"
    );
    Some((blackhole, queued, live))
}

#[cfg(target_os = "linux")]
#[test]
fn hostname_connect_policy_keeps_sequential_native_defaults() {
    use crate::grpc::{Channel, GrpcClient};

    for unary in [true, false] {
        let Some((_blackhole, _queued, listener)) = blackholed_localhost() else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        // More than one stagger interval: a silently enabled race would
        // reach the live listener, so the accept assertion catches it.
        let limit = Duration::from_millis(750);
        runtime_case(false, move |cx| async move {
            if unary {
                let channel = Channel::builder(format!("http://localhost:{port}"))
                    .connect_timeout(limit)
                    .timeout(Duration::from_secs(2))
                    .connect()
                    .await
                    .unwrap();
                let status = GrpcClient::new(channel)
                    .unary::<Bytes, Bytes>("/test.Service/Watch", Request::new(Bytes::new()))
                    .await
                    .unwrap_err();
                assert_eq!(status.code(), Code::Unavailable, "{status:?}");
            } else {
                let endpoint =
                    NativeStreamEndpoint::from_host("localhost", port, "service", limit).unwrap();
                let status = endpoint
                    .connect_tcp(
                        &cx,
                        "/test.Service/Watch",
                        Request::new(Bytes::new()),
                        IdentityCodec,
                        NativeStreamConfig::default(),
                    )
                    .await
                    .unwrap_err();
                assert_eq!(status.code(), Code::DeadlineExceeded, "{status:?}");
            }
            assert!(!cx.is_cancel_requested());
        });
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "the default policy must not race the second address (unary={unary})"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn happy_eyeballs_native_hostname_calls_bypass_stalled_first_address() {
    use crate::grpc::{Channel, GrpcClient, NativeDuplexEvent};

    #[derive(Clone, Copy, Debug)]
    enum Call {
        Unary,
        Endpoint,
        ChannelServerStream,
        ChannelDuplex,
    }

    for call in [
        Call::Unary,
        Call::Endpoint,
        Call::ChannelServerStream,
        Call::ChannelDuplex,
    ] {
        let Some((_blackhole, _queued, listener)) = blackholed_localhost() else {
            return;
        };
        let (address, reached, peer) =
            scripted_peer_on(listener, PeerScript::LazyResponse(Duration::ZERO));
        let observed = Arc::clone(&reached);
        runtime_case(false, move |cx| async move {
            let limit = Duration::from_secs(3);
            let channel = Channel::builder(format!("http://localhost:{}", address.port()))
                .connect_timeout(limit)
                .timeout(limit)
                .happy_eyeballs()
                .connect()
                .await
                .unwrap();
            match call {
                Call::Unary => {
                    let response = GrpcClient::new(channel)
                        .unary::<Bytes, Bytes>("/test.Service/Watch", Request::new(Bytes::new()))
                        .await
                        .expect("unary call connects past the stalled first address");
                    assert_eq!(response.into_inner().as_ref(), b"hi");
                }
                Call::Endpoint => {
                    let endpoint = NativeStreamEndpoint::from_host(
                        "localhost",
                        address.port(),
                        "logical.service",
                        limit,
                    )
                    .unwrap()
                    .with_happy_eyeballs();
                    let mut stream = endpoint
                        .connect_tcp(
                            &cx,
                            "/test.Service/Watch",
                            Request::new(Bytes::new()),
                            IdentityCodec,
                            NativeStreamConfig {
                                timeout: Some(limit),
                                ..Default::default()
                            },
                        )
                        .await
                        .expect("endpoint connects past the stalled first address");
                    assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"hi");
                    assert!(stream.message().await.unwrap().is_none());
                    assert_eq!(stream.status().unwrap().code(), Code::Ok);
                }
                Call::ChannelServerStream => {
                    let mut stream = GrpcClient::new(channel)
                        .into_native_server_streaming(
                            &cx,
                            "/test.Service/Watch",
                            Request::new(Bytes::new()),
                        )
                        .await
                        .expect("channel streaming carries the racing policy");
                    assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"hi");
                    assert!(stream.message().await.unwrap().is_none());
                    assert_eq!(stream.status().unwrap().code(), Code::Ok);
                }
                Call::ChannelDuplex => {
                    let mut stream = GrpcClient::new(channel)
                        .into_native_duplex(&cx, "/test.Service/Watch", Request::new(()))
                        .await
                        .expect("channel duplex carries the racing policy");
                    let mut messages = Vec::new();
                    let mut closed = false;
                    while let Some(event) = stream.next_event().await.unwrap() {
                        match event {
                            NativeDuplexEvent::Message(message) => messages.push(message),
                            NativeDuplexEvent::RequestFlushed if !closed => {
                                stream.close_requests().unwrap();
                                closed = true;
                            }
                            NativeDuplexEvent::RequestFlushed => {}
                        }
                    }
                    assert_eq!(messages, [Bytes::from_static(b"hi")]);
                    assert_eq!(stream.status().unwrap().code(), Code::Ok);
                }
            }
            assert!(
                reached.load(Ordering::Acquire),
                "real peer received HTTP/2 preface"
            );
            assert!(!cx.is_cancel_requested());
        });
        peer.join()
            .expect("real HTTP/2 peer observed connection retirement");
        assert!(observed.load(Ordering::Acquire), "{call:?}");
    }
}

#[test]
fn native_setup_timeout_closes_a_stalled_http2_handshake_without_cancelling_parent() {
    let (address, reached, peer) = scripted_peer(PeerScript::Silent);
    let observed = Arc::clone(&reached);
    runtime_case(false, move |cx| async move {
        let endpoint =
            NativeStreamEndpoint::new(address, "localhost", Duration::from_millis(500)).unwrap();
        let result = endpoint
            .connect_tcp(
                &cx,
                "/test.Service/Watch",
                Request::new(Bytes::new()),
                IdentityCodec,
                NativeStreamConfig::default(),
            )
            .await;
        assert!(
            reached.load(Ordering::Acquire),
            "peer received actual connection preface"
        );
        let status = result.unwrap_err();
        assert_eq!(status.code(), Code::DeadlineExceeded, "{status:?}");
        assert!(status.message().contains("setup"), "{status:?}");
        assert!(!cx.is_cancel_requested());
    });
    peer.join().unwrap();
    assert!(observed.load(Ordering::Acquire));
}

// br-asupersync-cmg03d: setup used to wait for response headers, so a Watch
// against a server that sends them with its first message (grpc-go,
// grpc-java) failed with DEADLINE_EXCEEDED once the connect timeout elapsed.
#[test]
fn native_setup_timeout_does_not_bound_a_lazy_first_response() {
    const SETUP: Duration = Duration::from_secs(1);
    const FIRST_EVENT: Duration = Duration::from_millis(2500);
    let (address, _reached, peer) = scripted_peer(PeerScript::LazyResponse(FIRST_EVENT));
    runtime_case(false, move |cx| async move {
        let timer = cx.timer_driver().unwrap();
        let started = timer.now();
        let endpoint = NativeStreamEndpoint::new(address, "localhost", SETUP).unwrap();
        let mut stream = endpoint
            .connect_tcp(
                &cx,
                "/test.Service/Watch",
                Request::new(Bytes::new()),
                IdentityCodec,
                NativeStreamConfig::default(),
            )
            .await
            .expect("setup ends with the server's SETTINGS, not its first response");
        let connected = Duration::from_nanos(timer.now().duration_since(started));
        assert!(
            stream.initial_metadata().is_none(),
            "connected after {connected:?}"
        );
        let message = stream.message().await;
        let waited = Duration::from_nanos(timer.now().duration_since(started));
        let message = message
            .unwrap_or_else(|status| {
                panic!("connected after {connected:?}, failed after {waited:?}: {status:?}")
            })
            .expect("one message before the trailers");
        assert_eq!(message.as_ref(), b"hi");
        assert!(waited >= FIRST_EVENT, "first message after {waited:?}");
        assert!(stream.message().await.unwrap().is_none());
        assert_eq!(stream.status().unwrap().code(), Code::Ok);
        assert!(!cx.is_cancel_requested());
    });
    peer.join().unwrap();
}

#[test]
fn native_call_deadline_not_setup_bounds_the_wait_for_response_headers() {
    const SETUP: Duration = Duration::from_secs(1);
    const CALL: Duration = Duration::from_secs(3);
    let (address, _reached, peer) = scripted_peer(PeerScript::SettingsOnly);
    runtime_case(false, move |cx| async move {
        let timer = cx.timer_driver().unwrap();
        let started = timer.now();
        let endpoint = NativeStreamEndpoint::new(address, "localhost", SETUP).unwrap();
        let mut stream = endpoint
            .connect_tcp(
                &cx,
                "/test.Service/Watch",
                Request::new(Bytes::new()),
                IdentityCodec,
                NativeStreamConfig {
                    timeout: Some(CALL),
                    ..Default::default()
                },
            )
            .await
            .expect("setup ends with the server's SETTINGS");
        let status = stream.headers().await.unwrap_err();
        let waited = Duration::from_nanos(timer.now().duration_since(started));
        assert_eq!(status.code(), Code::DeadlineExceeded, "{status:?}");
        assert!(status.message().contains("stream deadline"), "{status:?}");
        assert!(waited >= CALL, "header wait ended after {waited:?}");
        assert_eq!(stream.status().unwrap().code(), Code::DeadlineExceeded);
        assert!(!cx.is_cancel_requested());
    });
    peer.join().unwrap();
}

#[test]
fn native_cancel_and_dropped_setup_retire_a_witnessed_pending_handshake_wait() {
    for multithread in [false, true] {
        for (cancel, policy) in [
            (false, ConnectPolicy::Sequential),
            (true, ConnectPolicy::Sequential),
            (false, ConnectPolicy::HappyEyeballs),
            (true, ConnectPolicy::HappyEyeballs),
        ] {
            let (address, reached, peer) = scripted_peer(PeerScript::Silent);
            runtime_case(multithread, move |cx| async move {
                let endpoint = match policy {
                    ConnectPolicy::Sequential => {
                        NativeStreamEndpoint::new(address, "localhost", Duration::from_secs(3))
                    }
                    ConnectPolicy::HappyEyeballs => NativeStreamEndpoint::from_host(
                        "localhost",
                        address.port(),
                        "localhost",
                        Duration::from_secs(3),
                    ),
                }
                .unwrap()
                .with_connect_policy(policy);
                let mut future = Box::pin(endpoint.connect_tcp(
                    &cx,
                    "/test.Service/Watch",
                    Request::new(Bytes::new()),
                    IdentityCodec,
                    NativeStreamConfig::default(),
                ));
                poll_fn(|task| {
                    let polled = future.as_mut().poll(task);
                    assert!(
                        polled.is_pending(),
                        "peer deliberately withholds its SETTINGS"
                    );
                    if reached.load(Ordering::Acquire) {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
                if cancel {
                    let owner = cx.clone();
                    std::thread::spawn(move || {
                        owner.cancel_with(CancelKind::User, Some("cross-thread setup cancel"))
                    })
                    .join()
                    .unwrap();
                    assert_eq!(future.await.unwrap_err().code(), Code::Cancelled);
                } else {
                    drop(future);
                    assert!(!cx.is_cancel_requested());
                }
            });
            peer.join()
                .expect("peer observed setup connection retirement");
        }
    }
}

// has_io() census at 98ec112d: cx.rs tests/docs and the capability conformance
// tests query the optional IoCap; methodology_baselines benchmarks that query.
// NativeStreamEndpoint needs native reactor authority instead. ATP rendezvous
// has four separate logical candidate-policy uses, not gRPC transport checks.
// Keep that distinction: globally broadening has_io() would change virtual and
// browser semantics and would still fail to enforce the runtime IO mask.
#[test]
fn native_admission_uses_reactor_authority_without_a_virtual_provider() {
    for multithread in [false, true] {
        runtime_case(multithread, move |cx| async move {
            assert!(
                !cx.has_io(),
                "normal native task has no optional virtual IoCap"
            );
            assert!(cx.io_driver_handle().is_some());
            let endpoint = NativeStreamEndpoint::new(
                "127.0.0.1:50051".parse().unwrap(),
                "localhost",
                Duration::from_secs(3),
            )
            .unwrap();
            let admitted = endpoint.admit(
                &cx,
                "/svc/Watch",
                &Request::new(Bytes::new()),
                &NativeStreamConfig::default(),
            );
            assert!(
                admitted.is_ok(),
                "native task must pass admission: {:?}",
                admitted.err()
            );
            assert!(!cx.is_cancel_requested());
            eprintln!(
                "scenario=native-grpc-admission workers={} virtual_io=false native_io=true admitted=true",
                if multithread { 2 } else { 1 }
            );
        });
    }
}

#[test]
fn native_dial_refuses_missing_or_masked_authority_before_opening_a_socket() {
    use crate::cx::cap::CapSet;
    type NoIo = CapSet<true, true, true, false, true>;
    type NoTime = CapSet<true, false, true, true, true>;
    for multithread in [false, true] {
        runtime_case(multithread, move |cx| async move {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let endpoint = NativeStreamEndpoint::new(
                listener.local_addr().unwrap(),
                "localhost",
                Duration::from_secs(3),
            )
            .unwrap();
            // Obtain the restricted All-typed context through the public ambient
            // path. The raw reactor handle is retained for inheritance; only
            // the effective mask can prevent it from authorizing a new dial.
            let no_io = {
                let _guard = cx.clone().restrict::<NoIo>().set_current_restricted();
                Cx::current().unwrap()
            };
            let no_time = {
                let _guard = cx.clone().restrict::<NoTime>().set_current_restricted();
                Cx::current().unwrap()
            };
            assert!(no_io.io_driver_handle().is_some());
            assert!(no_time.io_driver_handle().is_some());
            assert!(no_io.timer_driver().is_some());
            let timer_only = virtual_cx().0;
            let virtual_only = Cx::for_testing_with_io();
            assert!(virtual_only.has_io());
            assert!(virtual_only.io_driver_handle().is_none());
            for (scenario, explicit, message) in [
                (
                    "masked-io",
                    no_io,
                    "native streaming connect requires explicit I/O authority",
                ),
                (
                    "timer-only",
                    timer_only,
                    "native streaming connect requires explicit I/O authority",
                ),
                (
                    "virtual-only",
                    virtual_only,
                    "native streaming connect requires explicit I/O authority",
                ),
                (
                    "masked-time",
                    no_time,
                    "native streaming setup requires an explicit timer driver",
                ),
            ] {
                // Poll under the still fully-authorized native context. It
                // must not fill in the explicit caller's missing authority.
                let error = ready(endpoint.connect_tcp(
                    &explicit,
                    "/svc/Watch",
                    Request::new(Bytes::new()),
                    IdentityCodec,
                    NativeStreamConfig::default(),
                ))
                .unwrap_err();
                assert_eq!(error.code(), Code::FailedPrecondition, "{scenario}");
                assert_eq!(error.message(), message, "{scenario}");
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
                    "{scenario}: refused dial reached listener"
                );
                assert!(!cx.is_cancel_requested());
                eprintln!("scenario={scenario} outcome=failed-precondition accepted_connections=0");
            }
        });
    }
}

#[test]
fn a_dialed_connection_sends_without_nagle() {
    runtime_case(false, |_cx| async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let limit = Duration::from_secs(5);
        for endpoint in [
            NativeStreamEndpoint::new(address, "localhost", limit),
            NativeStreamEndpoint::from_host("127.0.0.1", address.port(), "localhost", limit),
        ] {
            let dialed = endpoint.unwrap().dial(limit).await.unwrap();
            assert!(matches!(&dialed, DialedStream::Tcp(stream) if stream.sends_at_once()));
        }
    });
}
