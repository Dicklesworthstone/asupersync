#![allow(clippy::pedantic, clippy::nursery, clippy::future_not_send)]

use super::*;
use crate::runtime::{Runtime, RuntimeBuilder};
use crate::service::{
    AsyncHealthConfig, AsyncHealthDiscovery, AsyncHealthDiscoveryError, Discover,
    EndpointHealthStatus, LoadBalancer, RoundRobin, StaticList,
};
use crate::time::{TimerDriverHandle, VirtualClock};
use crate::types::{Budget, CancelReason, RegionId, TaskId, Time};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream as StdTcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const WATCHDOG: Duration = Duration::from_secs(5);

#[derive(Default)]
struct CountWake(AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
    fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
}

fn runtime(workers: usize) -> Runtime {
    let builder = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread().worker_threads(workers)
    };
    builder.with_reactor(crate::runtime::reactor::create_reactor().unwrap()).build().unwrap()
}

async fn within<T>(future: impl Future<Output = T>) -> T {
    let mut timeout = std::pin::pin!(crate::time::Sleep::with_wall_clock(
        crate::time::raw_wall_now() + WATCHDOG,
    ));
    let mut future = std::pin::pin!(future);
    poll_fn(|task| {
        assert!(timeout.as_mut().poll_deadline(task).is_pending(), "HTTP health test watchdog");
        future.as_mut().poll(task)
    }).await
}

fn context(native: &Cx, task: u32, timer: TimerDriverHandle, budget: Budget) -> Cx {
    Cx::new_with_drivers(
        RegionId::new_for_test(0, 1), TaskId::new_for_test(task, 0), budget,
        None, native.io_driver_handle(), None, Some(timer), None,
    )
}

fn accept(listener: &TcpListener) -> StdTcpStream {
    let limit = Instant::now() + WATCHDOG;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_read_timeout(Some(WATCHDOG)).unwrap();
                stream.set_write_timeout(Some(WATCHDOG)).unwrap();
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < limit, "probe never connected to fixture");
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

fn request_head(stream: &mut StdTcpStream) -> String {
    let mut bytes = Vec::new();
    let mut byte = [0; 1];
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 32 * 1024);
        assert_eq!(stream.read(&mut byte).unwrap(), 1, "incomplete request");
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).unwrap()
}

fn peer(responses: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        responses.into_iter().map(|response| {
            let mut stream = accept(&listener);
            let request = request_head(&mut stream);
            // The probe may close early when the response exceeds its bound.
            let _ = stream.write_all(&response);
            request
        }).collect()
    });
    (address, handle)
}

fn stalled_peer() -> (SocketAddr, Arc<AtomicBool>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let received = Arc::new(AtomicBool::new(false));
    let ready = received.clone();
    let handle = std::thread::spawn(move || {
        let mut stream = accept(&listener);
        request_head(&mut stream);
        // A 2xx head is insufficient: the complete bounded body must arrive.
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx").unwrap();
        ready.store(true, Ordering::SeqCst);
        let mut byte = [0; 1];
        match stream.read(&mut byte) {
            Ok(0) => {}
            Err(error) if matches!(error.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted) => {}
            other => panic!("probe retained its connection after terminal cleanup: {other:?}"),
        }
    });
    (address, received, handle)
}

async fn until_received<F: Future + ?Sized>(future: std::pin::Pin<&mut F>, received: &AtomicBool) {
    let mut future = future;
    within(poll_fn(|task| {
        assert!(future.as_mut().poll(task).is_pending(), "incomplete response became terminal");
        if received.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            task.waker().wake_by_ref();
            Poll::Pending
        }
    })).await;
}

#[test]
fn http_readiness_reconciles_real_routes_and_preserves_host_and_auth() {
    for workers in [1, 2] {
        let (address, server) = peer(vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nready".to_vec(),
            b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
        ]);
        let runtime = runtime(workers);
        runtime.block_on(within(async {
            let cx = Cx::current().unwrap();
            let probe = HttpHealthProbe::new("health.virtual.invalid:8443").unwrap()
                .with_header("Authorization", "Bearer fixture-readiness").unwrap();
            let health = AsyncHealthDiscovery::new(
                &cx, StaticList::new(vec![address]),
                AsyncHealthConfig::new(HealthProbeKind::http("/ready?dependency=database")), probe,
            ).unwrap();
            let routes = LoadBalancer::empty(RoundRobin::new());
            for expected in [1, 0, 1] {
                health.invalidate();
                assert_eq!(health.refresh(&cx).await.unwrap().healthy, expected);
                routes.update_from_discover(&health).unwrap();
                assert_eq!(routes.len(), expected);
                assert_eq!(health.endpoints().len(), expected);
            }
            let status = health.endpoint_health(&address).unwrap();
            assert_eq!(status.probe_count, 3);
            assert_eq!(status.status, EndpointHealthStatus::Healthy);
        }));
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        let requests = server.join().unwrap();
        assert_eq!(requests.len(), 3);
        for request in requests {
            assert!(request.starts_with("GET /ready?dependency=database HTTP/1.1\r\n"));
            let request = request.to_ascii_lowercase();
            assert!(request.contains("\r\nhost: health.virtual.invalid:8443\r\n"));
            assert!(request.contains("\r\nauthorization: bearer fixture-readiness\r\n"));
            assert!(request.contains("\r\nconnection: close\r\n"));
            assert!(request.contains("\r\naccept-encoding: identity\r\n"));
        }
    }
}

#[test]
fn http_readiness_requires_complete_success_and_bounded_valid_framing() {
    let cases = [
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Ready: yes\r\n\r\n".to_vec(), ProbeOutcome::Healthy),
        (b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nx".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nx".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlong".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nlong\r\n0\r\n\r\n".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n".to_vec(), ProbeOutcome::Unhealthy),
        (b"HTTP/1.1 invalid\r\nContent-Length: 0\r\n\r\n".to_vec(), ProbeOutcome::Unhealthy),
    ];
    let expected: Vec<_> = cases.iter().map(|(_, expected)| *expected).collect();
    let (address, server) = peer(cases.into_iter().map(|(wire, _)| wire).collect());
    let runtime = runtime(1);
    runtime.block_on(within(async {
        let cx = Cx::current().unwrap();
        let probe = HttpHealthProbe::new("ready.local").unwrap().with_max_body_bytes(3).unwrap();
        for (case, expected) in expected.into_iter().enumerate() {
            assert_eq!(probe.probe(cx.clone(), address, HealthProbeKind::http("/ready")).await, expected, "case {case}");
        }
    }));
    assert_eq!(server.join().unwrap().len(), 10);
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_readiness_zero_body_limit_accepts_only_empty_success() {
    let (address, server) = peer(vec![
        b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx".to_vec(),
    ]);
    let runtime = runtime(1);
    runtime.block_on(within(async {
        let cx = Cx::current().unwrap();
        let probe = HttpHealthProbe::new("ready.local").unwrap().with_max_body_bytes(0).unwrap();
        for expected in [ProbeOutcome::Healthy, ProbeOutcome::Unhealthy] {
            assert_eq!(probe.probe(cx.clone(), address, HealthProbeKind::http("/ready")).await, expected);
        }
    }));
    assert_eq!(server.join().unwrap().len(), 2);
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_readiness_invalid_configuration_never_opens_a_socket_or_leaks_headers() {
    for authority in ["", "http://ready.local", "ready.local/path", "user@ready.local", "ready.local#fragment", "ready.local:70000", "ready.local:+80", "ready.local:", "[not-an-ip]:80", "[::1]:foo", "::1", "bad[host]", "ready.local\r\nx: y"] {
        assert!(HttpHealthProbe::new(authority).is_err(), "accepted {authority:?}");
    }
    assert!(HttpHealthProbe::new("[::1]:8080").is_ok());
    assert!(HttpHealthProbe::new("ready.local").unwrap().with_max_body_bytes(MAX_BODY_BYTES + 1).is_err());
    for name in ["Host", "Connection", "Content-Length", "Transfer-Encoding", "Expect", "Upgrade", "TE", "Trailer", "Accept-Encoding", "Content-Encoding", "Proxy-Connection"] {
        assert!(HttpHealthProbe::new("ready.local").unwrap().with_header(name, "value").is_err());
    }
    assert!(HttpHealthProbe::new("ready.local").unwrap().with_header("x-probe", "secret\r\nx: yes").is_err());
    let probe = HttpHealthProbe::new("ready.local").unwrap().with_header("authorization", "private-fixture-token").unwrap();
    assert!(!format!("{probe:?}").contains("private-fixture-token"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let runtime = runtime(1);
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        for path in ["", "ready", "https://other.invalid/", "//other.invalid", "/ready#fragment", "/ready\\other", "/ready\r\nx: y", "/snowman-☃"] {
            let kind = HealthProbeKind::http(path);
            assert!(!probe.supports_kind(&kind));
            assert_eq!(probe.probe(cx.clone(), listener.local_addr().unwrap(), kind).await, ProbeOutcome::Unhealthy);
        }
        assert!(!probe.supports_kind(&HealthProbeKind::Grpc));
        assert!(!probe.supports_kind(&HealthProbeKind::Tcp));
        assert!(probe.supports_kind(&HealthProbeKind::http("/ready?name=%E2%98%83")));
    });
    assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_readiness_bounds_extra_request_headers_before_dial() {
    let mut probe = HttpHealthProbe::new("ready.local").unwrap();
    for _ in 0..MAX_EXTRA_HEADERS {
        probe = probe.with_header("x-probe", "1").unwrap();
    }
    assert!(probe.with_header("x-overflow", "1").is_err());
    let probe = HttpHealthProbe::new("ready.local").unwrap()
        .with_header("x", "v".repeat(MAX_EXTRA_HEADER_BYTES - 1)).unwrap();
    assert!(probe.with_header("y", "1").is_err());
    assert!(!valid_path(&format!("/{}", "x".repeat(MAX_PATH_BYTES))));
}

#[test]
fn http_readiness_timeout_drops_incomplete_response_and_withholds_route() {
    let (address, received, server) = stalled_peer();
    let runtime = runtime(1);
    runtime.block_on(within(async {
        let native = Cx::current().unwrap();
        let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
        let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
        let cx = context(&native, 901, timer.clone(), Budget::INFINITE);
        let mut config = AsyncHealthConfig::new(HealthProbeKind::http("/ready"));
        config.probe_timeout = Duration::from_secs(2);
        let health = AsyncHealthDiscovery::new(&cx, StaticList::new(vec![address]), config, HttpHealthProbe::new("ready.local").unwrap()).unwrap();
        let mut refresh = Box::pin(health.refresh(&cx));
        until_received(refresh.as_mut(), &received).await;
        clock.advance(2_000_000_000);
        assert!(timer.process_timers() > 0);
        let report = refresh.await.unwrap();
        assert_eq!((report.probed, report.timed_out, report.healthy), (1, 1, 0));
        assert!(health.endpoints().is_empty());
        assert_eq!(health.endpoint_health(&address).unwrap().status, EndpointHealthStatus::Unhealthy);
        assert_eq!(timer.pending_count(), 0);
    }));
    server.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_readiness_owner_cancellation_does_not_publish_an_unhealthy_result() {
    let (address, received, server) = stalled_peer();
    let runtime = runtime(2);
    runtime.block_on(within(async {
        let native = Cx::current().unwrap();
        let cx = context(&native, 902, native.timer_driver().unwrap(), Budget::INFINITE);
        let health = AsyncHealthDiscovery::new(
            &cx, StaticList::new(vec![address]), AsyncHealthConfig::new(HealthProbeKind::http("/ready")),
            HttpHealthProbe::new("ready.local").unwrap(),
        ).unwrap();
        let mut refresh = Box::pin(health.refresh(&cx));
        until_received(refresh.as_mut(), &received).await;
        cx.cancel_with_reason(CancelReason::user("probe owner stopped"));
        assert!(matches!(refresh.await, Err(AsyncHealthDiscoveryError::Cancelled)));
        let endpoint = health.endpoint_health(&address).unwrap();
        assert_eq!(endpoint.status, EndpointHealthStatus::Unknown);
        assert_eq!(endpoint.probe_count, 0);
        assert_eq!(endpoint.next_probe_at, None);
        assert!(!native.is_cancel_requested());
    }));
    server.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_readiness_direct_probe_retains_initial_ambient_cancellation() {
    let (address, received, server) = stalled_peer();
    let runtime = runtime(1);
    runtime.block_on(within(async {
        let native = Cx::current().unwrap();
        let cx = context(&native, 903, native.timer_driver().unwrap(), Budget::INFINITE);
        let ambient = context(&native, 904, native.timer_driver().unwrap(), Budget::INFINITE);
        let probe = HttpHealthProbe::new("ready.local").unwrap();
        let mut pending = {
            let _current = ambient.clone().set_current_restricted();
            probe.probe(cx.clone(), address, HealthProbeKind::http("/ready"))
        };
        until_received(pending.as_mut(), &received).await;
        ambient.cancel_with_reason(CancelReason::user("initial probe caller stopped"));
        assert_eq!(pending.await, ProbeOutcome::Unhealthy);
        assert!(!cx.is_cancel_requested());
        assert!(!native.is_cancel_requested());
    }));
    server.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_readiness_dropping_direct_probe_closes_the_parked_socket() {
    let (address, received, server) = stalled_peer();
    let runtime = runtime(1);
    runtime.block_on(within(async {
        let cx = Cx::current().unwrap();
        let probe = HttpHealthProbe::new("ready.local").unwrap();
        let mut pending = probe.probe(cx, address, HealthProbeKind::http("/ready"));
        until_received(pending.as_mut(), &received).await;
        drop(pending);
    }));
    server.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_readiness_direct_probe_deadline_wakes_parked_response() {
    let (address, received, server) = stalled_peer();
    let runtime = runtime(1);
    runtime.block_on(within(async {
        let native = Cx::current().unwrap();
        let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(10)));
        let timer = TimerDriverHandle::with_virtual_clock(clock.clone());
        let cx = context(&native, 905, timer.clone(), Budget::INFINITE.with_deadline(Time::from_secs(12)));
        let probe = HttpHealthProbe::new("ready.local").unwrap();
        let mut pending = probe.probe(cx, address, HealthProbeKind::http("/ready"));
        until_received(pending.as_mut(), &received).await;
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(wake.clone());
        assert!(pending.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        let before = wake.0.load(Ordering::SeqCst);
        clock.advance(2_000_000_000);
        assert!(timer.process_timers() > 0);
        assert!(wake.0.load(Ordering::SeqCst) > before, "deadline did not wake the parked probe");
        assert_eq!(pending.await, ProbeOutcome::Unhealthy);
        assert_eq!(timer.pending_count(), 0);
    }));
    server.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}

#[test]
fn http_probe_clock_callbacks_retain_initial_capabilities_during_native_io() {
    use crate::cx::cap::{CapMask, CapSet, CapSetRuntimeMask};
    use crate::time::{TimeSource, TimerDriver};
    type IoTime = CapSet<false, true, false, true, false>;

    #[derive(Debug, Default)]
    struct InspectClock(parking_lot::Mutex<Vec<Option<CapMask>>>);

    impl TimeSource for InspectClock {
        fn now(&self) -> Time {
            self.0.lock().push(Cx::current().map(|cx| cx.runtime_mask));
            Time::from_secs(10)
        }
    }

    for same_inner in [false, true] {
        let (address, server) = peer(vec![b"HTTP/1.1 204 No Content\r\n\r\n".to_vec()]);
        let runtime = runtime(1);
        runtime.block_on(within(async {
            let native = Cx::current().unwrap();
            let clock = Arc::new(InspectClock::default());
            let timer = TimerDriverHandle::new(Arc::new(TimerDriver::with_clock(clock.clone())));
            let cx = context(&native, 906, timer.clone(), Budget::INFINITE.with_deadline(Time::from_secs(20)));
            let ambient = if same_inner {
                cx.clone()
            } else {
                context(&native, 907, timer, Budget::INFINITE)
            };
            let probe = HttpHealthProbe::new("ready.local").unwrap();
            let pending = {
                let _initial = ambient.restrict::<IoTime>().set_current_restricted();
                probe.probe(cx, address, HealthProbeKind::http("/ready"))
            };
            clock.0.lock().clear();
            assert_eq!(pending.await, ProbeOutcome::Healthy);
            assert_eq!(Cx::current().unwrap().runtime_mask, CapMask::all());
            let observed = clock.0.lock();
            assert!(!observed.is_empty(), "deadline checkpoints did not consult the clock");
            assert!(observed.iter().all(|mask| *mask == Some(IoTime::MASK)), "clock callback authority widened: {observed:?}");
        }));
        assert_eq!(server.join().unwrap().len(), 1);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }
}

#[cfg(feature = "tls")]
#[test]
fn https_readiness_preserves_certificate_name_sni_host_and_h1_alpn() {
    use crate::io::{AsyncReadExt, AsyncWriteExt};
    use crate::tls::{Certificate, CertificateChain, PrivateKey, TlsAcceptorBuilder, TlsConnectorBuilder};

    const CERT: &[u8] = include_bytes!("../../../tests/fixtures/tls/admission_peer.crt");
    const KEY: &[u8] = include_bytes!("../../../tests/fixtures/tls/admission_peer.key");
    let connector = TlsConnectorBuilder::new()
        .add_root_certificates(Certificate::from_pem(CERT).unwrap())
        .alpn_protocols_required(vec![b"http/1.1".to_vec()]).build().unwrap();
    let h2 = TlsConnectorBuilder::new()
        .add_root_certificates(Certificate::from_pem(CERT).unwrap())
        .alpn_h2().build().unwrap();
    assert!(HttpHealthProbe::new("localhost").unwrap().with_tls(h2).is_err());
    let acceptor = TlsAcceptorBuilder::new(
        CertificateChain::from_pem(CERT).unwrap(), PrivateKey::from_pem(KEY).unwrap(),
    ).alpn_protocols_required(vec![b"http/1.1".to_vec()]).build().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let runtime = runtime(1);
        let mut requests = Vec::new();
        for _ in 0..2 {
            let accepted = accept(&listener);
            let response = runtime.block_on(within(async {
                let io = TcpStream::from_std(accepted).unwrap();
                let Ok(mut io) = acceptor.accept(io).await else { return None };
                assert_eq!(io.alpn_protocol(), Some(b"http/1.1".as_slice()));
                let name = io.sni_hostname().unwrap().to_owned();
                let mut request = Vec::new();
                let mut byte = [0; 1];
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 32 * 1024);
                    match io.read(&mut byte).await {
                        Ok(1) => request.push(byte[0]),
                        _ => return None,
                    }
                }
                io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.unwrap();
                io.flush().await.unwrap();
                Some((name, String::from_utf8(request).unwrap()))
            }));
            if let Some(response) = response { requests.push(response); }
        }
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        requests
    });
    let runtime = runtime(1);
    runtime.block_on(within(async {
        let cx = Cx::current().unwrap();
        for (authority, expected) in [("localhost:8443", ProbeOutcome::Healthy), ("wrong.invalid:8443", ProbeOutcome::Unhealthy)] {
            let probe = HttpHealthProbe::new(authority).unwrap().with_tls(connector.clone()).unwrap();
            assert_eq!(probe.probe(cx.clone(), address, HealthProbeKind::http("/ready")).await, expected);
        }
    }));
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1, "a wrong certificate name must not reach HTTP");
    assert_eq!(requests[0].0, "localhost");
    assert!(requests[0].1.to_ascii_lowercase().contains("\r\nhost: localhost:8443\r\n"));
    assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
}
