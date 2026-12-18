//! FrankenOS §32.4 (#111): Request-level TLS 1.3 0-RTT early-data provenance
//! and server-boundary replay enforcement acceptance suite.
//!
//! Exercises the real HTTP/1.1 TLS server paths (`Http1Listener::run_tls`,
//! `Http1Listener::run_streaming_tls_owned_in`, `Http1Server`, and
//! `Http1StreamingServer`) using controlled TLS 1.3 0-RTT client sessions and
//! harmless request counters (`AtomicUsize`).

#![cfg(all(feature = "tls", not(target_arch = "wasm32")))]

use std::io::{self, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use asupersync::cx::Cx;
use asupersync::http::h1::listener::{Http1Listener, Http1ListenerConfig};
use asupersync::http::h1::server::{
    HostPolicy, Http1Config, Http1Server, Http1StreamingConfig, Http1StreamingServer,
};
use asupersync::http::h1::stream::StreamingServerRequest;
use asupersync::http::h1::types::Response;
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::tcp::VirtualTcpStream;
use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
use asupersync::server::shutdown::ShutdownSignal;
use asupersync::tls::{
    Certificate, CertificateChain, EarlyDataAuditLog, EarlyDataDecisionKind, EarlyDataEnforcer,
    EarlyDataProvenance, EarlyDataReplayProtection, EarlyDataReplayStore, EarlyDataRequestGate,
    EarlyDataTrackerHandle, InMemoryIdempotencyStore, InMemoryNonceStore, PrivateKey, TlsAcceptor,
    TlsAcceptorBuilder, TlsConnectorBuilder, TlsError,
};
use futures_lite::future::{block_on, zip};
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, Resumption, Tls12ClientSessionValue,
    Tls13ClientSessionValue,
};
use rustls::pki_types::ServerName;
use rustls::{NamedGroup, ProtocolVersion, SupportedCipherSuite};

// Test CA and localhost server certificate signed by it (valid 2026-05-29..2036-05-26).
const CA_CERT_PEM: &[u8] = br"-----BEGIN CERTIFICATE-----
MIIDKzCCAhOgAwIBAgIUNmLaJqmpTgkGxR6LEoTx80ZsAGswDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSYXN1cGVyc3luYyB0ZXN0IGNhMB4XDTI2MDUyOTAxMjMz
N1oXDTM2MDUyNjAxMjMzN1owHTEbMBkGA1UEAwwSYXN1cGVyc3luYyB0ZXN0IGNh
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtAX0S7sppjw4BZ4DlbQ9
GsU7aUCiZSG2Zp1pTtgbM9nQy82ULr5kS+CnZI/TXhc/lWDYcrniduGiGvzRcLYI
VW4Ha1LNuu8LrAUHiorL1Pbq3OpRNxATe0qt+GP0YiLGyKdb8boYL2wkXxDjJDxh
IOTSZD7w0uwOlMJ5OjxcVvaDCwpQOD7++gNYXFxZ+WBjcud2Oamaf5KEaY2mhOqB
HOGRWBRcYDY/qDqEk9kL2R+VZoozE5gZFPxZNAHK/R3luF7cgQLj4A/RO4XSVr5h
m4+XIYAqvnmjNl0KH8FBXPQvBkz9pbQ/w9jFWiz+rRoR6mfsJmnCikZDJKs5WZsX
vQIDAQABo2MwYTAdBgNVHQ4EFgQUYPNklSSK2fNAh/FLiJVTyxwmMPMwHwYDVR0j
BBgwFoAUYPNklSSK2fNAh/FLiJVTyxwmMPMwDwYDVR0TAQH/BAUwAwEB/zAOBgNV
HQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEBAJsyp44YP64rxhh51r3/wOc4
4V9jL9m6JjHWe1RlkbeUh/ZfEwTx63rFC2SvwXAGyDJyjZ1g/GgTdoQwJg6aTzEb
SKsI+O7O3H/R5jk0Vi0bj2nZLpBru6HWiieckV5z0MuRS5rqyvLUFNOx6egYIo9I
kRrbrN1pg2FOupAuYZ1Dv1V/mfODkOBw0F7SQ1c1k3Rqi0mMxVmD6nvIGfXfKgFf
MJ6L4DdiQnAjvSOTPx1zLQjsUOShk5lQCeySSbHJP990AJluQPUpX+0HxQFakEW+
+g/QuWMScJXA9oaJ+dvDifEjlN9XxN7TpskEaFfrzQShbqjnGFNamQspMXPCmhA=
-----END CERTIFICATE-----";

const SERVER_CERT_PEM: &[u8] = br"-----BEGIN CERTIFICATE-----
MIIDTDCCAjSgAwIBAgIUFAAU1gIA1vscc6XrGt6Wo523lzUwDQYJKoZIhvcNAQEL
BQAwHTEbMBkGA1UEAwwSYXN1cGVyc3luYyB0ZXN0IGNhMB4XDTI2MDUyOTAxMjMz
OFoXDTM2MDUyNjAxMjMzOFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkq
hkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7dxYfOkdhecBOd96ETuRR/11btBsqzgD
hMmkwGOUz5DEgQtwrM0j82dS5kPy2K4EVRcOZkisJKm9EeTSGYEjNFWk5NqZbLo9
vB0buNlVLaiNdFjNKVXaekD2lykTKvuouOWyHtvCxd8zeNoi/7OcJ22LKxJoF88S
Ci2DyVkU+4sCYElkqmGNa3aZ6O/pgGQ4qkC3lHPteU1Uuo4+6w7YuJ1JLeme8JcQ
2DHPsrh6Z81Li15UPf6fzLFRfaMnPnP/AzNQ2RgZ1TmIIPEg/e55oYRO8FYZaeBB
T8cCJf1VZ6JfRBtw3NjTuZRuhbydIVS6CIvX1AxyjlNfna1xk4TbiQIDAQABo4GM
MIGJMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAgWgMBMGA1UdJQQMMAoGCCsG
AQUFBwMBMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAdBgNVHQ4EFgQUNXPJnylplS7j
9sdymmWV4ezuQI8wHwYDVR0jBBgwFoAUYPNklSSK2fNAh/FLiJVTyxwmMPMwDQYJ
KoZIhvcNAQELBQADggEBADsD9TS21k8crkfA0yhcOus+IYvKHUzkwc0tkDryVY0Z
o8wBjzjnpXRNRkZz4b97f5MRfaFNckv6GD8++sDCByEaDtMmyo09PQbGNCQEZ2Rb
52Yh91ysthP9bcbeD4hpkZJAjIyK0CPCuWogFKYnlDv7+gqXhZFTwYa4qsB981S4
PqZMasYfgFYD6cK07dSbn+K1ndOrAu0I+ukEAy84b5/Oo/0pHqelp5dXWz3sx+2w
MspqgKD0oZ/ducTzXygcXDwGvboes8qlWM41S7YZkowngJcfmk2d+yTyepZtE1+J
XgfWNNot+IyLR8iGf343mzDSZBKRhnCq86yKuJijKmM=
-----END CERTIFICATE-----";

const SERVER_KEY_PEM: &[u8] = br"-----BEGIN PRIVATE KEY-----
MIIEuwIBADANBgkqhkiG9w0BAQEFAASCBKUwggShAgEAAoIBAQDt3Fh86R2F5wE5
33oRO5FH/XVu0GyrOAOEyaTAY5TPkMSBC3CszSPzZ1LmQ/LYrgRVFw5mSKwkqb0R
5NIZgSM0VaTk2plsuj28HRu42VUtqI10WM0pVdp6QPaXKRMq+6i45bIe28LF3zN4
2iL/s5wnbYsrEmgXzxIKLYPJWRT7iwJgSWSqYY1rdpno7+mAZDiqQLeUc+15TVS6
jj7rDti4nUkt6Z7wlxDYMc+yuHpnzUuLXlQ9/p/MsVF9oyc+c/8DM1DZGBnVOYgg
8SD97nmhhE7wVhlp4EFPxwIl/VVnol9EG3Dc2NO5lG6FvJ0hVLoIi9fUDHKOU1+d
rXGThNuJAgMBAAECgf9J3aOdJseETbiTwFKoB1eWg590SkV05nAxTG1dUY9k5hAg
Au16vDnt3Khh2bgQkfnGcuKF4QuUVyHf7K9SPEgyeGY8q6X5ndyODnwNa3CIPU+w
UeNkcsTmMkZhqt/I+V3sDWjDLHvP9wCFBzjXL2/OzrXpKk4pFqUDhB7o6EEb2/Yb
I6qYCH3iKzJ1toBgtGNGNILg6kbzYOCX0I1yASGaPhrycGvgk33jtlUWtQ4uwBiL
D/aUkUMmd2GfUQyg5FA0FvGawbbQAPy5680LJ6EtELhyPOYOs5ta63tqZxB8aC4M
f5+GWDmVuXhN0z8orLZQFLIosUv7XSitP3QfojcCgYEA+X0C6zzuoegQpglyhMKy
/jMMdTKT8MWV0ioR9+2YU6j1qXn0BeoBolRuc8fLAEIfYFCouvcUmcXAtrmo7uyh
9wWUPCNo4YAZFXzeG52jkHWxle3fysSVb6z7givgdiDivbuu6m5uCtVzVaG/o+eC
/KRcWdppaVnfRlybg4nhn9cCgYEA9BGkl0SOA+7Bd3v0qa6Ju1a0JSG1n8AYquhr
tT9KzStumkMcqbey1atbmb234Yu9H2qAci0N852Mrc0AG4Pr+s2h066ZQ2FOLKrP
T42EUMKKmmGXAgWSviHnZSK8VSt4QRJQma1QODZnw3cp5Fip50sXUB8HAJfCidPi
0Xhzc58CgYEApsritq3nw6pH5xkNzJ/11mf+fiOwMBmIThb+KEhZvCSLCCCV+ZY2
PXZA2XrKxoNuQo/qHgStaxh//CknPYRJy8GZFpN9vLRNEMaIHuJGxX9JmDiNkxvV
4/E7vAzlZVQbAkmFaQkm3GtTTf5zBnryYUDo1NFmA56n3HxxI4F8q8UCgYBzuzn0
kIlWzAvpAFoPa7fboU1ing1lZs1LnVIVa6GokAOuGkypHXYrY0nYKOHcjUpsby/g
9AQ9lGN0tlRqt69aCc/GdHAwRx+uhoAvFMe9E8JtWgEk8EeY6LK0fjgXmrk3Adw+
QrRbM1EYmpS+tlw6VJ0FXPEREuUoPdS7xwXXuQKBgAldofCPhEMC8sGfuLDNQWWE
eSG2Km+7Hed6SK+Ycw8E82Q3aikeN/tg0V7Wp+5qqbb6Gv0EwDWYMNEE4YxayShr
0Gcdact/vDsgkdtEZ29QZucxqPmM2z/yZy0McPyNMA4wFGDoSCiGLlqcksSczbLI
Xg9lOuhkQdFEb9ak2cOw
-----END PRIVATE KEY-----";

const SERVER_NAME: &str = "localhost";
const EARLY_DATA_CAP: u32 = 16_384;

fn acceptor_builder() -> TlsAcceptorBuilder {
    let chain = CertificateChain::from_pem(SERVER_CERT_PEM).expect("server cert parses");
    let key = PrivateKey::from_pem(SERVER_KEY_PEM).expect("server key parses");
    TlsAcceptorBuilder::new(chain, key).alpn_protocols(vec![b"http/1.1".to_vec()])
}

fn ca_certificate() -> Certificate {
    Certificate::from_pem(CA_CERT_PEM)
        .expect("CA cert parses")
        .into_iter()
        .next()
        .expect("CA cert non-empty")
}

#[derive(Debug)]
struct ObservingTicketStore {
    inner: ClientSessionMemoryCache,
    observed_max_early_data: Mutex<Vec<u32>>,
}

impl ObservingTicketStore {
    fn new() -> Self {
        Self {
            inner: ClientSessionMemoryCache::new(64),
            observed_max_early_data: Mutex::new(Vec::new()),
        }
    }

    fn issued_caps(&self) -> Vec<u32> {
        self.observed_max_early_data
            .lock()
            .expect("ticket lock")
            .clone()
    }
}

impl ClientSessionStore for ObservingTicketStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        self.observed_max_early_data
            .lock()
            .expect("ticket lock")
            .push(value.max_early_data_size());
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(server_name)
    }
}

struct Tls0RttClient {
    config: Arc<rustls::ClientConfig>,
    tickets: Arc<ObservingTicketStore>,
}

impl Tls0RttClient {
    fn new() -> Self {
        let tickets = Arc::new(ObservingTicketStore::new());
        let store: Arc<dyn ClientSessionStore> = Arc::<ObservingTicketStore>::clone(&tickets);
        let connector = TlsConnectorBuilder::new()
            .add_root_certificate(&ca_certificate())
            .alpn_protocols(vec![b"http/1.1".to_vec()])
            .session_resumption(Resumption::store(store))
            .enable_early_data(true)
            .acknowledge_zero_rtt_replay_risk()
            .build()
            .expect("0-RTT test client connector builds");
        Self {
            config: Arc::clone(connector.config()),
            tickets,
        }
    }

    fn exchange(
        &self,
        addr: SocketAddr,
        early_payload: Option<&[u8]>,
        post_handshake_payload: Option<&[u8]>,
    ) -> (bool, String) {
        let mut tcp = StdTcpStream::connect(addr).expect("TCP connect to loopback listener");
        tcp.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        tcp.set_write_timeout(Some(Duration::from_secs(5)))
            .expect("set write timeout");
        let _ = tcp.set_nodelay(true);

        let server_name = ServerName::try_from(SERVER_NAME.to_string()).expect("valid server name");
        let mut conn = rustls::ClientConnection::new(Arc::clone(&self.config), server_name)
            .expect("client TLS connection initializes");

        if let Some(early) = early_payload {
            let mut writer = conn
                .early_data()
                .expect("client must hold a 0-RTT ticket before sending early data");
            writer
                .write_all(early)
                .expect("write 0-RTT early-data request");
        }

        // Complete TLS handshake (sending ClientHello + early data, processing
        // ServerHello/EncryptedExtensions/Finished, sending EndOfEarlyData + Finished).
        while conn.is_handshaking() {
            while conn.wants_write() {
                conn.write_tls(&mut tcp).expect("write handshake TLS bytes");
                tcp.flush().expect("flush handshake TLS bytes");
            }
            if conn.wants_read() {
                let n = conn.read_tls(&mut tcp).expect("read handshake TLS bytes");
                assert!(n > 0, "unexpected EOF during TLS handshake");
                conn.process_new_packets()
                    .expect("process handshake packets");
            }
        }
        while conn.wants_write() {
            conn.write_tls(&mut tcp)
                .expect("write final handshake flight");
            tcp.flush().expect("flush final handshake flight");
        }

        if let Some(post) = post_handshake_payload {
            conn.writer()
                .write_all(post)
                .expect("write post-handshake 1-RTT bytes");
            while conn.wants_write() {
                conn.write_tls(&mut tcp)
                    .expect("write post-handshake TLS bytes");
                tcp.flush().expect("flush post-handshake TLS bytes");
            }
        }

        let mut response = Vec::new();
        loop {
            drain_client_plaintext(&mut conn, &mut response);
            match conn.read_tls(&mut tcp) {
                Ok(0) => {
                    let _ = conn.process_new_packets();
                    drain_client_plaintext(&mut conn, &mut response);
                    break;
                }
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        drain_client_plaintext(&mut conn, &mut response);
                        break;
                    }
                    drain_client_plaintext(&mut conn, &mut response);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::BrokenPipe
                    ) =>
                {
                    drain_client_plaintext(&mut conn, &mut response);
                    break;
                }
                Err(e) => panic!("TLS client read failed: {e}"),
            }
        }

        (
            conn.is_early_data_accepted(),
            String::from_utf8_lossy(&response).into_owned(),
        )
    }

    fn warmup(&self, addr: SocketAddr) -> String {
        let (early_accepted, response) = self.exchange(
            addr,
            None,
            Some(b"GET /warmup HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        );
        assert!(
            !early_accepted,
            "initial warmup handshake must not report early_data_accepted"
        );
        assert!(
            response.starts_with("HTTP/1.1 200 OK"),
            "warmup request failed: {response:?}"
        );
        response
    }
}

fn drain_client_plaintext(conn: &mut rustls::ClientConnection, out: &mut Vec<u8>) {
    let mut buf = [0u8; 2048];
    loop {
        match conn.reader().read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::UnexpectedEof
                ) =>
            {
                break;
            }
            Err(e) => panic!("plaintext read failed: {e}"),
        }
    }
}

struct RunningTlsServer {
    addr: SocketAddr,
    shutdown: ShutdownSignal,
    handler_hits: Arc<AtomicUsize>,
    thread: Option<thread::JoinHandle<()>>,
}

impl RunningTlsServer {
    fn spawn_buffered(acceptor: TlsAcceptor) -> Self {
        let handler_hits = Arc::new(AtomicUsize::new(0));
        let hits_for_handler = Arc::clone(&handler_hits);
        let (ready_tx, ready_rx) = mpsc::channel();

        let thread = thread::spawn(move || {
            let runtime = RuntimeBuilder::current_thread()
                .with_reactor(asupersync::runtime::reactor::create_reactor().expect("reactor"))
                .build()
                .expect("runtime builds");
            let handle = runtime.handle();
            runtime.block_on(async move {
                let config = Http1ListenerConfig::default()
                    .http_config(
                        Http1Config::default()
                            .host_policy(HostPolicy::AllowList(vec![SERVER_NAME.to_owned()]))
                            .idle_timeout(Some(Duration::from_secs(5))),
                    )
                    .drain_timeout(Duration::from_millis(200))
                    .hard_drain_timeout(Duration::from_secs(2));
                let listener = Http1Listener::bind_with_config(
                    "127.0.0.1:0",
                    move |req| {
                        let hits = Arc::clone(&hits_for_handler);
                        async move {
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let body = format!("ok:{}:{}:{n}", req.method, req.uri);
                            Response::new(200, "OK", body.into_bytes())
                        }
                    },
                    config,
                )
                .await
                .expect("bind buffered TLS listener");
                let addr = listener.local_addr().expect("listener local addr");
                let shutdown = listener.shutdown_signal();
                ready_tx.send((addr, shutdown)).expect("send ready signal");
                listener
                    .run_tls(&handle, acceptor)
                    .await
                    .expect("buffered TLS listener completes cleanly");
            });
            let report = runtime.shutdown_drained(Duration::from_secs(5));
            assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        });

        let (addr, shutdown) = ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("buffered TLS server becomes ready");
        Self {
            addr,
            shutdown,
            handler_hits,
            thread: Some(thread),
        }
    }

    fn spawn_streaming(acceptor: TlsAcceptor) -> Self {
        let handler_hits = Arc::new(AtomicUsize::new(0));
        let hits_for_handler = Arc::clone(&handler_hits);
        let (ready_tx, ready_rx) = mpsc::channel();

        let thread = thread::spawn(move || {
            let runtime = RuntimeBuilder::current_thread()
                .with_reactor(asupersync::runtime::reactor::create_reactor().expect("reactor"))
                .build()
                .expect("runtime builds");
            runtime.block_on(async move {
                let root = Cx::current().expect("root Cx");
                let config = Http1ListenerConfig::default()
                    .http_config(
                        Http1Config::default()
                            .host_policy(HostPolicy::AllowList(vec![SERVER_NAME.to_owned()]))
                            .idle_timeout(Some(Duration::from_secs(5))),
                    )
                    .drain_timeout(Duration::from_millis(200))
                    .hard_drain_timeout(Duration::from_secs(2));
                let listener = Http1Listener::bind_streaming_with_config(
                    "127.0.0.1:0",
                    move |_req_cx: Cx, req: StreamingServerRequest| {
                        let hits = Arc::clone(&hits_for_handler);
                        async move {
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let body = format!("streamed:{}:{}:{n}", req.head.method, req.head.uri);
                            Response::new(200, "OK", body.into_bytes())
                        }
                    },
                    config,
                )
                .await
                .expect("bind streaming TLS listener");
                let addr = listener.local_addr().expect("streaming local addr");
                let shutdown = listener.shutdown_signal();
                ready_tx.send((addr, shutdown)).expect("send ready signal");
                let mut serve_task = root
                    .spawn(move |listener_cx| async move {
                        listener
                            .run_streaming_tls_owned_in(&listener_cx, acceptor)
                            .await
                    })
                    .expect("spawn streaming TLS listener task");
                serve_task
                    .join(&root)
                    .await
                    .expect("streaming task joins")
                    .expect("streaming TLS listener completes cleanly");
            });
            let report = runtime.shutdown_drained(Duration::from_secs(5));
            assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
        });

        let (addr, shutdown) = ready_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("streaming TLS server becomes ready");
        Self {
            addr,
            shutdown,
            handler_hits,
            thread: Some(thread),
        }
    }

    fn hits(&self) -> usize {
        self.handler_hits.load(Ordering::SeqCst)
    }

    fn shutdown(mut self) {
        let _ = self.shutdown.begin_drain(Duration::from_millis(200));
        if let Some(handle) = self.thread.take() {
            handle.join().expect("server thread exited cleanly");
        }
    }
}

impl Drop for RunningTlsServer {
    fn drop(&mut self) {
        let _ = self.shutdown.begin_drain(Duration::from_millis(200));
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn safe_default_disables_early_data_and_unsupported_providers_fail_closed() {
    // 1. Safe default: TLS 0-RTT is disabled by default on the real server path.
    let default_acceptor = acceptor_builder().build().expect("default acceptor builds");
    assert!(!default_acceptor.early_data_enabled());
    assert_eq!(default_acceptor.config().max_early_data_size, 0);
    let base_provider = default_acceptor.config().crypto_provider().as_ref().clone();

    let server = RunningTlsServer::spawn_buffered(default_acceptor);
    let client = Tls0RttClient::new();
    client.warmup(server.addr);
    let issued_caps = client.tickets.issued_caps();
    assert!(
        !issued_caps.is_empty() && issued_caps.iter().all(|&cap| cap == 0),
        "default acceptor must not advertise non-zero max_early_data_size; saw {issued_caps:?}"
    );
    assert_eq!(server.hits(), 1);
    server.shutdown();

    // 2. Typed construction refusals for missing policy, missing store, and unsupported providers.
    let none_err = acceptor_builder()
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect_err("None strategy with non-zero 0-RTT cap must fail closed");
    assert!(
        matches!(&none_err, TlsError::Configuration(msg) if msg.contains("asupersync-ycuuwy")),
        "unexpected None refusal: {none_err:?}"
    );

    let missing_idem_store = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::IdempotencyKeys)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect_err("IdempotencyKeys without store must fail closed");
    assert!(
        matches!(&missing_idem_store, TlsError::Configuration(msg) if msg.contains("asupersync-snv902")),
        "unexpected IdempotencyKeys refusal: {missing_idem_store:?}"
    );

    let missing_nonce_store = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::NonceValidation)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect_err("NonceValidation without store must fail closed");
    assert!(
        matches!(&missing_nonce_store, TlsError::Configuration(msg) if msg.contains("asupersync-snv902")),
        "unexpected NonceValidation refusal: {missing_nonce_store:?}"
    );

    let tls12_only = acceptor_builder()
        .max_protocol_version(ProtocolVersion::TLSv1_2)
        .with_early_data_replay_protection(EarlyDataReplayProtection::SafeMethodsOnly)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect_err("TLS 1.2 protocol ceiling must refuse 0-RTT");
    assert!(
        matches!(&tls12_only, TlsError::Configuration(msg) if msg.contains("TLS 1.3")),
        "unexpected TLS 1.2 refusal: {tls12_only:?}"
    );

    // Unsupported provider: CryptoProvider stripped of all TLS 1.3 cipher suites.
    let mut tls12_provider = base_provider;
    tls12_provider
        .cipher_suites
        .retain(|suite| !matches!(suite, SupportedCipherSuite::Tls13(_)));
    assert!(
        !tls12_provider.cipher_suites.is_empty(),
        "test provider should retain TLS 1.2 suites to isolate TLS 1.3 capability gate"
    );
    let no_tls13_provider_err = acceptor_builder()
        .crypto_provider(Arc::new(tls12_provider))
        .with_early_data_replay_protection(EarlyDataReplayProtection::SafeMethodsOnly)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect_err("crypto provider without TLS 1.3 suites must refuse 0-RTT");
    assert!(
        matches!(&no_tls13_provider_err, TlsError::Configuration(msg) if msg.contains("TLS 1.3 cipher suites")),
        "unexpected provider refusal: {no_tls13_provider_err:?}"
    );

    // 3. Raw TlsAcceptor::accept() (non-HTTP callers) still rejects 0-RTT at the TLS layer.
    let raw_acceptor = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::SafeMethodsOnly)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect("SafeMethodsOnly acceptor builds");
    let raw_client = Tls0RttClient::new();
    let run_raw_pair = |early: Option<&[u8]>, post: &[u8]| -> (bool, Vec<u8>) {
        let (client_io, server_io) = VirtualTcpStream::pair(
            SocketAddr::from(([127, 0, 0, 1], 49_101)),
            SocketAddr::from(([127, 0, 0, 1], 49_102)),
        );
        let acceptor = raw_acceptor.clone();
        let config = Arc::clone(&raw_client.config);
        let server_fut = async move {
            let mut tls = acceptor.accept(server_io).await.expect("raw accept");
            assert!(
                !tls.early_data_accepted(),
                "raw TlsAcceptor::accept must reject 0-RTT at TLS layer"
            );
            let mut buf = [0u8; 64];
            let n = tls.read(&mut buf).await.expect("server read");
            tls.write_all(&buf[..n]).await.expect("server echo");
            tls.flush().await.expect("server flush");
        };
        let client_fut = async move {
            let server_name = ServerName::try_from(SERVER_NAME.to_string()).expect("server name");
            let mut conn = rustls::ClientConnection::new(config, server_name).expect("client conn");
            if let Some(early_bytes) = early {
                conn.early_data()
                    .expect("ticket allows early data")
                    .write_all(early_bytes)
                    .expect("write early");
            }
            let mut io = client_io;
            let mut post_written = false;
            let mut echoed = Vec::new();
            let mut wire = [0u8; 4096];
            loop {
                while conn.wants_write() {
                    let mut out = Vec::new();
                    conn.write_tls(&mut out).expect("write_tls");
                    if out.is_empty() {
                        break;
                    }
                    io.write_all(&out).await.expect("io write");
                    io.flush().await.expect("io flush");
                }
                if !conn.is_handshaking() && !post_written {
                    conn.writer().write_all(post).expect("write 1-RTT");
                    post_written = true;
                    continue;
                }
                let n = io.read(&mut wire).await.expect("io read");
                if n == 0 {
                    break;
                }
                let mut slice = &wire[..n];
                while !slice.is_empty() {
                    let c = conn.read_tls(&mut slice).expect("read_tls");
                    if c == 0 {
                        break;
                    }
                    conn.process_new_packets().expect("process packets");
                }
                drain_client_plaintext(&mut conn, &mut echoed);
                if echoed.len() >= post.len() {
                    break;
                }
            }
            (conn.is_early_data_accepted(), echoed)
        };
        let (client_res, ()) = block_on(zip(client_fut, server_fut));
        client_res
    };

    let (warmup_early, warmup_echo) = run_raw_pair(None, b"warmup-1rtt");
    assert!(!warmup_early);
    assert_eq!(warmup_echo, b"warmup-1rtt");

    let (second_early, second_echo) = run_raw_pair(Some(b"early-ignored"), b"resent-1rtt");
    assert!(
        !second_early,
        "raw TlsAcceptor::accept must reject 0-RTT so client resends over 1-RTT"
    );
    assert_eq!(second_echo, b"resent-1rtt");
}

#[test]
fn safe_methods_only_real_server_path_distinguishes_early_mixed_and_post_handshake() {
    let acceptor = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::SafeMethodsOnly)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect("SafeMethodsOnly acceptor builds");
    let audit = Arc::clone(acceptor.early_data_audit_log());
    let server = RunningTlsServer::spawn_buffered(acceptor);
    let client = Tls0RttClient::new();

    // 1. Warmup over 1-RTT.
    client.warmup(server.addr);
    assert_eq!(server.hits(), 1);

    // 2. Permitted safe 0-RTT methods (GET, HEAD, OPTIONS).
    for (req, expected_hits) in [
        (
            &b"GET /early-get HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"[..],
            2,
        ),
        (
            &b"HEAD /early-head HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"[..],
            3,
        ),
        (
            &b"OPTIONS /early-opts HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"[..],
            4,
        ),
    ] {
        let (early_accepted, resp) = client.exchange(server.addr, Some(req), None);
        assert!(early_accepted, "0-RTT must be accepted for {resp:?}");
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "safe 0-RTT request should succeed: {resp:?}"
        );
        assert_eq!(server.hits(), expected_hits);
    }

    // 3. Keep-alive transition on the SAME connection: 0-RTT GET followed by 1-RTT POST.
    let (ka_early, ka_resp) = client.exchange(
        server.addr,
        Some(b"GET /ka-early HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n"),
        Some(
            b"POST /ka-post-1rtt HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
        ),
    );
    assert!(ka_early);
    assert!(
        ka_resp.contains("ok:GET:/ka-early:5") && ka_resp.contains("ok:POST:/ka-post-1rtt:6"),
        "expected both 0-RTT GET and same-connection 1-RTT POST to succeed: {ka_resp:?}"
    );
    assert_eq!(server.hits(), 6);

    // 4. Prohibited unsafe 0-RTT POST and DELETE -> 425 Too Early before handler dispatch.
    for req in [
        &b"POST /early-post HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom"[..],
        &b"DELETE /early-del HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"[..],
    ] {
        let (early_accepted, resp) = client.exchange(server.addr, Some(req), None);
        assert!(early_accepted);
        assert!(
            resp.starts_with("HTTP/1.1 425 Too Early"),
            "unsafe 0-RTT request must be refused with 425 Too Early: {resp:?}"
        );
        assert_eq!(
            server.hits(),
            6,
            "prohibited 0-RTT request must not increment application counter"
        );
    }

    // 5. Mixed early + post-handshake POST (head+partial body in 0-RTT, remainder in 1-RTT) -> 425.
    let (mixed_post_early, mixed_post_resp) = client.exchange(
        server.addr,
        Some(
            b"POST /mixed-post HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\nConnection: close\r\n\r\npart",
        ),
        Some(b"rest"),
    );
    assert!(mixed_post_early);
    assert!(
        mixed_post_resp.starts_with("HTTP/1.1 425 Too Early"),
        "mixed early+1RTT POST must fail closed with 425 Too Early: {mixed_post_resp:?}"
    );
    assert_eq!(
        server.hits(),
        6,
        "mixed early+1RTT POST must not trigger application dispatch"
    );

    // 6. Mixed early + post-handshake GET (request line in 0-RTT, headers in 1-RTT) -> admitted.
    let (mixed_get_early, mixed_get_resp) = client.exchange(
        server.addr,
        Some(b"GET /mixed-get HTTP/1.1\r\n"),
        Some(b"Host: localhost\r\nConnection: close\r\n\r\n"),
    );
    assert!(mixed_get_early);
    assert!(
        mixed_get_resp.starts_with("HTTP/1.1 200 OK")
            && mixed_get_resp.contains("ok:GET:/mixed-get:7"),
        "mixed safe GET should succeed under SafeMethodsOnly: {mixed_get_resp:?}"
    );
    assert_eq!(server.hits(), 7);

    // 7. Verify structured audit provenance and decisions.
    let snapshot = audit.snapshot();
    assert!(snapshot.events.iter().any(|ev| {
        ev.method == "POST"
            && ev.provenance == EarlyDataProvenance::PostHandshake
            && ev.decision == EarlyDataDecisionKind::AdmittedPostHandshake
            && ev.http_status.is_none()
    }));
    assert!(snapshot.events.iter().any(|ev| {
        ev.method == "POST"
            && ev.provenance == EarlyDataProvenance::EarlyData
            && ev.decision == EarlyDataDecisionKind::RefusedUnsafeMethod
            && ev.http_status == Some(425)
    }));
    assert!(snapshot.events.iter().any(|ev| {
        ev.method == "POST"
            && ev.provenance == EarlyDataProvenance::MixedEarlyAndPostHandshake
            && ev.decision == EarlyDataDecisionKind::RefusedUnsafeMethod
            && ev.http_status == Some(425)
    }));
    assert!(snapshot.events.iter().any(|ev| {
        ev.method == "GET"
            && ev.provenance == EarlyDataProvenance::MixedEarlyAndPostHandshake
            && ev.decision == EarlyDataDecisionKind::AdmittedEarlyData
            && ev.http_status.is_none()
    }));

    server.shutdown();
}

#[test]
fn idempotency_keys_real_server_path_blocks_replay_missing_invalid_and_unavailable_state() {
    let store = Arc::new(InMemoryIdempotencyStore::new(2, Duration::from_secs(60)));
    let audit_log = Arc::new(EarlyDataAuditLog::new(4));
    let acceptor = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::IdempotencyKeys)
        .with_early_data_replay_store(Arc::clone(&store) as Arc<dyn EarlyDataReplayStore>)
        .with_early_data_audit_log(Arc::clone(&audit_log))
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect("IdempotencyKeys acceptor with replay store builds");

    let server = RunningTlsServer::spawn_buffered(acceptor);
    let client = Tls0RttClient::new();
    client.warmup(server.addr);
    assert_eq!(server.hits(), 1);

    // 1. Fresh 0-RTT POST with valid Idempotency-Key -> admitted (200 OK).
    let fresh_req = b"POST /charge HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: secret-order-001\r\nContent-Length: 4\r\nConnection: close\r\n\r\n$100";
    let (early1, resp1) = client.exchange(server.addr, Some(fresh_req), None);
    assert!(early1);
    assert!(resp1.starts_with("HTTP/1.1 200 OK"), "resp1={resp1:?}");
    assert_eq!(server.hits(), 2);

    // 2. Replay of the SAME Idempotency-Key -> 409 Conflict, ZERO additional app effects!
    let (early_replay, resp_replay) = client.exchange(server.addr, Some(fresh_req), None);
    assert!(early_replay);
    assert!(
        resp_replay.starts_with("HTTP/1.1 409 Conflict"),
        "replayed Idempotency-Key must return 409 Conflict: {resp_replay:?}"
    );
    assert_eq!(
        server.hits(),
        2,
        "replayed early request must not execute handler a second time"
    );

    // 3. Missing Idempotency-Key -> 425 Too Early.
    let missing_req = b"POST /charge HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\n$100";
    let (early_missing, resp_missing) = client.exchange(server.addr, Some(missing_req), None);
    assert!(early_missing);
    assert!(
        resp_missing.starts_with("HTTP/1.1 425 Too Early"),
        "missing Idempotency-Key must return 425 Too Early: {resp_missing:?}"
    );
    assert_eq!(server.hits(), 2);

    // 4. Invalid (embedded whitespace) Idempotency-Key -> 425 Too Early.
    let invalid_req = b"POST /charge HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: bad key with space\r\nContent-Length: 4\r\nConnection: close\r\n\r\n$100";
    let (early_invalid, resp_invalid) = client.exchange(server.addr, Some(invalid_req), None);
    assert!(early_invalid);
    assert!(
        resp_invalid.starts_with("HTTP/1.1 425 Too Early"),
        "invalid Idempotency-Key must return 425 Too Early: {resp_invalid:?}"
    );
    assert_eq!(server.hits(), 2);

    // 5. Duplicate Idempotency-Key headers -> 425 Too Early.
    let dup_hdr_req = b"POST /charge HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: secret-order-dup1\r\nIdempotency-Key: secret-order-dup2\r\nContent-Length: 4\r\nConnection: close\r\n\r\n$100";
    let (early_dup_hdr, resp_dup_hdr) = client.exchange(server.addr, Some(dup_hdr_req), None);
    assert!(early_dup_hdr);
    assert!(
        resp_dup_hdr.starts_with("HTTP/1.1 425 Too Early"),
        "duplicate Idempotency-Key headers must fail closed: {resp_dup_hdr:?}"
    );
    assert_eq!(server.hits(), 2);

    // 6. Unavailable replay store -> 425 Too Early on 0-RTT, while 1-RTT POST still works!
    store.set_available(false);
    let fresh_while_down = b"POST /charge HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: secret-order-002\r\nContent-Length: 4\r\nConnection: close\r\n\r\n$200";
    let (early_down, resp_down) = client.exchange(server.addr, Some(fresh_while_down), None);
    assert!(early_down);
    assert!(
        resp_down.starts_with("HTTP/1.1 425 Too Early"),
        "unavailable replay store must fail closed with 425: {resp_down:?}"
    );
    assert_eq!(server.hits(), 2);

    // Ordinary 1-RTT POST without idempotency key succeeds on BOTH a resumed
    // connection sending 0 early bytes AND a fresh 1-RTT client, even while the
    // replay store is unavailable.
    let (_resumed_zero_early, resp_1rtt_resumed) =
        client.exchange(server.addr, None, Some(missing_req));
    assert!(
        resp_1rtt_resumed.starts_with("HTTP/1.1 200 OK"),
        "1-RTT POST after 0-byte early-data handshake must succeed: {resp_1rtt_resumed:?}"
    );
    let fresh_client = Tls0RttClient::new();
    let (post_1rtt_early, resp_1rtt) = fresh_client.exchange(server.addr, None, Some(missing_req));
    assert!(!post_1rtt_early);
    assert!(
        resp_1rtt.starts_with("HTTP/1.1 200 OK"),
        "ordinary 1-RTT POST must succeed without idempotency key even when replay store is down: {resp_1rtt:?}"
    );
    assert_eq!(server.hits(), 4);

    // 7. Re-enable store: fill remaining capacity (2/2), then verify 3rd fresh key fails closed (no silent eviction).
    store.set_available(true);
    let (early_cap2, resp_cap2) = client.exchange(server.addr, Some(fresh_while_down), None);
    assert!(early_cap2);
    assert!(
        resp_cap2.starts_with("HTTP/1.1 200 OK"),
        "second fresh key fits capacity=2: {resp_cap2:?}"
    );
    assert_eq!(server.hits(), 5);

    let third_key_req = b"POST /charge HTTP/1.1\r\nHost: localhost\r\nIdempotency-Key: secret-order-003\r\nContent-Length: 4\r\nConnection: close\r\n\r\n$300";
    let (early_cap3, resp_cap3) = client.exchange(server.addr, Some(third_key_req), None);
    assert!(early_cap3);
    assert!(
        resp_cap3.starts_with("HTTP/1.1 425 Too Early"),
        "exhausted replay store capacity must fail closed with 425: {resp_cap3:?}"
    );
    assert_eq!(server.hits(), 5);

    // 8. Verify bounded audit metadata and that raw idempotency keys are NEVER leaked.
    let snapshot = audit_log.snapshot();
    assert_eq!(snapshot.capacity, 4);
    assert_eq!(snapshot.events.len(), 4);
    assert!(
        snapshot.dropped_count > 0,
        "audit log must bound retained events and count drops: {snapshot:?}"
    );
    assert_eq!(
        snapshot.total_recorded,
        snapshot.events.len() as u64 + snapshot.dropped_count
    );
    let audit_debug = format!("{snapshot:?}");
    assert!(
        !audit_debug.contains("secret-order-"),
        "raw Idempotency-Key values must never be retained in audit metadata: {audit_debug}"
    );

    server.shutdown();
}

#[test]
fn nonce_validation_real_server_path_blocks_replay_expired_malformed_and_unavailable() {
    let clock_secs = Arc::new(AtomicU64::new(1_700_000_000));
    let clock_for_store = Arc::clone(&clock_secs);
    let store = Arc::new(InMemoryNonceStore::with_clock_secs(
        4,
        Duration::from_secs(30),
        Arc::new(move || clock_for_store.load(Ordering::SeqCst)),
    ));
    let acceptor = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::NonceValidation)
        .with_early_data_replay_store(Arc::clone(&store) as Arc<dyn EarlyDataReplayStore>)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect("NonceValidation acceptor with replay store builds");
    let audit = Arc::clone(acceptor.early_data_audit_log());

    let server = RunningTlsServer::spawn_buffered(acceptor);
    let client = Tls0RttClient::new();
    client.warmup(server.addr);
    assert_eq!(server.hits(), 1);

    // 1. Fresh valid nonce within anti-replay window -> 200 OK.
    let valid_req = b"POST /transfer HTTP/1.1\r\nHost: localhost\r\nX-Early-Data-Nonce: 1700000000:secret-nonce-aaaa1111\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (early1, resp1) = client.exchange(server.addr, Some(valid_req), None);
    assert!(early1);
    assert!(resp1.starts_with("HTTP/1.1 200 OK"), "resp1={resp1:?}");
    assert_eq!(server.hits(), 2);

    // 2. Replayed nonce -> 425 Too Early, counter unchanged.
    let (early_rep, resp_rep) = client.exchange(server.addr, Some(valid_req), None);
    assert!(early_rep);
    assert!(
        resp_rep.starts_with("HTTP/1.1 425 Too Early"),
        "replayed nonce must return 425: {resp_rep:?}"
    );
    assert_eq!(server.hits(), 2);

    // 3. Expired nonce (outside 30s window) -> 425 Too Early.
    let expired_req = b"POST /transfer HTTP/1.1\r\nHost: localhost\r\nX-Early-Data-Nonce: 1699999900:secret-nonce-old2222\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (early_exp, resp_exp) = client.exchange(server.addr, Some(expired_req), None);
    assert!(early_exp);
    assert!(
        resp_exp.starts_with("HTTP/1.1 425 Too Early"),
        "expired nonce must return 425: {resp_exp:?}"
    );
    assert_eq!(server.hits(), 2);

    // 4. Malformed nonce -> 425 Too Early.
    let malformed_req = b"POST /transfer HTTP/1.1\r\nHost: localhost\r\nX-Early-Data-Nonce: malformed-no-colon\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (early_bad, resp_bad) = client.exchange(server.addr, Some(malformed_req), None);
    assert!(early_bad);
    assert!(
        resp_bad.starts_with("HTTP/1.1 425 Too Early"),
        "malformed nonce must return 425: {resp_bad:?}"
    );
    assert_eq!(server.hits(), 2);

    // 5. Missing nonce -> 425 Too Early.
    let missing_req = b"POST /transfer HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (early_miss, resp_miss) = client.exchange(server.addr, Some(missing_req), None);
    assert!(early_miss);
    assert!(
        resp_miss.starts_with("HTTP/1.1 425 Too Early"),
        "missing nonce must return 425: {resp_miss:?}"
    );
    assert_eq!(server.hits(), 2);

    // 6. Unavailable nonce store -> 425 Too Early on 0-RTT; 1-RTT POST without nonce still succeeds.
    store.set_available(false);
    let fresh_down_req = b"POST /transfer HTTP/1.1\r\nHost: localhost\r\nX-Early-Data-Nonce: 1700000001:secret-nonce-bbbb2222\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    let (early_down, resp_down) = client.exchange(server.addr, Some(fresh_down_req), None);
    assert!(early_down);
    assert!(
        resp_down.starts_with("HTTP/1.1 425 Too Early"),
        "unavailable nonce store must return 425: {resp_down:?}"
    );
    assert_eq!(server.hits(), 2);

    let (_resumed_zero_early, post_resp_resumed) =
        client.exchange(server.addr, None, Some(missing_req));
    assert!(
        post_resp_resumed.starts_with("HTTP/1.1 200 OK"),
        "1-RTT POST after 0-byte early-data handshake must succeed without nonce: {post_resp_resumed:?}"
    );
    let fresh_client = Tls0RttClient::new();
    let (post_early, post_resp) = fresh_client.exchange(server.addr, None, Some(missing_req));
    assert!(!post_early);
    assert!(
        post_resp.starts_with("HTTP/1.1 200 OK"),
        "1-RTT POST without nonce must succeed: {post_resp:?}"
    );
    assert_eq!(server.hits(), 4);

    // 7. Verify audit log records replay, invalid, missing, unavailable, and leaks no raw nonces.
    let snapshot = audit.snapshot();
    assert!(
        snapshot
            .events
            .iter()
            .any(|ev| ev.decision == EarlyDataDecisionKind::RefusedReplayDetected)
    );
    assert!(
        snapshot
            .events
            .iter()
            .any(|ev| ev.decision == EarlyDataDecisionKind::RefusedInvalidCredential)
    );
    assert!(
        snapshot
            .events
            .iter()
            .any(|ev| ev.decision == EarlyDataDecisionKind::RefusedMissingCredential)
    );
    assert!(
        snapshot
            .events
            .iter()
            .any(|ev| ev.decision == EarlyDataDecisionKind::RefusedReplayStateUnavailable)
    );
    let audit_debug = format!("{snapshot:?}");
    assert!(
        !audit_debug.contains("secret-nonce-"),
        "raw nonces must never appear in audit metadata: {audit_debug}"
    );

    server.shutdown();
}

#[test]
fn unprotected_for_testing_real_server_path_permits_early_and_audits() {
    let acceptor = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::UnprotectedForTesting)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect("UnprotectedForTesting acceptor builds");
    let audit = Arc::clone(acceptor.early_data_audit_log());
    let server = RunningTlsServer::spawn_buffered(acceptor);
    let client = Tls0RttClient::new();

    client.warmup(server.addr);
    assert_eq!(server.hits(), 1);

    let req = b"POST /unprotected HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest";
    let (early_accepted, resp) = client.exchange(server.addr, Some(req), None);
    assert!(early_accepted);
    assert!(
        resp.starts_with("HTTP/1.1 200 OK") && resp.contains("ok:POST:/unprotected:2"),
        "UnprotectedForTesting should permit 0-RTT POST: {resp:?}"
    );
    assert_eq!(server.hits(), 2);

    let snapshot = audit.snapshot();
    assert!(snapshot.events.iter().any(|ev| {
        ev.method == "POST"
            && ev.strategy == "unprotected_for_testing"
            && ev.provenance == EarlyDataProvenance::EarlyData
            && ev.decision == EarlyDataDecisionKind::AdmittedEarlyData
    }));

    server.shutdown();
}

#[test]
fn ambiguous_provenance_fails_closed_on_real_http1_server_and_streaming_paths() {
    let http_config =
        Http1Config::default().host_policy(HostPolicy::AllowList(vec![SERVER_NAME.to_owned()]));

    // 1. Buffered Http1Server fails closed on Ambiguous provenance even for GET under SafeMethodsOnly
    // and POST under UnprotectedForTesting.
    for (strategy, raw_req) in [
        (
            EarlyDataReplayProtection::SafeMethodsOnly,
            &b"GET /ambiguous HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"[..],
        ),
        (
            EarlyDataReplayProtection::UnprotectedForTesting,
            &b"POST /ambiguous HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"[..],
        ),
    ] {
        let hits = Arc::new(AtomicUsize::new(0));
        let audit = Arc::new(EarlyDataAuditLog::new(16));
        let enforcer = EarlyDataEnforcer::new(strategy.clone(), None, Arc::clone(&audit));
        let gate = EarlyDataRequestGate::new(enforcer, EarlyDataTrackerHandle::ambiguous());

        let (mut client_io, server_io) = VirtualTcpStream::pair(
            SocketAddr::from(([127, 0, 0, 1], 49_201)),
            SocketAddr::from(([127, 0, 0, 1], 49_202)),
        );
        let hits_for_handler = Arc::clone(&hits);
        let cfg = http_config.clone();
        let server_fut = async move {
            let server = Http1Server::with_config(
                move |_req| {
                    let hits = Arc::clone(&hits_for_handler);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        Response::new(200, "OK", b"should-not-run".to_vec())
                    }
                },
                cfg,
            )
            .with_early_data_gate(Some(gate));
            server.serve(server_io).await.expect("buffered serve");
        };
        let client_fut = async move {
            client_io.write_all(raw_req).await.expect("write req");
            client_io.flush().await.expect("flush req");
            let mut resp = Vec::new();
            client_io.read_to_end(&mut resp).await.expect("read resp");
            String::from_utf8_lossy(&resp).into_owned()
        };
        let (resp, ()) = block_on(zip(client_fut, server_fut));
        assert!(
            resp.starts_with("HTTP/1.1 425 Too Early"),
            "ambiguous provenance must return 425 Too Early for {strategy:?}: {resp:?}"
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "ambiguous provenance must never invoke buffered handler"
        );
        let snap = audit.snapshot();
        assert!(snap.events.iter().any(|ev| {
            ev.provenance == EarlyDataProvenance::Ambiguous
                && ev.decision == EarlyDataDecisionKind::RefusedAmbiguousProvenance
                && ev.http_status == Some(425)
        }));
    }

    // 2. Streaming Http1StreamingServer also fails closed on Ambiguous provenance before dispatch.
    let hits = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(EarlyDataAuditLog::new(16));
    let enforcer = EarlyDataEnforcer::new(
        EarlyDataReplayProtection::UnprotectedForTesting,
        None,
        Arc::clone(&audit),
    );
    let gate = EarlyDataRequestGate::new(enforcer, EarlyDataTrackerHandle::ambiguous());

    let (mut client_io, server_io) = VirtualTcpStream::pair(
        SocketAddr::from(([127, 0, 0, 1], 49_203)),
        SocketAddr::from(([127, 0, 0, 1], 49_204)),
    );
    let hits_for_handler = Arc::clone(&hits);
    let stream_cfg = Http1StreamingConfig::from(http_config);
    let server_fut = async move {
        let cx = Cx::for_testing();
        let server = Http1StreamingServer::with_config(
            move |_cx: Cx, _req: StreamingServerRequest| {
                let hits = Arc::clone(&hits_for_handler);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Response::new(200, "OK", b"should-not-run".to_vec())
                }
            },
            stream_cfg,
        )
        .with_early_data_gate(Some(gate));
        server.serve(&cx, server_io).await.expect("streaming serve");
    };
    let client_fut = async move {
        client_io
            .write_all(
                b"GET /stream-ambiguous HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .expect("write stream req");
        client_io.flush().await.expect("flush stream req");
        let mut resp = Vec::new();
        client_io
            .read_to_end(&mut resp)
            .await
            .expect("read stream resp");
        String::from_utf8_lossy(&resp).into_owned()
    };
    let (resp, ()) = block_on(zip(client_fut, server_fut));
    assert!(
        resp.starts_with("HTTP/1.1 425 Too Early"),
        "streaming server must fail closed with 425 Too Early on ambiguous provenance: {resp:?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "ambiguous provenance must never invoke streaming handler"
    );
    let snap = audit.snapshot();
    assert!(snap.events.iter().any(|ev| {
        ev.provenance == EarlyDataProvenance::Ambiguous
            && ev.decision == EarlyDataDecisionKind::RefusedAmbiguousProvenance
            && ev.http_status == Some(425)
    }));
}

#[test]
fn streaming_tls_listener_enforces_early_data_before_handler_dispatch() {
    let acceptor = acceptor_builder()
        .with_early_data_replay_protection(EarlyDataReplayProtection::SafeMethodsOnly)
        .enable_early_data_with_protection(EARLY_DATA_CAP)
        .build()
        .expect("SafeMethodsOnly acceptor builds for streaming listener");
    let audit = Arc::clone(acceptor.early_data_audit_log());
    let server = RunningTlsServer::spawn_streaming(acceptor);
    let client = Tls0RttClient::new();

    // 1. Warmup over 1-RTT.
    client.warmup(server.addr);
    assert_eq!(server.hits(), 1);

    // 2. Permitted safe 0-RTT GET on streaming TLS listener -> 200 OK.
    let (get_early, get_resp) = client.exchange(
        server.addr,
        Some(b"GET /stream-early-ok HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
        None,
    );
    assert!(get_early);
    assert!(
        get_resp.starts_with("HTTP/1.1 200 OK")
            && get_resp.contains("streamed:GET:/stream-early-ok:2"),
        "streaming 0-RTT GET should succeed: {get_resp:?}"
    );
    assert_eq!(server.hits(), 2);

    // 3. Prohibited 0-RTT POST with body -> 425 Too Early before streaming handler dispatch.
    let (post_early, post_resp) = client.exchange(
        server.addr,
        Some(
            b"POST /stream-early-post HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata",
        ),
        None,
    );
    assert!(post_early);
    assert!(
        post_resp.starts_with("HTTP/1.1 425 Too Early"),
        "streaming 0-RTT POST must be refused with 425: {post_resp:?}"
    );
    assert_eq!(server.hits(), 2);

    // 4. Mixed 0-RTT head + 1-RTT body POST -> 425 Too Early before dispatch, audited as Mixed!
    let (mixed_early, mixed_resp) = client.exchange(
        server.addr,
        Some(
            b"POST /stream-mixed-post HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
        ),
        Some(b"body"),
    );
    assert!(mixed_early);
    assert!(
        mixed_resp.starts_with("HTTP/1.1 425 Too Early"),
        "streaming mixed 0-RTT head + 1-RTT body POST must be refused with 425: {mixed_resp:?}"
    );
    assert_eq!(server.hits(), 2);

    let snapshot = audit.snapshot();
    assert!(snapshot.events.iter().any(|ev| {
        ev.method == "POST"
            && ev.provenance == EarlyDataProvenance::MixedEarlyAndPostHandshake
            && ev.decision == EarlyDataDecisionKind::RefusedUnsafeMethod
            && ev.http_status == Some(425)
    }));

    server.shutdown();
}
