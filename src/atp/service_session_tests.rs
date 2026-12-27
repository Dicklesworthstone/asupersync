use super::*;
use crate::io::ReadBuf;
use std::io::{Read, Write};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};
use std::time::Instant;

const ECHO: ServiceName = ServiceName {
    name: "echo",
    version: 7,
};
const LIMITS: FrameLimits = FrameLimits {
    message: 1024,
    data: 64 * 1024,
};
const PATIENCE: Duration = Duration::from_secs(20);

/// Sends everything back.
#[derive(Default)]
struct Echo {
    sessions: AtomicUsize,
    answered: AtomicUsize,
}

impl Service for Echo {
    fn name(&self) -> ServiceName {
        ECHO
    }

    fn token_of(&self, caller: &str) -> Option<Zeroizing<String>> {
        match caller {
            "alice" => Some("alice's token".to_owned().into()),
            "bob" => Some("bob's token".to_owned().into()),
            "nobody" => Some(String::new().into()),
            _ => None,
        }
    }

    async fn serve(self: Arc<Self>, cx: Cx, mut session: Session) {
        self.sessions.fetch_add(1, Ordering::SeqCst);
        loop {
            let sent = match session.receive(&cx, IDLE_TIME, LIMITS).await {
                Ok(Frame::Message(body)) => {
                    let text: String = decode(&body).expect("a text");
                    let answer = format!("{}: {text}", session.caller());
                    session.send(&cx, &answer).await
                }
                Ok(Frame::Data(bytes)) => session.send_data(&cx, &bytes).await,
                Err(_) => return,
            };
            if sent.is_err() {
                return;
            }
            self.answered.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn started() -> (OwnRuntime, SocketAddr, Arc<Echo>) {
    started_on(ServiceCarrier::loopback())
}

fn started_on(carrier: ServiceCarrier) -> (OwnRuntime, SocketAddr, Arc<Echo>) {
    let echo = Arc::new(Echo::default());
    let service = Arc::clone(&echo);
    let started = OwnRuntime::start(async |cx: Cx| {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let (addr, _) = start(&cx, any, carrier, service).await?;
        Ok::<_, SessionError>(addr)
    });
    let (runtime, addr) = started.expect("start the service");
    (runtime, addr, echo)
}

fn target(addr: SocketAddr, caller: &str, token: &str) -> ServiceTarget {
    ServiceTarget {
        service: ECHO,
        endpoint: addr.to_string(),
        caller: caller.to_owned(),
        token: token.to_owned().into(),
        carrier: ServiceClientCarrier::loopback(),
    }
}

fn say(session: &mut BlockingSession, text: &str) -> Result<String, SessionError> {
    session.run(async |cx, session| {
        session.send(cx, text).await?;
        session.receive_message(cx, PATIENCE, 1024).await
    })
}

/// Waits until `done` holds.
fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn a_session_carries_messages_and_pieces_of_files() {
    let (_runtime, addr, echo) = started();
    let mut session = BlockingSession::open(&target(addr, "alice", "alice's token"), PATIENCE)
        .expect("alice is known");
    assert_eq!(say(&mut session, "one").expect("an answer"), "alice: one");
    let piece = vec![7; LIMITS.data];
    let back = session.run(async |cx, session| {
        session.send_data(cx, &piece).await?;
        session.receive(cx, PATIENCE, LIMITS).await
    });
    assert_eq!(back.expect("the piece"), Frame::Data(piece));
    assert_eq!(say(&mut session, "two").expect("an answer"), "alice: two");
    assert_eq!(echo.sessions.load(Ordering::SeqCst), 1);
}

#[test]
fn only_the_holder_of_a_token_gets_in() {
    let (_runtime, addr, echo) = started();
    for (caller, token) in [
        ("alice", "bob's token"),
        ("alice", ""),
        ("mallory", "alice's token"),
        ("mallory", ""),
        // An account without a token is no account.
        ("nobody", ""),
        ("", ""),
    ] {
        let refused = BlockingSession::open(&target(addr, caller, token), PATIENCE);
        assert!(
            matches!(refused, Err(SessionError::Refused)),
            "{caller} with '{token}': {refused:?}",
        );
    }
    assert_eq!(echo.sessions.load(Ordering::SeqCst), 0);
}

/// Passes one connection on to `to` and returns what the caller sent.
fn overheard(to: SocketAddr, call: impl FnOnce(SocketAddr)) -> Vec<u8> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the forwarder");
    let addr = listener.local_addr().expect("the forwarder's address");
    std::thread::scope(|scope| {
        let forwarder = scope.spawn(move || {
            let (mut caller, _) = listener.accept().expect("a caller");
            let mut service = std::net::TcpStream::connect(to).expect("reach the service");
            let mut answers = service.try_clone().expect("a second handle");
            let mut back = caller.try_clone().expect("a second handle");
            let answering = std::thread::spawn(move || {
                let _ = std::io::copy(&mut answers, &mut back);
            });
            let mut said = Vec::new();
            let mut buf = [0; 4096];
            while let Ok(len @ 1..) = caller.read(&mut buf) {
                said.extend_from_slice(&buf[..len]);
                service.write_all(&buf[..len]).expect("pass on");
            }
            let _ = service.shutdown(std::net::Shutdown::Both);
            let _ = answering.join();
            said
        });
        call(addr);
        forwarder.join().expect("the forwarder")
    })
}

#[test]
fn a_recorded_connection_means_nothing_the_second_time() {
    let (_runtime, addr, echo) = started();
    let said = overheard(addr, |addr| {
        let mut session = BlockingSession::open(&target(addr, "alice", "alice's token"), PATIENCE)
            .expect("the forwarder changes nothing");
        assert_eq!(say(&mut session, "pay").expect("an answer"), "alice: pay");
    });
    until("the first connection ends", || {
        echo.answered.load(Ordering::SeqCst) == 1
    });

    let mut again = std::net::TcpStream::connect(addr).expect("connect again");
    again
        .set_read_timeout(Some(PATIENCE))
        .expect("a time limit");
    again.write_all(&said).expect("repeat what alice said");
    let mut answer = Vec::new();
    // The service may close while its greeting is still on the way.
    let _ = again.read_to_end(&mut answer);
    let greeting = greeting_of(ECHO, &[0; NONCE_BYTES]).len();
    assert_eq!(answer.get(greeting..), Some(&[REFUSED][..]));
    assert_eq!(echo.sessions.load(Ordering::SeqCst), 1);
    assert_eq!(echo.answered.load(Ordering::SeqCst), 1);
}

#[test]
fn a_service_that_lacks_the_token_is_found_out() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("the address");
    let imposter = std::thread::spawn(move || {
        let (mut caller, _) = listener.accept().expect("a caller");
        let greeting = greeting_of(ECHO, &[9; NONCE_BYTES]);
        caller.write_all(&greeting).expect("greet");
        let mut proof = [0; 1 + 5 + NONCE_BYTES + CODE_BYTES];
        caller.read_exact(&mut proof).expect("the caller's proof");
        let keys = SessionKeys::derive(b"a guess", &greeting, b"alice", &proof[6..6 + NONCE_BYTES]);
        let mut to_caller = keys.to_caller;
        let mut welcome = vec![ADMITTED, 0, 0, 0, 0, KIND_MESSAGE];
        welcome.extend_from_slice(&to_caller.code(KIND_MESSAGE, &[]).finalize().into_bytes());
        caller.write_all(&welcome).expect("pretend");
    });
    let session = BlockingSession::open(&target(addr, "alice", "alice's token"), PATIENCE);
    assert!(
        matches!(session, Err(SessionError::NotAuthentic)),
        "{session:?}"
    );
    imposter.join().expect("the imposter");
}

#[test]
fn a_caller_learns_which_service_answers() {
    let (_runtime, addr, _echo) = started();
    let mut wanted = target(addr, "alice", "alice's token");
    for (service, text) in [
        (
            ServiceName {
                name: "relay",
                ..ECHO
            },
            "'echo' version 7, not 'relay' version 7",
        ),
        (
            ServiceName { version: 8, ..ECHO },
            "'echo' version 7, not 'echo' version 8",
        ),
    ] {
        wanted.service = service;
        let error = BlockingSession::open(&wanted, PATIENCE).expect_err("the wrong service");
        assert!(error.to_string().ends_with(text), "{error}");
    }
}

/// Runs `work` without a service.
fn with_a_context(work: impl AsyncFnOnce(Cx)) {
    let runtime = RuntimeBuilder::current_thread().build().expect("a runtime");
    runtime.block_on(async { work(root_context()).await });
}

/// A connection in memory: reads `input`, keeps what is written.
struct Wire {
    input: io::Cursor<Vec<u8>>,
    output: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let len = Read::read(&mut self.input, buf.unfilled())?;
        buf.advance(len);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.output
            .lock()
            .expect("the output")
            .extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn keys() -> SessionKeys {
    let greeting = greeting_of(ECHO, &[1; NONCE_BYTES]);
    SessionKeys::derive(b"alice's token", &greeting, b"alice", &[2; NONCE_BYTES])
}

fn over(
    input: Vec<u8>,
    sending: Direction,
    receiving: Direction,
) -> (Session, Arc<Mutex<Vec<u8>>>) {
    let output = Arc::new(Mutex::new(Vec::new()));
    let wire = Wire {
        input: io::Cursor::new(input),
        output: Arc::clone(&output),
    };
    let nowhere = SocketAddr::from(([127, 0, 0, 1], 9));
    let caller = "alice".to_owned();
    let nonce = [1; NONCE_BYTES];
    let session = Session::new(Box::new(wire), sending, receiving, caller, nowhere, &nonce);
    (session, output)
}

/// What the caller sends for a message and two pieces of a file, frame by frame.
async fn three_frames(cx: &Cx) -> [Vec<u8>; 3] {
    let keys = keys();
    let (mut caller, sent) = over(Vec::new(), keys.to_service, keys.to_caller);
    let taken = || std::mem::take(&mut *sent.lock().expect("what was sent"));
    caller.send(cx, "put").await.expect("send");
    let message = taken();
    caller.send_data(cx, b"first").await.expect("send");
    let first = taken();
    caller.send_data(cx, b"second").await.expect("send");
    [message, first, taken()]
}

/// Lets the service read `input` to its end or to the first frame it refuses.
async fn read_by_the_service(cx: &Cx, input: Vec<u8>) -> (Vec<Frame>, SessionError) {
    let keys = keys();
    let (mut service, _) = over(input, keys.to_caller, keys.to_service);
    let mut frames = Vec::new();
    loop {
        match service.receive(cx, PATIENCE, LIMITS).await {
            Ok(frame) => frames.push(frame),
            Err(error) => {
                let after = service.receive(cx, PATIENCE, LIMITS).await;
                assert!(after.is_err(), "a session goes on after {error}");
                return (frames, error);
            }
        }
    }
}

#[test]
fn a_changed_moved_or_missing_frame_is_refused() {
    with_a_context(async |cx| {
        let [message, first, second] = three_frames(&cx).await;
        let all = [&message[..], &first, &second].concat();
        let (frames, end) = read_by_the_service(&cx, all.clone()).await;
        let expected = [
            Frame::Message(b"\"put\"".to_vec()),
            Frame::Data(b"first".to_vec()),
            Frame::Data(b"second".to_vec()),
        ];
        assert_eq!(frames, expected);
        assert!(matches!(end, SessionError::Closed), "{end}");

        for (what, good, input) in [
            (
                "two frames in the wrong order",
                1,
                [&message[..], &second, &first],
            ),
            ("a frame that is missing", 1, [&message, &second, &second]),
            ("a frame that comes twice", 2, [&message, &first, &first]),
            (
                "a message that is not the first",
                0,
                [&first, &message, &second],
            ),
        ] {
            let (frames, end) = read_by_the_service(&cx, input.concat()).await;
            assert_eq!(frames, expected[..good], "{what}");
            assert!(matches!(end, SessionError::NotAuthentic), "{what}: {end}");
        }

        for at in 0..first.len() {
            for bit in [0x01, 0x80] {
                let mut changed = first.clone();
                changed[at] ^= bit;
                let input = [&message[..], &changed, &second].concat();
                let (frames, end) = read_by_the_service(&cx, input).await;
                assert_eq!(frames, expected[..1], "byte {at} of a frame: {end}");
            }
        }

        // The service's own frame, sent back to it.
        let keys = keys();
        let (mut service, sent) = over(Vec::new(), keys.to_caller, keys.to_service);
        service.send(&cx, "put").await.expect("send");
        let reflected = sent.lock().expect("what was sent").clone();
        let (frames, end) = read_by_the_service(&cx, reflected).await;
        assert_eq!(frames, []);
        assert!(matches!(end, SessionError::NotAuthentic), "{end}");
    });
}

#[test]
fn long_work_does_not_look_like_silence() {
    with_a_context(async |cx| {
        let keys = keys();
        let (mut service, sent) = over(Vec::new(), keys.to_caller, keys.to_service);
        let work = crate::time::sleep(cx.now(), 2 * STILL_AT_IT + STILL_AT_IT / 2);
        service.working(&cx, work).await.expect("the work ends");
        service.send(&cx, "done").await.expect("send");
        let sent = sent.lock().expect("what was sent").clone();
        assert_eq!(sent.len(), 3 * FRAME_HEAD + b"\"done\"".len());

        let keys = self::keys();
        let (mut caller, _) = over(sent, keys.to_service, keys.to_caller);
        let answer: String = caller
            .receive_message(&cx, PATIENCE, 1024)
            .await
            .expect("the answer behind the two frames");
        assert_eq!(answer, "done");
    });
}

#[test]
fn a_frame_that_is_too_large_is_refused_by_its_head() {
    with_a_context(async |cx| {
        for (kind, limit) in [(KIND_MESSAGE, LIMITS.message), (KIND_DATA, LIMITS.data)] {
            // Nothing follows the head, so an attempt to read on would end differently.
            let len = u32::try_from(limit + 1).expect("a small limit");
            let mut head = len.to_be_bytes().to_vec();
            head.push(kind);
            head.extend_from_slice(&[0; CODE_BYTES]);
            let (frames, end) = read_by_the_service(&cx, head).await;
            assert_eq!(frames, []);
            assert!(
                matches!(end, SessionError::TooLarge { len, limit: allowed }
                    if len == limit + 1 && allowed == limit),
                "{end}",
            );
        }
    });
}

#[test]
fn connections_that_say_nothing_keep_nobody_out() {
    let (_runtime, addr, _echo) = started();
    let silent: Vec<_> = (0..3 * MAX_ARRIVALS)
        .map(|at| {
            let connection = std::net::TcpStream::connect(addr);
            connection.unwrap_or_else(|error| panic!("silent connection {at}: {error}"))
        })
        .collect();
    let began = Instant::now();
    let mut session = BlockingSession::open(&target(addr, "alice", "alice's token"), PATIENCE)
        .expect("alice gets in beside them");
    assert_eq!(
        say(&mut session, "hello").expect("an answer"),
        "alice: hello"
    );
    assert!(
        began.elapsed() < HANDSHAKE_TIME,
        "alice waited for the others: {:?}",
        began.elapsed()
    );
    // The oldest gave way, long before their time was up.
    let mut rest = Vec::new();
    for mut connection in silent.into_iter().take(MAX_ARRIVALS) {
        connection
            .set_read_timeout(Some(PATIENCE))
            .expect("a time limit");
        let _ = connection.read_to_end(&mut rest);
    }
    assert!(
        began.elapsed() < HANDSHAKE_TIME,
        "the oldest connections stayed: {:?}",
        began.elapsed()
    );
}

#[test]
fn one_caller_cannot_take_every_place() {
    let (_runtime, addr, echo) = started();
    let alice = target(addr, "alice", "alice's token");
    let mut held: Vec<_> = (0..MAX_CONNECTIONS_PER_CALLER)
        .map(|_| BlockingSession::open(&alice, PATIENCE).expect("alice has a place"))
        .collect();
    let refused = BlockingSession::open(&alice, PATIENCE);
    assert!(matches!(refused, Err(SessionError::Busy)), "{refused:?}");
    BlockingSession::open(&target(addr, "bob", "bob's token"), PATIENCE).expect("bob has his own");
    until("the service has all of them", || {
        echo.sessions.load(Ordering::SeqCst) == MAX_CONNECTIONS_PER_CALLER + 1
    });
    held.pop();
    until("a place becomes free", || {
        BlockingSession::open(&alice, PATIENCE).is_ok()
    });
}

#[test]
fn a_network_address_needs_tls() {
    let any = SocketAddr::from(([0, 0, 0, 0], 0));
    let started = OwnRuntime::start(async |_| {
        ServiceSocket::bind(any, ServiceCarrier::loopback())
            .await
            .map(|socket| socket.addr)
    });
    assert!(
        matches!(started, Err(SessionError::Unprotected(addr)) if addr == any),
        "a service without TLS listens on every address",
    );
    // An address for documentation: a connection to it would hang.
    let far = SocketAddr::from(([192, 0, 2, 1], 9));
    let session = BlockingSession::open(&target(far, "alice", "alice's token"), PATIENCE);
    assert!(
        matches!(session, Err(SessionError::Unprotected(addr)) if addr == far),
        "{session:?}",
    );
}

#[test]
fn stopping_a_service_ends_its_connections() {
    let (mut runtime, addr, echo) = started();
    let mut session = BlockingSession::open(&target(addr, "alice", "alice's token"), PATIENCE)
        .expect("alice is known");
    assert_eq!(say(&mut session, "one").expect("an answer"), "alice: one");
    let mut silent = std::net::TcpStream::connect(addr).expect("a silent connection");
    silent
        .set_read_timeout(Some(PATIENCE))
        .expect("a time limit");
    let mut greeting = [0; 1];
    silent
        .read_exact(&mut greeting)
        .expect("the greeting begins");

    let began = Instant::now();
    runtime.stop();
    assert!(
        began.elapsed() < HANDSHAKE_TIME,
        "stopping waited for the connections: {:?}",
        began.elapsed()
    );
    assert!(say(&mut session, "two").is_err());
    let _ = silent.read_to_end(&mut Vec::new());
    assert!(
        std::net::TcpStream::connect(addr).is_err(),
        "the port is still open"
    );
    // Only this test and the service's own tasks held it.
    assert_eq!(Arc::strong_count(&echo), 1);
}

/// Services and callers that show each other certificates.
#[cfg(feature = "tls")]
mod over_tls {
    use super::*;
    use crate::net::atp::sdk::{
        NativeClientAuthorization, NativeClientCertificateId, NativeTlsIdentity,
    };
    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};

    /// One of the public identities for tests.
    fn pem(at: &str) -> String {
        let fixtures: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/atp_native_auth_identities.json",
        )))
        .expect("the identities for tests");
        let text = fixtures.pointer(at).and_then(serde_json::Value::as_str);
        text.expect(at).to_owned()
    }

    fn certificate(at: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(pem(at).as_bytes()).expect("a certificate")
    }

    fn roots(authority: &str) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(certificate(authority)).expect("an authority");
        roots
    }

    fn identity(name: &str) -> NativeTlsIdentity {
        let key = pem(&format!("/identities/{name}/key"));
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).expect("a key");
        let chain = vec![certificate(&format!("/identities/{name}/certificate"))];
        NativeTlsIdentity::new(chain, key).expect("an identity")
    }

    /// The carrier of a service that lists the certificate "allowed".
    fn of_the_service() -> ServiceCarrier {
        let listed = certificate("/identities/allowed/certificate");
        let listed = [NativeClientCertificateId::from_certificate(&listed)];
        let authorization =
            NativeClientAuthorization::new(roots("/ca"), listed).expect("an authorization");
        ServiceCarrier::mutual_tls(identity("server"), authorization).expect("a carrier")
    }

    /// A caller who shows the certificate `name` and expects `server`, vouched for by `authority`.
    fn caller(
        addr: SocketAddr,
        name: &str,
        server: &'static str,
        authority: &str,
    ) -> ServiceTarget {
        let server = ServerName::try_from(server).expect("a server name");
        let carrier = ServiceClientCarrier::mutual_tls(server, roots(authority), identity(name));
        ServiceTarget {
            carrier: carrier.expect("a carrier"),
            ..target(addr, "alice", "alice's token")
        }
    }

    #[test]
    fn a_service_admits_only_the_certificates_on_its_list() {
        let (_runtime, addr, echo) = started_on(of_the_service());
        let listed = caller(addr, "allowed", "localhost", "/ca");
        let mut session = BlockingSession::open(&listed, PATIENCE).expect("the listed caller");
        assert_eq!(say(&mut session, "one").expect("an answer"), "alice: one");

        for name in ["unlisted", "expired", "foreign"] {
            let refused = BlockingSession::open(&caller(addr, name, "localhost", "/ca"), PATIENCE);
            assert!(refused.is_err(), "the certificate '{name}' got in");
        }
        // The certificate does not stand in for the token.
        let without_token = ServiceTarget {
            token: "a guess".to_owned().into(),
            ..listed
        };
        let refused = BlockingSession::open(&without_token, PATIENCE);
        assert!(matches!(refused, Err(SessionError::Refused)), "{refused:?}");
        // Whoever speaks no TLS hears nothing.
        let plain = target(addr, "alice", "alice's token");
        let refused = BlockingSession::open(&plain, Duration::from_millis(500));
        assert!(
            matches!(refused, Err(SessionError::Timeout(_))),
            "{refused:?}"
        );

        assert_eq!(echo.sessions.load(Ordering::SeqCst), 1);
        assert_eq!(say(&mut session, "two").expect("an answer"), "alice: two");
    }

    #[test]
    fn a_caller_talks_only_to_the_service_it_expects() {
        let (_runtime, addr, echo) = started_on(of_the_service());
        let (_runtime, without_tls, plain) = started();
        for (addr, server, authority) in [
            (addr, "another.example", "/ca"),
            (addr, "localhost", "/foreign_ca"),
            (without_tls, "localhost", "/ca"),
        ] {
            let refused =
                BlockingSession::open(&caller(addr, "allowed", server, authority), PATIENCE);
            assert!(
                matches!(refused, Err(SessionError::Tls(_))),
                "'{server}' vouched for by {authority}: {refused:?}",
            );
        }
        assert_eq!(echo.sessions.load(Ordering::SeqCst), 0);
        assert_eq!(plain.sessions.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn nobody_on_the_way_can_read_a_session() {
        let said_on = |carrier: ServiceCarrier, target: &dyn Fn(SocketAddr) -> ServiceTarget| {
            let (_runtime, addr, _) = started_on(carrier);
            let said = overheard(addr, |addr| {
                let mut session =
                    BlockingSession::open(&target(addr), PATIENCE).expect("a session");
                assert_eq!(say(&mut session, "pay").expect("an answer"), "alice: pay");
            });
            ["alice", "\"pay\""].map(|text| {
                said.windows(text.len())
                    .any(|bytes| bytes == text.as_bytes())
            })
        };
        let plain = said_on(ServiceCarrier::loopback(), &|addr| {
            target(addr, "alice", "alice's token")
        });
        assert_eq!(plain, [true, true], "the search finds what was said");
        let protected = said_on(of_the_service(), &|addr| {
            caller(addr, "allowed", "localhost", "/ca")
        });
        assert_eq!(protected, [false, false]);
    }

    #[test]
    fn a_service_with_tls_may_listen_on_the_network() {
        let any = SocketAddr::from(([0, 0, 0, 0], 0));
        let carrier = of_the_service();
        let bound = OwnRuntime::start(async |_| {
            ServiceSocket::bind(any, carrier)
                .await
                .map(|socket| socket.addr)
        });
        let (_runtime, addr) = bound.expect("a listener on every address");
        assert!(addr.ip().is_unspecified() && addr.port() != 0, "{addr}");
    }
}
