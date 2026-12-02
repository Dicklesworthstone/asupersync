//! Real HTTP/2 wire tests for typed unary calls sharing one session.
//! br-asupersync-server-stack-hardening-eeexl1 / C14.3.

use super::*;
use crate::codec::Decoder as _;
use crate::http::h2::{
    ErrorCode, FrameCodec, Http2Client, Http2SessionConfig, Http2SessionDriver, Settings,
};
use crate::runtime::RuntimeBuilder;
use crate::types::{Budget, CancelKind, TaskId};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

const WATCHDOG: Duration = Duration::from_secs(10);
const PATH: &str = "/test.SharedSession/Unary";

fn run_native<F, Fut>(workers: usize, test: F)
where
    F: FnOnce(Cx, Cx, Cx) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::new().worker_threads(workers)
    }
    .build()
    .expect("shared-session gRPC runtime");
    let first = runtime.request_cx_with_budget(Budget::INFINITE);
    let second = runtime.request_cx_with_budget(Budget::INFINITE);
    runtime.block_on(Box::pin(async move {
        let cx = Cx::current().expect("native runtime context");
        assert_ne!(cx.task_id(), first.task_id());
        assert_ne!(cx.task_id(), second.task_id());
        crate::time::timeout(cx.now(), WATCHDOG, test(cx.clone(), first, second))
            .await
            .expect("shared-session gRPC watchdog");
    }));
    assert_eq!(
        runtime.shutdown_drained(WATCHDOG).outcome,
        crate::runtime::RootDrainOutcome::Quiescent,
    );
    assert!(runtime.is_quiescent());
    #[cfg(feature = "full-runtime")]
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
}

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

struct Peer {
    socket: TcpStream,
    connection: Connection,
    decoder: FrameCodec,
    inbound: BytesMut,
}

#[derive(Debug, Default)]
struct Observed {
    id: u32,
    headers: Vec<Header>,
    body: Vec<u8>,
}

impl Peer {
    fn accept(listener: TcpListener) -> Self {
        let until = Instant::now() + WATCHDOG;
        let mut socket = loop {
            match listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < until, "session did not connect");
                    std::thread::park_timeout(Duration::from_millis(1));
                }
                Err(error) => panic!("session accept failed: {error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(WATCHDOG)).unwrap();
        socket.set_write_timeout(Some(WATCHDOG)).unwrap();
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, CLIENT_PREFACE);
        let mut connection = Connection::server(Settings::server());
        connection.queue_initial_settings();
        let mut peer = Self {
            socket,
            connection,
            decoder: FrameCodec::new(),
            inbound: BytesMut::new(),
        };
        peer.flush();
        peer
    }

    fn flush(&mut self) {
        let mut bytes = BytesMut::new();
        while let Some(frame) = self.connection.next_frame() {
            frame.encode(&mut bytes).unwrap();
        }
        self.socket.write_all(&bytes).unwrap();
    }

    fn event(&mut self) -> ReceivedFrame {
        loop {
            if let Some(frame) = self.decoder.decode(&mut self.inbound).unwrap() {
                let event = self.connection.process_frame(frame).unwrap();
                self.flush();
                if let Some(event) = event {
                    return event;
                }
                continue;
            }
            let mut bytes = [0; 8192];
            let read = self.socket.read(&mut bytes).unwrap();
            assert_ne!(read, 0, "session closed before its expected event");
            self.inbound.extend_from_slice(&bytes[..read]);
        }
    }

    fn requests(&mut self, count: usize) -> Vec<Observed> {
        let mut pending = BTreeMap::<u32, Observed>::new();
        let mut finished = Vec::new();
        while finished.len() < count {
            let (id, end) = match self.event() {
                ReceivedFrame::Headers {
                    stream_id,
                    headers,
                    end_stream,
                } => {
                    let request = pending.entry(stream_id).or_default();
                    request.id = stream_id;
                    request.headers = headers;
                    (stream_id, end_stream)
                }
                ReceivedFrame::Data {
                    stream_id,
                    data,
                    end_stream,
                } => {
                    pending
                        .entry(stream_id)
                        .or_default()
                        .body
                        .extend_from_slice(&data);
                    (stream_id, end_stream)
                }
                event => panic!("unexpected request event: {event:?}"),
            };
            if end {
                finished.push(pending.remove(&id).unwrap());
            }
        }
        finished
    }

    fn reply(&mut self, id: u32, headers: Vec<Header>, body: Bytes, trailers: Vec<Header>) {
        let end_headers = body.is_empty() && trailers.is_empty();
        self.connection
            .send_headers(id, headers, end_headers)
            .unwrap();
        if !body.is_empty() {
            self.connection
                .send_data(id, body, trailers.is_empty())
                .unwrap();
        }
        if !trailers.is_empty() {
            self.connection.send_headers(id, trailers, true).unwrap();
        }
        self.flush();
    }

    fn echo(&mut self, request: Observed) {
        self.reply(
            request.id,
            grpc_headers(),
            Bytes::from(request.body),
            vec![
                Header::new("grpc-status", "0"),
                Header::new("x-terminal", "verified"),
                Header::new("x-reply-bin", "AAEC"),
            ],
        );
    }

    fn closed(mut self) {
        // The client must explicitly close and drive the shared session.
        // All ordinary reads are bounded; no fixture thread remains serving.
        let mut bytes = [0; 8192];
        loop {
            match self.socket.read(&mut bytes) {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return,
                Err(error) => panic!("shared session did not close: {error}"),
            }
        }
    }
}

fn grpc_headers() -> Vec<Header> {
    vec![
        Header::new(":status", "200"),
        Header::new("content-type", "application/grpc"),
    ]
}

fn framed(message: &[u8]) -> Bytes {
    let mut frame = vec![0];
    frame.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(message);
    Bytes::from(frame)
}

async fn drive<T, F>(driver: &mut Pin<Box<Http2SessionDriver<T>>>, future: F) -> F::Output
where
    T: AsyncRead + AsyncWrite + Unpin,
    F: Future,
{
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|task| {
        if let Poll::Ready(result) = driver.as_mut().poll(task) {
            panic!("session ended before its RPCs: {result:?}");
        }
        future.as_mut().poll(task)
    })
    .await
}

async fn pair<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = std::pin::pin!(a);
    let mut b = std::pin::pin!(b);
    let mut first = None;
    let mut second = None;
    std::future::poll_fn(|task| {
        if first.is_none()
            && let Poll::Ready(result) = a.as_mut().poll(task)
        {
            first = Some(result);
        }
        if second.is_none()
            && let Poll::Ready(result) = b.as_mut().poll(task)
        {
            second = Some(result);
        }
        if first.is_some() && second.is_some() {
            Poll::Ready((first.take().unwrap(), second.take().unwrap()))
        } else {
            Poll::Pending
        }
    })
    .await
}

fn session_config() -> Http2SessionConfig {
    Http2SessionConfig {
        max_concurrent_streams: NonZeroUsize::new(2).unwrap(),
        max_admitted_requests: NonZeroUsize::new(2).unwrap(),
    }
}

#[derive(Debug)]
struct OwnerCodec {
    owner: TaskId,
    calls: Arc<AtomicUsize>,
}

impl Codec for OwnerCodec {
    type Encode = Bytes;
    type Decode = Bytes;
    type Error = io::Error;

    fn encode(&mut self, message: &Bytes) -> Result<Bytes, io::Error> {
        assert_eq!(Cx::current().unwrap().task_id(), self.owner);
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(message.clone())
    }

    fn decode(&mut self, message: &Bytes) -> Result<Bytes, io::Error> {
        self.encode(message)
    }
}

struct OwnerInterceptor(TaskId);

impl ClientInterceptor for OwnerInterceptor {
    fn intercept(&self, request: &mut Request<Bytes>) -> Result<(), Status> {
        assert_eq!(Cx::current().unwrap().task_id(), self.0);
        assert!(request.metadata_mut().insert("x-owner", "explicit"));
        Ok(())
    }
}

#[test]
fn shared_unary_multiplexes_out_of_order_and_preserves_codecs_and_metadata() {
    for workers in [1, 2] {
        let (listener, address) = listener();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let mut requests = peer.requests(2);
            assert_eq!(requests[0].id, 1);
            assert_eq!(requests[1].id, 3);
            for request in &requests {
                assert!(
                    request
                        .headers
                        .iter()
                        .any(|h| h.name == "x-owner" && h.value == "explicit")
                );
                assert!(
                    request
                        .headers
                        .iter()
                        .any(|h| h.name == "te" && h.value == "trailers")
                );
                assert!(
                    request
                        .headers
                        .iter()
                        .any(|h| h.name == "x-bytes-bin" && h.value == "AQID")
                );
            }
            assert_eq!(requests[0].body.as_slice(), framed(b"first").as_ref());
            assert_eq!(requests[1].body.as_slice(), framed(b"second").as_ref());
            peer.echo(requests.pop().unwrap());
            peer.echo(requests.pop().unwrap());
            peer.closed();
        });
        run_native(workers, move |owner, first_cx, second_cx| async move {
            let url = format!("http://{address}");
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .connect_session(&owner, &url, session_config())
                .await
                .unwrap();
            let mut driver = Box::pin(driver);
            let channel = Channel::builder(&url)
                .timeout(WATCHDOG)
                .connect()
                .await
                .unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let mut first = GrpcClient::with_codec(
                channel.clone(),
                OwnerCodec {
                    owner: first_cx.task_id(),
                    calls: Arc::clone(&calls),
                },
            )
            .with_interceptor(OwnerInterceptor(first_cx.task_id()));
            let mut second = GrpcClient::with_codec(
                channel,
                OwnerCodec {
                    owner: second_cx.task_id(),
                    calls: Arc::clone(&calls),
                },
            )
            .with_interceptor(OwnerInterceptor(second_cx.task_id()));
            let request = |body: &'static [u8]| {
                let mut request = Request::new(Bytes::from_static(body));
                assert!(
                    request
                        .metadata_mut()
                        .insert_bin("x-bytes-bin", Bytes::from_static(&[1, 2, 3]))
                );
                request
            };
            let (first, second) = drive(
                &mut driver,
                pair(
                    first.unary_on_session(&first_cx, &session, PATH, request(b"first")),
                    second.unary_on_session(&second_cx, &session, PATH, request(b"second")),
                ),
            )
            .await;
            for (response, expected) in [
                (first.unwrap(), b"first".as_slice()),
                (second.unwrap(), b"second".as_slice()),
            ] {
                assert_eq!(response.get_ref().as_ref(), expected);
                assert!(
                    matches!(response.metadata().get("x-terminal"), Some(MetadataValue::Ascii(value)) if value == "verified")
                );
                assert!(
                    matches!(response.metadata().get("x-reply-bin"), Some(MetadataValue::Binary(value)) if value.as_ref() == &[0, 1, 2])
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst), 4);
            assert!(!session.is_closed());
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[test]
fn shared_unary_cancel_resets_only_the_observed_rpc() {
    for workers in [1, 2] {
        let (listener, address) = listener();
        let (seen, mut observed) = crate::channel::oneshot::channel();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let mut requests = peer.requests(2);
            let survivor = requests.pop().unwrap();
            let cancelled = requests.pop().unwrap();
            seen.send_blocking(cancelled.id).unwrap();
            assert!(
                matches!(peer.event(), ReceivedFrame::Reset { stream_id, error_code: ErrorCode::Cancel } if stream_id == cancelled.id)
            );
            peer.echo(survivor);
            peer.closed();
        });
        run_native(workers, move |owner, first_cx, second_cx| async move {
            let url = format!("http://{address}");
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .connect_session(&owner, &url, session_config())
                .await
                .unwrap();
            let mut driver = Box::pin(driver);
            let channel = Channel::builder(&url)
                .timeout(WATCHDOG)
                .connect()
                .await
                .unwrap();
            let mut first = GrpcClient::new(channel.clone());
            let mut second = GrpcClient::new(channel);
            let cancel = async {
                assert_eq!(observed.recv(&owner).await.unwrap(), 1);
                first_cx.cancel_with(CancelKind::User, Some("only the first RPC"));
            };
            let (first, (second, ())) = drive(
                &mut driver,
                pair(
                    first.unary_on_session(
                        &first_cx,
                        &session,
                        PATH,
                        Request::new(Bytes::from_static(b"cancel")),
                    ),
                    pair(
                        second.unary_on_session(
                            &second_cx,
                            &session,
                            PATH,
                            Request::new(Bytes::from_static(b"keep")),
                        ),
                        cancel,
                    ),
                ),
            )
            .await;
            assert_eq!(first.unwrap_err().code(), Code::Cancelled);
            assert_eq!(second.unwrap().into_inner().as_ref(), b"keep");
            assert!(!session.is_closed());
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[derive(Clone, Copy, Debug)]
enum BadReply {
    MissingStatus,
    MissingMessage,
    DuplicateStatus,
    WrongContentType,
    ExtraMessage,
    TruncatedMessage,
    InvalidCompressionFlag,
    UnsupportedEncoding,
    TrailerEncoding,
    NonOk,
    TrailersOnlyError,
    HttpFailure,
}

#[test]
fn shared_unary_validates_terminal_status_and_reuses_client_after_framing_errors() {
    for case in [
        BadReply::MissingStatus,
        BadReply::MissingMessage,
        BadReply::DuplicateStatus,
        BadReply::WrongContentType,
        BadReply::ExtraMessage,
        BadReply::TruncatedMessage,
        BadReply::InvalidCompressionFlag,
        BadReply::UnsupportedEncoding,
        BadReply::TrailerEncoding,
        BadReply::NonOk,
        BadReply::TrailersOnlyError,
        BadReply::HttpFailure,
    ] {
        let (listener, address) = listener();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let id = peer.requests(1).pop().unwrap().id;
            let mut headers = grpc_headers();
            let mut trailers = vec![Header::new("grpc-status", "0")];
            let mut body = framed(b"ok");
            match case {
                BadReply::MissingStatus => trailers.clear(),
                BadReply::MissingMessage => body = Bytes::new(),
                BadReply::DuplicateStatus => headers.push(Header::new("grpc-status", "0")),
                BadReply::WrongContentType => {
                    headers[1] = Header::new("content-type", "text/plain");
                }
                BadReply::ExtraMessage => {
                    body = Bytes::from([framed(b"a").as_ref(), framed(b"b").as_ref()].concat());
                }
                BadReply::TruncatedMessage => {
                    body = Bytes::from_static(&[0, 0, 0, 0, 2, b'x']);
                }
                BadReply::InvalidCompressionFlag => {
                    body = Bytes::from_static(&[2, 0, 0, 0, 1, b'x']);
                }
                BadReply::UnsupportedEncoding => {
                    headers.push(Header::new("grpc-encoding", "snappy"))
                }
                BadReply::TrailerEncoding => {
                    trailers.push(Header::new("grpc-encoding", "identity"))
                }
                BadReply::NonOk | BadReply::TrailersOnlyError => {
                    body = Bytes::new();
                    trailers = vec![
                        Header::new("grpc-status", "7"),
                        Header::new("grpc-message", "permission%20denied"),
                        Header::new("grpc-status-details-bin", "AQID"),
                    ];
                    if matches!(case, BadReply::TrailersOnlyError) {
                        headers.append(&mut trailers);
                    }
                }
                BadReply::HttpFailure => {
                    headers = vec![Header::new(":status", "503")];
                    trailers.clear();
                    body = Bytes::new();
                }
            }
            peer.reply(id, headers, body, trailers);
            // A failed RPC must not retire the shared connection or poison
            // framing for the next call made by the same typed client.
            let next = peer.requests(1).pop().unwrap();
            peer.echo(next);
            peer.closed();
        });
        run_native(1, move |owner, first_cx, second_cx| async move {
            let url = format!("http://{address}");
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .connect_session(&owner, &url, session_config())
                .await
                .unwrap();
            let mut driver = Box::pin(driver);
            let channel = Channel::builder(&url)
                .timeout(WATCHDOG)
                .max_recv_message_size(64)
                .connect()
                .await
                .unwrap();
            let mut client = GrpcClient::new(channel);
            let error = drive(
                &mut driver,
                client.unary_on_session(&first_cx, &session, PATH, Request::new(Bytes::new())),
            )
            .await
            .unwrap_err();
            let expected = match case {
                BadReply::NonOk | BadReply::TrailersOnlyError => Code::PermissionDenied,
                BadReply::HttpFailure => Code::Unavailable,
                _ => Code::Internal,
            };
            assert_eq!(error.code(), expected, "{case:?}: {error}");
            if matches!(case, BadReply::NonOk | BadReply::TrailersOnlyError) {
                assert_eq!(error.message(), "permission denied");
                assert_eq!(error.details().map(Bytes::as_ref), Some(&[1, 2, 3][..]));
            }
            let result = drive(
                &mut driver,
                client.unary_on_session(
                    &second_cx,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"still alive")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(result.into_inner().as_ref(), b"still alive");
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[test]
fn shared_unary_receive_limit_rejects_before_peer_fin_and_keeps_siblings_live() {
    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        let id = peer.requests(1).pop().unwrap().id;
        peer.connection
            .send_headers(id, grpc_headers(), false)
            .unwrap();
        peer.connection
            .send_data(id, framed(b"four"), false)
            .unwrap();
        peer.flush();
        // No END_STREAM or trailers are sent: rejection must happen as soon
        // as bytes exceed this RPC's limit, not after buffering the HTTP cap.
        assert!(
            matches!(peer.event(), ReceivedFrame::Reset { stream_id, error_code: ErrorCode::Cancel } if stream_id == id)
        );
        let next = peer.requests(1).pop().unwrap();
        peer.echo(next);
        peer.closed();
    });
    run_native(1, move |owner, first_cx, second_cx| async move {
        let url = format!("http://{address}");
        let (session, driver) = Http2Client::new()
            .timeout(WATCHDOG)
            .connect_session(&owner, &url, session_config())
            .await
            .unwrap();
        let mut driver = Box::pin(driver);
        let channel = Channel::builder(&url)
            .timeout(WATCHDOG)
            .max_recv_message_size(3)
            .connect()
            .await
            .unwrap();
        let mut first = GrpcClient::new(channel.clone());
        let error = drive(
            &mut driver,
            first.unary_on_session(&first_cx, &session, PATH, Request::new(Bytes::new())),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), Code::ResourceExhausted);
        let mut second = GrpcClient::new(channel);
        let result = drive(
            &mut driver,
            second.unary_on_session(
                &second_cx,
                &session,
                PATH,
                Request::new(Bytes::from_static(b"ok")),
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.into_inner().as_ref(), b"ok");
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
}

#[test]
fn shared_unary_preflight_failures_send_no_rpc_and_preserve_the_session() {
    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        let request = peer.requests(1).pop().unwrap();
        assert_eq!(request.id, 1, "preflight failures allocated a peer stream");
        assert_eq!(request.body.as_slice(), framed(b"ok").as_ref());
        peer.echo(request);
        peer.closed();
    });
    run_native(1, move |owner, cancelled, active| async move {
        let url = format!("http://{address}");
        let (session, driver) = Http2Client::new()
            .timeout(WATCHDOG)
            .connect_session(&owner, &url, session_config())
            .await
            .unwrap();
        let mut driver = Box::pin(driver);
        let channel = Channel::builder(&url)
            .timeout(WATCHDOG)
            .connect()
            .await
            .unwrap();
        let mut client = GrpcClient::new(channel);
        cancelled.cancel_with(CancelKind::User, Some("before request"));
        assert_eq!(
            client
                .unary_on_session(&cancelled, &session, PATH, Request::new(Bytes::new()))
                .await
                .unwrap_err()
                .code(),
            Code::Cancelled,
        );
        for path in ["invalid", "/test.SharedSession/Unary#ignored"] {
            assert_eq!(
                client
                    .unary_on_session(&active, &session, path, Request::new(Bytes::new()))
                    .await
                    .unwrap_err()
                    .code(),
                Code::InvalidArgument,
            );
        }
        for (key, value, code) in [
            ("grpc-timeout", "0n", Code::DeadlineExceeded),
            ("grpc-status", "0", Code::InvalidArgument),
            ("grpc-encoding", "gzip", Code::InvalidArgument),
        ] {
            let mut request = Request::new(Bytes::new());
            assert!(request.metadata_mut().insert(key, value));
            assert_eq!(
                client
                    .unary_on_session(&active, &session, PATH, request)
                    .await
                    .unwrap_err()
                    .code(),
                code,
            );
        }
        let small = Channel::builder(&url)
            .max_send_message_size(1)
            .connect()
            .await
            .unwrap();
        assert_eq!(
            GrpcClient::new(small)
                .unary_on_session(
                    &active,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"too large")),
                )
                .await
                .unwrap_err()
                .code(),
            Code::ResourceExhausted,
        );
        let other = Channel::connect("http://other.example:8000").await.unwrap();
        assert_eq!(
            GrpcClient::new(other)
                .unary_on_session(&active, &session, PATH, Request::new(Bytes::new()),)
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument,
        );
        let result = drive(
            &mut driver,
            client.unary_on_session(
                &active,
                &session,
                PATH,
                Request::new(Bytes::from_static(b"ok")),
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.into_inner().as_ref(), b"ok");
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
}

#[cfg(feature = "compression")]
#[test]
fn shared_unary_negotiates_gzip_with_the_same_framed_codec() {
    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        let request = peer.requests(1).pop().unwrap();
        assert_eq!(request.body[0], 1);
        assert!(
            request
                .headers
                .iter()
                .any(|h| h.name == "grpc-encoding" && h.value == "gzip")
        );
        assert!(
            request
                .headers
                .iter()
                .any(|h| h.name == "grpc-accept-encoding" && h.value == "identity,gzip")
        );
        let decoded = crate::grpc::codec::gzip_frame_decompress(
            Bytes::copy_from_slice(&request.body[5..]),
            1024,
        )
        .unwrap();
        assert_eq!(decoded.as_ref(), &[b'x'; 256]);
        let mut headers = grpc_headers();
        headers.push(Header::new("grpc-encoding", "gzip"));
        peer.reply(
            request.id,
            headers,
            Bytes::from(request.body),
            vec![Header::new("grpc-status", "0")],
        );
        peer.closed();
    });
    run_native(1, move |owner, first, _| async move {
        let url = format!("http://{address}");
        let (session, driver) = Http2Client::new()
            .timeout(WATCHDOG)
            .connect_session(&owner, &url, session_config())
            .await
            .unwrap();
        let mut driver = Box::pin(driver);
        let channel = Channel::builder(&url)
            .timeout(WATCHDOG)
            .send_compression(CompressionEncoding::Gzip)
            .accept_compression(CompressionEncoding::Gzip)
            .connect()
            .await
            .unwrap();
        let mut client = GrpcClient::new(channel);
        let result = drive(
            &mut driver,
            client.unary_on_session(
                &first,
                &session,
                PATH,
                Request::new(Bytes::from(vec![b'x'; 256])),
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.into_inner().as_ref(), &[b'x'; 256]);
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
}

fn virtual_owner(
    task: u32,
) -> (
    Cx,
    Arc<crate::time::VirtualClock>,
    crate::time::TimerDriverHandle,
) {
    let clock = Arc::new(crate::time::VirtualClock::starting_at(
        crate::types::Time::ZERO,
    ));
    let timer = crate::time::TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let cx = Cx::new_with_drivers(
        crate::types::RegionId::new_for_test(0, 1),
        TaskId::new_for_test(task, 0),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(timer.clone()),
        None,
    );
    (cx, clock, timer)
}

#[test]
fn shared_unary_virtual_deadline_resets_only_the_observed_rpc() {
    for workers in [1, 2] {
        let (listener, address) = listener();
        let (seen, mut observed) = crate::channel::oneshot::channel();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let mut requests = peer.requests(2);
            let survivor = requests.pop().unwrap();
            let timed = requests.pop().unwrap();
            assert!(
                timed
                    .headers
                    .iter()
                    .any(|h| h.name == "grpc-timeout" && h.value == "10n")
            );
            seen.send_blocking(timed.id).unwrap();
            assert!(
                matches!(peer.event(), ReceivedFrame::Reset { stream_id, error_code: ErrorCode::Cancel } if stream_id == timed.id)
            );
            peer.echo(survivor);
            peer.closed();
        });
        run_native(workers, move |owner, _, survivor_cx| async move {
            let url = format!("http://{address}");
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .connect_session(&owner, &url, session_config())
                .await
                .unwrap();
            let mut driver = Box::pin(driver);
            let channel = Channel::builder(&url)
                .timeout(WATCHDOG)
                .connect()
                .await
                .unwrap();
            let mut first = GrpcClient::new(channel.clone());
            let mut second = GrpcClient::new(channel);
            let (timed_cx, clock, timer) = virtual_owner(900);
            let mut request = Request::new(Bytes::from_static(b"timed"));
            assert!(request.metadata_mut().insert("grpc-timeout", "10n"));
            let expire = async {
                assert_eq!(observed.recv(&owner).await.unwrap(), 1);
                clock.advance(10);
                timer.process_timers();
            };
            let (first, (second, ())) = drive(
                &mut driver,
                pair(
                    first.unary_on_session(&timed_cx, &session, PATH, request),
                    pair(
                        second.unary_on_session(
                            &survivor_cx,
                            &session,
                            PATH,
                            Request::new(Bytes::from_static(b"survivor")),
                        ),
                        expire,
                    ),
                ),
            )
            .await;
            assert_eq!(first.unwrap_err().code(), Code::DeadlineExceeded);
            assert_eq!(second.unwrap().into_inner().as_ref(), b"survivor");
            assert!(!session.is_closed());
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[test]
fn shared_unary_deadline_includes_local_admission_and_queued_stream_wait() {
    // One admitted request parks the second at the local gate; two admit it
    // into the queue behind the sole active stream. Neither may start a new
    // relative deadline when the occupied slot finally becomes available.
    for admitted in [1, 2] {
        let (listener, address) = listener();
        let (seen, mut observed) = crate::channel::oneshot::channel();
        let (expired, confirmed) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let first = peer.requests(1).pop().unwrap();
            assert_eq!(first.id, 1);
            seen.send_blocking(()).unwrap();
            confirmed.recv_timeout(WATCHDOG).unwrap();
            peer.echo(first);
            let next = peer.requests(1).pop().unwrap();
            assert_eq!(next.id, 3, "expired call consumed a stream identifier");
            assert_eq!(next.body.as_slice(), framed(b"after").as_ref());
            peer.echo(next);
            peer.closed();
        });
        run_native(1, move |owner, first_cx, after_cx| async move {
            let url = format!("http://{address}");
            let config = Http2SessionConfig {
                max_concurrent_streams: NonZeroUsize::new(1).unwrap(),
                max_admitted_requests: NonZeroUsize::new(admitted).unwrap(),
            };
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .connect_session(&owner, &url, config)
                .await
                .unwrap();
            let mut driver = Box::pin(driver);
            let channel = Channel::builder(&url)
                .timeout(WATCHDOG)
                .connect()
                .await
                .unwrap();
            let mut first = GrpcClient::new(channel.clone());
            let mut queued = GrpcClient::new(channel);
            let (timed_cx, clock, timer) = virtual_owner(901);
            let mut request = Request::new(Bytes::from_static(b"queued"));
            assert!(request.metadata_mut().insert("grpc-timeout", "10n"));
            let waiting = async {
                let result = queued
                    .unary_on_session(&timed_cx, &session, PATH, request)
                    .await;
                assert_eq!(result.unwrap_err().code(), Code::DeadlineExceeded);
                expired.send(()).unwrap();
            };
            let advance = async {
                observed.recv(&owner).await.unwrap();
                clock.advance(10);
                timer.process_timers();
            };
            let (first, ((), ())) = drive(
                &mut driver,
                pair(
                    first.unary_on_session(
                        &first_cx,
                        &session,
                        PATH,
                        Request::new(Bytes::from_static(b"first")),
                    ),
                    pair(waiting, advance),
                ),
            )
            .await;
            assert_eq!(first.unwrap().into_inner().as_ref(), b"first");
            let after = drive(
                &mut driver,
                queued.unary_on_session(
                    &after_cx,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"after")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(after.into_inner().as_ref(), b"after");
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[cfg(feature = "compression")]
#[test]
fn shared_unary_rejects_removed_compression_fields_before_dispatch() {
    struct RemoveField(&'static str);

    impl ClientInterceptor for RemoveField {
        fn intercept(&self, request: &mut Request<Bytes>) -> Result<(), Status> {
            assert_eq!(request.metadata_mut().remove(self.0), 1);
            Ok(())
        }
    }

    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        let request = peer.requests(1).pop().unwrap();
        assert_eq!(
            request.id, 1,
            "invalid compression negotiation allocated a stream"
        );
        assert_eq!(request.body[0], 1);
        assert!(
            request
                .headers
                .iter()
                .any(|h| h.name == "grpc-encoding" && h.value == "gzip")
        );
        assert!(
            request
                .headers
                .iter()
                .any(|h| h.name == "grpc-accept-encoding" && h.value == "identity,gzip")
        );
        let mut headers = grpc_headers();
        headers.push(Header::new("grpc-encoding", "gzip"));
        peer.reply(
            request.id,
            headers,
            Bytes::from(request.body),
            vec![Header::new("grpc-status", "0")],
        );
        peer.closed();
    });
    run_native(1, move |owner, caller, _| async move {
        let url = format!("http://{address}");
        let (session, driver) = Http2Client::new()
            .timeout(WATCHDOG)
            .connect_session(&owner, &url, session_config())
            .await
            .unwrap();
        let mut driver = Box::pin(driver);
        let channel = Channel::builder(&url)
            .timeout(WATCHDOG)
            .send_compression(CompressionEncoding::Gzip)
            .accept_compression(CompressionEncoding::Gzip)
            .connect()
            .await
            .unwrap();
        for key in ["grpc-encoding", "grpc-accept-encoding"] {
            let mut client = GrpcClient::new(channel.clone()).with_interceptor(RemoveField(key));
            let error = client
                .unary_on_session(
                    &caller,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"rejected")),
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), Code::InvalidArgument);
        }
        let mut client = GrpcClient::new(channel);
        let result = drive(
            &mut driver,
            client.unary_on_session(
                &caller,
                &session,
                PATH,
                Request::new(Bytes::from_static(b"valid")),
            ),
        )
        .await
        .unwrap();
        assert_eq!(result.into_inner().as_ref(), b"valid");
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
}
