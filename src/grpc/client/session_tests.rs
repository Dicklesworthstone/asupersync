//! Real HTTP/2 wire tests for typed unary calls sharing one session.
//! br-asupersync-server-stack-hardening-eeexl1 / C14.3.

use super::*;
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

#[cfg(feature = "http2-streaming")]
#[path = "session/upload_tests.rs"]
mod upload;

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
        Self::with_settings(listener, Settings::server())
    }

    fn with_settings(listener: TcpListener, settings: Settings) -> Self {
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
        let mut connection = Connection::server(settings);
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
                Header::new("x-reply-bin", "AQ==, ,AAEC"),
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

type IoTime = crate::cx::cap::CapSet<false, true, false, true, false>;

// A cancelled, restricted poller delegates to an uncancelled explicit owner.
// Advance only to the admission wait, then return the call to a broader task.
async fn first_poll_restricted<F: Future>(mut call: Pin<&mut F>, foreign: &Cx) {
    use crate::cx::cap::CapSetRuntimeMask as _;
    std::future::poll_fn(|task| {
        let _poller = foreign.restrict::<IoTime>().set_current_restricted();
        assert!(call.as_mut().poll(task).is_pending());
        let restored = Cx::current().expect("poller restored after suspension");
        assert_eq!(restored.task_id(), foreign.task_id());
        assert_eq!(restored.runtime_mask, IoTime::MASK);
        assert!(restored.is_cancel_requested());
        Poll::Ready(())
    })
    .await;
}

#[derive(Clone)]
struct RestrictedCallbacks {
    owner: TaskId,
    observed: Arc<AtomicUsize>,
}

impl RestrictedCallbacks {
    fn observe(&self, bit: usize) {
        use crate::cx::cap::CapSetRuntimeMask as _;
        let current = Cx::current().expect("explicit callback context");
        assert_eq!(current.task_id(), self.owner);
        assert_eq!(current.runtime_mask, IoTime::MASK);
        assert!(!current.is_cancel_requested());
        self.observed.fetch_or(bit, Ordering::SeqCst);
    }
}

impl ClientInterceptor for RestrictedCallbacks {
    fn intercept(&self, _: &mut Request<Bytes>) -> Result<(), Status> {
        self.observe(1);
        Ok(())
    }
}

impl Codec for RestrictedCallbacks {
    type Encode = Bytes;
    type Decode = Bytes;
    type Error = io::Error;

    fn encode(&mut self, message: &Bytes) -> Result<Bytes, io::Error> {
        self.observe(2);
        Ok(message.clone())
    }

    fn decode(&mut self, message: &Bytes) -> Result<Bytes, io::Error> {
        self.observe(4);
        Ok(message.clone())
    }
}

#[test]
fn shared_unary_retains_first_poll_permissions_through_response_decoding() {
    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        let observed = peer.requests(1).pop().unwrap();
        assert_eq!(observed.id, 1);
        peer.echo(observed);
        peer.closed();
    });
    run_native(1, move |owner, caller, foreign| async move {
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
        let callbacks = RestrictedCallbacks {
            owner: caller.task_id(),
            observed: Arc::new(AtomicUsize::new(0)),
        };
        let mut client =
            GrpcClient::with_codec(channel, callbacks.clone()).with_interceptor(callbacks.clone());
        foreign.cancel_with(CancelKind::User, Some("unrelated poller"));
        // The explicit owner's timer cannot bypass a poller's time restriction.
        // Refusal must precede the interceptor and the first wire stream.
        {
            type NoTime = crate::cx::cap::CapSet<true, false, true, true, true>;
            let _guard = foreign.restrict::<NoTime>().set_current_restricted();
            let mut denied = std::pin::pin!(client.unary_on_session(
                &caller,
                &session,
                PATH,
                Request::new(Bytes::new()),
            ));
            let mut task = Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                denied.as_mut().poll(&mut task),
                Poll::Ready(Err(status)) if status.code() == Code::FailedPrecondition
            ));
            assert_eq!(callbacks.observed.load(Ordering::SeqCst), 0);
        }
        let mut call = Box::pin(client.unary_on_session(
            &caller,
            &session,
            PATH,
            Request::new(Bytes::from_static(b"restricted")),
        ));
        first_poll_restricted(call.as_mut(), &foreign).await;
        assert_eq!(callbacks.observed.load(Ordering::SeqCst), 3);
        assert_eq!(Cx::current().unwrap().runtime_mask, owner.runtime_mask);
        let response = drive(&mut driver, call).await.unwrap();
        assert_eq!(response.into_inner().as_ref(), b"restricted");
        assert_eq!(callbacks.observed.load(Ordering::SeqCst), 7);
        assert_eq!(Cx::current().unwrap().task_id(), owner.task_id());
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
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
                let values: Vec<_> = response
                    .metadata()
                    .iter()
                    .filter_map(|(name, value)| match value {
                        MetadataValue::Binary(bytes) if name == "x-reply-bin" => Some(bytes.as_ref()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(values, [&[1_u8][..], &[], &[0, 1, 2]]);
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
    EarlyStatus,
    EarlyErrorEmptyData,
    EarlyMessage,
    SignedStatus,
    WrongContentType,
    WebContentType,
    DuplicateContentType,
    TrailerContentType,
    MalformedJoinedBinary,
    JoinedStatusDetails,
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
        BadReply::EarlyStatus,
        BadReply::EarlyErrorEmptyData,
        BadReply::EarlyMessage,
        BadReply::SignedStatus,
        BadReply::WrongContentType,
        BadReply::WebContentType,
        BadReply::DuplicateContentType,
        BadReply::TrailerContentType,
        BadReply::MalformedJoinedBinary,
        BadReply::JoinedStatusDetails,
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
                BadReply::DuplicateStatus => trailers.push(Header::new("grpc-status", "0")),
                BadReply::EarlyStatus => {
                    headers.push(Header::new("grpc-status", "0"));
                    trailers.clear();
                }
                BadReply::EarlyErrorEmptyData => {
                    headers.push(Header::new("grpc-status", "7"));
                }
                BadReply::EarlyMessage => headers.push(Header::new("grpc-message", "premature")),
                BadReply::SignedStatus => trailers[0] = Header::new("grpc-status", "+0"),
                BadReply::WrongContentType => {
                    headers[1] = Header::new("content-type", "text/plain");
                }
                BadReply::WebContentType => {
                    headers[1] = Header::new("content-type", "application/grpc-web");
                }
                BadReply::DuplicateContentType => {
                    headers.push(Header::new("content-type", "application/grpc"));
                }
                BadReply::TrailerContentType => {
                    headers[1] = Header::new("content-type", "text/plain");
                    trailers.push(Header::new("content-type", "application/grpc"));
                }
                BadReply::MalformedJoinedBinary => {
                    trailers.push(Header::new("x-proof-bin", "AQ==,???,Ag"));
                }
                BadReply::JoinedStatusDetails => {
                    trailers.push(Header::new("grpc-status-details-bin", "AQ==,Ag=="));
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
            if matches!(case, BadReply::EarlyErrorEmptyData) {
                // This buffers to exactly the same body and trailer values
                // as a legal trailers-only response. Only the wire flag differs.
                peer.connection.send_headers(id, headers, false).unwrap();
                peer.connection.send_data(id, Bytes::new(), true).unwrap();
                peer.flush();
            } else {
                peer.reply(id, headers, body, trailers);
            }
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

#[cfg(feature = "http2-streaming")]
mod server_streaming {
    use super::*;

    impl Peer {
        fn stream_head(&mut self, id: u32, headers: Vec<Header>) {
            self.connection.send_headers(id, headers, false).unwrap();
            self.flush();
        }

        fn stream_data(&mut self, id: u32, data: Bytes) {
            self.connection.send_data(id, data, false).unwrap();
            self.flush();
        }

        fn reset(&mut self, expected: u32) {
            assert!(
                matches!(self.event(), ReceivedFrame::Reset {
                    stream_id,
                    error_code: ErrorCode::Cancel,
                } if stream_id == expected),
                "only the abandoned gRPC stream must reset"
            );
        }
    }

    async fn park_after_partial_prefix<T, C>(
        driver: &mut Pin<Box<Http2SessionDriver<T>>>,
        stream: &mut GrpcSessionResponseStream<C>,
    ) where
        T: AsyncRead + AsyncWrite + Unpin,
        C: Codec,
    {
        drive(
            driver,
            std::future::poll_fn(|task| {
                assert!(stream.poll_message(task).is_pending());
                if stream.pending.len() == 2 {
                    Poll::Ready(())
                } else {
                    task.waker().wake_by_ref();
                    Poll::Pending
                }
            }),
        )
        .await;
        let mut borrowing_wait = Box::pin(stream.message());
        std::future::poll_fn(|task| {
            assert!(borrowing_wait.as_mut().poll(task).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(borrowing_wait);
        assert_eq!(stream.pending.as_ref(), &[0, 0]);
    }

    #[test]
    fn messages_arrive_before_fin_and_unary_siblings_share_the_connection() {
        for workers in [1, 2] {
            let (listener, address) = listener();
            let (resume, resumed) = std::sync::mpsc::channel();
            let peer = std::thread::spawn(move || {
                let mut peer = Peer::accept(listener);
                let watch = peer.requests(1).pop().unwrap();
                assert_eq!(watch.id, 1);
                assert_eq!(watch.body.as_slice(), framed(b"watch").as_ref());
                assert!(watch.headers.iter().any(|h| h.name == "x-owner"));
                let mut headers = grpc_headers();
                headers.push(Header::new("x-initial", "ready"));
                peer.stream_head(watch.id, headers);
                let first = framed(b"first");
                peer.stream_data(watch.id, first.slice(..2));
                resumed.recv_timeout(WATCHDOG).unwrap();
                peer.stream_data(watch.id, first.slice(2..));

                // This request arrives while the watch is still open and its
                // consumer is idle. It must use the same TCP connection.
                let sibling = peer.requests(1).pop().unwrap();
                assert_eq!(sibling.id, 3);
                peer.echo(sibling);
                peer.stream_data(watch.id, framed(b"second"));
                peer.connection
                    .send_headers(
                        watch.id,
                        vec![
                            Header::new("grpc-status", "0"),
                            Header::new("x-terminal", "verified"),
                            Header::new("x-terminal-bin", "AQID"),
                        ],
                        true,
                    )
                    .unwrap();
                peer.flush();
                peer.closed();
            });
            run_native(workers, move |owner, watch_cx, sibling_cx| async move {
                let url = format!("http://{address}");
                let (session, driver) = Http2Client::new()
                    .timeout(WATCHDOG)
                    .connect_session(&owner, &url, session_config())
                    .await
                    .unwrap();
                let mut driver = Box::pin(driver);
                let channel = Channel::builder(&url)
                    .timeout(WATCHDOG)
                    .max_recv_message_size(16)
                    .connect()
                    .await
                    .unwrap();
                let calls = Arc::new(AtomicUsize::new(0));
                let mut client = GrpcClient::with_codec(
                    channel.clone(),
                    OwnerCodec {
                        owner: watch_cx.task_id(),
                        calls: Arc::clone(&calls),
                    },
                )
                .with_interceptor(OwnerInterceptor(watch_cx.task_id()));
                let mut stream = drive(
                    &mut driver,
                    client.server_streaming_on_session(
                        &watch_cx,
                        &session,
                        PATH,
                        Request::new(Bytes::from_static(b"watch")),
                    ),
                )
                .await
                .unwrap();
                assert!(matches!(
                    stream.initial_metadata().get("x-initial"),
                    Some(MetadataValue::Ascii(value)) if value == "ready"
                ));
                assert!(stream.trailing_metadata().is_none());
                park_after_partial_prefix(&mut driver, &mut stream).await;
                resume.send(()).unwrap();
                assert_eq!(
                    drive(&mut driver, stream.message()).await.unwrap().unwrap().as_ref(),
                    b"first"
                );
                assert!(stream.terminal_status().is_none());
                let mut sibling = GrpcClient::new(channel);
                let reply = drive(
                    &mut driver,
                    sibling.unary_on_session(
                        &sibling_cx,
                        &session,
                        PATH,
                        Request::new(Bytes::from_static(b"sibling")),
                    ),
                )
                .await
                .unwrap();
                assert_eq!(reply.into_inner().as_ref(), b"sibling");
                assert_eq!(
                    drive(&mut driver, stream.message()).await.unwrap().unwrap().as_ref(),
                    b"second"
                );
                assert!(drive(&mut driver, stream.message()).await.unwrap().is_none());
                assert_eq!(stream.terminal_status().unwrap().code(), Code::Ok);
                assert!(matches!(
                    stream.trailing_metadata().unwrap().get("x-terminal-bin"),
                    Some(MetadataValue::Binary(value)) if value.as_ref() == [1, 2, 3]
                ));
                assert_eq!(calls.load(Ordering::SeqCst), 3);
                assert!(watch_cx.inner.read().cancel_waker_registrations.is_empty());
                session.close();
                driver.await.unwrap();
            });
            peer.join().unwrap();
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Stop {
        Drop,
        Cancel,
        OwnerCancel,
        Deadline,
    }

    #[test]
    fn parked_drop_cancel_and_owner_deadline_reset_only_their_stream() {
        for workers in [1, 2] {
            for stop in [Stop::Drop, Stop::Cancel, Stop::OwnerCancel, Stop::Deadline] {
                let (listener, address) = listener();
                let peer = std::thread::spawn(move || {
                    let mut peer = Peer::accept(listener);
                    let watch = peer.requests(1).pop().unwrap();
                    peer.stream_head(watch.id, grpc_headers());
                    peer.stream_data(watch.id, Bytes::from_static(&[0, 0]));
                    peer.reset(watch.id);
                    let next = peer.requests(1).pop().unwrap();
                    assert_eq!(next.id, 3);
                    peer.echo(next);
                    peer.closed();
                });
                run_native(workers, move |owner, native_cx, sibling_cx| async move {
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
                    let (timed, clock, timer) = virtual_owner(920);
                    let cx = if matches!(stop, Stop::Deadline) { timed } else { native_cx };
                    let mut request = Request::new(Bytes::new());
                    if matches!(stop, Stop::Deadline) {
                        assert!(request.metadata_mut().insert("grpc-timeout", "10n"));
                    }
                    let mut client = GrpcClient::new(channel);
                    let mut stream = drive(
                        &mut driver,
                        client.server_streaming_on_session(&cx, &session, PATH, request),
                    )
                    .await
                    .unwrap();
                    park_after_partial_prefix(&mut driver, &mut stream).await;
                    match stop {
                        Stop::Drop => drop(stream),
                        Stop::Cancel => {
                            stream.cancel();
                            assert_eq!(stream.terminal_status().unwrap().code(), Code::Cancelled);
                            assert!(stream.message().await.unwrap().is_none());
                            drop(stream);
                        }
                        Stop::OwnerCancel | Stop::Deadline => {
                            let expected = if matches!(stop, Stop::Deadline) {
                                clock.advance(10);
                                assert!(timer.process_timers() > 0);
                                Code::DeadlineExceeded
                            } else {
                                let cancelled = cx.clone();
                                std::thread::spawn(move || {
                                    cancelled.cancel_with(
                                        CancelKind::User,
                                        Some("stop only watch"),
                                    );
                                })
                                .join()
                                .unwrap();
                                Code::Cancelled
                            };
                            assert_eq!(
                                drive(&mut driver, stream.message()).await.unwrap_err().code(),
                                expected
                            );
                            assert!(stream.message().await.unwrap().is_none());
                            drop(stream);
                        }
                    }
                    let reply = drive(
                        &mut driver,
                        client.unary_on_session(
                            &sibling_cx,
                            &session,
                            PATH,
                            Request::new(Bytes::from_static(b"alive")),
                        ),
                    )
                    .await
                    .unwrap();
                    assert_eq!(reply.into_inner().as_ref(), b"alive");
                    assert!(cx.inner.read().cancel_waker_registrations.is_empty());
                    assert!(timer.is_empty());
                    assert!(!session.is_closed());
                    session.close();
                    driver.await.unwrap();
                });
                peer.join().unwrap();
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Reply {
        TerminalOk,
        TerminalError,
        NonterminalStatus,
        MissingStatus,
        TruncatedMessage,
        OversizedPrefix,
    }

    #[test]
    fn terminal_provenance_and_message_failures_preserve_the_session() {
        for case in [
            Reply::TerminalOk,
            Reply::TerminalError,
            Reply::NonterminalStatus,
            Reply::MissingStatus,
            Reply::TruncatedMessage,
            Reply::OversizedPrefix,
        ] {
            let (listener, address) = listener();
            let peer = std::thread::spawn(move || {
                let mut peer = Peer::accept(listener);
                let id = peer.requests(1).pop().unwrap().id;
                let mut headers = grpc_headers();
                match case {
                    Reply::TerminalOk | Reply::TerminalError => {
                        headers.push(Header::new(
                            "grpc-status",
                            if matches!(case, Reply::TerminalOk) { "0" } else { "7" },
                        ));
                        headers.push(Header::new("grpc-message", "permission%20denied"));
                        headers.push(Header::new("grpc-status-details-bin", "AQID"));
                        headers.push(Header::new("x-terminal", "head"));
                        peer.reply(id, headers, Bytes::new(), Vec::new());
                    }
                    Reply::NonterminalStatus => {
                        headers.push(Header::new("grpc-status", "0"));
                        peer.stream_head(id, headers);
                        // Never send FIN: status in nonterminal HEADERS must
                        // fail immediately, not be mistaken for trailers-only.
                        peer.reset(id);
                    }
                    Reply::MissingStatus => {
                        peer.reply(id, headers, framed(b"message"), Vec::new());
                    }
                    Reply::TruncatedMessage => {
                        peer.reply(
                            id,
                            headers,
                            Bytes::from_static(&[0, 0, 0, 0, 2, b'x']),
                            vec![Header::new("grpc-status", "0")],
                        );
                    }
                    Reply::OversizedPrefix => {
                        peer.stream_head(id, headers);
                        peer.stream_data(id, Bytes::from_static(&[0, 0, 0, 0, 65]));
                        peer.reset(id);
                    }
                }
                let survivor = peer.requests(1).pop().unwrap();
                peer.echo(survivor);
                peer.closed();
            });
            run_native(1, move |owner, caller, sibling| async move {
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
                let started = drive(
                    &mut driver,
                    client.server_streaming_on_session(
                        &caller, &session, PATH, Request::new(Bytes::new()),
                    ),
                )
                .await;
                if matches!(case, Reply::NonterminalStatus) {
                    assert_eq!(started.unwrap_err().code(), Code::Internal);
                } else {
                    let mut stream = started.unwrap();
                    let mut messages = 0;
                    let terminal = loop {
                        match drive(&mut driver, stream.message()).await {
                            Ok(Some(message)) => {
                                assert_eq!(message.as_ref(), b"message");
                                messages += 1;
                            }
                            Ok(None) => break Code::Ok,
                            Err(status) => break status.code(),
                        }
                    };
                    let expected = match case {
                        Reply::TerminalOk => Code::Ok,
                        Reply::TerminalError => Code::PermissionDenied,
                        Reply::MissingStatus => Code::Unknown,
                        Reply::TruncatedMessage | Reply::NonterminalStatus => Code::Internal,
                        Reply::OversizedPrefix => Code::ResourceExhausted,
                    };
                    assert_eq!(terminal, expected, "{case:?}");
                    assert_eq!(stream.terminal_status().unwrap().code(), expected);
                    assert_eq!(messages, usize::from(matches!(case, Reply::MissingStatus)));
                    if matches!(case, Reply::TerminalOk | Reply::TerminalError) {
                        assert!(stream.initial_metadata().is_empty());
                        assert!(matches!(
                            stream.trailing_metadata().unwrap().get("x-terminal"),
                            Some(MetadataValue::Ascii(value)) if value == "head"
                        ));
                        assert_eq!(
                            stream.terminal_status().unwrap().details().unwrap().as_ref(),
                            &[1, 2, 3],
                        );
                    }
                    assert!(stream.message().await.unwrap().is_none());
                }
                let reply = drive(
                    &mut driver,
                    client.unary_on_session(
                        &sibling, &session, PATH, Request::new(Bytes::from_static(b"ok")),
                    ),
                )
                .await
                .unwrap();
                assert_eq!(reply.into_inner().as_ref(), b"ok");
                assert!(!session.is_closed());
                session.close();
                driver.await.unwrap();
            });
            peer.join().unwrap();
        }
    }

    #[test]
    fn aggregate_session_limit_survives_incremental_message_consumption() {
        let (listener, address) = listener();
        let (more, ready) = std::sync::mpsc::channel();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let watch = peer.requests(1).pop().unwrap();
            peer.stream_head(watch.id, grpc_headers());
            peer.stream_data(watch.id, framed(b"firstone"));
            ready.recv_timeout(WATCHDOG).unwrap();
            peer.stream_data(watch.id, framed(b"second!!"));
            peer.reset(watch.id);
            let sibling = peer.requests(1).pop().unwrap();
            peer.echo(sibling);
            peer.closed();
        });
        run_native(1, move |owner, caller, sibling| async move {
            let url = format!("http://{address}");
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .max_response_body(20)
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
            let mut stream = drive(
                &mut driver,
                client.server_streaming_on_session(
                    &caller, &session, PATH, Request::new(Bytes::new()),
                ),
            )
            .await
            .unwrap();
            assert_eq!(
                drive(&mut driver, stream.message()).await.unwrap().unwrap().as_ref(),
                b"firstone"
            );
            more.send(()).unwrap();
            assert_eq!(
                drive(&mut driver, stream.message()).await.unwrap_err().code(),
                Code::ResourceExhausted
            );
            let reply = drive(
                &mut driver,
                client.unary_on_session(
                    &sibling, &session, PATH, Request::new(Bytes::from_static(b"ok")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(reply.into_inner().as_ref(), b"ok");
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }

    #[cfg(feature = "compression")]
    #[test]
    fn negotiated_gzip_accepts_flag_zero_and_bounds_inflation_per_message() {
        fn gzip_frame(payload: &[u8]) -> Bytes {
            let compressed = crate::grpc::codec::gzip_frame_compress(
                Bytes::copy_from_slice(payload),
            )
            .unwrap();
            let mut frame = vec![1];
            frame.extend_from_slice(&u32::try_from(compressed.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(&compressed);
            Bytes::from(frame)
        }

        let (listener, address) = listener();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let first = peer.requests(1).pop().unwrap();
            assert_eq!(first.body[0], 1);
            assert!(first.headers.iter().any(|h| {
                h.name == "grpc-accept-encoding" && h.value.contains("gzip")
            }));
            let mut headers = grpc_headers();
            headers.push(Header::new("grpc-encoding", "gzip"));
            peer.reply(
                first.id,
                headers.clone(),
                Bytes::from([
                    framed(b"").as_ref(),
                    gzip_frame(&[b'x'; 32]).as_ref(),
                    framed(b"plain").as_ref(),
                ].concat()),
                vec![Header::new("grpc-status", "0")],
            );
            let oversized = peer.requests(1).pop().unwrap();
            let bomb = gzip_frame(&[b'y'; 4096]);
            assert!(bomb.len() - 5 <= 64, "exercise decoded rather than wire limit");
            peer.stream_head(oversized.id, headers);
            peer.stream_data(oversized.id, bomb);
            peer.reset(oversized.id);
            let sibling = peer.requests(1).pop().unwrap();
            peer.reply(
                sibling.id,
                grpc_headers(),
                framed(b"ok"),
                vec![Header::new("grpc-status", "0")],
            );
            peer.closed();
        });
        run_native(1, move |owner, caller, sibling| async move {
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
                .send_compression(CompressionEncoding::Gzip)
                .accept_compression(CompressionEncoding::Gzip)
                .connect()
                .await
                .unwrap();
            let mut client = GrpcClient::new(channel);
            let mut stream = drive(
                &mut driver,
                client.server_streaming_on_session(
                    &caller, &session, PATH, Request::new(Bytes::new()),
                ),
            )
            .await
            .unwrap();
            for expected in [Vec::new(), vec![b'x'; 32], b"plain".to_vec()] {
                assert_eq!(
                    drive(&mut driver, stream.message()).await.unwrap().unwrap().as_ref(),
                    expected.as_slice()
                );
            }
            assert!(drive(&mut driver, stream.message()).await.unwrap().is_none());
            let mut oversized = drive(
                &mut driver,
                client.server_streaming_on_session(
                    &caller, &session, PATH, Request::new(Bytes::new()),
                ),
            )
            .await
            .unwrap();
            assert_eq!(
                drive(&mut driver, oversized.message()).await.unwrap_err().code(),
                Code::ResourceExhausted
            );
            let reply = drive(
                &mut driver,
                client.unary_on_session(
                    &sibling, &session, PATH, Request::new(Bytes::from_static(b"ok")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(reply.into_inner().as_ref(), b"ok");
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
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
                assert!(timer.process_timers() > 0);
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
                assert!(timer.process_timers() > 0);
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
