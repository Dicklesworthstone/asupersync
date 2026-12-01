//! Public multiplexed request/response streaming through owned native TCP sessions.

use super::*;
use asupersync::bytes::Buf;
use asupersync::http::body::{Body, Frame as BodyFrame, HeaderName};
use asupersync::http::h2::Http2SessionConfig;
use std::pin::Pin;
use std::task::Poll;

struct NativeUploadState {
    data: Option<Bytes>,
    eof: bool,
    wake: Option<std::task::Waker>,
    parked: Option<asupersync::channel::oneshot::Sender<()>>,
    drops: usize,
}

struct NativeUpload {
    state: Arc<std::sync::Mutex<NativeUploadState>>,
    owner: asupersync::types::TaskId,
    exact: Option<u64>,
    _pinned: std::marker::PhantomPinned,
}

impl NativeUpload {
    fn new(cx: &Cx, exact: Option<u64>) -> (
        Self,
        Arc<std::sync::Mutex<NativeUploadState>>,
        asupersync::channel::oneshot::Receiver<()>,
    ) {
        let (parked, receiver) = asupersync::channel::oneshot::channel();
        let state = Arc::new(std::sync::Mutex::new(NativeUploadState {
            data: None, eof: false, wake: None, parked: Some(parked), drops: 0,
        }));
        (Self { state: Arc::clone(&state), owner: cx.task_id(), exact,
            _pinned: std::marker::PhantomPinned }, state, receiver)
    }
}

impl Body for NativeUpload {
    type Data = asupersync::bytes::BytesCursor;
    type Error = std::io::Error;

    fn poll_frame(self: Pin<&mut Self>, task: &mut std::task::Context<'_>)
        -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        let this = self.as_ref().get_ref();
        assert_eq!(Cx::current().unwrap().task_id(), this.owner);
        let parked = {
            let mut state = this.state.lock().unwrap();
            if let Some(data) = state.data.take() {
                return Poll::Ready(Some(Ok(BodyFrame::Data(asupersync::bytes::BytesCursor::new(data)))));
            }
            if state.eof { return Poll::Ready(None); }
            state.wake = Some(task.waker().clone());
            state.parked.take()
        };
        if let Some(parked) = parked { let _ = parked.send_blocking(()); }
        Poll::Pending
    }

    fn size_hint(&self) -> asupersync::http::body::SizeHint {
        assert_eq!(Cx::current().unwrap().task_id(), self.owner);
        self.exact.map_or_else(asupersync::http::body::SizeHint::new,
            asupersync::http::body::SizeHint::with_exact)
    }
}

impl Drop for NativeUpload {
    fn drop(&mut self) {
        assert_eq!(Cx::current().unwrap().task_id(), self.owner);
        let retired = {
            let mut state = self.state.lock().unwrap();
            state.drops += 1;
            (state.parked.take(), state.wake.take())
        };
        drop(retired);
    }
}

async fn wait_for_upload_poll(
    cx: &Cx,
    witness: &mut asupersync::channel::oneshot::Receiver<()>,
) {
    let now = cx.timer_driver().expect("native timer driver").now();
    asupersync::time::timeout(now, Duration::from_secs(5), witness.recv(cx))
        .await
        .expect("upload producer was not polled before the witness deadline")
        .expect("upload producer retired before publishing its pending poll");
}

struct PeerOwner {
    address: std::net::SocketAddr,
    socket: Arc<std::sync::Mutex<Option<std::net::TcpStream>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl PeerOwner {
    fn start(handler: impl FnOnce(&mut Peer) + Send + 'static) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let socket = Arc::new(std::sync::Mutex::new(None));
        let thread_socket = Arc::clone(&socket);
        let thread = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener, 65_535);
            *thread_socket.lock().unwrap() = Some(peer.io.try_clone().unwrap());
            handler(&mut peer);
        });
        Self { address, socket, thread: Some(thread) }
    }

    fn finish(mut self) {
        self.thread.take().unwrap().join().expect("native HTTP/2 peer assertions");
    }
}

impl Drop for PeerOwner {
    fn drop(&mut self) {
        let Some(thread) = self.thread.take() else { return; };
        if let Some(socket) = self.socket.lock().unwrap().as_ref() {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        // Unblock accept if setup failed before dialing. The existing peer's
        // five-second socket watchdog also bounds preface/handshake failure.
        let _ = std::net::TcpStream::connect_timeout(&self.address, Duration::from_secs(1));
        let _ = thread.join();
    }
}

#[test]
fn native_session_returns_headers_before_body_and_completes_a_sibling_on_the_same_socket() {
    for workers in [1, 2] {
        let peer = PeerOwner::start(|peer| {
            let first = peer.request();
            peer.connection.send_headers(first, vec![
                Header::new(":status", "200"), Header::new("content-length", "6"),
            ], false).unwrap();
            peer.flush();
            // Only the caller receiving the first response HEADERS can issue
            // the second request. No first-stream DATA is sent before that.
            let second = peer.request();
            assert!(second > first);
            peer.connection.send_headers(second, vec![Header::new(":status", "200")], false).unwrap();
            peer.connection.send_data(second, Bytes::from_static(b"sibling"), true).unwrap();
            peer.connection.send_data(first, Bytes::from_static(b"stream"), false).unwrap();
            peer.connection.send_headers(first, vec![Header::new("x-finished", "yes")], true).unwrap();
            peer.flush();
            peer.eof();
        });
        let address = peer.address;
        let runtime = runtime(workers);
        let handle = runtime.handle();
        runtime.block_on(async move {
            let cx = Cx::current().unwrap();
            let origin = format!("http://{address}");
            let (session, driver) = Http2Client::new().timeout(Duration::from_secs(5))
                .connect_session(&cx, format!("{origin}/"), Http2SessionConfig::default())
                .await.unwrap();
            let driver = handle.try_spawn(driver).unwrap();
            let mut first = session.post(format!("{origin}/stream")).send_streaming(&cx).await.unwrap();
            assert_eq!(first.status, 200);
            let sibling = session.post(format!("{origin}/sibling")).send(&cx).await.unwrap();
            assert_eq!(sibling.body.as_ref(), b"sibling");
            let mut received = Vec::new();
            let mut trailers = false;
            while let Some(frame) = poll_fn(|task| Pin::new(&mut first.body).poll_frame(task)).await {
                match frame.unwrap() {
                    BodyFrame::Data(bytes) => received.extend_from_slice(bytes.chunk()),
                    BodyFrame::Trailers(fields) => {
                        assert_eq!(fields.get(&HeaderName::from_string("x-finished")).unwrap().to_str().unwrap(), "yes");
                        trailers = true;
                    }
                }
            }
            assert_eq!(received, b"stream"); assert!(trailers);
            session.close(); driver.await.unwrap();
        });
        peer.finish(); quiescent(&runtime);
    }
}

#[test]
fn native_dropped_streaming_body_resets_only_its_stream_and_keeps_the_session_usable() {
    for workers in [1, 2] {
        let peer = PeerOwner::start(|peer| {
            let first = peer.request();
            peer.connection.send_headers(first, vec![Header::new(":status", "200")], false).unwrap();
            peer.flush();
            let mut reset = false;
            let mut second = None;
            while !reset || second.is_none() {
                match peer.receive() {
                    Some(ReceivedFrame::Reset { stream_id, error_code }) => {
                        assert_eq!(stream_id, first); assert_eq!(error_code, ErrorCode::Cancel);
                        reset = true;
                    }
                    Some(ReceivedFrame::Headers { stream_id, .. }) => {
                        assert!(stream_id > first); second = Some(stream_id);
                    }
                    _ => {}
                }
            }
            let second = second.unwrap();
            peer.connection.send_headers(second, vec![Header::new(":status", "200")], false).unwrap();
            peer.connection.send_data(second, Bytes::from_static(b"still usable"), true).unwrap();
            peer.flush(); peer.eof();
        });
        let address = peer.address;
        let runtime = runtime(workers);
        let handle = runtime.handle();
        runtime.block_on(async move {
            let cx = Cx::current().unwrap();
            let origin = format!("http://{address}");
            let (session, driver) = Http2Client::new().timeout(Duration::from_secs(5))
                .connect_session(&cx, format!("{origin}/"), Http2SessionConfig::default())
                .await.unwrap();
            let driver = handle.try_spawn(driver).unwrap();
            let first = session.post(format!("{origin}/abandoned")).send_streaming(&cx).await.unwrap();
            drop(first);
            let second = session.post(format!("{origin}/survivor")).send(&cx).await.unwrap();
            assert_eq!(second.body.as_ref(), b"still usable");
            assert!(!session.is_closed());
            session.close(); driver.await.unwrap();
        });
        peer.finish(); quiescent(&runtime);
    }
}

#[test]
fn native_streaming_upload_receives_headers_and_a_sibling_before_producing_large_data() {
    for workers in [1, 2] {
        let peer = PeerOwner::start(|peer| {
            let first = peer.request();
            peer.connection.send_headers(first, vec![Header::new(":status", "200")], false).unwrap();
            peer.flush();
            // The upload is still parked. Receiving response headers allows
            // the caller to issue this sibling before supplying any DATA.
            let second = peer.request(); assert!(second > first);
            peer.connection.send_headers(second, vec![Header::new(":status", "200")], false).unwrap();
            peer.connection.send_data(second, Bytes::from_static(b"sibling"), true).unwrap(); peer.flush();
            let mut received = Vec::new();
            loop {
                if let Some(ReceivedFrame::Data { stream_id, data, end_stream }) = peer.receive() {
                    assert_eq!(stream_id, first); received.extend_from_slice(&data);
                    if end_stream { break; }
                }
            }
            assert_eq!(received.len(), LARGE_BODY);
            assert!(received.iter().enumerate().all(|(index, byte)| *byte == (index % 251) as u8));
            peer.connection.send_data(first, Bytes::from_static(b"done"), true).unwrap(); peer.flush(); peer.eof();
        });
        let address = peer.address; let runtime = runtime(workers); let handle = runtime.handle();
        runtime.block_on(async move {
            let cx = Cx::current().unwrap(); let origin = format!("http://{address}");
            let (session, driver) = Http2Client::new().timeout(Duration::from_secs(5))
                .connect_session(&cx, format!("{origin}/"), Http2SessionConfig::default()).await.unwrap();
            let driver = handle.try_spawn(driver).unwrap();
            let (source, state, mut parked) = NativeUpload::new(&cx, Some(LARGE_BODY as u64));
            let mut response = session.post(format!("{origin}/upload")).send_with_body(&cx, source).await.unwrap();
            wait_for_upload_poll(&cx, &mut parked).await;
            let sibling = session.post(format!("{origin}/sibling")).send(&cx).await.unwrap();
            assert_eq!(sibling.body.as_ref(), b"sibling");
            let wake = {
                let mut state = state.lock().unwrap();
                state.data = Some(Bytes::from((0..LARGE_BODY).map(|index| (index % 251) as u8).collect::<Vec<_>>()));
                state.eof = true; state.wake.take().expect("producer is parked")
            };
            wake.wake();
            let mut received = Vec::new();
            while let Some(frame) = poll_fn(|task| Pin::new(&mut response.body).poll_frame(task)).await {
                if let BodyFrame::Data(data) = frame.unwrap() { received.extend_from_slice(data.chunk()); }
            }
            assert_eq!(received, b"done");
            session.close(); driver.await.unwrap(); assert_eq!(state.lock().unwrap().drops, 1);
        });
        peer.finish(); quiescent(&runtime);
    }
}

#[test]
fn native_cancelled_parked_upload_retires_its_producer_and_preserves_the_session() {
    for workers in [1, 2] {
        let peer = PeerOwner::start(|peer| {
            let first = peer.request();
            peer.connection.send_headers(first, vec![Header::new(":status", "200")], false).unwrap(); peer.flush();
            let mut reset = false; let mut second = None;
            while !reset || second.is_none() {
                match peer.receive() {
                    Some(ReceivedFrame::Reset { stream_id, error_code }) => {
                        assert_eq!(stream_id, first); assert_eq!(error_code, ErrorCode::Cancel); reset = true;
                    }
                    Some(ReceivedFrame::Headers { stream_id, .. }) => { assert!(stream_id > first); second = Some(stream_id); }
                    Some(ReceivedFrame::Data { stream_id, .. }) if stream_id == first => panic!("parked producer emitted DATA"),
                    _ => {}
                }
            }
            let second = second.unwrap();
            peer.connection.send_headers(second, vec![Header::new(":status", "200")], false).unwrap();
            peer.connection.send_data(second, Bytes::from_static(b"survives"), true).unwrap(); peer.flush(); peer.eof();
        });
        let address = peer.address; let runtime = runtime(workers); let handle = runtime.handle();
        runtime.block_on(async move {
            let cx = Cx::current().unwrap(); let owner = Cx::for_testing(); let origin = format!("http://{address}");
            let (session, driver) = Http2Client::new().timeout(Duration::from_secs(5))
                .connect_session(&cx, format!("{origin}/"), Http2SessionConfig::default()).await.unwrap();
            let driver = handle.try_spawn(driver).unwrap();
            let (source, state, mut parked) = NativeUpload::new(&owner, None);
            let mut response = session.post(format!("{origin}/upload")).send_with_body(&owner, source).await.unwrap();
            wait_for_upload_poll(&cx, &mut parked).await;
            owner.cancel_with_reason(asupersync::types::CancelReason::user("cancel native upload"));
            let result = poll_fn(|task| Pin::new(&mut response.body).poll_frame(task)).await;
            assert!(matches!(result, Some(Err(Http2ClientError::Cancelled(_)))));
            let sibling = session.post(format!("{origin}/sibling")).send(&cx).await.unwrap();
            assert_eq!(sibling.body.as_ref(), b"survives"); assert!(!session.is_closed());
            session.close(); driver.await.unwrap(); assert_eq!(state.lock().unwrap().drops, 1);
        });
        peer.finish(); quiescent(&runtime);
    }
}
