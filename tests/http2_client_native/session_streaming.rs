//! Public multiplexed response streaming through owned native TCP sessions.

use super::*;
use asupersync::bytes::Buf;
use asupersync::http::body::{Body, Frame as BodyFrame, HeaderName};
use asupersync::http::h2::Http2SessionConfig;
use std::pin::Pin;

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
