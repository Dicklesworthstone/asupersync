//! Native wire and request-ownership journeys for bounded static-file serving.

#![cfg(all(
    not(target_arch = "wasm32"),
    feature = "full-runtime",
    any(not(feature = "slim-runtime-profile"), feature = "service-protocols")
))]
#![recursion_limit = "256"]

use asupersync::Cx;
use asupersync::channel::oneshot;
use asupersync::http::h1::HttpError;
use asupersync::http::h1::server::{
    ConnectionPhase, HostPolicy, Http1Config, Http1StreamingConfig, Http1StreamingServer,
};
use asupersync::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use asupersync::net::TcpStream;
use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
use asupersync::types::CancelReason;
use asupersync::web::extract::Request;
use asupersync::web::handler::{FnHandler, Handler};
use asupersync::web::static_files::{StaticFiles, StreamingStaticFilesHandler};
use asupersync::web::{Response, Router, StatusCode};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io::{self, Seek, Write};
use std::num::NonZeroUsize;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::{Context, Poll};
use std::time::Duration;

const CONTENT: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

fn native<F, Fut>(scenario: F)
where
    F: Fn(Cx) -> Fut + Copy + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let result = catch_unwind(AssertUnwindSafe(|| {
            for workers in [1, 2] {
                for sharded in [false, true] {
                    let builder = if workers == 1 {
                        RuntimeBuilder::current_thread()
                    } else {
                        RuntimeBuilder::new().worker_threads(workers)
                    };
                    let runtime = builder
                        .with_sharded_state(sharded)
                        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
                        .build()
                        .unwrap();
                    runtime.block_on(async {
                        let root = Cx::current().unwrap();
                        let mut owner = root.spawn(scenario).unwrap();
                        owner.join(&root).await.unwrap();
                    });
                    let report = runtime.shutdown_drained(Duration::from_secs(5));
                    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
                    assert_eq!(report.live_tasks, 0);
                    assert_eq!(report.pending_spawns, 0);
                    assert_eq!(report.pending_obligations, 0);
                }
            }
        }));
        let _ = send.send(result);
    });
    let result = receive
        .recv_timeout(Duration::from_secs(45))
        .expect("static-file wire journey and owned filesystem work must retire");
    worker.join().unwrap();
    if let Err(payload) = result {
        resume_unwind(payload);
    }
}

fn config() -> Http1StreamingConfig {
    Http1StreamingConfig::from(
        Http1Config::default()
            .host_policy(HostPolicy::allow_list(vec!["localhost".to_owned()]))
            .idle_timeout(None),
    )
    .incoming_body_queue(1, 64)
}

fn pair(request: &str) -> (TcpStream, TcpStream) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    peer.write_all(request.as_bytes()).unwrap();
    let (server, _) = listener.accept().unwrap();
    server.set_nonblocking(true).unwrap();
    peer.set_nonblocking(true).unwrap();
    (
        TcpStream::from_std(server).unwrap(),
        TcpStream::from_std(peer).unwrap(),
    )
}

struct Wire {
    head: String,
    body: Vec<u8>,
}

impl Wire {
    fn parse(bytes: Vec<u8>) -> Self {
        let boundary = bytes.windows(4).position(|bytes| bytes == b"\r\n\r\n");
        boundary.map_or_else(
            || Self {
                head: String::new(),
                body: bytes.clone(),
            },
            |boundary| Self {
                head: String::from_utf8(bytes[..boundary].to_vec()).unwrap(),
                body: bytes[boundary + 4..].to_vec(),
            },
        )
    }

    fn status(&self, expected: u16) {
        assert!(
            self.head.starts_with(&format!("HTTP/1.1 {expected} ")),
            "{}",
            self.head
        );
    }

    fn header(&self, key: &str) -> Option<&str> {
        self.head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find_map(|(name, value)| name.eq_ignore_ascii_case(key).then(|| value.trim()))
    }
}

async fn exchange(cx: &Cx, handler: impl Handler, request: &str) -> (Wire, Result<(), HttpError>) {
    let (socket, mut peer) = pair(request);
    let server = Http1StreamingServer::with_config_produced(
        Router::new()
            .without_default_trace()
            .fallback(handler)
            .into_http1_produced_handler(),
        config(),
    );
    let mut serving = cx
        .spawn(move |owner| async move {
            server.serve_produced_owned(&owner, socket).await.map(|_| ())
        })
        .unwrap();
    let mut bytes = Vec::new();
    peer.read_to_end(&mut bytes).await.unwrap();
    let result = serving.join(cx).await.unwrap();
    (Wire::parse(bytes), result)
}

fn fixture() -> (tempfile::TempDir, StreamingStaticFilesHandler) {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("asset.txt"), CONTENT).unwrap();
    std::fs::write(directory.path().join("empty.txt"), b"").unwrap();
    let handler = StaticFiles::new(directory.path())
        .header("x-static", "bounded")
        .streaming_handler()
        .queue_capacity(NonZeroUsize::MIN)
        .chunk_size(NonZeroUsize::new(3).unwrap());
    (directory, handler)
}

#[test]
fn static_file_native_get_head_conditionals_and_ranges() {
    native(|cx| async move {
        let (_directory, handler) = fixture();
        let (full, result) = exchange(
            &cx,
            handler.clone(),
            "GET /asset.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        result.unwrap();
        full.status(200);
        assert_eq!(full.body, CONTENT);
        assert_eq!(full.header("content-length"), Some("36"));
        assert_eq!(full.header("transfer-encoding"), None);
        assert_eq!(full.header("content-type"), Some("text/plain; charset=utf-8"));
        assert_eq!(full.header("x-static"), Some("bounded"));
        let etag = full.header("etag").unwrap().to_owned();
        // sha2 0.11 has no `LowerHex` on a digest, so encode it byte by byte.
        let digest: String = Sha256::digest(CONTENT)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(etag, format!("\"{digest}\""));

        for range in ["", "Range: bytes=0-4\r\n", "Range: bytes=9999-\r\n"] {
            let request = format!("HEAD /asset.txt HTTP/1.1\r\nHost: localhost\r\n{range}\r\n");
            let (head, result) = exchange(&cx, handler.clone(), &request).await;
            result.unwrap();
            head.status(200);
            assert_eq!(head.header("content-length"), Some("36"));
            assert_eq!(head.header("etag"), Some(etag.as_str()));
            assert!(head.body.is_empty());
        }

        // Preconditions precede even an unsatisfiable byte range.
        let request = format!("GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: W/{etag}\r\nRange: bytes=9999-\r\n\r\n");
        let (cached, result) = exchange(&cx, handler.clone(), &request).await;
        result.unwrap();
        cached.status(304);
        assert_eq!(cached.header("etag"), Some(etag.as_str()));
        assert_eq!(cached.header("transfer-encoding"), None);
        assert_eq!(cached.header("content-length"), None);
        assert!(cached.body.is_empty());

        let request = format!("GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=4-8\r\nIf-Range: {etag}\r\n\r\n");
        let (range, result) = exchange(&cx, handler.clone(), &request).await;
        result.unwrap();
        range.status(206);
        assert_eq!(range.header("content-range"), Some("bytes 4-8/36"));
        assert_eq!(range.header("content-length"), Some("5"));
        assert_eq!(range.body, b"45678");

        let request = format!("GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=4-8\r\nIf-Range: W/{etag}\r\n\r\n");
        let (mismatch, result) = exchange(&cx, handler.clone(), &request).await;
        result.unwrap();
        mismatch.status(200);
        assert_eq!(mismatch.body, CONTENT);

        let (multi, result) = exchange(
            &cx,
            handler.clone(),
            "GET /asset.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-2,7-9\r\n\r\n",
        )
        .await;
        result.unwrap();
        multi.status(206);
        let expected = b"--asupersync_range_boundary\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Range: bytes 0-2/36\r\n\r\n012\r\n--asupersync_range_boundary\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Range: bytes 7-9/36\r\n\r\n789\r\n--asupersync_range_boundary--\r\n";
        assert_eq!(multi.body, expected);
        assert_eq!(multi.header("content-length"), Some(expected.len().to_string().as_str()));

        let (empty, result) = exchange(
            &cx,
            handler,
            "GET /empty.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        result.unwrap();
        empty.status(200);
        assert_eq!(empty.header("content-length"), Some("0"));
        assert!(empty.body.is_empty());
    });
}

#[test]
fn produced_bodyless_statuses_have_valid_wire_framing() {
    native(|cx| async move {
        for status in [204, 205, 304] {
            let handler = FnHandler::new(move || {
                let response = Response::empty(StatusCode::from_u16(status));
                if status == 304 {
                    response.header("content-length", "36")
                } else {
                    response
                }
            });
            let (wire, result) =
                exchange(&cx, handler, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            result.unwrap();
            wire.status(status);
            assert_eq!(wire.header("transfer-encoding"), None);
            assert!(wire.body.is_empty());
            assert_eq!(
                wire.header("content-length"),
                match status {
                    205 => Some("0"),
                    304 => Some("36"),
                    _ => None,
                }
            );
        }
        for status in [204, 205] {
            let handler = FnHandler::new(move || {
                Response::empty(StatusCode::from_u16(status)).header("content-length", "1")
            });
            let (wire, result) =
                exchange(&cx, handler, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
            result.unwrap();
            wire.status(500);
        }
    });
}

struct MutateAfterHash {
    handler: StreamingStaticFilesHandler,
    path: PathBuf,
    truncate: bool,
}

impl Handler for MutateAfterHash {
    fn call(&self, cx: &Cx, req: Request) -> Pin<Box<dyn Future<Output = Response> + Send + '_>> {
        let cx = cx.clone();
        Box::pin(async move {
            let response = self.handler.call(&cx, req).await;
            let path = self.path.clone();
            let truncate = self.truncate;
            cx.scoped_fs()
                .run_io(move |_| {
                    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
                    let modified = file.metadata()?.modified()?;
                    if truncate {
                        file.set_len(1)?;
                    } else {
                        file.seek(std::io::SeekFrom::Start(8))?;
                        file.write_all(b"X")?;
                        // Keep length and mtime unchanged: only the range/full
                        // digest can catch this mutation after the hash pass.
                        file.set_times(std::fs::FileTimes::new().set_modified(modified))?;
                    }
                    Ok(())
                })
                .await
                .unwrap();
            response
        })
    }
}

#[test]
fn static_file_mutation_and_truncation_cannot_publish_success() {
    native(|cx| async move {
        for (truncate, range) in [(false, ""), (false, "Range: bytes=7-9\r\n"), (true, "")] {
            let (directory, handler) = fixture();
            let handler = MutateAfterHash {
                handler,
                path: directory.path().join("asset.txt"),
                truncate,
            };
            let request = format!("GET /asset.txt HTTP/1.1\r\nHost: localhost\r\n{range}\r\n");
            let (wire, result) = exchange(&cx, handler, &request).await;
            let error = result.expect_err("modified static representation must fail its producer");
            assert!(error.to_string().contains("changed"), "{error:?}");
            assert!(wire.body.len() < if range.is_empty() { CONTENT.len() } else { 3 });
        }
    });
}

struct ObserveRequest {
    handler: StreamingStaticFilesHandler,
    ready: Arc<Mutex<Option<oneshot::Sender<Cx>>>>,
}

impl Handler for ObserveRequest {
    fn call(&self, cx: &Cx, req: Request) -> Pin<Box<dyn Future<Output = Response> + Send + '_>> {
        let cx = cx.clone();
        Box::pin(async move {
            let response = self.handler.call(&cx, req).await;
            self.ready
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send_blocking(cx)
                .unwrap();
            response
        })
    }
}

/// Accept the response head, then expose an actual pending DATA write. This
/// gives a deterministic cancellation point with the producer backpressured.
struct ParkedSocket {
    input: &'static [u8],
    head_written: bool,
    parked: Option<oneshot::Sender<()>>,
    wire: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for ParkedSocket {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let count = self.input.len().min(buf.remaining());
        buf.put_slice(&self.input[..count]);
        self.input = &self.input[count..];
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ParkedSocket {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.head_written {
            let complete = {
                let mut wire = self.wire.lock().unwrap();
                wire.extend_from_slice(bytes);
                wire.windows(4).any(|bytes| bytes == b"\r\n\r\n")
            };
            self.head_written = complete;
            Poll::Ready(Ok(bytes.len()))
        } else {
            if let Some(parked) = self.parked.take() {
                parked.send_blocking(()).unwrap();
            }
            Poll::Pending
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn static_file_request_cancellation_retires_backpressured_reads() {
    native(|cx| async move {
        let (_directory, handler) = fixture();
        let (ready, mut request) = oneshot::channel();
        let (parked, mut blocked) = oneshot::channel();
        let wire = Arc::new(Mutex::new(Vec::new()));
        let socket = ParkedSocket {
            input: b"GET /asset.txt HTTP/1.1\r\nHost: localhost\r\n\r\n",
            head_written: false,
            parked: Some(parked),
            wire: Arc::clone(&wire),
        };
        let handler = ObserveRequest {
            handler,
            ready: Arc::new(Mutex::new(Some(ready))),
        };
        let server = Http1StreamingServer::with_config_produced(
            Router::new()
                .without_default_trace()
                .fallback(handler)
                .into_http1_produced_handler(),
            config(),
        );
        let mut serving = cx
            .spawn(move |owner| async move {
                server.serve_produced_owned(&owner, socket).await
            })
            .unwrap();
        let owner = request.recv(&cx).await.unwrap();
        assert_ne!(owner.region_id(), cx.region_id());
        blocked.recv(&cx).await.unwrap();
        owner.cancel_with_reason(CancelReason::user("static file client disconnected"));
        // The cancelled request ends the connection. That is no error of the
        // connection task, which only publishes no end of the response.
        let state = serving.join(&cx).await.unwrap().unwrap();
        assert_eq!(state.phase, ConnectionPhase::Closing);
        assert_eq!(state.requests_served, 1);
        let wire = Wire::parse(wire.lock().unwrap().clone());
        wire.status(200);
        assert!(wire.body.is_empty());
        // Every runtime configuration must additionally pass native()'s zero
        // task / spawn / obligation drain after this cancelled request.
    });
}
