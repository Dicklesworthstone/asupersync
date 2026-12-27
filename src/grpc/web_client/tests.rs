//! Native socket tests for the gRPC-Web client. The peer writes independent
//! wire fixtures and withholds EOF until the client has consumed a message.

use super::*;
use crate::bytes::Bytes;
use crate::grpc::IdentityCodec;
use crate::runtime::RuntimeBuilder;
use crate::time::{TimerDriverHandle, VirtualClock};
use crate::types::{Budget, RegionId, TaskId};
use base64::Engine as _;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Wake, Waker};
use std::time::Instant;

#[test]
fn http_content_decoding_is_opt_in_and_tightens_both_body_limits() {
    let mut bounds = config(ContentType::GrpcWeb);
    bounds.max_body_size = 1024;
    let original = GrpcWebClient::with_config(bounds).unwrap();
    let decoded = original.clone().with_http_content_decoding(
        ContentDecodeLimits::new(2048, 4096)
            .with_chunk_size(std::num::NonZeroUsize::new(17).unwrap()),
    );
    assert_eq!(original.http_content_decoding_limits(), None);
    let limits = decoded.http_content_decoding_limits().unwrap();
    assert_eq!(limits.max_encoded_bytes(), 1024);
    assert_eq!(limits.max_decoded_bytes(), 1024);
    assert_eq!(limits.chunk_size(), 17);
    assert_eq!(decoded.compression(), GrpcWebCompressionConfig::identity());

    let tighter = decoded.with_http_content_decoding(ContentDecodeLimits::new(64, 128));
    assert_eq!(
        tighter.http_content_decoding_limits(),
        Some(ContentDecodeLimits::new(64, 128)),
    );
}

#[cfg(feature = "compression")]
mod http_content_decoding {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::num::NonZeroUsize;

    fn wire_representation(mode: ContentType, bytes: &[u8]) -> Vec<u8> {
        if mode.is_text_mode() {
            // Independent padding is valid gRPC-Web text. HTTP compression
            // applies to those text bytes, before the client decodes base64.
            bytes
                .chunks(2)
                .flat_map(|part| {
                    base64::engine::general_purpose::STANDARD
                        .encode(part)
                        .into_bytes()
                })
                .collect()
        } else {
            bytes.to_vec()
        }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn cancel_tokens(cx: &Cx) -> Vec<u64> {
        let mut tokens: Vec<_> = cx
            .inner
            .read()
            .cancel_waker_registrations
            .iter()
            .map(|entry| entry.token)
            .collect();
        tokens.sort_unstable();
        tokens
    }

    fn one_slot_http() -> HttpClientConfig {
        let mut http = HttpClientConfig::default();
        http.pool_config.max_connections_per_host = 1;
        http.pool_config.max_total_connections = 1;
        http
    }

    #[test]
    fn http_content_decoding_streams_binary_and_padded_text_with_independent_message_gzip() {
        for multithread in [false, true] {
            for mode in [ContentType::GrpcWeb, ContentType::GrpcWebText] {
                for message_gzip in [false, true] {
                    let (listener, url) = listener();
                    let (continue_tx, continue_rx) = mpsc::channel();
                    let eof_sent = Arc::new(AtomicBool::new(false));
                    let peer_eof = Arc::clone(&eof_sent);
                    let peer = std::thread::spawn(move || {
                        let mut socket = accept(&listener);
                        socket.set_nodelay(true).unwrap();
                        let (head, body) = request(&mut socket);
                        assert_eq!(
                            header_values(&head, "accept-encoding"),
                            vec![if cfg!(feature = "zstd") {
                                "gzip, deflate, br, zstd"
                            } else {
                                "gzip, deflate, br"
                            }],
                        );
                        assert!(header_values(&head, "content-encoding").is_empty());
                        assert!(header_values(&head, "grpc-encoding").is_empty());
                        assert_eq!(
                            header_values(&head, "grpc-accept-encoding"),
                            vec![if message_gzip {
                                "gzip,identity"
                            } else {
                                "identity"
                            }],
                        );
                        let request_message = message(b"request");
                        assert_eq!(
                            body,
                            if mode.is_text_mode() {
                                base64::engine::general_purpose::STANDARD
                                    .encode(request_message)
                                    .into_bytes()
                            } else {
                                request_message
                            }
                        );
                        write!(socket,
                            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nx-initial: decoded\r\n{}\r\n",
                            mode.as_header_value(),
                            if message_gzip { "grpc-encoding: gzip\r\n" } else { "" },
                        ).unwrap();
                        let first = if message_gzip {
                            envelope(1, &gzip(b"first"))
                        } else {
                            message(b"first")
                        };
                        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                        encoder
                            .write_all(&wire_representation(mode, &first))
                            .unwrap();
                        encoder.flush().unwrap();
                        let prefix_len = encoder.get_ref().len();
                        for part in encoder.get_ref().chunks(7) {
                            chunk(&mut socket, part);
                        }
                        continue_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        // Flag zero remains valid when grpc-encoding is gzip.
                        let mut rest = message(b"second");
                        rest.extend(trailers(b"grpc-status: 0\r\nx-final: yes\r\n"));
                        encoder
                            .write_all(&wire_representation(mode, &rest))
                            .unwrap();
                        let encoded = encoder.finish().unwrap();
                        chunk(&mut socket, &encoded[prefix_len..]);
                        socket
                            .write_all(
                                b"0\r\nDigest: stale-wire-digest\r\nx-http-proof: checked\r\n\r\n",
                            )
                            .unwrap();
                        socket.flush().unwrap();
                        peer_eof.store(true, Ordering::SeqCst);

                        request(&mut socket);
                        fixed(
                            &mut socket,
                            200,
                            "application/grpc-web",
                            "Connection: close\r\n",
                            &success(b"unary"),
                        );
                        expect_closed(&mut socket);
                        assert!(
                            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                        );
                    });
                    let runtime = runtime(multithread);
                    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
                    let client = GrpcWebClient::with_http_config_and_compression(
                        one_slot_http(),
                        config(mode),
                        GrpcWebCompressionConfig::identity().with_accept_gzip(message_gzip),
                    )
                    .unwrap()
                    .with_http_content_decoding(
                        ContentDecodeLimits::new(4096, 4096)
                            .with_chunk_size(NonZeroUsize::new(3).unwrap()),
                    );
                    runtime.block_on_with_cx(cx.clone(), async {
                        let baseline = cancel_tokens(&cx);
                        let mut stream = client
                            .server_streaming(
                                &cx,
                                &url,
                                Request::new(Bytes::from_static(b"request")),
                                IdentityCodec,
                            )
                            .await
                            .unwrap();
                        assert_eq!(
                            metadata_text(stream.initial_metadata(), "x-initial").as_deref(),
                            Some("decoded")
                        );
                        assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"first");
                        assert!(
                            !eof_sent.load(Ordering::SeqCst),
                            "HTTP decoding must deliver before wire EOF"
                        );
                        assert!(stream.trailing_metadata().is_none());
                        assert!(stream.terminal_status().is_none());
                        assert_eq!(client.http.pool_stats().total_connections, 1);
                        assert_eq!(client.http.pool_stats().idle_connections, 0);
                        let mut wait = Box::pin(stream.message());
                        poll_fn(|task| {
                            assert!(wait.as_mut().poll(task).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        drop(wait);
                        continue_tx.send(()).unwrap();
                        assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"second");
                        assert!(stream.message().await.unwrap().is_none());
                        assert!(stream.terminal_status().unwrap().is_ok());
                        assert_eq!(
                            metadata_text(stream.trailing_metadata().unwrap(), "x-final")
                                .as_deref(),
                            Some("yes")
                        );
                        assert_eq!(client.http.pool_stats().idle_connections, 1);
                        assert_eq!(cancel_tokens(&cx), baseline);
                        let unary = client
                            .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                            .await
                            .unwrap();
                        assert_eq!(unary.into_inner().as_ref(), b"unary");
                        assert_eq!(client.http.pool_stats().connections_created, 1);
                        assert_eq!(client.http.pool_stats().total_connections, 0);
                        assert_eq!(cancel_tokens(&cx), baseline);
                    });
                    peer.join().unwrap();
                    assert!(cx.inner.read().cancel_waker_registrations.is_empty());
                    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
                }
            }
        }
    }
    #[test]
    fn http_content_decoding_does_not_accept_grpc_success_before_gzip_integrity() {
        for multithread in [false, true] {
            for mode in [ContentType::GrpcWeb, ContentType::GrpcWebText] {
                for truncated in [false, true] {
                    let (listener, url) = listener();
                    let (finish_tx, finish_rx) = mpsc::channel();
                    let peer = std::thread::spawn(move || {
                        let mut socket = accept(&listener);
                        request(&mut socket);
                        write!(socket,
                            "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
                            mode.as_header_value(),
                        ).unwrap();
                        let mut encoded =
                            gzip(&wire_representation(mode, &success(b"provisional")));
                        let footer = encoded.len() - 8;
                        // The entire gRPC success trailer is present, but the
                        // HTTP representation has not passed its CRC/EOF check.
                        chunk(&mut socket, &encoded[..footer]);
                        finish_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        let mut tail = Vec::new();
                        if !truncated {
                            encoded[footer] ^= 1;
                            tail.extend_from_slice(b"8\r\n");
                            tail.extend_from_slice(&encoded[footer..]);
                            tail.extend_from_slice(b"\r\n");
                        }
                        tail.extend_from_slice(b"0\r\n\r\n");
                        socket.write_all(&tail).unwrap();
                        expect_closed(&mut socket);
                    });
                    let runtime = runtime(multithread);
                    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
                    let client = GrpcWebClient::with_http_config(one_slot_http(), config(mode))
                        .unwrap()
                        .with_http_content_decoding(ContentDecodeLimits::new(4096, 4096));
                    runtime.block_on_with_cx(cx.clone(), async {
                        let baseline = cancel_tokens(&cx);
                        let mut stream = client
                            .server_streaming(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                            .await
                            .unwrap();
                        assert_eq!(
                            stream.message().await.unwrap().unwrap().as_ref(),
                            b"provisional"
                        );
                        assert!(stream.trailing_metadata().is_none());
                        assert!(stream.terminal_status().is_none());
                        assert_eq!(client.http.pool_stats().idle_connections, 0);
                        finish_tx.send(()).unwrap();
                        assert_eq!(stream.message().await.unwrap_err().code(), Code::Internal);
                        assert_eq!(stream.terminal_status().unwrap().code(), Code::Internal);
                        assert!(stream.trailing_metadata().is_none());
                        assert!(stream.message().await.unwrap().is_none());
                        assert_eq!(client.http.pool_stats().total_connections, 0);
                        assert_eq!(cancel_tokens(&cx), baseline);
                    });
                    peer.join().unwrap();
                    assert!(cx.inner.read().cancel_waker_registrations.is_empty());
                    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
                }
            }
        }
    }

    #[test]
    fn http_content_decoding_refuses_encoded_and_decoded_limits_and_stripped_metadata() {
        for multithread in [false, true] {
            for case in ["encoded", "decoded", "head", "trailer", "combined"] {
                let (listener, url) = listener();
                let peer = std::thread::spawn(move || {
                    let mut socket = accept(&listener);
                    request(&mut socket);
                    let encoded = gzip(&success(&vec![b'x'; 1024]));
                    let hidden_metadata = "x".repeat(if case == "combined" { 220 } else { 600 });
                    let mut response = Vec::new();
                    if matches!(case, "trailer" | "combined") {
                        response.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n");
                        if case == "combined" {
                            // The original head is 318 field bytes, the trailer
                            // 230. Each fits 512 alone; their 548-byte sum does
                            // not, even though both Digest fields disappear.
                            write!(response, "Digest: {hidden_metadata}\r\n").unwrap();
                        }
                        response.extend_from_slice(b"\r\n");
                        write!(response, "{:x}\r\n", encoded.len()).unwrap();
                        response.extend_from_slice(&encoded);
                        write!(response, "\r\n0\r\nDigest: {hidden_metadata}\r\n\r\n").unwrap();
                    } else {
                        write!(response,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n",
                            encoded.len(),
                        ).unwrap();
                        if case == "head" {
                            write!(response, "Digest: {hidden_metadata}\r\n").unwrap();
                        }
                        response.extend_from_slice(b"\r\n");
                        response.extend_from_slice(&encoded);
                    }
                    // A single write avoids a response-head refusal racing a
                    // second peer write. Reuse would be legal on the wire;
                    // the decoding/metadata error must close it instead.
                    socket.write_all(&response).unwrap();
                    expect_closed(&mut socket);
                });
                let runtime = runtime(multithread);
                let cx = runtime.request_cx_with_budget(Budget::INFINITE);
                let mut bounds = config(ContentType::GrpcWeb);
                bounds.max_metadata_size = 512;
                bounds.max_body_size = 4096;
                let limits = match case {
                    "encoded" => ContentDecodeLimits::new(16, 4096),
                    "decoded" => ContentDecodeLimits::new(4096, 64),
                    _ => ContentDecodeLimits::new(4096, 4096),
                };
                let client = GrpcWebClient::with_http_config(one_slot_http(), bounds)
                    .unwrap()
                    .with_http_content_decoding(limits);
                runtime.block_on_with_cx(cx.clone(), async {
                    let baseline = cancel_tokens(&cx);
                    let error = client
                        .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                        .await
                        .unwrap_err();
                    assert_eq!(error.code(), Code::ResourceExhausted, "{case}: {error}");
                    assert_eq!(client.http.pool_stats().total_connections, 0, "{case}");
                    assert_eq!(client.http.pool_stats().idle_connections, 0, "{case}");
                    assert_eq!(cancel_tokens(&cx), baseline);
                });
                peer.join().unwrap();
                assert!(cx.inner.read().cancel_waker_registrations.is_empty());
                assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
            }
        }
    }

    #[test]
    fn http_content_decoding_cancellation_drop_and_original_deadline_release_admission() {
        for multithread in [false, true] {
            for mode in ["caller", "consumer", "drop", "deadline"] {
                let (listener, url) = listener();
                let peer = std::thread::spawn(move || {
                    let mut socket = accept(&listener);
                    request(&mut socket);
                    socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
                    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
                    encoder.write_all(&message(b"first")).unwrap();
                    encoder.flush().unwrap();
                    chunk(&mut socket, encoder.get_ref());
                    // Neither a gRPC status nor the HTTP/gzip terminators are
                    // available. Cancellation must retire this exact socket.
                    expect_closed(&mut socket);

                    let mut replacement = accept(&listener);
                    request(&mut replacement);
                    fixed(
                        &mut replacement,
                        200,
                        "application/grpc-web",
                        "Connection: close\r\n",
                        &success(b"healthy"),
                    );
                    expect_closed(&mut replacement);
                });
                let runtime = runtime(multithread);
                let driver = runtime.request_cx_with_budget(Budget::INFINITE);
                let clock = Arc::new(VirtualClock::starting_at(Time::from_nanos(100)));
                let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
                let owner = Cx::new_with_drivers(
                    RegionId::new_for_test(0, 1),
                    TaskId::new_for_test(400, 0),
                    Budget::INFINITE.with_deadline(Time::from_nanos(110)),
                    None,
                    driver.io_driver_handle(),
                    None,
                    Some(timer.clone()),
                    None,
                );
                let client =
                    GrpcWebClient::with_http_config(one_slot_http(), config(ContentType::GrpcWeb))
                        .unwrap()
                        .with_http_content_decoding(ContentDecodeLimits::new(4096, 4096));
                runtime.block_on_with_cx(driver.clone(), async {
                    let baseline = cancel_tokens(&driver);
                    let mut stream = client
                        .server_streaming(&owner, &url, Request::new(Bytes::new()), IdentityCodec)
                        .await
                        .unwrap();
                    assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"first");
                    let wakes = Arc::new(WakeCount::default());
                    let waker = Waker::from(Arc::clone(&wakes));
                    let mut task = Context::from_waker(&waker);
                    assert!(stream.poll_message(&mut task).is_pending());
                    assert_eq!(client.http.pool_stats().total_connections, 1);
                    assert_eq!(client.http.pool_stats().idle_connections, 0);
                    assert!(stream.trailing_metadata().is_none());
                    match mode {
                        "caller" | "deadline" => {
                            let before = wakes.0.load(Ordering::SeqCst);
                            let expected = if mode == "caller" {
                                owner.cancel_with(
                                    CancelKind::User,
                                    Some("decoded call cancellation"),
                                );
                                Code::Cancelled
                            } else {
                                clock.advance(10);
                                assert!(timer.process_timers() > 0);
                                Code::DeadlineExceeded
                            };
                            assert!(wakes.0.load(Ordering::SeqCst) > before);
                            assert_eq!(stream.message().await.unwrap_err().code(), expected);
                            assert_eq!(stream.terminal_status().unwrap().code(), expected);
                            assert!(stream.message().await.unwrap().is_none());
                        }
                        "consumer" => {
                            stream.cancel();
                            assert_eq!(stream.terminal_status().unwrap().code(), Code::Cancelled);
                            assert!(stream.message().await.unwrap().is_none());
                            assert!(owner.checkpoint().is_ok());
                        }
                        "drop" => {}
                        _ => unreachable!(),
                    }
                    drop(stream);
                    assert_eq!(client.http.pool_stats().total_connections, 0);
                    assert!(owner.inner.read().cancel_waker_registrations.is_empty());
                    assert!(driver.checkpoint().is_ok());
                    let healthy = client
                        .unary(&driver, &url, Request::new(Bytes::new()), IdentityCodec)
                        .await
                        .unwrap();
                    assert_eq!(healthy.into_inner().as_ref(), b"healthy");
                    assert_eq!(client.http.pool_stats().connections_created, 2);
                    assert_eq!(client.http.pool_stats().total_connections, 0);
                    assert_eq!(cancel_tokens(&driver), baseline);
                });
                peer.join().unwrap();
                assert!(driver.inner.read().cancel_waker_registrations.is_empty());
                assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
            }
        }
    }
}

#[cfg(not(feature = "compression"))]
#[test]
fn http_content_decoding_without_gzip_keeps_identity_usable_and_refuses_gzip() {
    let (listener, url) = listener();
    let peer = std::thread::spawn(move || {
        for unavailable in [false, true] {
            let mut socket = accept(&listener);
            let (head, _) = request(&mut socket);
            assert_eq!(
                header_values(&head, "accept-encoding"),
                vec![if cfg!(feature = "zstd") {
                    "zstd"
                } else {
                    "identity"
                }]
            );
            let body = success(b"identity");
            let mut response = Vec::new();
            write!(response,
                "HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n",
                body.len(),
                if unavailable { "Content-Encoding: gzip\r\n" } else { "" },
            ).unwrap();
            response.extend_from_slice(&body);
            socket.write_all(&response).unwrap();
            expect_closed(&mut socket);
        }
    });
    let runtime = runtime(false);
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    let client =
        GrpcWebClient::new().with_http_content_decoding(ContentDecodeLimits::new(4096, 4096));
    runtime.block_on_with_cx(cx.clone(), async {
        let response = client
            .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
            .await
            .unwrap();
        assert_eq!(response.into_inner().as_ref(), b"identity");
        let error = client
            .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unimplemented);
        assert_eq!(client.http.pool_stats().total_connections, 0);
    });
    peer.join().unwrap();
    assert!(cx.inner.read().cancel_waker_registrations.is_empty());
    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
}

fn listener() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!(
        "http://{}/test.Service/Watch",
        listener.local_addr().unwrap()
    );
    (listener, url)
}

fn accept(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                return stream;
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "client never connected");
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("accept: {error}"),
        }
    }
}

fn request_head(socket: &mut impl Read) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 16 * 1024, "unbounded request head");
        let mut byte = [0];
        socket.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).unwrap()
}

fn request_to(socket: &mut impl Read, target: &str) -> (String, Vec<u8>) {
    let head = request_head(socket);
    assert!(
        head.starts_with(&format!("POST {target} HTTP/1.1\r\n")),
        "{head}"
    );
    let length = head
        .split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .unwrap()
        .1
        .trim()
        .parse::<usize>()
        .unwrap();
    assert!(length < 16 * 1024);
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    (head, body)
}

fn request(socket: &mut impl Read) -> (String, Vec<u8>) {
    request_to(socket, "/test.Service/Watch")
}

fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.split("\r\n")
        .filter_map(|line| line.split_once(':'))
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .collect()
}

fn envelope(flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![flag];
    bytes.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn message(payload: &[u8]) -> Vec<u8> {
    envelope(0, payload)
}

fn trailers(fields: &[u8]) -> Vec<u8> {
    envelope(0x80, fields)
}

fn success(payload: &[u8]) -> Vec<u8> {
    let mut bytes = message(payload);
    bytes.extend(trailers(b"grpc-status: 0\r\nx-final: yes\r\n"));
    bytes
}

fn chunk(socket: &mut impl Write, bytes: &[u8]) {
    write!(socket, "{:x}\r\n", bytes.len()).unwrap();
    socket.write_all(bytes).unwrap();
    socket.write_all(b"\r\n").unwrap();
    socket.flush().unwrap();
}

fn fixed(socket: &mut impl Write, status: u16, content_type: &str, headers: &str, body: &[u8]) {
    write!(socket,
        "HTTP/1.1 {status} Response\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len(),
    ).unwrap();
    socket.write_all(body).unwrap();
    socket.flush().unwrap();
}

fn expect_closed(socket: &mut impl Read) {
    let mut byte = [0];
    match socket.read(&mut byte) {
        Ok(0) => {}
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) => {}
        result => panic!("unfinished response must close its socket: {result:?}"),
    }
}

fn runtime(multithread: bool) -> crate::runtime::Runtime {
    if multithread {
        RuntimeBuilder::new()
            .worker_threads(2)
            .with_sharded_state(true)
            .build()
            .unwrap()
    } else {
        RuntimeBuilder::current_thread().build().unwrap()
    }
}

fn config(content_type: ContentType) -> GrpcWebClientConfig {
    GrpcWebClientConfig {
        content_type,
        timeout: Duration::from_secs(4),
        ..GrpcWebClientConfig::default()
    }
}

fn metadata_text(metadata: &Metadata, key: &str) -> Option<String> {
    match metadata.get(key) {
        Some(MetadataValue::Ascii(value)) => Some(value.clone()),
        _ => None,
    }
}

fn proxy_http_config(proxy: String) -> HttpClientConfig {
    let mut http = HttpClientConfig::default();
    http.proxy_url = Some(proxy);
    http.pool_config.max_connections_per_host = 1;
    http.pool_config.max_total_connections = 1;
    http
}

fn proxy_request(proxy_authorization: Option<&str>) -> Request<Bytes> {
    let mut request = Request::new(Bytes::from_static(b"request"));
    assert!(
        request
            .metadata_mut()
            .insert("authorization", "Bearer origin-only")
    );
    assert!(
        request
            .metadata_mut()
            .insert("x-call", "private-method-metadata")
    );
    if let Some(value) = proxy_authorization {
        assert!(request.metadata_mut().insert("proxy-authorization", value));
    }
    request
}

fn accept_socks5(socket: &mut TcpStream) {
    let mut greeting = [0; 2];
    socket.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting[0], 5);
    let mut methods = vec![0; usize::from(greeting[1])];
    socket.read_exact(&mut methods).unwrap();
    assert!(methods.contains(&2));
    socket.write_all(&[5, 2]).unwrap();
    let mut auth = [0; 2];
    socket.read_exact(&mut auth).unwrap();
    assert_eq!(auth, [1, 5]);
    let mut username = [0; 5];
    socket.read_exact(&mut username).unwrap();
    assert_eq!(&username, b"agent");
    let mut length = [0];
    socket.read_exact(&mut length).unwrap();
    assert_eq!(length, [2]);
    let mut password = [0; 2];
    socket.read_exact(&mut password).unwrap();
    assert_eq!(&password, b"pw");
    socket.write_all(&[1, 0]).unwrap();
    let mut connect = [0; 5];
    socket.read_exact(&mut connect).unwrap();
    assert_eq!(&connect[..4], &[5, 1, 0, 3]);
    let mut target = vec![0; usize::from(connect[4])];
    socket.read_exact(&mut target).unwrap();
    assert_eq!(target, b"origin.invalid");
    let mut port = [0; 2];
    socket.read_exact(&mut port).unwrap();
    assert_eq!(u16::from_be_bytes(port), 8080);
    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
}

fn web_chunk(socket: &mut impl Write, content_type: ContentType, bytes: &[u8]) {
    if content_type.is_text_mode() {
        // Each independently padded part is legal even before the stream ends.
        for part in bytes.chunks(7) {
            chunk(
                socket,
                base64::engine::general_purpose::STANDARD
                    .encode(part)
                    .as_bytes(),
            );
        }
    } else {
        chunk(socket, bytes);
    }
}

#[test]
fn forward_and_socks_proxies_preserve_streams_authentication_and_call_ownership() {
    for (socks, content_type) in [
        (false, ContentType::GrpcWeb),
        (true, ContentType::GrpcWebText),
    ] {
        let (listener, _) = listener();
        let address = listener.local_addr().unwrap();
        let url = "http://origin.invalid:8080/test.Service/Watch";
        let (continue_tx, continue_rx) = mpsc::channel();
        let peer = std::thread::spawn(move || {
            for (index, proxy_auth) in [
                "Bearer proxy-call",
                "Bearer proxy-default",
                "Bearer proxy-default",
            ]
            .into_iter()
            .enumerate()
            {
                let mut socket = accept(&listener);
                if socks {
                    accept_socks5(&mut socket);
                }
                let target = if socks { "/test.Service/Watch" } else { url };
                let (head, body) = request_to(&mut socket, target);
                assert_eq!(header_values(&head, "host"), ["origin.invalid:8080"]);
                assert_eq!(
                    header_values(&head, "authorization"),
                    ["Bearer origin-only"]
                );
                assert_eq!(header_values(&head, "x-call"), ["private-method-metadata"]);
                let proxy_headers = header_values(&head, "proxy-authorization");
                if socks {
                    assert!(
                        proxy_headers.is_empty(),
                        "SOCKS credentials must not become origin headers"
                    );
                } else {
                    assert_eq!(
                        proxy_headers,
                        [proxy_auth],
                        "the per-call proxy credential wins"
                    );
                }
                let expected = message(b"request");
                assert_eq!(
                    body,
                    if content_type.is_text_mode() {
                        base64::engine::general_purpose::STANDARD
                            .encode(expected)
                            .into_bytes()
                    } else {
                        expected
                    }
                );
                if index == 1 {
                    fixed(
                        &mut socket,
                        200,
                        "application/grpc-web",
                        "",
                        &success(b"unary"),
                    );
                } else {
                    write!(socket,
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nx-initial: proxy\r\n\r\n",
                        content_type.as_header_value(),
                    ).unwrap();
                    web_chunk(&mut socket, content_type, &message(b"first"));
                    if index == 0 {
                        continue_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        web_chunk(&mut socket, content_type, &success(b"second"));
                        socket.write_all(b"0\r\n\r\n").unwrap();
                        socket.flush().unwrap();
                    }
                }
                // Even successful proxy calls close their authenticated route.
                // The third response deliberately remains parked until dropped
                // or cancelled by the caller, with no terminal peer frame.
                expect_closed(&mut socket);
            }
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        });
        let scheme = if socks { "socks5" } else { "http" };
        let mut http = proxy_http_config(format!("{scheme}://agent:pw@{address}"));
        http.default_headers
            .push(("Proxy-Authorization".into(), "Bearer proxy-default".into()));
        let client = GrpcWebClient::with_http_config(http, config(content_type)).unwrap();
        let runtime = runtime(socks);
        let driver = runtime.request_cx_with_budget(Budget::INFINITE);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        runtime.block_on_with_cx(driver.clone(), async {
            let mut stream = client
                .server_streaming(
                    &driver,
                    url,
                    proxy_request(Some("Bearer proxy-call")),
                    IdentityCodec,
                )
                .await
                .unwrap();
            assert_eq!(
                metadata_text(stream.initial_metadata(), "x-initial").as_deref(),
                Some("proxy")
            );
            assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"first");
            assert!(stream.trailing_metadata().is_none());
            assert_eq!(client.http.pool_stats().total_connections, 1);
            let error = client
                .unary(&driver, url, proxy_request(None), IdentityCodec)
                .await
                .unwrap_err();
            assert_eq!(
                error.code(),
                Code::ResourceExhausted,
                "the stream owns its pool slot"
            );
            continue_tx.send(()).unwrap();
            assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"second");
            assert!(stream.message().await.unwrap().is_none());
            assert_eq!(
                metadata_text(stream.trailing_metadata().unwrap(), "x-final").as_deref(),
                Some("yes")
            );
            assert_eq!(client.http.pool_stats().total_connections, 0);
            assert_eq!(client.http.pool_stats().idle_connections, 0);

            let unary = client
                .unary(&driver, url, proxy_request(None), IdentityCodec)
                .await
                .unwrap();
            assert_eq!(unary.get_ref().as_ref(), b"unary");
            assert_eq!(
                metadata_text(unary.trailing_metadata(), "x-final").as_deref(),
                Some("yes")
            );
            assert_eq!(client.http.pool_stats().total_connections, 0);

            let mut parked = client
                .server_streaming(&owner, url, proxy_request(None), IdentityCodec)
                .await
                .unwrap();
            assert_eq!(parked.message().await.unwrap().unwrap().as_ref(), b"first");
            let wakes = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut task = Context::from_waker(&waker);
            assert!(parked.poll_message(&mut task).is_pending());
            if socks {
                let before = wakes.0.load(Ordering::SeqCst);
                owner.cancel_with(CancelKind::User, Some("proxied call cancelled"));
                assert!(wakes.0.load(Ordering::SeqCst) > before);
                assert_eq!(parked.message().await.unwrap_err().code(), Code::Cancelled);
            }
            drop(parked);
            assert_eq!(client.http.pool_stats().total_connections, 0);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert!(driver.checkpoint().is_ok());
        });
        peer.join().unwrap();
        assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[cfg(feature = "tls")]
const PROXY_TLS_CERT: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/tls/server.crt"
));

#[cfg(feature = "tls")]
fn proxy_tls_server(socket: TcpStream) -> rustls::StreamOwned<rustls::ServerConnection, TcpStream> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let key = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tls/server.key"
    ));
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::ring_crypto_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(PROXY_TLS_CERT).unwrap()],
                PrivateKeyDer::from_pem_slice(key).unwrap(),
            )
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    rustls::StreamOwned::new(connection, socket)
}

#[cfg(feature = "tls")]
#[test]
fn connect_tunnels_and_https_proxies_preserve_verified_tls_and_auth_boundaries() {
    for https_proxy in [false, true] {
        let (listener, _) = listener();
        let address = listener.local_addr().unwrap();
        let url = if https_proxy {
            "http://origin.invalid:8080/test.Service/Watch"
        } else {
            "https://localhost/test.Service/Watch"
        };
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            if !https_proxy {
                let connect = request_head(&mut socket);
                assert!(connect.starts_with("CONNECT localhost:443 HTTP/1.1\r\n"));
                assert_eq!(
                    header_values(&connect, "proxy-authorization"),
                    ["Basic YWdlbnQ6cHc="]
                );
                assert!(header_values(&connect, "authorization").is_empty());
                assert!(header_values(&connect, "x-call").is_empty());
                socket
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .unwrap();
            }
            let mut tls = proxy_tls_server(socket);
            let target = if https_proxy {
                url
            } else {
                "/test.Service/Watch"
            };
            let (head, body) = request_to(&mut tls, target);
            assert_eq!(body, message(b"request"));
            assert_eq!(
                header_values(&head, "authorization"),
                ["Bearer origin-only"]
            );
            assert_eq!(header_values(&head, "x-call"), ["private-method-metadata"]);
            if https_proxy {
                assert_eq!(
                    header_values(&head, "proxy-authorization"),
                    ["Basic YWdlbnQ6cHc="]
                );
            } else {
                assert!(
                    header_values(&head, "proxy-authorization").is_empty(),
                    "CONNECT credentials reached the origin"
                );
            }
            fixed(
                &mut tls,
                200,
                "application/grpc-web",
                "",
                &success(b"verified"),
            );
        });
        let proxy = if https_proxy {
            format!("https://agent:pw@localhost:{}", address.port())
        } else {
            format!("http://agent:pw@{address}")
        };
        let mut http = proxy_http_config(proxy);
        http.tls_root_certificates = crate::tls::Certificate::from_pem(PROXY_TLS_CERT).unwrap();
        let client = GrpcWebClient::with_http_config(http, config(ContentType::GrpcWeb)).unwrap();
        let runtime = runtime(https_proxy);
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        runtime.block_on_with_cx(cx.clone(), async {
            let response = client
                .unary(&cx, url, proxy_request(None), IdentityCodec)
                .await
                .unwrap();
            assert_eq!(response.get_ref().as_ref(), b"verified");
            assert_eq!(
                metadata_text(response.trailing_metadata(), "x-final").as_deref(),
                Some("yes")
            );
            assert_eq!(client.http.pool_stats().total_connections, 0);
            assert_eq!(client.http.pool_stats().idle_connections, 0);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn proxy_connect_refusal_cancellation_and_deadline_release_the_call() {
    for mode in ["refused", "cancelled", "deadline"] {
        let (listener, _) = listener();
        let address = listener.local_addr().unwrap();
        let (entered, observed) = mpsc::channel();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            let head = request_head(&mut socket);
            assert!(head.starts_with("CONNECT origin.invalid:443 HTTP/1.1\r\n"));
            assert_eq!(
                header_values(&head, "proxy-authorization"),
                ["Bearer tunnel-only"]
            );
            assert!(header_values(&head, "authorization").is_empty());
            assert!(header_values(&head, "x-call").is_empty());
            if mode == "refused" {
                socket
                    .write_all(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                    )
                    .unwrap();
            } else {
                entered.send(()).unwrap();
            }
            expect_closed(&mut socket);
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        });
        let runtime = runtime(false);
        let driver = runtime.request_cx_with_budget(Budget::INFINITE);
        let clock = Arc::new(VirtualClock::starting_at(Time::from_nanos(100)));
        let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let budget = if mode == "deadline" {
            Budget::INFINITE.with_deadline(Time::from_nanos(110))
        } else {
            Budget::INFINITE
        };
        let owner = Cx::new_with_drivers(
            RegionId::new_for_test(0, 1),
            TaskId::new_for_test(4, 0),
            budget,
            None,
            driver.io_driver_handle(),
            None,
            Some(timer.clone()),
            None,
        );
        let cancel_owner = owner.clone();
        let interrupt = (mode != "refused").then(|| {
            std::thread::spawn(move || {
                // The proxy has received CONNECT and supplies no reply. The
                // protocol itself cannot wake the parked setup operation.
                observed.recv_timeout(Duration::from_secs(3)).unwrap();
                if mode == "deadline" {
                    clock.advance(10);
                    assert!(timer.process_timers() > 0);
                } else {
                    cancel_owner.cancel_with(CancelKind::User, Some("proxy negotiation parked"));
                }
            })
        });
        let http = proxy_http_config(format!("http://{address}"));
        let client = GrpcWebClient::with_http_config(http, config(ContentType::GrpcWeb)).unwrap();
        runtime.block_on_with_cx(driver, async {
            let error = client
                .server_streaming(
                    &owner,
                    "https://origin.invalid/test.Service/Watch",
                    proxy_request(Some("Bearer tunnel-only")),
                    IdentityCodec,
                )
                .await
                .unwrap_err();
            let expected = match mode {
                "refused" => Code::Unavailable,
                "cancelled" => Code::Cancelled,
                "deadline" => Code::DeadlineExceeded,
                _ => unreachable!(),
            };
            assert_eq!(error.code(), expected, "{mode}: {error}");
            assert_eq!(client.http.pool_stats().total_connections, 0);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
        });
        if let Some(interrupt) = interrupt {
            interrupt.join().unwrap();
        }
        peer.join().unwrap();
        assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn proxy_redirects_do_not_replay_rpc_metadata_or_credentials() {
    let (listener, _) = listener();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let mut socket = accept(&listener);
        let (head, body) = request_to(&mut socket, "http://origin.invalid:8080/test.Service/Watch");
        assert_eq!(body, message(b"request"));
        assert_eq!(
            header_values(&head, "authorization"),
            ["Bearer origin-only"]
        );
        assert_eq!(
            header_values(&head, "proxy-authorization"),
            ["Bearer proxy-only"]
        );
        fixed(
            &mut socket,
            307,
            "text/plain",
            "Location: http://different.invalid/steal\r\n",
            b"",
        );
        expect_closed(&mut socket);
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    });
    let mut http = proxy_http_config(format!("http://{address}"));
    http.redirect_policy = RedirectPolicy::Limited(5);
    http.retry_policy = RetryPolicy::IdempotentStatusCodes { max_retries: 3 };
    let client = GrpcWebClient::with_http_config(http, config(ContentType::GrpcWeb)).unwrap();
    let runtime = runtime(false);
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    runtime.block_on_with_cx(cx.clone(), async {
        let error = client
            .unary(
                &cx,
                "http://origin.invalid:8080/test.Service/Watch",
                proxy_request(Some("Bearer proxy-only")),
                IdentityCodec,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::Unknown);
        assert!(error.message().contains("HTTP 307"));
        assert_eq!(client.http.pool_stats().total_connections, 0);
    });
    peer.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
}

#[test]
fn binary_and_padded_text_stream_incrementally_and_reuse_the_connection() {
    for multithread in [false, true] {
        for content_type in [ContentType::GrpcWeb, ContentType::GrpcWebText] {
            let (listener, url) = listener();
            let (continue_tx, continue_rx) = mpsc::channel();
            let eof_sent = Arc::new(AtomicBool::new(false));
            let peer_eof = Arc::clone(&eof_sent);
            let peer = std::thread::spawn(move || {
                let mut socket = accept(&listener);
                let (head, body) = request(&mut socket);
                assert!(
                    head.to_ascii_lowercase()
                        .contains("grpc-accept-encoding: identity\r\n")
                );
                assert!(
                    head.to_ascii_lowercase()
                        .contains("authorization: bearer test\r\n")
                );
                assert!(
                    head.to_ascii_lowercase()
                        .contains("x-request-bin: aqid\r\n")
                );
                let expected = message(b"request");
                assert_eq!(
                    body,
                    if content_type.is_text_mode() {
                        base64::engine::general_purpose::STANDARD
                            .encode(expected)
                            .into_bytes()
                    } else {
                        expected
                    }
                );
                write!(socket,
                    "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\nx-initial: hello\r\n\r\n",
                    content_type.as_header_value(),
                ).unwrap();
                let first = message(b"first");
                if content_type.is_text_mode() {
                    // Independently padded chunks split both a frame header
                    // and payload. HTTP chunks further split base64 quartets.
                    for part in first.chunks(2) {
                        let encoded = base64::engine::general_purpose::STANDARD.encode(part);
                        chunk(&mut socket, &encoded.as_bytes()[..1]);
                        chunk(&mut socket, &encoded.as_bytes()[1..]);
                    }
                } else {
                    for part in first.chunks(2) {
                        chunk(&mut socket, part);
                    }
                }
                continue_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                let mut rest = message(b"second");
                rest.extend(trailers(b"grpc-status: 0\r\nx-final: yes\r\n"));
                if content_type.is_text_mode() {
                    for part in rest.chunks(7) {
                        chunk(
                            &mut socket,
                            base64::engine::general_purpose::STANDARD
                                .encode(part)
                                .as_bytes(),
                        );
                    }
                } else {
                    chunk(&mut socket, &rest);
                }
                socket
                    .write_all(b"0\r\nx-http-checksum: transport-only\r\n\r\n")
                    .unwrap();
                socket.flush().unwrap();
                peer_eof.store(true, Ordering::SeqCst);

                // The same socket must carry a later unary call. A binary
                // response is valid even if the request preferred text.
                request(&mut socket);
                fixed(
                    &mut socket,
                    200,
                    "application/grpc-web+proto",
                    "",
                    &success(b"unary"),
                );
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
            });
            let runtime = runtime(multithread);
            let cx = runtime.request_cx_with_budget(Budget::INFINITE);
            let mut http = HttpClientConfig::default();
            http.pool_config.max_connections_per_host = 1;
            http.pool_config.max_total_connections = 1;
            let client = GrpcWebClient::with_http_config(http, config(content_type)).unwrap();
            runtime.block_on_with_cx(cx.clone(), async {
                let mut metadata = Metadata::new();
                assert!(metadata.insert("authorization", "Bearer test"));
                assert!(metadata.insert_bin("x-request-bin", Bytes::from_static(&[1, 2, 3])));
                let mut stream = client
                    .server_streaming(
                        &cx,
                        &url,
                        Request::with_metadata(Bytes::from_static(b"request"), metadata),
                        IdentityCodec,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    metadata_text(stream.initial_metadata(), "x-initial").as_deref(),
                    Some("hello")
                );
                assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"first");
                assert!(
                    !eof_sent.load(Ordering::SeqCst),
                    "first message requires no source EOF"
                );
                assert!(stream.trailing_metadata().is_none());
                assert!(stream.terminal_status().is_none());
                assert_eq!(client.http.pool_stats().idle_connections, 0);
                let mut waiting = Box::pin(stream.message());
                poll_fn(|task| {
                    assert!(waiting.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                drop(waiting); // Resume the same partially progressed stream.
                continue_tx.send(()).unwrap();
                assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"second");
                assert!(stream.message().await.unwrap().is_none());
                assert!(stream.terminal_status().unwrap().is_ok());
                assert_eq!(
                    metadata_text(stream.trailing_metadata().unwrap(), "x-final").as_deref(),
                    Some("yes")
                );
                assert_eq!(client.http.pool_stats().idle_connections, 1);
                let unary = client
                    .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                    .await
                    .unwrap();
                assert_eq!(unary.get_ref().as_ref(), b"unary");
                assert_eq!(
                    metadata_text(unary.trailing_metadata(), "x-final").as_deref(),
                    Some("yes")
                );
                assert_eq!(client.http.pool_stats().connections_created, 1);
            });
            drop(client);
            peer.join().unwrap();
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
        }
    }
}

#[test]
fn terminal_wire_errors_follow_messages_and_never_become_successful_eof() {
    let mut remote_error = message(b"first");
    remote_error.extend(trailers(
        b"grpc-status: 7\r\ngrpc-message: denied%20here\r\n",
    ));
    let mut after_trailers = trailers(b"grpc-status: 0\r\n");
    after_trailers.extend(message(b"late"));
    let mut truncated = envelope(0, b"unfinished");
    truncated.pop();
    let cases: Vec<(&str, Vec<u8>, Option<&[u8]>, Code)> = vec![
        (
            "missing status",
            message(b"first"),
            Some(b"first"),
            Code::Unknown,
        ),
        ("truncated message", truncated, None, Code::Internal),
        (
            "truncated frame header",
            vec![0, 0, 0],
            None,
            Code::Internal,
        ),
        (
            "remote error",
            remote_error,
            Some(b"first"),
            Code::PermissionDenied,
        ),
        ("data after trailers", after_trailers, None, Code::Internal),
        (
            "missing trailer status",
            trailers(b"x-only: metadata\r\n"),
            None,
            Code::Internal,
        ),
        (
            "duplicate status",
            trailers(b"grpc-status: 7\r\ngrpc-status: 0\r\n"),
            None,
            Code::Internal,
        ),
        (
            "compressed data",
            envelope(1, b"compressed"),
            None,
            Code::Unimplemented,
        ),
        (
            "compressed trailer",
            envelope(0x81, b"grpc-status: 0\r\n"),
            None,
            Code::Unimplemented,
        ),
        (
            "reserved flag",
            envelope(0x40, b"message"),
            None,
            Code::Internal,
        ),
    ];
    for (name, body, first, code) in cases {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            request(&mut socket);
            fixed(
                &mut socket,
                200,
                "application/grpc-web",
                "Connection: close\r\n",
                &body,
            );
        });
        let runtime = runtime(false);
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let client = GrpcWebClient::with_config(config(ContentType::GrpcWeb)).unwrap();
        runtime.block_on_with_cx(cx.clone(), async {
            let mut stream = client
                .server_streaming(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                .await
                .unwrap();
            if let Some(first) = first {
                assert_eq!(
                    stream.message().await.unwrap().unwrap().as_ref(),
                    first,
                    "{name}"
                );
            }
            let error = stream.message().await.unwrap_err();
            assert_eq!(error.code(), code, "{name}: {error}");
            if name == "remote error" {
                assert_eq!(error.message(), "denied here");
            }
            assert_eq!(stream.terminal_status().unwrap().code(), code, "{name}");
            assert!(
                stream.message().await.unwrap().is_none(),
                "terminal error must fuse: {name}"
            );
            assert_eq!(client.http.pool_stats().total_connections, 0, "{name}");
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn trailers_only_and_http_status_mapping_obey_wire_status_precedence() {
    for (http_status, content_type, headers, body, expected) in [
        (503, "text/plain", "", Vec::new(), Code::Unavailable),
        (404, "text/plain", "", Vec::new(), Code::Unimplemented),
        (200, "application/grpc-web", "", Vec::new(), Code::Unknown),
        (
            200,
            "application/grpc-web",
            "grpc-status: 7\r\ngrpc-message: rejected\r\nx-final: head\r\n",
            Vec::new(),
            Code::PermissionDenied,
        ),
        (
            503,
            "application/grpc-web",
            "grpc-status: 7\r\n",
            Vec::new(),
            Code::PermissionDenied,
        ),
        (
            503,
            "application/grpc-web",
            "",
            trailers(b"grpc-status: 7\r\n"),
            Code::PermissionDenied,
        ),
        (
            200,
            "application/grpc-web",
            "grpc-status: 0\r\n",
            message(b"forbidden body"),
            Code::Internal,
        ),
        (
            200,
            "application/grpc-web+json",
            "",
            success(b"wrong type"),
            Code::Internal,
        ),
        (
            200,
            "application/grpc-web",
            "grpc-encoding: gzip\r\n",
            success(b"wrong encoding"),
            Code::Unimplemented,
        ),
        (
            200,
            "application/grpc-web",
            "content-encoding: gzip\r\n",
            success(b"wrong encoding"),
            Code::Unimplemented,
        ),
    ] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            request(&mut socket);
            fixed(
                &mut socket,
                http_status,
                content_type,
                &format!("{headers}Connection: close\r\n"),
                &body,
            );
        });
        let runtime = runtime(false);
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let client = GrpcWebClient::with_config(config(ContentType::GrpcWeb)).unwrap();
        runtime.block_on_with_cx(cx.clone(), async {
            let error = client
                .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                .await
                .unwrap_err();
            assert_eq!(
                error.code(),
                expected,
                "HTTP {http_status}, {content_type}, {headers:?}: {error}"
            );
            assert_eq!(client.http.pool_stats().total_connections, 0);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn unary_rejects_extra_messages_and_late_error_status() {
    let mut two = message(b"one");
    two.extend(success(b"two"));
    let mut late_error = message(b"one");
    late_error.extend(trailers(
        b"grpc-status: 14\r\ngrpc-message: retry%20later\r\n",
    ));
    for (body, expected) in [(two, Code::Internal), (late_error, Code::Unavailable)] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            request(&mut socket);
            fixed(
                &mut socket,
                200,
                "application/grpc-web",
                "Connection: close\r\n",
                &body,
            );
        });
        let runtime = runtime(false);
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let client = GrpcWebClient::with_config(config(ContentType::GrpcWeb)).unwrap();
        runtime.block_on_with_cx(cx.clone(), async {
            let error = client
                .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                .await
                .unwrap_err();
            assert_eq!(error.code(), expected);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);
impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn cancellation_and_drop_close_the_real_socket_and_release_pool_admission() {
    for mode in ["caller", "consumer", "drop"] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            request(&mut socket);
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
            chunk(&mut socket, &message(b"first"));
            expect_closed(&mut socket);
            let mut replacement = accept(&listener);
            request(&mut replacement);
            fixed(
                &mut replacement,
                200,
                "application/grpc-web",
                "Connection: close\r\n",
                &success(b"healthy"),
            );
        });
        let runtime = runtime(false);
        let driver = runtime.request_cx_with_budget(Budget::INFINITE);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        let mut http = HttpClientConfig::default();
        http.pool_config.max_connections_per_host = 1;
        http.pool_config.max_total_connections = 1;
        let client = GrpcWebClient::with_http_config(http, config(ContentType::GrpcWeb)).unwrap();
        runtime.block_on_with_cx(driver.clone(), async {
            let mut stream = client
                .server_streaming(&owner, &url, Request::new(Bytes::new()), IdentityCodec)
                .await
                .unwrap();
            assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"first");
            let wakes = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&wakes));
            let mut task = Context::from_waker(&waker);
            assert!(stream.poll_message(&mut task).is_pending());
            match mode {
                "caller" => {
                    let before = wakes.0.load(Ordering::SeqCst);
                    owner.cancel_with(CancelKind::User, Some("test owner cancellation"));
                    assert!(
                        wakes.0.load(Ordering::SeqCst) > before,
                        "owner cancellation must wake the parked read"
                    );
                    assert_eq!(stream.message().await.unwrap_err().code(), Code::Cancelled);
                    assert!(stream.message().await.unwrap().is_none());
                }
                "consumer" => {
                    stream.cancel();
                    assert_eq!(stream.terminal_status().unwrap().code(), Code::Cancelled);
                    assert!(stream.message().await.unwrap().is_none());
                    assert!(
                        owner.checkpoint().is_ok(),
                        "consumer cancellation cannot cancel its parent"
                    );
                }
                "drop" => {}
                _ => unreachable!(),
            }
            drop(stream);
            assert_eq!(client.http.pool_stats().total_connections, 0);
            assert!(owner.inner.read().cancel_waker_registrations.is_empty());
            assert!(driver.checkpoint().is_ok());
            let healthy = client
                .unary(&driver, &url, Request::new(Bytes::new()), IdentityCodec)
                .await
                .unwrap();
            assert_eq!(healthy.into_inner().as_ref(), b"healthy");
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn original_deadline_wakes_and_closes_a_parked_native_stream() {
    let (listener, url) = listener();
    let peer = std::thread::spawn(move || {
        let mut socket = accept(&listener);
        request(&mut socket);
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        chunk(&mut socket, &message(b"first"));
        expect_closed(&mut socket);
    });
    let runtime = runtime(false);
    let driver = runtime.request_cx_with_budget(Budget::INFINITE);
    let clock = Arc::new(VirtualClock::starting_at(Time::from_nanos(100)));
    let timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let owner = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(4, 0),
        Budget::INFINITE.with_deadline(Time::from_nanos(110)),
        None,
        driver.io_driver_handle(),
        None,
        Some(timer.clone()),
        None,
    );
    let client = GrpcWebClient::with_config(config(ContentType::GrpcWeb)).unwrap();
    runtime.block_on_with_cx(driver.clone(), async {
        let mut stream = client.server_streaming(&owner, &url, Request::new(Bytes::new()), IdentityCodec).await.unwrap();
        assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"first");
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut task = Context::from_waker(&waker);
        clock.advance(9);
        assert!(stream.poll_message(&mut task).is_pending());
        let before = wakes.0.load(Ordering::SeqCst);
        clock.advance(1);
        assert!(timer.process_timers() > 0);
        assert!(wakes.0.load(Ordering::SeqCst) > before);
        assert!(matches!(stream.poll_message(&mut task), Poll::Ready(Err(status)) if status.code() == Code::DeadlineExceeded));
        assert!(stream.message().await.unwrap().is_none());
        assert_eq!(client.http.pool_stats().total_connections, 0);
        assert!(owner.inner.read().cancel_waker_registrations.is_empty());
    });
    peer.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
}

fn assert_restricted_owner_clock_controls_native_wait(streaming_response: bool) {
    for multithread in [false, true] {
        for cancel in [false, true] {
            let (listener, url) = listener();
            let ready_to_park = Arc::new(AtomicBool::new(false));
            let peer_ready = Arc::clone(&ready_to_park);
            let peer = std::thread::spawn(move || {
                let mut socket = accept(&listener);
                request(&mut socket);
                if streaming_response {
                    socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .unwrap();
                    chunk(&mut socket, &message(b"first"));
                } else {
                    // The partial head supplies a native readiness event after
                    // the peer has observed the request, but cannot complete
                    // the public call. No more peer bytes precede the stop.
                    peer_ready.store(true, Ordering::SeqCst);
                    socket.write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
                    socket.flush().unwrap();
                }
                expect_closed(&mut socket);
                let mut replacement = accept(&listener);
                request(&mut replacement);
                fixed(
                    &mut replacement,
                    200,
                    "application/grpc-web",
                    "Connection: close\r\n",
                    &success(b"healthy"),
                );
                expect_closed(&mut replacement);
            });
            let owner_clock = Arc::new(VirtualClock::starting_at(Time::from_millis(100)));
            let owner_timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&owner_clock));
            let builder = if multithread {
                RuntimeBuilder::new()
                    .worker_threads(2)
                    .with_sharded_state(true)
            } else {
                RuntimeBuilder::current_thread()
            };
            let runtime = builder
                .with_timer_driver(owner_timer.clone())
                .build()
                .unwrap();
            // Obtain the real native owner through the public runtime, then
            // hide TIME without removing its private enforcement clock or IO.
            let owner = runtime.request_cx_with_budget(Budget::INFINITE);
            let owner = {
                let _restriction = owner
                    .restrict::<crate::cx::cap::CapSet<true, false, true, true, true>>()
                    .set_current_restricted();
                Cx::current().unwrap()
            };
            assert!(owner.timer_driver().is_none());
            assert!(owner.has_timer());
            assert!(owner.io_driver_handle().is_some());

            let foreign_clock = Arc::new(VirtualClock::starting_at(Time::from_millis(10_000)));
            let foreign_timer = TimerDriverHandle::with_virtual_clock(Arc::clone(&foreign_clock));
            let driver = Cx::new_with_drivers(
                owner.region_id(),
                TaskId::new_for_test(501, 0),
                Budget::INFINITE,
                None,
                owner.io_driver_handle(),
                None,
                Some(foreign_timer.clone()),
                None,
            );
            let mut bounds = config(ContentType::GrpcWeb);
            bounds.timeout = Duration::from_millis(10);
            let mut http = HttpClientConfig::default();
            http.pool_config.max_connections_per_host = 1;
            http.pool_config.max_total_connections = 1;
            let client = GrpcWebClient::with_http_config(http, bounds).unwrap();
            let (parked_tx, parked_rx) = mpsc::channel::<(usize, Waker)>();
            let phase = Arc::new(AtomicUsize::new(0));
            let interrupt_phase = Arc::clone(&phase);
            let interrupt_owner = owner.clone();
            let interrupt_timer = owner_timer.clone();
            let interrupt = std::thread::spawn(move || {
                for expected_phase in 0..3 {
                    let (observed_phase, waker) = parked_rx
                        .recv_timeout(Duration::from_secs(3))
                        .expect("native call must report Pending at each clock boundary");
                    assert_eq!(observed_phase, expected_phase);
                    match expected_phase {
                        0 => {
                            // Crossing a timeout on the unrelated poller's
                            // clock cannot expire this owner's call.
                            foreign_clock.advance(20_000_000);
                            let _ = foreign_timer.process_timers();
                        }
                        1 => {
                            owner_clock.advance(9_000_000);
                            let _ = interrupt_timer.process_timers();
                        }
                        2 => {
                            if cancel {
                                interrupt_owner
                                    .cancel_with(CancelKind::User, Some("owner clock native wait"));
                            } else {
                                owner_clock.advance(1_000_000);
                                let _ = interrupt_timer.process_timers();
                            }
                            // No manual wake here: the explicit owner's
                            // deadline or cancellation must wake the native
                            // executor while the peer remains silent.
                            break;
                        }
                        _ => unreachable!(),
                    }
                    interrupt_phase.store(expected_phase + 1, Ordering::SeqCst);
                    waker.wake();
                }
            });
            runtime.block_on_with_cx(driver.clone(), async {
                let mut wait = Box::pin(async {
                    let mut stream = client
                        .server_streaming(&owner, &url, Request::new(Bytes::new()), IdentityCodec)
                        .await?;
                    assert!(streaming_response, "peer withheld the complete response head");
                    assert_eq!(stream.message().await.unwrap().unwrap().as_ref(), b"first");
                    ready_to_park.store(true, Ordering::SeqCst);
                    let result = stream.message().await;
                    let status = result.as_ref().unwrap_err();
                    assert_eq!(stream.terminal_status().unwrap().code(), status.code());
                    assert!(stream.message().await.unwrap().is_none());
                    result
                });
                let mut announced_phase = usize::MAX;
                let result = poll_fn(|task| match wait.as_mut().poll(task) {
                    Poll::Pending => {
                        let current_phase = phase.load(Ordering::SeqCst);
                        if ready_to_park.load(Ordering::SeqCst) && announced_phase != current_phase {
                            announced_phase = current_phase;
                            parked_tx.send((current_phase, task.waker().clone())).unwrap();
                        }
                        Poll::Pending
                    }
                    Poll::Ready(result) => Poll::Ready(result),
                })
                .await;
                drop(wait);
                let status = result.unwrap_err();
                assert_eq!(
                    status.code(),
                    if cancel {
                        Code::Cancelled
                    } else {
                        Code::DeadlineExceeded
                    },
                );
                assert_eq!(client.http.pool_stats().total_connections, 0);
                assert!(owner.inner.read().cancel_waker_registrations.is_empty());
                assert_eq!(owner_timer.pending_count(), 0);
                assert!(driver.checkpoint().is_ok());
                if !cancel {
                    assert!(
                        owner.checkpoint().is_ok(),
                        "call timeout cannot cancel its parent"
                    );
                }
                assert!(owner.timer_driver().is_none(), "TIME must remain restricted");
                let healthy_owner = runtime.request_cx_with_budget(Budget::INFINITE);
                let healthy = client
                    .unary(&healthy_owner, &url, Request::new(Bytes::new()), IdentityCodec)
                    .await
                    .unwrap();
                assert_eq!(healthy.into_inner().as_ref(), b"healthy");
                assert_eq!(client.http.pool_stats().connections_created, 2);
                assert_eq!(client.http.pool_stats().total_connections, 0);
            });
            interrupt.join().unwrap();
            peer.join().unwrap();
            assert!(driver.inner.read().cancel_waker_registrations.is_empty());
            assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
            assert!(runtime.is_quiescent());
            assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
        }
    }
}

#[test]
fn restricted_owner_clock_controls_parked_native_call_setup() {
    assert_restricted_owner_clock_controls_native_wait(false);
}

#[test]
fn restricted_owner_clock_controls_parked_native_response_stream() {
    assert_restricted_owner_clock_controls_native_wait(true);
}

#[test]
fn message_and_trailer_limits_reject_the_prefix_before_waiting_for_payload() {
    for (prefix, limit) in [(vec![0, 0, 0, 0, 9], 8), (vec![0x80, 0, 0, 0x08, 0], 4096)] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            request(&mut socket);
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/grpc-web\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
            chunk(&mut socket, &prefix);
            // No payload or HTTP EOF is ever sent.
            expect_closed(&mut socket);
        });
        let runtime = runtime(false);
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let client = GrpcWebClient::with_config(GrpcWebClientConfig {
            max_recv_message_size: limit,
            max_metadata_size: 1024,
            ..config(ContentType::GrpcWeb)
        })
        .unwrap();
        runtime.block_on_with_cx(cx.clone(), async {
            let mut stream = client
                .server_streaming(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                .await
                .unwrap();
            assert_eq!(
                stream.message().await.unwrap_err().code(),
                Code::ResourceExhausted
            );
            assert_eq!(client.http.pool_stats().total_connections, 0);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn text_truncation_and_aggregate_wire_body_limit_fail_closed() {
    let valid = base64::engine::general_purpose::STANDARD.encode(success(b"first"));
    for (body, body_limit, expected) in [
        (format!("{valid}A").into_bytes(), 1024, Code::Internal),
        (b"!invalid!".to_vec(), 1024, Code::Internal),
        (valid.into_bytes(), 16, Code::ResourceExhausted),
    ] {
        let (listener, url) = listener();
        let peer = std::thread::spawn(move || {
            let mut socket = accept(&listener);
            request(&mut socket);
            fixed(
                &mut socket,
                200,
                "application/grpc-web-text",
                "Connection: close\r\n",
                &body,
            );
        });
        let runtime = runtime(false);
        let cx = runtime.request_cx_with_budget(Budget::INFINITE);
        let client = GrpcWebClient::with_config(GrpcWebClientConfig {
            max_body_size: body_limit,
            ..config(ContentType::GrpcWebText)
        })
        .unwrap();
        runtime.block_on_with_cx(cx.clone(), async {
            let error = client
                .unary(&cx, &url, Request::new(Bytes::new()), IdentityCodec)
                .await
                .unwrap_err();
            assert_eq!(error.code(), expected);
        });
        peer.join().unwrap();
        assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
    }
}

#[test]
fn request_bounds_reserved_metadata_and_expired_calls_fail_before_connect() {
    let (listener, url) = listener();
    let runtime = runtime(false);
    let cx = runtime.request_cx_with_budget(Budget::INFINITE);
    let client = GrpcWebClient::with_config(GrpcWebClientConfig {
        max_send_message_size: 2,
        ..config(ContentType::GrpcWeb)
    })
    .unwrap();
    runtime.block_on_with_cx(cx.clone(), async {
        assert_eq!(
            client
                .unary(
                    &cx,
                    &url,
                    Request::new(Bytes::from_static(b"large")),
                    IdentityCodec
                )
                .await
                .unwrap_err()
                .code(),
            Code::ResourceExhausted
        );
        for (key, value) in [
            ("content-length", "0"),
            ("grpc-timeout", "invalid"),
            ("grpc-encoding", "gzip"),
        ] {
            let mut metadata = Metadata::new();
            assert!(metadata.insert(key, value));
            let error = client
                .unary(
                    &cx,
                    &url,
                    Request::with_metadata(Bytes::new(), metadata),
                    IdentityCodec,
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), Code::InvalidArgument);
        }
        let mut metadata = Metadata::new();
        assert!(metadata.insert("grpc-timeout", "0n"));
        let error = client
            .unary(
                &cx,
                &url,
                Request::with_metadata(Bytes::new(), metadata),
                IdentityCodec,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), Code::DeadlineExceeded);
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(3)));
}
