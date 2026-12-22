//! Native request-stream journeys over one multiplexed connection.

use super::*;
use crate::channel::mpsc;
use std::marker::PhantomPinned;

#[derive(Default)]
struct SourceStats {
    polls: AtomicUsize,
    pending: AtomicUsize,
    yielded: AtomicUsize,
    drops: AtomicUsize,
}

// A real bounded producer, deliberately !Unpin. The mutex lets its pinned
// poll method access the channel without projecting or moving the receiver.
struct ProbeSource {
    cx: Cx,
    receiver: Mutex<mpsc::Receiver<Result<Bytes, Status>>>,
    stats: Arc<SourceStats>,
    advance: Option<Arc<crate::time::VirtualClock>>,
    _pin: PhantomPinned,
}

impl Streaming for ProbeSource {
    type Message = Bytes;

    fn poll_next(
        self: Pin<&mut Self>,
        task: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, Status>>> {
        let this = self.as_ref().get_ref();
        assert_eq!(Cx::current().unwrap().task_id(), this.cx.task_id());
        this.stats.polls.fetch_add(1, Ordering::SeqCst);
        match lock_unpoisoned(&this.receiver).poll_recv(&this.cx, task) {
            Poll::Pending => {
                this.stats.pending.fetch_add(1, Ordering::SeqCst);
                Poll::Pending
            }
            Poll::Ready(Ok(message)) => {
                this.stats.yielded.fetch_add(1, Ordering::SeqCst);
                if let Some(clock) = &this.advance {
                    clock.advance(10);
                }
                Poll::Ready(Some(message))
            }
            Poll::Ready(Err(mpsc::RecvError::Disconnected)) => Poll::Ready(None),
            Poll::Ready(Err(error)) => panic!("producer polled after owner stop: {error}"),
        }
    }
}

impl Drop for ProbeSource {
    fn drop(&mut self) {
        assert_eq!(Cx::current().unwrap().task_id(), self.cx.task_id());
        self.stats.drops.fetch_add(1, Ordering::SeqCst);
    }
}

fn producer(
    cx: &Cx,
) -> (mpsc::Sender<Result<Bytes, Status>>, ProbeSource, Arc<SourceStats>) {
    let (sender, receiver) = mpsc::channel(8);
    let stats = Arc::new(SourceStats::default());
    let source = ProbeSource {
        cx: cx.clone(),
        receiver: Mutex::new(receiver),
        stats: Arc::clone(&stats),
        advance: None,
        _pin: PhantomPinned,
    };
    (sender, source, stats)
}

fn request_head(peer: &mut Peer, expected: u32) -> Vec<Header> {
    match peer.event() {
        ReceivedFrame::Headers {
            stream_id,
            headers,
            end_stream: false,
        } if stream_id == expected => headers,
        event => panic!("expected open request {expected}, got {event:?}"),
    }
}

fn response_head(peer: &mut Peer, id: u32, headers: Vec<Header>) {
    peer.connection.send_headers(id, headers, false).unwrap();
    peer.flush();
}

fn response_data(peer: &mut Peer, id: u32, data: Bytes) {
    peer.connection.send_data(id, data, false).unwrap();
    peer.flush();
}

fn response_end(peer: &mut Peer, id: u32, trailers: Vec<Header>) {
    peer.connection.send_headers(id, trailers, true).unwrap();
    peer.flush();
}

fn upload_until(peer: &mut Peer, expected: u32, length: Option<usize>) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        match peer.event() {
            ReceivedFrame::Data {
                stream_id,
                data,
                end_stream,
            } if stream_id == expected => {
                bytes.extend_from_slice(&data);
                if let Some(length) = length {
                    assert!(
                        !end_stream,
                        "producer was half-closed before the peer's reply"
                    );
                    assert!(bytes.len() <= length);
                    if bytes.len() == length {
                        return bytes;
                    }
                } else if end_stream {
                    return bytes;
                }
            }
            event => panic!("unexpected upload event: {event:?}"),
        }
    }
}

fn reset_after_data(peer: &mut Peer, expected: u32) -> usize {
    let mut bytes = 0;
    loop {
        match peer.event() {
            ReceivedFrame::Data {
                stream_id,
                data,
                end_stream: false,
            } if stream_id == expected => {
                bytes += data.len();
            }
            ReceivedFrame::Reset {
                stream_id,
                error_code: ErrorCode::Cancel,
            } if stream_id == expected => return bytes,
            event => panic!("expected isolated reset for {expected}, got {event:?}"),
        }
    }
}

async fn wait_pending<T>(driver: &mut Pin<Box<Http2SessionDriver<T>>>, stats: &SourceStats)
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    drive(
        driver,
        std::future::poll_fn(|task| {
            if stats.pending.load(Ordering::SeqCst) != 0 {
                Poll::Ready(())
            } else {
                task.waker().wake_by_ref();
                Poll::Pending
            }
        }),
    )
    .await;
}

struct RestrictedSource {
    callbacks: RestrictedCallbacks,
    sent: bool,
}

impl Streaming for RestrictedSource {
    type Message = Bytes;

    fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Bytes, Status>>> {
        self.callbacks.observe(8);
        if std::mem::replace(&mut self.get_mut().sent, true) {
            Poll::Ready(None)
        } else {
            Poll::Ready(Some(Ok(Bytes::from_static(b"restricted"))))
        }
    }
}

impl Drop for RestrictedSource {
    fn drop(&mut self) {
        self.callbacks.observe(16);
    }
}

#[test]
fn restrictions_survive_unpolled_drop_and_both_streaming_handoffs() {
    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        for id in [1, 3, 5] {
            let request = peer.requests(1).pop().unwrap();
            assert_eq!(request.id, id);
            assert_eq!(request.body.as_slice(), framed(b"restricted").as_ref());
            peer.echo(request);
        }
        peer.closed();
    });
    run_native(2, move |owner, caller, foreign| async move {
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
        let source = || {
            Request::new(RestrictedSource {
                callbacks: callbacks.clone(),
                sent: false,
            })
        };
        foreign.cancel_with(CancelKind::User, Some("unrelated poller"));

        // No start poll ever runs. A later, privileged drop must still see
        // the restrictions in force when the producer changed hands.
        let abandoned = {
            let _poller = foreign.restrict::<IoTime>().set_current_restricted();
            client.bidi_streaming_on_session(&caller, &session, PATH, source())
        };
        drop(abandoned);
        assert_eq!(callbacks.observed.swap(0, Ordering::SeqCst), 16);

        // Set up under a restricted poller, then drive all transport and
        // response work from the broad runtime root.
        let mut start = Box::pin(client.server_streaming_on_session(
            &caller,
            &session,
            PATH,
            Request::new(Bytes::from_static(b"restricted")),
        ));
        first_poll_restricted(start.as_mut(), &foreign).await;
        let mut stream = drive(&mut driver, start).await.unwrap();
        let message = drive(&mut driver, stream.message()).await.unwrap().unwrap();
        assert_eq!(message.as_ref(), b"restricted");
        assert!(
            drive(&mut driver, stream.message())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(callbacks.observed.swap(0, Ordering::SeqCst), 7);

        let mut start =
            Box::pin(client.bidi_streaming_on_session(&caller, &session, PATH, source()));
        first_poll_restricted(start.as_mut(), &foreign).await;
        let mut stream = drive(&mut driver, start).await.unwrap();
        let message = drive(&mut driver, stream.message()).await.unwrap().unwrap();
        assert_eq!(message.as_ref(), b"restricted");
        assert!(
            drive(&mut driver, stream.message())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(callbacks.observed.swap(0, Ordering::SeqCst), 31);

        // This time only the constructor is restricted. The wrapper must
        // preserve that authority through the nested bidi call and decoding.
        let start = {
            let _poller = foreign.restrict::<IoTime>().set_current_restricted();
            client.client_streaming_on_session(&caller, &session, PATH, source())
        };
        let response = drive(&mut driver, start).await.unwrap();
        assert_eq!(response.into_inner().as_ref(), b"restricted");
        assert_eq!(callbacks.observed.load(Ordering::SeqCst), 31);
        assert_eq!(Cx::current().unwrap().task_id(), owner.task_id());
        assert_eq!(Cx::current().unwrap().runtime_mask, owner.runtime_mask);
        assert!(!caller.is_cancel_requested());
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
}

#[test]
fn bidi_responses_precede_upload_and_parked_producer_allows_a_unary_sibling() {
    for workers in [1, 2] {
        let (listener, address) = listener();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let headers = request_head(&mut peer, 1);
            assert!(!headers.iter().any(|header| header.name == "content-length"));
            assert!(headers.iter().any(|header| header.name == "x-owner"));
            let mut headers = grpc_headers();
            headers.push(Header::new("x-initial", "ready"));
            response_head(&mut peer, 1, headers);
            response_data(&mut peer, 1, framed(b"ready"));

            assert_eq!(
                upload_until(&mut peer, 1, Some(10)),
                framed(b"first").as_ref()
            );
            response_data(&mut peer, 1, framed(b"first"));
            let sibling = peer.requests(1).pop().unwrap();
            assert_eq!(sibling.id, 3);
            peer.echo(sibling);
            assert_eq!(upload_until(&mut peer, 1, None), framed(b"second").as_ref());
            response_data(&mut peer, 1, framed(b"second"));
            response_end(
                &mut peer,
                1,
                vec![
                    Header::new("grpc-status", "0"),
                    Header::new("x-terminal-bin", "AQID"),
                ],
            );
            peer.closed();
        });
        run_native(workers, move |owner, caller, sibling| async move {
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
            let mut client = GrpcClient::with_codec(
                channel.clone(),
                OwnerCodec {
                    owner: caller.task_id(),
                    calls: Arc::clone(&calls),
                },
            );
            client.add_interceptor(OwnerInterceptor(caller.task_id()));
            let mut sibling_client = GrpcClient::new(channel);
            let (sender, source, stats) = producer(&caller);
            let mut response = drive(
                &mut driver,
                client.bidi_streaming_on_session(&caller, &session, PATH, Request::new(source)),
            )
            .await
            .unwrap();
            wait_pending(&mut driver, &stats).await;
            assert_eq!(stats.yielded.load(Ordering::SeqCst), 0);
            assert!(matches!(
                response.initial_metadata().get("x-initial"),
                Some(MetadataValue::Ascii(value)) if value == "ready"
            ));
            assert_eq!(
                drive(&mut driver, response.message()).await.unwrap().unwrap().as_ref(),
                b"ready",
            );
            sender.try_send(Ok(Bytes::from_static(b"first"))).unwrap();
            assert_eq!(
                drive(&mut driver, response.message()).await.unwrap().unwrap().as_ref(),
                b"first",
            );
            let reply = drive(
                &mut driver,
                sibling_client.unary_on_session(
                    &sibling,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"alive")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(reply.into_inner().as_ref(), b"alive");
            assert_eq!(stats.drops.load(Ordering::SeqCst), 0);
            sender.try_send(Ok(Bytes::from_static(b"second"))).unwrap();
            drop(sender);
            assert_eq!(
                drive(&mut driver, response.message()).await.unwrap().unwrap().as_ref(),
                b"second",
            );
            assert!(drive(&mut driver, response.message()).await.unwrap().is_none());
            assert_eq!(response.terminal_status().unwrap().code(), Code::Ok);
            assert!(matches!(
                response.trailing_metadata().unwrap().get("x-terminal-bin"),
                Some(MetadataValue::Binary(value)) if value.as_ref() == [1, 2, 3]
            ));
            assert_eq!(stats.yielded.load(Ordering::SeqCst), 2);
            assert_eq!(stats.drops.load(Ordering::SeqCst), 1);
            assert_eq!(calls.load(Ordering::SeqCst), 5);
            assert!(caller.inner.read().cancel_waker_registrations.is_empty());
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[test]
fn flow_blocked_upload_keeps_siblings_live_and_early_error_retires_the_producer() {
    for workers in [1, 2] {
        let (listener, address) = listener();
        let (blocked, mut observed) = crate::channel::oneshot::channel();
        let peer = std::thread::spawn(move || {
            let mut settings = Settings::server();
            settings.initial_window_size = 8;
            let mut peer = Peer::with_settings(listener, settings);
            request_head(&mut peer, 1);
            peer.connection.defer_stream_receive_window(1).unwrap();
            response_head(&mut peer, 1, grpc_headers());
            response_data(&mut peer, 1, framed(b"ready"));
            assert_eq!(upload_until(&mut peer, 1, Some(8)).len(), 8);
            blocked.send_blocking(()).unwrap();
            let sibling = peer.requests(1).pop().unwrap();
            assert_eq!(sibling.id, 3);
            peer.echo(sibling);
            response_end(
                &mut peer,
                1,
                vec![
                    Header::new("grpc-status", "7"),
                    Header::new("grpc-message", "upload%20refused"),
                    Header::new("grpc-status-details-bin", "AQID"),
                ],
            );
            assert_eq!(reset_after_data(&mut peer, 1), 0);
            peer.closed();
        });
        run_native(workers, move |owner, caller, sibling| async move {
            let url = format!("http://{address}");
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .connect_session(&owner, &url, session_config())
                .await
                .unwrap();
            let mut driver = Box::pin(driver);
            let channel = Channel::builder(&url)
                .timeout(WATCHDOG)
                .max_send_message_size(64)
                .connect()
                .await
                .unwrap();
            let mut client = GrpcClient::new(channel);
            let (sender, source, stats) = producer(&caller);
            for _ in 0..3 {
                sender.try_send(Ok(Bytes::from(vec![b'x'; 32]))).unwrap();
            }
            let mut response = drive(
                &mut driver,
                client.bidi_streaming_on_session(&caller, &session, PATH, Request::new(source)),
            )
            .await
            .unwrap();
            drive(&mut driver, observed.recv(&owner)).await.unwrap();
            assert_eq!(stats.yielded.load(Ordering::SeqCst), 1);
            assert_eq!(
                drive(&mut driver, response.message()).await.unwrap().unwrap().as_ref(),
                b"ready",
            );
            let reply = drive(
                &mut driver,
                client.unary_on_session(
                    &sibling,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"ok")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(reply.into_inner().as_ref(), b"ok");
            let status = drive(&mut driver, response.message()).await.unwrap_err();
            assert_eq!(status.code(), Code::PermissionDenied);
            assert_eq!(status.message(), "upload refused");
            assert_eq!(status.details().unwrap().as_ref(), &[1, 2, 3]);
            assert_eq!(stats.yielded.load(Ordering::SeqCst), 1);
            assert_eq!(stats.drops.load(Ordering::SeqCst), 1);
            assert!(sender.try_send(Ok(Bytes::new())).is_err());
            assert!(!session.is_closed());
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[test]
fn client_streaming_half_close_validates_cardinality_and_terminal_status() {
    for (messages, terminal, expected) in [
        (0, Some("0"), Some(Code::Internal)),
        (1, Some("0"), None),
        (2, Some("0"), Some(Code::Internal)),
        (1, Some("10"), Some(Code::Aborted)),
        (1, None, Some(Code::Unknown)),
    ] {
        let (listener, address) = listener();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            let request = peer.requests(1).pop().unwrap();
            let mut upload = framed(b"").to_vec();
            upload.extend_from_slice(&framed(b"abc"));
            assert_eq!(request.body, upload);
            let mut body = Vec::new();
            for _ in 0..messages {
                body.extend_from_slice(&framed(b"sum"));
            }
            let mut headers = grpc_headers();
            headers.push(Header::new("x-both", "head"));
            let trailers = terminal.map_or_else(Vec::new, |code| {
                vec![
                    Header::new("grpc-status", code),
                    Header::new("x-both", "tail"),
                    Header::new("x-result-bin", "AAEC"),
                ]
            });
            peer.reply(request.id, headers, Bytes::from(body), trailers);
            let sibling = peer.requests(1).pop().unwrap();
            assert_eq!(sibling.id, 3);
            peer.echo(sibling);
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
                .connect()
                .await
                .unwrap();
            let mut client = GrpcClient::new(channel);
            let (mut sender, source) =
                crate::grpc::native_upload::native_request_channel(&caller, 2).unwrap();
            sender.try_send(Bytes::new()).unwrap();
            sender.try_send(Bytes::from_static(b"abc")).unwrap();
            sender.close().unwrap();
            let result = drive(
                &mut driver,
                client.client_streaming_on_session(&caller, &session, PATH, Request::new(source)),
            )
            .await;
            match expected {
                Some(expected) => assert_eq!(result.unwrap_err().code(), expected),
                None => {
                    let result = result.unwrap();
                    assert_eq!(result.get_ref().as_ref(), b"sum");
                    let repeated = result
                        .metadata()
                        .iter()
                        .filter_map(|(name, value)| match (name, value) {
                            ("x-both", MetadataValue::Ascii(value)) => Some(value.as_str()),
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    assert_eq!(repeated, ["head", "tail"]);
                    assert!(matches!(
                        result.metadata().get("x-result-bin"),
                        Some(MetadataValue::Binary(value)) if value.as_ref() == [0, 1, 2]
                    ));
                }
            }
            assert!(sender.is_closed());
            let reply = drive(
                &mut driver,
                client.unary_on_session(
                    &sibling,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"alive")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(reply.into_inner().as_ref(), b"alive");
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    ProducerBeforeHeaders,
    Producer,
    MessageLimit,
    AggregateLimit,
    Cancel,
    Deadline,
    ProducerDeadline,
}

#[test]
fn upload_errors_cancel_and_deadlines_reset_only_the_owning_stream() {
    for fault in [
        Fault::ProducerBeforeHeaders,
        Fault::Producer,
        Fault::MessageLimit,
        Fault::AggregateLimit,
        Fault::Cancel,
        Fault::Deadline,
        Fault::ProducerDeadline,
    ] {
        let (listener, address) = listener();
        let peer = std::thread::spawn(move || {
            let mut peer = Peer::accept(listener);
            request_head(&mut peer, 1);
            if !matches!(fault, Fault::ProducerBeforeHeaders) {
                response_head(&mut peer, 1, grpc_headers());
            }
            let bytes = reset_after_data(&mut peer, 1);
            if matches!(fault, Fault::AggregateLimit) {
                assert_eq!(bytes, 30);
            } else {
                assert_eq!(bytes, 0, "rejected messages must never enter DATA framing");
            }
            let sibling = peer.requests(1).pop().unwrap();
            assert_eq!(sibling.id, 3);
            peer.echo(sibling);
            peer.closed();
        });
        run_native(2, move |owner, native_cx, sibling| async move {
            let url = format!("http://{address}");
            let (session, driver) = Http2Client::new()
                .timeout(WATCHDOG)
                .max_request_body(32)
                .connect_session(&owner, &url, session_config())
                .await
                .unwrap();
            let mut driver = Box::pin(driver);
            let channel = Channel::builder(&url)
                .timeout(WATCHDOG)
                .max_send_message_size(64)
                .connect()
                .await
                .unwrap();
            let mut client = GrpcClient::new(channel);
            let (timed, clock, timer) = virtual_owner(940);
            let cx = if matches!(fault, Fault::Deadline | Fault::ProducerDeadline) {
                timed
            } else {
                native_cx
            };
            let (sender, mut source, stats) = producer(&cx);
            if matches!(fault, Fault::ProducerDeadline) {
                source.advance = Some(Arc::clone(&clock));
            }
            let mut request = Request::new(source);
            if matches!(fault, Fault::Deadline | Fault::ProducerDeadline) {
                assert!(request.metadata_mut().insert("grpc-timeout", "10n"));
            }
            if matches!(fault, Fault::ProducerBeforeHeaders) {
                sender
                    .try_send(Err(Status::with_details(
                        Code::Aborted,
                        "source refused",
                        Bytes::from_static(b"details"),
                    )))
                    .unwrap();
            }
            let opened = drive(
                &mut driver,
                client.bidi_streaming_on_session(&cx, &session, PATH, request),
            )
            .await;
            let (status, expected) = if matches!(fault, Fault::ProducerBeforeHeaders) {
                (opened.unwrap_err(), Code::Aborted)
            } else {
                let mut response = opened.unwrap();
                wait_pending(&mut driver, &stats).await;
                let expected = match fault {
                    Fault::ProducerBeforeHeaders => unreachable!("handled before headers"),
                    Fault::Producer => {
                        sender
                            .try_send(Err(Status::with_details(
                                Code::Aborted,
                                "source refused",
                                Bytes::from_static(b"details"),
                            )))
                            .unwrap();
                        Code::Aborted
                    }
                    Fault::MessageLimit => {
                        sender.try_send(Ok(Bytes::from(vec![b'x'; 65]))).unwrap();
                        Code::ResourceExhausted
                    }
                    Fault::AggregateLimit => {
                        for _ in 0..3 {
                            sender.try_send(Ok(Bytes::from_static(b"0123456789"))).unwrap();
                        }
                        Code::ResourceExhausted
                    }
                    Fault::Cancel => {
                        let cancelled = cx.clone();
                        std::thread::spawn(move || {
                            cancelled.cancel_with(CancelKind::User, Some("stop shared upload"));
                        })
                        .join()
                        .unwrap();
                        Code::Cancelled
                    }
                    Fault::Deadline => {
                        clock.advance(10);
                        assert!(timer.process_timers() > 0);
                        Code::DeadlineExceeded
                    }
                    Fault::ProducerDeadline => {
                        sender.try_send(Ok(Bytes::from_static(b"late"))).unwrap();
                        Code::DeadlineExceeded
                    }
                };
                let status = drive(&mut driver, response.message()).await.unwrap_err();
                assert!(response.message().await.unwrap().is_none());
                (status, expected)
            };
            assert_eq!(status.code(), expected, "{fault:?}");
            if matches!(fault, Fault::ProducerBeforeHeaders | Fault::Producer) {
                assert_eq!(status.message(), "source refused");
                assert_eq!(status.details().unwrap().as_ref(), b"details");
            }
            let reply = drive(
                &mut driver,
                client.unary_on_session(
                    &sibling,
                    &session,
                    PATH,
                    Request::new(Bytes::from_static(b"alive")),
                ),
            )
            .await
            .unwrap();
            assert_eq!(reply.into_inner().as_ref(), b"alive");
            assert_eq!(stats.drops.load(Ordering::SeqCst), 1);
            assert!(cx.inner.read().cancel_waker_registrations.is_empty());
            assert!(timer.is_empty());
            assert!(!session.is_closed());
            session.close();
            driver.await.unwrap();
        });
        peer.join().unwrap();
    }
}

#[test]
fn unpolled_and_refused_starts_drop_the_source_under_its_owner_without_sending() {
    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        let request = peer.requests(1).pop().unwrap();
        assert_eq!(request.id, 1, "abandoned starts must not open HTTP/2 streams");
        peer.echo(request);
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
            .connect()
            .await
            .unwrap();
        let mut client = GrpcClient::new(channel);
        let (_, source, stats) = producer(&caller);
        drop(client.bidi_streaming_on_session(&caller, &session, PATH, Request::new(source)));
        assert_eq!(stats.polls.load(Ordering::SeqCst), 0);
        assert_eq!(stats.drops.load(Ordering::SeqCst), 1);
        let (_, source, stats) = producer(&caller);
        drop(client.client_streaming_on_session(
            &caller,
            &session,
            PATH,
            Request::new(source),
        ));
        assert_eq!(stats.polls.load(Ordering::SeqCst), 0);
        assert_eq!(stats.drops.load(Ordering::SeqCst), 1);
        let (_, source, stats) = producer(&caller);
        assert_eq!(
            client
                .bidi_streaming_on_session(
                    &caller,
                    &session,
                    "/test.SharedSession/Upload#invalid",
                    Request::new(source),
                )
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument,
        );
        assert_eq!(stats.polls.load(Ordering::SeqCst), 0);
        assert_eq!(stats.drops.load(Ordering::SeqCst), 1);
        let reply = drive(
            &mut driver,
            client.unary_on_session(
                &sibling,
                &session,
                PATH,
                Request::new(Bytes::from_static(b"alive")),
            ),
        )
        .await
        .unwrap();
        assert_eq!(reply.into_inner().as_ref(), b"alive");
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
}

#[cfg(feature = "compression")]
#[test]
fn each_upload_message_uses_negotiated_compression_independently() {
    let (listener, address) = listener();
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept(listener);
        let request = peer.requests(1).pop().unwrap();
        assert!(
            request
                .headers
                .iter()
                .any(|header| header.name == "grpc-encoding" && header.value == "gzip")
        );
        let mut rest = request.body.as_slice();
        for expected in [b"".as_slice(), b"compressed message".as_slice()] {
            assert_eq!(rest[0], 1);
            let length = u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
            let decoded = crate::grpc::codec::gzip_frame_decompress(
                Bytes::copy_from_slice(&rest[5..5 + length]),
                64,
            )
            .unwrap();
            assert_eq!(decoded.as_ref(), expected);
            rest = &rest[5 + length..];
        }
        assert!(rest.is_empty());
        peer.reply(
            request.id,
            grpc_headers(),
            framed(b"accepted"),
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
            .max_send_message_size(64)
            .max_recv_message_size(64)
            .connect()
            .await
            .unwrap();
        let mut client = GrpcClient::new(channel);
        let (sender, source, stats) = producer(&caller);
        sender.try_send(Ok(Bytes::new())).unwrap();
        sender
            .try_send(Ok(Bytes::from_static(b"compressed message")))
            .unwrap();
        drop(sender);
        let reply = drive(
            &mut driver,
            client.client_streaming_on_session(&caller, &session, PATH, Request::new(source)),
        )
        .await
        .unwrap();
        assert_eq!(reply.into_inner().as_ref(), b"accepted");
        assert_eq!(stats.yielded.load(Ordering::SeqCst), 2);
        assert_eq!(stats.drops.load(Ordering::SeqCst), 1);
        session.close();
        driver.await.unwrap();
    });
    peer.join().unwrap();
}
