//! Public discovery refreshes against the existing native HTTP/2 peer fixture.

use super::*;
use crate::service::{Change, Discover};
use std::hash::Hash;
use std::sync::atomic::AtomicBool;
use std::task::{Wake, Waker};

struct Source<K> {
    keys: Mutex<Vec<K>>,
    polls: AtomicUsize,
    fail: AtomicBool,
}

impl<K> Source<K> {
    fn new(keys: Vec<K>) -> Self {
        Self {
            keys: Mutex::new(keys),
            polls: AtomicUsize::new(0),
            fail: AtomicBool::new(false),
        }
    }

    fn replace(&self, keys: Vec<K>) {
        *lock_unpoisoned(&self.keys) = keys;
    }
}

impl<K: Clone + Eq + Hash + fmt::Debug> Discover for Source<K> {
    type Key = K;
    type Error = std::io::Error;

    fn poll_discover(&self) -> Result<Vec<Change<K>>, Self::Error> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) {
            Err(std::io::Error::other("discovery temporarily unavailable"))
        } else {
            // Deliberately no deltas: adapters must reconcile the complete
            // snapshot after a previously failed channel factory consumed it.
            Ok(Vec::new())
        }
    }

    fn endpoints(&self) -> Vec<K> {
        lock_unpoisoned(&self.keys).clone()
    }
}

async fn lazy_channel(key: u16) -> Result<Channel, Status> {
    Channel::builder(format!("http://127.0.0.1:{}", 50_000 + key))
        .reuse_connections(1)
        .unary_admission(UnaryAdmissionLimits::new(NonZeroUsize::new(1).unwrap(), 1).unwrap())
        .connect()
        .await
        .map_err(|error| error.into_status())
}

fn error_code<E: fmt::Debug>(error: GrpcDiscoveryError<E>) -> Code {
    match error {
        GrpcDiscoveryError::Status(status) => status.code(),
        other => panic!("expected typed admission status, got {other:?}"),
    }
}

#[test]
fn discovery_snapshot_validation_is_atomic_and_retains_channel_identity() {
    let runtime = runtime(1);
    runtime.block_on(Box::pin(async {
        let cx = Cx::current().unwrap();
        let source = Source::new(vec![1_u16, 2]);
        let set = DiscoveredChannel::new();
        let first = assert_send(set.refresh_from_discover(&cx, &source, lazy_channel))
            .await
            .unwrap();
        assert_eq!((first.added, first.removed, first.endpoint_count), (2, 0, 2));
        let retained = set.endpoint(&1).unwrap();
        let generation = set.generation();
        source.replace(vec![1, 1]);
        let called = AtomicUsize::new(0);
        let error = set
            .refresh_from_discover(&cx, &source, |key| {
                called.fetch_add(1, Ordering::SeqCst);
                lazy_channel(key)
            })
            .await
            .unwrap_err();
        assert_eq!(error_code(error), Code::InvalidArgument);
        assert_eq!(called.load(Ordering::SeqCst), 0);
        assert_eq!(set.endpoints(), vec![1, 2]);
        assert_eq!(set.generation(), generation);

        source.replace((0..=u16::try_from(MAX_BALANCED_ENDPOINTS).unwrap()).collect());
        assert_eq!(
            error_code(
                set.refresh_from_discover(&cx, &source, lazy_channel)
                    .await
                    .unwrap_err()
            ),
            Code::InvalidArgument
        );
        source.replace(vec![1, 3]);
        assert_eq!(
            error_code(
                set.refresh_from_discover(&cx, &source, |_| async {
                    Channel::connect("http://loopback:50051")
                        .await
                        .map_err(|error| error.into_status())
                })
                .await
                .unwrap_err()
            ),
            Code::InvalidArgument
        );
        assert_eq!(set.endpoints(), vec![1, 2]);
        assert_eq!(set.generation(), generation);

        source.fail.store(true, Ordering::SeqCst);
        assert!(matches!(
            set.refresh_from_discover(&cx, &source, lazy_channel).await,
            Err(GrpcDiscoveryError::Discovery(_))
        ));
        source.fail.store(false, Ordering::SeqCst);
        source.replace(vec![1, 3, 4]);
        assert_eq!(
            error_code(
                set.refresh_from_discover(&cx, &source, |key| async move {
                    if key == 4 {
                        Err(Status::unavailable("channel construction refused"))
                    } else {
                        lazy_channel(key).await
                    }
                })
                .await
                .unwrap_err()
            ),
            Code::Unavailable
        );
        assert_eq!(set.endpoints(), vec![1, 2]);
        assert!(set.endpoint(&3).is_none(), "no partial factory publication");

        source.replace(vec![2, 1, 3]);
        let update = set
            .refresh_from_discover(&cx, &source, |key| {
                assert_eq!(key, 3, "retained channels never rerun the factory");
                // Reentrant snapshot access proves factory code has no
                // publication lock held around it.
                assert_eq!(set.endpoints(), vec![1, 2]);
                assert!(set.endpoint(&key).is_none());
                lazy_channel(key)
            })
            .await
            .unwrap();
        assert_eq!((update.added, update.removed), (1, 0));
        assert_eq!(set.endpoints(), vec![2, 1, 3]);
        let current = set.endpoint(&1).unwrap();
        assert!(Arc::ptr_eq(
            retained.unary_pool.as_ref().unwrap(),
            current.unary_pool.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(
            retained.unary_admission.as_ref().unwrap(),
            current.unary_admission.as_ref().unwrap()
        ));
        let update = set
            .refresh_from_discover(&cx, &source, |_| async {
                panic!("unchanged snapshot called its factory")
            })
            .await
            .unwrap();
        assert!(!update.changed);
        assert_eq!((update.added, update.removed), (0, 0));
        source.replace(Vec::new());
        let update = set
            .refresh_from_discover(&cx, &source, lazy_channel)
            .await
            .unwrap();
        assert_eq!((update.added, update.removed, update.endpoint_count), (0, 3, 0));
        assert!(set.is_empty());
        let client: DiscoveredGrpcClient<u16> = DiscoveredGrpcClient::with_codec_factory(set, || {
            panic!("empty discovery invoked its codec factory")
        });
        assert_eq!(
            immediately(client.unary(&cx, PATH, Request::new(Bytes::new())))
                .await
                .unwrap_err()
                .code(),
            Code::Unavailable
        );
    }));
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn native_refresh_preserves_reused_socket_and_unchanged_round_robin_cursor() {
    for workers in [1, 2] {
        let runtime = runtime(workers);
        let first = TcpListener::bind("127.0.0.1:0").unwrap();
        let second = TcpListener::bind("127.0.0.1:0").unwrap();
        let (mut a, mut a_closed, a_peer) = peer(&first, 2);
        let (mut b, mut b_closed, b_peer) = peer(&second, 1);
        runtime.block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            let source = Source::new(vec![1_u16]);
            let set = DiscoveredChannel::new();
            set.refresh_from_discover(&cx, &source, |_| async {
                Ok(channel(&first, 1, Some(1)).await)
            })
            .await
            .unwrap();
            let client = DiscoveredGrpcClient::new(set.clone());
            a[0].reply.send(Reply::Echo).unwrap();
            let response = within(
                &cx,
                assert_send(client.unary(&cx, PATH, Request::new(Bytes::from_static(b"a-first")))),
            )
            .await
            .unwrap();
            assert_eq!(response.get_ref().as_ref(), b"a-first");
            assert_eq!(within(&cx, a[0].observed.recv(&cx)).await.unwrap().stream, 1);

            source.replace(vec![1, 2]);
            let second_ref = &second;
            set.refresh_from_discover(&cx, &source, |key| async move {
                assert_eq!(key, 2);
                Ok(channel(second_ref, 1, Some(1)).await)
            })
            .await
            .unwrap();
            a[1].reply.send(Reply::Echo).unwrap();
            let response = within(
                &cx,
                client.unary(&cx, PATH, Request::new(Bytes::from_static(b"a-reused"))),
            )
            .await
            .unwrap();
            assert_eq!(response.get_ref().as_ref(), b"a-reused");
            assert_eq!(
                within(&cx, a[1].observed.recv(&cx)).await.unwrap().stream,
                3,
                "unchanged endpoint must use the same native H2 socket"
            );
            let update = set
                .refresh_from_discover(&cx, &source, |_| async {
                    panic!("unchanged endpoint constructed again")
                })
                .await
                .unwrap();
            assert!(!update.changed);
            b[0].reply.send(Reply::Echo).unwrap();
            let clone = client.clone();
            let response = within(
                &cx,
                clone.unary(&cx, PATH, Request::new(Bytes::from_static(b"b-next"))),
            )
            .await
            .unwrap();
            assert_eq!(response.get_ref().as_ref(), b"b-next");
            assert_eq!(
                within(&cx, b[0].observed.recv(&cx)).await.unwrap().payload(),
                b"b-next"
            );
            within(&cx, a_closed.recv(&cx)).await.unwrap();
            within(&cx, b_closed.recv(&cx)).await.unwrap();
        }));
        a_peer.join().unwrap();
        b_peer.join().unwrap();
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn native_removal_keeps_inflight_owner_and_routes_new_calls_to_replacement() {
    let runtime = runtime(2);
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    let (mut a, mut a_closed, a_peer) = peer(&first, 1);
    let (mut b, mut b_closed, b_peer) = peer(&second, 1);
    runtime.block_on(Box::pin(async {
        let cx = Cx::current().unwrap();
        let source = Source::new(vec![1_u16]);
        let set = DiscoveredChannel::new();
        set.refresh_from_discover(&cx, &source, |_| async {
            Ok(channel(&first, 0, Some(0)).await)
        })
        .await
        .unwrap();
        let client = DiscoveredGrpcClient::new(set.clone());
        let call = client.unary(&cx, PATH, Request::new(Bytes::from_static(b"old-owner")));
        assert!(std::mem::size_of_val(&call) <= 16 * 1024);
        let mut call = Box::pin(call);
        assert_eq!(
            observe_pending(call.as_mut(), &mut a[0], &cx).await.payload(),
            b"old-owner"
        );
        source.replace(vec![2]);
        let update = set
            .refresh_from_discover(&cx, &source, |_| async {
                Ok(channel(&second, 0, Some(0)).await)
            })
            .await
            .unwrap();
        assert_eq!((update.added, update.removed), (1, 1));
        assert!(set.endpoint(&1).is_none());
        b[0].reply.send(Reply::Echo).unwrap();
        let response = within(
            &cx,
            client.unary(&cx, PATH, Request::new(Bytes::from_static(b"new-route"))),
        )
        .await
        .unwrap();
        assert_eq!(response.get_ref().as_ref(), b"new-route");
        assert_eq!(
            within(&cx, b[0].observed.recv(&cx)).await.unwrap().payload(),
            b"new-route"
        );
        a[0].reply.send(Reply::Echo).unwrap();
        assert_eq!(
            within(&cx, call.as_mut()).await.unwrap().get_ref().as_ref(),
            b"old-owner"
        );
        within(&cx, a_closed.recv(&cx)).await.unwrap();
        within(&cx, b_closed.recv(&cx)).await.unwrap();
    }));
    a_peer.join().unwrap();
    b_peer.join().unwrap();
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

#[test]
fn native_application_refusal_does_not_replay_at_another_discovered_endpoint() {
    let runtime = runtime(1);
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    let (mut a, mut closed, task) = peer(&first, 1);
    runtime.block_on(Box::pin(async {
        let cx = Cx::current().unwrap();
        let source = Source::new(vec![1_u16, 2]);
        let set = DiscoveredChannel::new();
        let first_ref = &first;
        let second_ref = &second;
        set.refresh_from_discover(&cx, &source, |key| async move {
            Ok(channel(if key == 1 { first_ref } else { second_ref }, 0, None).await)
        })
        .await
        .unwrap();
        let client = DiscoveredGrpcClient::new(set);
        a[0].reply.send(Reply::Unavailable).unwrap();
        let error = within(
            &cx,
            client.unary(&cx, PATH, Request::new(Bytes::from_static(b"once-only"))),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), Code::Unavailable);
        assert_eq!(
            within(&cx, a[0].observed.recv(&cx)).await.unwrap().payload(),
            b"once-only"
        );
        assert_no_connection(&second);
        within(&cx, closed.recv(&cx)).await.unwrap();
    }));
    task.join().unwrap();
    assert!(runtime.shutdown_timeout(WATCHDOG));
}

struct PendingFactory {
    polls: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}

impl Future for PendingFactory {
    type Output = Result<Channel, Status>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        Poll::Pending
    }
}

impl Drop for PendingFactory {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn newer_refresh_wakes_obsolete_factory_and_never_publishes_stale_topology() {
    for newer_fails in [false, true] {
        let runtime = runtime(1);
        runtime.block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            let source = Source::new(vec![0_u16]);
            let set = DiscoveredChannel::new();
            set.refresh_from_discover(&cx, &source, lazy_channel)
                .await
                .unwrap();
            source.replace(vec![1]);
            let polls = Arc::new(AtomicUsize::new(0));
            let drops = Arc::new(AtomicUsize::new(0));
            let mut older = Box::pin(set.refresh_from_discover(&cx, &source, |_| PendingFactory {
                polls: Arc::clone(&polls),
                drops: Arc::clone(&drops),
            }));
            let wakes = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&wakes));
            {
                let mut task = Context::from_waker(&waker);
                assert!(older.as_mut().poll(&mut task).is_pending());
            }
            assert_eq!(polls.load(Ordering::SeqCst), 1, "factory actually parked");
            assert_eq!(drops.load(Ordering::SeqCst), 0);
            source.replace(if newer_fails { vec![2, 2] } else { vec![2] });
            let newer = set.refresh_from_discover(&cx, &source, lazy_channel).await;
            if newer_fails {
                assert_eq!(error_code(newer.unwrap_err()), Code::InvalidArgument);
            } else {
                newer.unwrap();
            }
            assert!(wakes.0.load(Ordering::SeqCst) > 0, "new refresh wakes old owner");
            assert!(matches!(
                immediately(older.as_mut()).await,
                Err(GrpcDiscoveryError::Superseded {
                    generation: 2,
                    newest_generation: 3,
                })
            ));
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(set.endpoints(), if newer_fails { vec![0] } else { vec![2] });
            assert_eq!(set.generation(), if newer_fails { 1 } else { 3 });
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn cancelled_or_expired_refresh_drops_parked_factory_without_publication() {
    for cancel in [false, true] {
        let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
        let (runtime, driver) = timed_runtime(&clock);
        let owner = runtime.request_cx_with_budget(
            Budget::INFINITE.with_deadline(Time::from_secs(101)),
        );
        runtime.block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            let source = Source::new(vec![0_u16]);
            let set = DiscoveredChannel::new();
            set.refresh_from_discover(&cx, &source, lazy_channel)
                .await
                .unwrap();
            source.replace(vec![1]);
            let polls = Arc::new(AtomicUsize::new(0));
            let drops = Arc::new(AtomicUsize::new(0));
            let mut refresh = Box::pin(set.refresh_from_discover(&owner, &source, |_| {
                assert_eq!(Cx::current().unwrap().task_id(), owner.task_id());
                PendingFactory {
                    polls: Arc::clone(&polls),
                    drops: Arc::clone(&drops),
                }
            }));
            poll_fn(|task| {
                assert!(refresh.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            assert_eq!(polls.load(Ordering::SeqCst), 1);
            if cancel {
                owner.cancel_with(CancelKind::User, Some("refresh owner stopped"));
            } else {
                clock.advance(1_000_000_000);
                let _ = driver.process_timers();
            }
            let error = within(&cx, refresh.as_mut()).await.unwrap_err();
            assert_eq!(
                error_code(error),
                if cancel { Code::Cancelled } else { Code::DeadlineExceeded }
            );
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(set.endpoints(), vec![0]);
            assert_eq!(set.generation(), 1);
            assert_eq!(driver.pending_count(), 0);
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn refresh_checks_before_source_and_after_immediately_ready_factory() {
    for cancel in [false, true] {
        let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(100)));
        let (runtime, _) = timed_runtime(&clock);
        let owner = runtime.request_cx_with_budget(
            Budget::INFINITE.with_deadline(Time::from_secs(101)),
        );
        runtime.block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            let source = Source::new(vec![0_u16]);
            let set = DiscoveredChannel::new();
            set.refresh_from_discover(&cx, &source, lazy_channel)
                .await
                .unwrap();
            let prepared = lazy_channel(1).await.unwrap();
            source.replace(vec![1]);
            let error = set
                .refresh_from_discover(&owner, &source, |_| async {
                    if cancel {
                        owner.cancel_with(CancelKind::User, Some("factory cancelled owner"));
                    } else {
                        clock.advance(1_000_000_000);
                    }
                    Ok(prepared.clone())
                })
                .await
                .unwrap_err();
            let expected = if cancel { Code::Cancelled } else { Code::DeadlineExceeded };
            assert_eq!(error_code(error), expected);
            assert_eq!(set.endpoints(), vec![0]);
            let before = source.polls.load(Ordering::SeqCst);
            let error = set
                .refresh_from_discover(&owner, &source, |_| async {
                    panic!("refused owner called a factory")
                })
                .await
                .unwrap_err();
            assert_eq!(error_code(error), expected);
            assert_eq!(source.polls.load(Ordering::SeqCst), before);
            assert_eq!(set.generation(), 1);
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn final_factory_poll_cannot_publish_after_cancelling_ambient_or_later_owner() {
    for cancel_later in [false, true] {
        let runtime = runtime(1);
        let owner = runtime.request_cx_with_budget(Budget::INFINITE);
        let ambient = runtime.request_cx_with_budget(Budget::INFINITE);
        let later = runtime.request_cx_with_budget(Budget::INFINITE);
        runtime.block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            let source = Source::new(vec![0_u16]);
            let set = DiscoveredChannel::new();
            set.refresh_from_discover(&cx, &source, lazy_channel)
                .await
                .unwrap();
            source.replace(vec![1]);
            let channel = lazy_channel(1).await.unwrap();
            let cancel = if cancel_later { later.clone() } else { ambient.clone() };
            let task_id = owner.task_id();
            let mut refresh = Box::pin(set.refresh_from_discover(&owner, &source, |_| {
                let cancel = cancel.clone();
                let channel = channel.clone();
                let mut first = true;
                poll_fn(move |_| {
                    assert_eq!(Cx::current().unwrap().task_id(), task_id);
                    if first {
                        first = false;
                        Poll::Pending
                    } else {
                        cancel.cancel_with(CancelKind::User, Some("refresh owning task stopped"));
                        Poll::Ready(Ok(channel.clone()))
                    }
                })
            }));
            {
                let _ambient = ambient.clone().set_current_restricted();
                poll_fn(|task| {
                    assert!(refresh.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
            }
            {
                let _later = later.clone().set_current_restricted();
                assert_eq!(
                    error_code(immediately(refresh.as_mut()).await.unwrap_err()),
                    Code::Cancelled
                );
            }
            assert!(!owner.is_cancel_requested(), "explicit capability owner remains live");
            assert_eq!(set.endpoints(), vec![0]);
            assert_eq!(set.generation(), 1);
            let before = source.polls.load(Ordering::SeqCst);
            {
                let _cancelled = cancel.clone().set_current_restricted();
                assert_eq!(
                    error_code(
                        immediately(set.refresh_from_discover(&owner, &source, lazy_channel))
                            .await
                            .unwrap_err()
                    ),
                    Code::Cancelled
                );
            }
            assert_eq!(source.polls.load(Ordering::SeqCst), before);
        }));
        assert!(runtime.shutdown_timeout(WATCHDOG));
    }
}

#[test]
fn native_streaming_owners_survive_empty_discovery_and_client_drop() {
    let runtime = runtime(1);
    let first = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    let (mut a, mut a_closed, a_peer) = peer(&first, 1);
    let (mut b, mut b_closed, b_peer) = peer(&second, 1);
    runtime.block_on(Box::pin(async {
        let cx = Cx::current().unwrap();
        let source = Source::new(vec![1_u16, 2]);
        let set = DiscoveredChannel::new();
        let first_ref = &first;
        let second_ref = &second;
        set.refresh_from_discover(&cx, &source, |key| async move {
            Ok(channel(if key == 1 { first_ref } else { second_ref }, 1, Some(0)).await)
        })
        .await
        .unwrap();
        a[0].reply
            .send(Reply::Messages(vec![Bytes::from_static(b"watch-reply")]))
            .unwrap();
        b[0].reply
            .send(Reply::Messages(vec![Bytes::from_static(b"duplex-reply")]))
            .unwrap();
        let (mut responses, mut duplex) = {
            let client = DiscoveredGrpcClient::new(set.clone());
            let responses = within(
                &cx,
                assert_send(client.server_streaming(
                    &cx,
                    PATH,
                    Request::new(Bytes::from_static(b"watch-request")),
                )),
            )
            .await
            .unwrap();
            let duplex = within(
                &cx,
                assert_send(client.duplex(&cx, PATH, Request::new(()))),
            )
            .await
            .unwrap();
            (assert_owned(responses), assert_owned(duplex))
        };
        source.replace(Vec::new());
        set.refresh_from_discover(&cx, &source, lazy_channel)
            .await
            .unwrap();
        assert!(set.is_empty());
        assert_eq!(
            within(&cx, responses.message()).await.unwrap().unwrap().as_ref(),
            b"watch-reply"
        );
        assert!(within(&cx, responses.message()).await.unwrap().is_none());
        let mut sent = false;
        let mut half_closed = false;
        let mut messages = Vec::new();
        while let Some(event) = within(&cx, duplex.next_event()).await.unwrap() {
            match event {
                NativeDuplexEvent::RequestFlushed if !sent => {
                    duplex.queue_message(&Bytes::from_static(b"upload-request")).unwrap();
                    sent = true;
                }
                NativeDuplexEvent::RequestFlushed if !half_closed => {
                    duplex.close_requests().unwrap();
                    half_closed = true;
                }
                NativeDuplexEvent::Message(message) => messages.push(message),
                NativeDuplexEvent::RequestFlushed => {}
            }
        }
        assert!(sent && half_closed);
        assert_eq!(messages, vec![Bytes::from_static(b"duplex-reply")]);
        assert_eq!(
            within(&cx, a[0].observed.recv(&cx)).await.unwrap().payload(),
            b"watch-request"
        );
        assert_eq!(
            within(&cx, b[0].observed.recv(&cx)).await.unwrap().payload(),
            b"upload-request"
        );
        within(&cx, a_closed.recv(&cx)).await.unwrap();
        within(&cx, b_closed.recv(&cx)).await.unwrap();
    }));
    a_peer.join().unwrap();
    b_peer.join().unwrap();
    assert!(runtime.shutdown_timeout(WATCHDOG));
}
