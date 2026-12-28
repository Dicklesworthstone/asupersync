//! GenServers and actors spawned with `Cx::spawn_gen_server`,
//! `Cx::spawn_actor` and `Cx::spawn_supervised_actor` run on the native
//! runtime (br-asupersync-yvs9cx, br-asupersync-issue65-criticisms-kpmoy5.6.1).
//!
//! Every case runs on the current-thread and multi-thread runtimes through the
//! public API. Callers run in a child region, because a GenServer call from
//! the root region is refused ([ASUP-E103]).

#![allow(missing_docs)]

use asupersync::Cx;
use asupersync::actor::Actor;
use asupersync::channel::oneshot;
use asupersync::cx::ChildRegionSpec;
use asupersync::gen_server::{
    CallError, CallReceiptError, GenServer, GenServerHandle, Reply, ReplyOutcome, SystemMsg,
};
use asupersync::monitor::{DownNotification, DownReason, WatchError};
use asupersync::observability::Diagnostics;
use asupersync::runtime::{JoinError, Runtime, RuntimeBuilder, yield_now};
use asupersync::types::{CancelKind, RegionId, TaskId};
use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn runtimes() -> Vec<(&'static str, Runtime)> {
    vec![
        (
            "current_thread",
            RuntimeBuilder::current_thread()
                .build()
                .expect("current-thread runtime"),
        ),
        (
            "multi_thread",
            RuntimeBuilder::new()
                .worker_threads(2)
                .build()
                .expect("multi-thread runtime"),
        ),
    ]
}

/// Runs `body` in a task inside a child region, and closes the region after.
fn in_child_region<F, Fut, T>(rt: &Runtime, body: F) -> T
where
    F: FnOnce(Cx) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    rt.block_on(async move {
        let cx = Cx::current().expect("block_on installs a root Cx");
        let child = cx
            .open_child_region(ChildRegionSpec::inherit())
            .await
            .expect("open a child region");
        let mut task = child.cx().spawn(body).expect("spawn in the child region");
        let out = task.join(&cx).await.expect("the test task finishes");
        child.close().await.expect("close the child region");
        out
    })
}

/// Bounds every wait, so a broken watch fails instead of hanging.
const WAIT: Duration = Duration::from_secs(30);

/// Yields until `probe` holds or `WAIT` passes; returns whether it held.
async fn yield_until(mut probe: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if probe() {
            return true;
        }
        yield_now().await;
    }
    probe()
}

/// Yields until `cx` is cancelled; the cancellation kind, or `None` after
/// `WAIT`.
async fn run_until_cancelled(cx: &Cx) -> Option<CancelKind> {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if cx.checkpoint().is_err() {
            return cx.cancel_reason().map(|reason| reason.kind);
        }
        yield_now().await;
    }
    None
}

#[derive(Debug)]
enum Request {
    Total,
    /// How many DOWN and exit notices the server has handled.
    Notices,
    /// Parks in the handler until the server is cancelled.
    Park,
}

/// Calls until the server has handled `count` notices, or `WAIT` passes.
async fn wait_for_notices(cx: &Cx, server: &GenServerHandle<Probe>, count: u64) -> bool {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if server.call(cx, Request::Notices).await.expect("call") >= count {
            return true;
        }
        yield_now().await;
    }
    false
}

/// Records its lifecycle and every system message it receives.
#[derive(Debug, Default)]
struct Probe {
    total: u64,
    started: bool,
    stopped: bool,
    /// The task id and region the server runs as, seen from inside.
    identity: Arc<Mutex<Option<(TaskId, RegionId)>>>,
    downs: Vec<DownNotification>,
    exits: Vec<(TaskId, DownReason)>,
    parked: Arc<AtomicBool>,
}

impl Probe {
    fn identity(&self) -> Option<(TaskId, RegionId)> {
        *self.identity.lock().expect("identity lock")
    }
}

impl GenServer for Probe {
    type Call = Request;
    type Reply = u64;
    type Cast = Option<u64>;
    type Info = SystemMsg;

    fn on_start(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.started = true;
        *self.identity.lock().expect("identity lock") = Some((cx.task_id(), cx.region_id()));
        Box::pin(async {})
    }

    fn handle_call(
        &mut self,
        cx: &Cx,
        request: Request,
        reply: Reply<u64>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let cx = cx.clone();
        Box::pin(async move {
            match request {
                Request::Total => {
                    let _ = reply.send(self.total);
                }
                Request::Notices => {
                    let notices = self.downs.len() + self.exits.len();
                    let _ = reply.send(u64::try_from(notices).expect("small count"));
                }
                Request::Park => {
                    self.parked.store(true, Ordering::Release);
                    let deadline = Instant::now() + WAIT;
                    while cx.checkpoint().is_ok() && Instant::now() < deadline {
                        yield_now().await;
                    }
                    if cx.checkpoint().is_ok() {
                        // Never cancelled: answer, so a broken abort fails
                        // the test instead of hanging it.
                        let _ = reply.send(u64::MAX);
                    } else {
                        // Dropping the reply on cancellation aborts it.
                        drop(reply);
                    }
                }
            }
        })
    }

    /// `Some(n)` adds `n`; `None` panics.
    fn handle_cast(
        &mut self,
        _cx: &Cx,
        msg: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        assert!(self.started, "casts run only after initialization");
        let Some(n) = msg else {
            panic!("the probe server was told to panic");
        };
        self.total += n;
        Box::pin(async {})
    }

    fn handle_info(
        &mut self,
        _cx: &Cx,
        msg: SystemMsg,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        match msg {
            SystemMsg::Down { notification, .. } => self.downs.push(notification),
            SystemMsg::Exit { from, reason, .. } => self.exits.push((from, reason)),
            SystemMsg::Timeout { .. } => {}
        }
        Box::pin(async {})
    }

    fn on_stop(&mut self, _cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.stopped = true;
        Box::pin(async {})
    }
}

/// A receipt observes one accepted effect. Its reply is held behind an actual
/// channel wait so dropping or cancelling the observer cannot self-wake it.
#[derive(Debug)]
enum ReceiptRequest {
    Add {
        amount: u64,
        entered: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    AbortReply,
    Panic,
}

#[derive(Debug, Default)]
struct ReceiptProbe {
    total: u64,
    calls: usize,
    caller_gone: usize,
    stopped: bool,
}

impl GenServer for ReceiptProbe {
    type Call = ReceiptRequest;
    type Reply = u64;
    type Cast = ();
    type Info = SystemMsg;

    fn handle_call(
        &mut self,
        cx: &Cx,
        request: Self::Call,
        reply: Reply<u64>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let cx = cx.clone();
        Box::pin(async move {
            self.calls += 1;
            match request {
                ReceiptRequest::Add {
                    amount,
                    entered,
                    mut release,
                } => {
                    self.total += amount;
                    let _ = entered.send_blocking(());
                    if release.recv(&cx).await.is_ok() {
                        if matches!(reply.send(self.total), ReplyOutcome::CallerGone) {
                            self.caller_gone += 1;
                        }
                    } else {
                        let _ = reply.abort();
                    }
                }
                ReceiptRequest::AbortReply => {
                    let _ = reply.abort();
                }
                ReceiptRequest::Panic => panic!("retained call handler panic"),
            }
        })
    }

    fn on_stop(&mut self, _cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.stopped = true;
        Box::pin(async {})
    }
}

#[test]
fn retained_native_call_resumes_after_a_dropped_observation_without_repeating_the_effect() {
    for (flavor, rt) in runtimes() {
        let final_state = in_child_region(&rt, |cx| async move {
            let mut server = cx.spawn_gen_server(ReceiptProbe::default(), 1).unwrap();
            let (entered, mut entered_rx) = oneshot::channel();
            let (release_tx, release) = oneshot::channel();
            let mut receipt = server
                .begin_call(
                    &cx,
                    ReceiptRequest::Add {
                        amount: 41,
                        entered,
                        release,
                    },
                )
                .await
                .expect("admit the call once");
            assert!(yield_until(|| entered_rx.is_ready()).await);
            entered_rx.recv(&cx).await.unwrap();
            // The server has performed the effect and is blocked on release.
            let mut wait = Box::pin(receipt.wait(&cx));
            poll_fn(|task| {
                assert!(wait.as_mut().poll(task).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            drop(wait);
            assert!(!receipt.is_finished());
            release_tx.send_blocking(()).unwrap();
            assert!(yield_until(|| receipt.is_finished()).await);
            assert_eq!(receipt.wait(&cx).await.unwrap(), 41);
            assert!(matches!(
                receipt.try_recv(),
                Err(CallReceiptError::Consumed)
            ));
            server.stop();
            server.join(&cx).await.unwrap()
        });
        assert_eq!(final_state.total, 41, "{flavor}");
        assert_eq!(final_state.calls, 1, "{flavor}");
        assert_eq!(final_state.caller_gone, 0, "{flavor}");
        assert!(final_state.stopped, "{flavor}");
    }
}

#[test]
fn retained_native_call_survives_a_parked_observers_cancellation() {
    for (flavor, rt) in runtimes() {
        let final_state = in_child_region(&rt, |cx| async move {
            let mut server = cx.spawn_gen_server(ReceiptProbe::default(), 1).unwrap();
            let (entered, mut entered_rx) = oneshot::channel();
            let (release_tx, release) = oneshot::channel();
            let mut receipt = server
                .server_ref()
                .begin_call(
                    &cx,
                    ReceiptRequest::Add {
                        amount: 23,
                        entered,
                        release,
                    },
                )
                .await
                .expect("admit through the cloneable reference");
            assert!(yield_until(|| entered_rx.is_ready()).await);
            entered_rx.recv(&cx).await.unwrap();
            let (parked_tx, mut parked_rx) = oneshot::channel();
            let (returned_tx, mut returned_rx) = oneshot::channel();
            let mut observer = cx
                .spawn(move |observer_cx| async move {
                    let mut wait = Box::pin(receipt.wait(&observer_cx));
                    // Register the actual task's waker before publishing the
                    // Cx. The subsequent await has no source of progress until
                    // cancellation wakes it; the server still holds its reply.
                    poll_fn(|task| {
                        assert!(wait.as_mut().poll(task).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;
                    parked_tx.send_blocking(observer_cx.clone()).unwrap();
                    let result = wait.as_mut().await;
                    drop(wait);
                    let Err(CallReceiptError::Cancelled(reason)) = result else {
                        panic!("only observer cancellation can finish this wait: {result:?}");
                    };
                    returned_tx.send_blocking((reason, receipt)).unwrap();
                })
                .unwrap();
            assert!(yield_until(|| parked_rx.is_ready()).await);
            let observer_cx = parked_rx.recv(&cx).await.unwrap();
            observer_cx.cancel_with(CancelKind::User, Some("pause observation"));
            assert!(
                yield_until(|| returned_rx.is_ready()).await,
                "cancellation must wake the parked receipt observer"
            );
            let (reason, mut receipt) = returned_rx.recv(&cx).await.unwrap();
            assert_eq!(reason.kind, CancelKind::User);
            observer.join(&cx).await.unwrap();
            assert!(matches!(receipt.try_recv(), Ok(None)));
            release_tx.send_blocking(()).unwrap();
            assert!(yield_until(|| receipt.is_finished()).await);
            assert_eq!(receipt.wait(&cx).await.unwrap(), 23);
            server.stop();
            server.join(&cx).await.unwrap()
        });
        assert_eq!(final_state.total, 23, "{flavor}");
        assert_eq!(final_state.calls, 1, "{flavor}");
        assert_eq!(final_state.caller_gone, 0, "{flavor}");
        assert!(final_state.stopped, "{flavor}");
    }
}

#[test]
fn dropping_a_native_call_receipt_leaves_the_accepted_effect_running() {
    for (flavor, rt) in runtimes() {
        let final_state = in_child_region(&rt, |cx| async move {
            let mut server = cx.spawn_gen_server(ReceiptProbe::default(), 1).unwrap();
            let (entered, mut entered_rx) = oneshot::channel();
            let (release_tx, release) = oneshot::channel();
            let receipt = server
                .begin_call(
                    &cx,
                    ReceiptRequest::Add {
                        amount: 19,
                        entered,
                        release,
                    },
                )
                .await
                .unwrap();
            assert!(yield_until(|| entered_rx.is_ready()).await);
            entered_rx.recv(&cx).await.unwrap();
            drop(receipt);
            release_tx.send_blocking(()).unwrap();
            // A following request witnesses completion of the original handler.
            let mut completed = server
                .begin_call(&cx, ReceiptRequest::AbortReply)
                .await
                .unwrap();
            assert!(yield_until(|| completed.is_finished()).await);
            assert!(matches!(
                completed.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            server.stop();
            server.join(&cx).await.unwrap()
        });
        assert_eq!(final_state.total, 19, "{flavor}");
        assert_eq!(
            final_state.calls, 2,
            "{flavor}: one effect and its completion witness"
        );
        assert_eq!(final_state.caller_gone, 1, "{flavor}");
        assert!(final_state.stopped, "{flavor}");
    }
}

#[test]
fn retained_native_call_no_reply_preserves_the_servers_terminal_outcome() {
    for (flavor, rt) in runtimes() {
        in_child_region(&rt, move |cx| async move {
            let mut server = cx.spawn_gen_server(ReceiptProbe::default(), 1).unwrap();
            let mut aborted = server
                .begin_call(&cx, ReceiptRequest::AbortReply)
                .await
                .unwrap();
            assert!(yield_until(|| aborted.is_finished()).await, "{flavor}");
            assert!(matches!(
                aborted.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            assert!(matches!(
                aborted.try_recv(),
                Err(CallReceiptError::Consumed)
            ));
            let mut panicked = server.begin_call(&cx, ReceiptRequest::Panic).await.unwrap();
            assert!(yield_until(|| panicked.is_finished()).await, "{flavor}");
            assert!(matches!(
                panicked.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            match server.join(&cx).await {
                Err(JoinError::Panicked(payload)) => {
                    assert_eq!(payload.message(), "retained call handler panic", "{flavor}");
                }
                other => panic!("{flavor}: original server panic must survive: {other:?}"),
            }

            let mut server = cx.spawn_gen_server(ReceiptProbe::default(), 1).unwrap();
            let (entered, mut entered_rx) = oneshot::channel();
            let (_release_tx, release) = oneshot::channel();
            let mut cancelled = server
                .begin_call(
                    &cx,
                    ReceiptRequest::Add {
                        amount: 7,
                        entered,
                        release,
                    },
                )
                .await
                .unwrap();
            assert!(yield_until(|| entered_rx.is_ready()).await, "{flavor}");
            entered_rx.recv(&cx).await.unwrap();
            server.abort();
            assert!(yield_until(|| cancelled.is_finished()).await, "{flavor}");
            assert!(matches!(
                cancelled.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            let state = server
                .join(&cx)
                .await
                .expect("server cancellation keeps its final state");
            assert_eq!(state.total, 7, "{flavor}");
            assert_eq!(state.calls, 1, "{flavor}");
            assert!(state.stopped, "{flavor}");
        });
    }
}

#[test]
fn a_native_server_serves_calls_and_casts_and_returns_its_final_state() {
    for (flavor, rt) in runtimes() {
        let (final_state, region, reported_id, total, retired) =
            in_child_region(&rt, |cx| async move {
                let mut server = cx.spawn_gen_server(Probe::default(), 8).expect("spawn");
                server.cast(&cx, Some(5)).await.expect("cast 5");
                server.cast(&cx, Some(7)).await.expect("cast 7");
                let total = server.call(&cx, Request::Total).await.expect("call");
                server.stop();
                let final_state = server.join(&cx).await.expect("join");
                // The join waited for the task to retire.
                let retired = cx.monitor(server.task_id()).await.map(|m| m.monitor_ref());
                (
                    final_state,
                    cx.region_id(),
                    server.task_id(),
                    total,
                    retired,
                )
            });
        assert_eq!(total, 12, "{flavor}: calls see the casts before them");
        assert_eq!(final_state.total, 12, "{flavor}");
        assert!(
            final_state.started && final_state.stopped,
            "{flavor}: full lifecycle"
        );
        let (inside_id, inside_region) = final_state.identity().expect("on_start ran");
        assert_eq!(
            inside_region, region,
            "{flavor}: the server runs in the caller's region"
        );
        assert_eq!(
            reported_id, inside_id,
            "{flavor}: the handle reports the admitted task id"
        );
        assert_eq!(
            retired,
            Err(WatchError::NotFound),
            "{flavor}: a joined server's task is no longer live"
        );
    }
}

/// Live obligations held in `region`.
fn live_in(diagnostics: &Diagnostics, region: RegionId) -> usize {
    diagnostics
        .find_leaked_obligations()
        .iter()
        .filter(|record| record.region_id == region)
        .count()
}

/// Runs in `block_on`, because the obligation diagnostics cannot move into a
/// spawned task; the server and its caller still run in a child region.
#[test]
fn aborting_a_native_server_mid_call_stops_it_and_aborts_the_reply() {
    for (flavor, rt) in runtimes() {
        let diagnostics = rt.diagnostics();
        rt.block_on(async {
            let cx = Cx::current().expect("block_on installs a root Cx");
            let child = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .expect("open a child region");
            let region = child.region_id();
            let probe = Probe::default();
            let parked = Arc::clone(&probe.parked);
            let mut server = child.cx().spawn_gen_server(probe, 8).expect("spawn");
            let caller_server = server.server_ref();
            let mut caller = child
                .cx()
                .spawn(move |cx| async move { caller_server.call(&cx, Request::Park).await })
                .expect("spawn caller");
            assert!(
                yield_until(|| parked.load(Ordering::Acquire)).await,
                "{flavor}: the handler is parked in the call (state witness)"
            );
            assert!(
                yield_until(|| live_in(&diagnostics, region) > 0).await,
                "{flavor}: the call's reply obligation is live (state witness)"
            );
            server.abort();
            let final_state = server
                .join(&cx)
                .await
                .expect("an aborted server returns its state");
            let call = caller.join(&cx).await.expect("the caller finishes");
            assert!(
                matches!(call, Err(CallError::NoReply)),
                "{flavor}: the aborted handler's reply is aborted: {call:?}"
            );
            assert!(
                final_state.started && final_state.stopped,
                "{flavor}: abort still runs on_stop"
            );
            assert!(
                yield_until(|| live_in(&diagnostics, region) == 0).await,
                "{flavor}: no obligation stays live in the region"
            );
            child.close().await.expect("close the child region");
        });
        assert!(
            diagnostics.find_confirmed_obligation_leaks().is_empty(),
            "{flavor}: no leaks: {:?}",
            diagnostics.find_confirmed_obligation_leaks()
        );
    }
}

/// Dropping a pending join aborts the server, as dropping a `TaskHandle`
/// join does.
#[test]
fn dropping_a_pending_native_server_join_aborts_it() {
    for (flavor, rt) in runtimes() {
        let (call, final_state) = in_child_region(&rt, |cx| async move {
            let probe = Probe::default();
            let parked = Arc::clone(&probe.parked);
            let mut server = cx.spawn_gen_server(probe, 8).expect("spawn");
            let caller_server = server.server_ref();
            let mut caller = cx
                .spawn(move |cx| async move { caller_server.call(&cx, Request::Park).await })
                .expect("spawn caller");
            assert!(
                yield_until(|| parked.load(Ordering::Acquire)).await,
                "the handler is parked in the call (state witness)"
            );
            drop(server.join(&cx));
            let call = caller.join(&cx).await.expect("the caller finishes");
            let final_state = server
                .join(&cx)
                .await
                .expect("an aborted server returns its state");
            (call, final_state)
        });
        assert!(
            matches!(call, Err(CallError::NoReply)),
            "{flavor}: the dropped join aborted the handler: {call:?}"
        );
        assert!(final_state.stopped, "{flavor}: abort still runs on_stop");
    }
}

/// The spawning task owns the only worker until it yields. Queue a cast
/// and a call, then park a third sender at the capacity boundary.
#[test]
fn stopping_a_native_server_seals_and_drains_pre_start_work() {
    use asupersync::gen_server::CastError;
    use std::task::{Context, Poll, Wake, Waker};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let rt = RuntimeBuilder::current_thread().build().expect("runtime");
    in_child_region(&rt, |cx| async move {
        let mut server = cx.spawn_gen_server(Probe::default(), 2).expect("spawn");
        server.try_cast(Some(7)).expect("queue cast");
        let sender = server.server_ref();
        let mut call = pin!(sender.call(&cx, Request::Total));
        let mut blocked = pin!(sender.cast(&cx, Some(11)));
        let wake = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wake));
        {
            let mut task_cx = Context::from_waker(&waker);
            assert!(call.as_mut().poll(&mut task_cx).is_pending());
            assert!(blocked.as_mut().poll(&mut task_cx).is_pending());
            let before = wake.0.load(Ordering::SeqCst);
            server.stop();
            assert!(wake.0.load(Ordering::SeqCst) > before);
            assert!(matches!(
                blocked.as_mut().poll(&mut task_cx),
                Poll::Ready(Err(CastError::ServerStopped))
            ));
        }
        let state = server.join(&cx).await.expect("drain and stop");
        assert!(state.started && state.stopped);
        assert_eq!(state.total, 7);
        assert_eq!(call.await.expect("accepted call receives a reply"), 7);
    });
}

/// On the current-thread runtime the spawning task keeps the only thread, so
/// an abort right after the spawn lands before the server's first poll.
#[test]
fn aborting_a_native_server_before_its_first_poll_skips_on_start() {
    let rt = RuntimeBuilder::current_thread()
        .build()
        .expect("current-thread runtime");
    let final_state = in_child_region(&rt, |cx| async move {
        let mut server = cx.spawn_gen_server(Probe::default(), 8).expect("spawn");
        server.abort();
        server.join(&cx).await
    })
    .expect("an aborted server returns its state");
    assert!(!final_state.started, "on_start is skipped once cancelled");
    assert!(final_state.stopped, "on_stop still runs");
    assert!(final_state.identity().is_none());
}

#[test]
fn a_native_server_monitor_delivers_one_down_to_handle_info() {
    for (flavor, rt) in runtimes() {
        let (final_state, target_id) = in_child_region(&rt, |cx| async move {
            let gate = Arc::new(AtomicBool::new(false));
            let g = Arc::clone(&gate);
            let target = cx
                .spawn(move |_| async move {
                    let _ = yield_until(|| g.load(Ordering::Acquire)).await;
                    panic!("the monitored task panics");
                })
                .expect("spawn target");
            // Ask right after the spawn, before the server's task can have
            // been admitted: the runtime holds the monitor once it is.
            let mut server = cx.spawn_gen_server(Probe::default(), 8).expect("spawn");
            server.monitor(&cx, &target).await.expect("monitor");
            gate.store(true, Ordering::Release);
            assert!(
                wait_for_notices(&cx, &server, 1).await,
                "the DOWN reaches handle_info"
            );
            server.stop();
            let final_state = server.join(&cx).await.expect("join");
            (final_state, target.task_id())
        });
        assert_eq!(
            final_state.downs.len(),
            1,
            "{flavor}: exactly one DOWN: {:?}",
            final_state.downs
        );
        let down = &final_state.downs[0];
        assert_eq!(down.monitored, target_id, "{flavor}");
        assert!(down.reason.is_panicked(), "{flavor}: {:?}", down.reason);
    }
}

#[test]
fn a_native_server_trapping_link_delivers_the_peer_exit() {
    for (flavor, rt) in runtimes() {
        let (final_state, peer_id, total_after) = in_child_region(&rt, |cx| async move {
            let gate = Arc::new(AtomicBool::new(false));
            let g = Arc::clone(&gate);
            let mut peer = cx
                .spawn(move |_| async move {
                    let _ = yield_until(|| g.load(Ordering::Acquire)).await;
                    panic!("the trapped peer panics");
                })
                .expect("spawn peer");
            let mut server = cx.spawn_gen_server(Probe::default(), 8).expect("spawn");
            server.link_trapping(&cx, &peer).await.expect("link");
            gate.store(true, Ordering::Release);
            assert!(matches!(peer.join(&cx).await, Err(JoinError::Panicked(_))));
            assert!(
                wait_for_notices(&cx, &server, 1).await,
                "the exit reaches handle_info"
            );
            // The server keeps serving after the trapped exit.
            server.cast(&cx, Some(3)).await.expect("cast");
            let total_after = server.call(&cx, Request::Total).await.expect("call");
            server.stop();
            let final_state = server.join(&cx).await.expect("join");
            (final_state, peer.task_id(), total_after)
        });
        assert_eq!(
            total_after, 3,
            "{flavor}: the trapping server keeps running"
        );
        assert_eq!(
            final_state.exits.len(),
            1,
            "{flavor}: {:?}",
            final_state.exits
        );
        let (from, reason) = &final_state.exits[0];
        assert_eq!(*from, peer_id, "{flavor}");
        assert!(reason.is_panicked(), "{flavor}: {reason:?}");
    }
}

/// A panicking server's task outcome is the panic: a monitor on its task sees
/// it, and the join reports it.
#[test]
fn a_native_server_panic_is_its_task_outcome() {
    for (flavor, rt) in runtimes() {
        let (down, joined) = in_child_region(&rt, |cx| async move {
            let probe = Probe::default();
            let identity = Arc::clone(&probe.identity);
            let mut server = cx.spawn_gen_server(probe, 8).expect("spawn");
            // After a call, the server task is admitted and running.
            server.call(&cx, Request::Total).await.expect("call");
            let seen = *identity.lock().expect("identity lock");
            let (task_id, _) = seen.expect("on_start ran");
            let monitor = cx.monitor(task_id).await.expect("monitor the server task");
            server.cast(&cx, None).await.expect("cast the panic");
            let joined = server.join(&cx).await.map(|state| state.total);
            let down = monitor.down(&cx).await.expect("DOWN");
            (down, joined)
        });
        assert!(down.reason.is_panicked(), "{flavor}: {:?}", down.reason);
        assert!(
            matches!(joined, Err(JoinError::Panicked(_))),
            "{flavor}: {joined:?}"
        );
    }
}

/// The server's panic cancels the peer it is linked with.
#[test]
fn a_native_server_panic_cancels_its_linked_peer() {
    for (flavor, rt) in runtimes() {
        let (peer_cancel, joined) = in_child_region(&rt, |cx| async move {
            let mut peer = cx
                .spawn(|cx| async move { run_until_cancelled(&cx).await })
                .expect("spawn peer");
            let mut server = cx.spawn_gen_server(Probe::default(), 8).expect("spawn");
            server.link(&cx, &peer).await.expect("link");
            server.cast(&cx, None).await.expect("cast the panic");
            let joined = server.join(&cx).await.map(|state| state.total);
            let peer_cancel = match peer.join(&cx).await {
                Ok(kind) => kind,
                Err(JoinError::Cancelled(reason)) => Some(reason.kind),
                Err(other) => panic!("peer failed: {other:?}"),
            };
            (peer_cancel, joined)
        });
        assert!(
            matches!(joined, Err(JoinError::Panicked(_))),
            "{flavor}: {joined:?}"
        );
        assert_eq!(peer_cancel, Some(CancelKind::LinkedExit), "{flavor}");
    }
}

// ---- Actors ----

#[derive(Debug)]
enum Note {
    Add(u64),
    /// Parks in the handler until the actor is cancelled.
    Park,
    Crash,
}

/// Sums what it is sent and records its lifecycle.
#[derive(Debug, Default)]
struct Tally {
    total: u64,
    started: bool,
    stopped: bool,
    identity: Arc<Mutex<Option<TaskId>>>,
    parked: Arc<AtomicBool>,
}

impl Actor for Tally {
    type Message = Note;

    fn on_start(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.started = true;
        *self.identity.lock().expect("identity lock") = Some(cx.task_id());
        Box::pin(async {})
    }

    fn handle(&mut self, cx: &Cx, msg: Note) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let cx = cx.clone();
        Box::pin(async move {
            match msg {
                Note::Add(n) => self.total += n,
                Note::Park => {
                    self.parked.store(true, Ordering::Release);
                    let deadline = Instant::now() + WAIT;
                    while cx.checkpoint().is_ok() && Instant::now() < deadline {
                        yield_now().await;
                    }
                }
                Note::Crash => panic!("the tally actor was told to crash"),
            }
        })
    }

    fn on_stop(&mut self, _cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.stopped = true;
        Box::pin(async {})
    }
}

#[test]
fn a_native_actor_handles_its_messages_and_returns_its_final_state() {
    for (flavor, rt) in runtimes() {
        let (final_state, reported_id) = in_child_region(&rt, |cx| async move {
            let mut actor = cx.spawn_actor(Tally::default(), 8).expect("spawn");
            for n in [4, 6] {
                actor
                    .send(&cx, Note::Add(n))
                    .await
                    .into_result()
                    .expect("send");
            }
            actor.stop();
            let final_state = actor.join(&cx).await.expect("join");
            (final_state, actor.task_id())
        });
        assert_eq!(final_state.total, 10, "{flavor}");
        assert!(
            final_state.started && final_state.stopped,
            "{flavor}: full lifecycle"
        );
        let inside = *final_state.identity.lock().expect("identity lock");
        assert_eq!(
            Some(reported_id),
            inside,
            "{flavor}: the handle reports the admitted task id"
        );
    }
}

#[test]
fn aborting_a_native_actor_mid_message_stops_it_with_its_state() {
    for (flavor, rt) in runtimes() {
        let (joined, waited) = in_child_region(&rt, |cx| async move {
            let tally = Tally::default();
            let parked = Arc::clone(&tally.parked);
            let mut actor = cx.spawn_actor(tally, 8).expect("spawn");
            actor
                .send(&cx, Note::Park)
                .await
                .into_result()
                .expect("send");
            assert!(
                yield_until(|| parked.load(Ordering::Acquire)).await,
                "the handler is parked (state witness)"
            );
            let aborted_at = Instant::now();
            actor.abort();
            let joined = actor.join(&cx).await;
            (joined, aborted_at.elapsed())
        });
        let final_state = joined.expect("an aborted actor returns its state");
        assert!(final_state.stopped, "{flavor}: abort still runs on_stop");
        assert!(
            waited < WAIT,
            "{flavor}: the abort reached the parked handler ({waited:?})"
        );
    }
}

/// Dropping a pending join aborts the actor, as dropping a `TaskHandle` join
/// does.
#[test]
fn dropping_a_pending_native_actor_join_aborts_it() {
    for (flavor, rt) in runtimes() {
        let (joined, waited) = in_child_region(&rt, |cx| async move {
            let tally = Tally::default();
            let parked = Arc::clone(&tally.parked);
            let mut actor = cx.spawn_actor(tally, 8).expect("spawn");
            actor
                .send(&cx, Note::Park)
                .await
                .into_result()
                .expect("send");
            assert!(
                yield_until(|| parked.load(Ordering::Acquire)).await,
                "the handler is parked (state witness)"
            );
            let aborted_at = Instant::now();
            drop(actor.join(&cx));
            let joined = actor.join(&cx).await;
            (joined, aborted_at.elapsed())
        });
        let final_state = joined.expect("an aborted actor returns its state");
        assert!(final_state.stopped, "{flavor}: abort still runs on_stop");
        assert!(
            waited < WAIT,
            "{flavor}: the dropped join reached the parked handler ({waited:?})"
        );
    }
}

/// A crashing actor's task outcome is the crash: a monitor on its task sees
/// it, and the join reports it.
#[test]
fn a_native_actor_crash_is_its_task_outcome() {
    for (flavor, rt) in runtimes() {
        let (down, joined) = in_child_region(&rt, |cx| async move {
            let tally = Tally::default();
            let identity = Arc::clone(&tally.identity);
            let mut actor = cx.spawn_actor(tally, 8).expect("spawn");
            assert!(
                yield_until(|| identity.lock().expect("identity lock").is_some()).await,
                "the actor started"
            );
            let task_id = identity.lock().expect("identity lock").expect("started");
            let monitor = cx.monitor(task_id).await.expect("monitor the actor task");
            actor
                .send(&cx, Note::Crash)
                .await
                .into_result()
                .expect("send");
            let joined = actor.join(&cx).await.map(|state| state.total);
            let down = monitor.down(&cx).await.expect("DOWN");
            (down, joined)
        });
        assert!(down.reason.is_panicked(), "{flavor}: {:?}", down.reason);
        assert!(
            matches!(joined, Err(JoinError::Panicked(_))),
            "{flavor}: {joined:?}"
        );
    }
}

#[test]
fn a_native_supervised_actor_restarts_after_a_crash() {
    use asupersync::supervision::{BackoffStrategy, RestartConfig, SupervisionStrategy};
    use std::sync::atomic::AtomicU32;
    for (flavor, rt) in runtimes() {
        let (final_state, instances) = in_child_region(&rt, |cx| async move {
            let instances = Arc::new(AtomicU32::new(0));
            let built = Arc::clone(&instances);
            let strategy = SupervisionStrategy::Restart(
                RestartConfig::new(3, Duration::from_secs(60)).with_backoff(BackoffStrategy::None),
            );
            let mut actor = cx
                .spawn_supervised_actor(
                    move || {
                        built.fetch_add(1, Ordering::Relaxed);
                        Tally::default()
                    },
                    strategy,
                    8,
                )
                .expect("spawn");
            for note in [Note::Add(1), Note::Crash, Note::Add(5)] {
                actor.send(&cx, note).await.into_result().expect("send");
            }
            let restarted = Arc::clone(&instances);
            assert!(
                yield_until(|| restarted.load(Ordering::Relaxed) == 2).await,
                "the crash restarted the actor"
            );
            actor.stop();
            let final_state = actor.join(&cx).await.expect("join");
            (final_state, instances.load(Ordering::Relaxed))
        });
        assert_eq!(instances, 2, "{flavor}: one restart");
        assert_eq!(
            final_state.total, 5,
            "{flavor}: the restarted instance handled the later message"
        );
    }
}

// br-asupersync-pk44qd: caught panic payloads are user-owned objects. None of
// their destructors may run during restart, terminal publication, or cleanup.
#[derive(Debug)]
struct OpaqueActorPanic {
    drops: Arc<AtomicUsize>,
    panic_on_drop: bool,
}

impl Drop for OpaqueActorPanic {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
        assert!(
            !self.panic_on_drop,
            "opaque actor panic payload was dropped"
        );
    }
}

async fn witness_actor_pending<F: Future>(future: F, parked: oneshot::Sender<()>) -> F::Output {
    let mut future = pin!(future);
    let mut parked = Some(parked);
    poll_fn(|task| {
        let result = future.as_mut().poll(task);
        if result.is_pending()
            && let Some(parked) = parked.take()
        {
            parked.send_blocking(()).expect("publish Pending witness");
        }
        result
    })
    .await
}

#[derive(Debug)]
enum PayloadNote {
    Crash {
        parked: oneshot::Sender<()>,
        release: oneshot::Receiver<()>,
    },
    Followup(oneshot::Sender<usize>),
}

#[derive(Debug)]
struct PayloadActor {
    generation: usize,
    payload_drops: Arc<AtomicUsize>,
    stopped: bool,
}

impl Actor for PayloadActor {
    type Message = PayloadNote;

    fn handle(
        &mut self,
        cx: &Cx,
        msg: PayloadNote,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let cx = cx.clone();
        Box::pin(async move {
            match msg {
                PayloadNote::Crash {
                    parked,
                    mut release,
                } => {
                    witness_actor_pending(release.recv(&cx), parked)
                        .await
                        .expect("release the witnessed crash");
                    std::panic::panic_any(OpaqueActorPanic {
                        drops: Arc::clone(&self.payload_drops),
                        panic_on_drop: true,
                    });
                }
                PayloadNote::Followup(receipt) => {
                    receipt
                        .send_blocking(self.generation)
                        .expect("deliver followup");
                }
            }
        })
    }

    fn on_stop(&mut self, _: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.stopped = true;
        Box::pin(async {})
    }
}

#[test]
fn native_supervised_restart_forgets_opaque_panic_before_starting_successor() {
    use asupersync::supervision::{BackoffStrategy, RestartConfig, SupervisionStrategy};

    for (flavor, rt) in runtimes() {
        in_child_region(&rt, |cx| async move {
            asupersync::time::timeout(cx.now(), WAIT, async {
                let instances = Arc::new(AtomicUsize::new(0));
                let payload_drops = Arc::new(AtomicUsize::new(0));
                let built = Arc::clone(&instances);
                let dropped = Arc::clone(&payload_drops);
                let mut actor = cx
                    .spawn_supervised_actor(
                        move || PayloadActor {
                            generation: built.fetch_add(1, Ordering::SeqCst) + 1,
                            payload_drops: Arc::clone(&dropped),
                            stopped: false,
                        },
                        SupervisionStrategy::Restart(
                            RestartConfig::new(1, Duration::from_secs(60))
                                .with_backoff(BackoffStrategy::None),
                        ),
                        4,
                    )
                    .expect("spawn supervised actor");
                let (parked, mut waiting) = oneshot::channel();
                let (release, gate) = oneshot::channel();
                actor
                    .try_send(PayloadNote::Crash {
                        parked,
                        release: gate,
                    })
                    .expect("queue crash gate");
                waiting.recv(&cx).await.expect("handler actually parked");
                assert_eq!(instances.load(Ordering::SeqCst), 1);
                let (receipt, mut delivered) = oneshot::channel();
                actor
                    .try_send(PayloadNote::Followup(receipt))
                    .expect("queue successor work before the crash");
                release.send_blocking(()).expect("trigger witnessed crash");
                assert_eq!(
                    delivered
                        .recv(&cx)
                        .await
                        .expect("successor handled buffered work"),
                    2,
                );
                actor.stop();
                let final_state = actor.join(&cx).await.expect("join successor");
                assert_eq!(final_state.generation, 2);
                assert!(final_state.stopped);
                assert_eq!(instances.load(Ordering::SeqCst), 2);
                assert_eq!(payload_drops.load(Ordering::SeqCst), 0);
                assert!(!actor.sender().is_alive());
            })
            .await
            .expect("supervised payload restart must finish");
        });
        assert!(rt.is_quiescent(), "{flavor}: actor region drained");
        eprintln!(
            "ACTOR_PAYLOAD scenario=restart backend={flavor} parked=true generations=2 delivered=2 payload_drops=0 quiescent=true"
        );
    }
}

#[test]
fn native_supervised_stop_preserves_original_opaque_panic_attribution() {
    use asupersync::supervision::SupervisionStrategy;

    for (flavor, rt) in runtimes() {
        in_child_region(&rt, |cx| async move {
            asupersync::time::timeout(cx.now(), WAIT, async {
                let instances = Arc::new(AtomicUsize::new(0));
                let payload_drops = Arc::new(AtomicUsize::new(0));
                let built = Arc::clone(&instances);
                let dropped = Arc::clone(&payload_drops);
                let mut actor = cx
                    .spawn_supervised_actor(
                        move || PayloadActor {
                            generation: built.fetch_add(1, Ordering::SeqCst) + 1,
                            payload_drops: Arc::clone(&dropped),
                            stopped: false,
                        },
                        SupervisionStrategy::Stop,
                        4,
                    )
                    .expect("spawn supervised actor");
                let (parked, mut waiting) = oneshot::channel();
                let (release, gate) = oneshot::channel();
                actor
                    .try_send(PayloadNote::Crash {
                        parked,
                        release: gate,
                    })
                    .expect("queue crash gate");
                waiting.recv(&cx).await.expect("handler actually parked");
                let monitor = cx
                    .monitor(actor.task_id())
                    .await
                    .expect("monitor admitted actor");
                release.send_blocking(()).expect("trigger witnessed crash");
                match actor.join(&cx).await {
                    Err(JoinError::Panicked(payload)) => {
                        assert_eq!(payload.message(), "unknown panic")
                    }
                    other => panic!("original actor crash must reach join: {other:?}"),
                }
                let down = monitor.down(&cx).await.expect("observe actor retirement");
                match down.reason {
                    DownReason::Panicked(payload) => assert_eq!(payload.message(), "unknown panic"),
                    other => panic!("monitor must retain actor crash: {other:?}"),
                }
                assert_eq!(instances.load(Ordering::SeqCst), 1);
                assert_eq!(payload_drops.load(Ordering::SeqCst), 0);
                assert!(!actor.sender().is_alive());
            })
            .await
            .expect("supervised payload stop must finish");
        });
        assert!(rt.is_quiescent(), "{flavor}: actor region drained");
        eprintln!(
            "ACTOR_PAYLOAD scenario=stop backend={flavor} parked=true generations=1 original_panic=true payload_drops=0 quiescent=true"
        );
    }
}

#[derive(Debug)]
struct DrainPayloadActor {
    parked: Option<oneshot::Sender<()>>,
    release: Option<oneshot::Receiver<()>>,
    events: Arc<Mutex<Vec<&'static str>>>,
    payload_drops: Arc<AtomicUsize>,
    opaque_first: bool,
}

impl Actor for DrainPayloadActor {
    type Message = u8;

    fn on_start(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let cx = cx.clone();
        let parked = self.parked.take().expect("one startup witness");
        let mut release = self.release.take().expect("one startup gate");
        self.events.lock().unwrap().push("start");
        Box::pin(async move {
            witness_actor_pending(release.recv(&cx), parked)
                .await
                .expect("release startup after stop");
        })
    }

    fn handle(&mut self, _: &Cx, msg: u8) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        match msg {
            0 => {
                self.events.lock().unwrap().push("first");
                if self.opaque_first {
                    std::panic::panic_any(OpaqueActorPanic {
                        drops: Arc::clone(&self.payload_drops),
                        panic_on_drop: false,
                    });
                }
                panic!("original graceful drain failure");
            }
            1 => {
                self.events.lock().unwrap().push("second");
                std::panic::panic_any(OpaqueActorPanic {
                    drops: Arc::clone(&self.payload_drops),
                    // Keep the old-code control non-aborting while detecting
                    // the same forbidden payload destructor invocation.
                    panic_on_drop: false,
                });
            }
            2 => self.events.lock().unwrap().push("tail"),
            _ => unreachable!("fixture message"),
        }
        Box::pin(async {})
    }

    fn on_stop(&mut self, _: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        self.events.lock().unwrap().push("on_stop");
        std::panic::panic_any(OpaqueActorPanic {
            drops: Arc::clone(&self.payload_drops),
            panic_on_drop: false,
        });
    }
}

#[test]
fn native_actor_graceful_drain_retires_secondary_panic_payloads_before_cleanup() {
    for opaque_first in [false, true] {
        for (flavor, rt) in runtimes() {
            in_child_region(&rt, move |cx| async move {
                asupersync::time::timeout(cx.now(), WAIT, async {
                    let events = Arc::new(Mutex::new(Vec::new()));
                    let payload_drops = Arc::new(AtomicUsize::new(0));
                    let (parked, mut waiting) = oneshot::channel();
                    let (release, gate) = oneshot::channel();
                    let mut actor = cx
                        .spawn_actor(
                            DrainPayloadActor {
                                parked: Some(parked),
                                release: Some(gate),
                                events: Arc::clone(&events),
                                payload_drops: Arc::clone(&payload_drops),
                                opaque_first,
                            },
                            4,
                        )
                        .expect("spawn drain actor");
                    waiting.recv(&cx).await.expect("startup actually parked");
                    for msg in 0..=2 {
                        actor.try_send(msg).expect("queue graceful-drain tail");
                    }
                    actor.stop();
                    release.send_blocking(()).expect("enter graceful drain");
                    match actor.join(&cx).await {
                        Err(JoinError::Panicked(payload)) => {
                            assert_eq!(
                                payload.message(),
                                if opaque_first {
                                    "unknown panic"
                                } else {
                                    "original graceful drain failure"
                                }
                            );
                        }
                        other => panic!("first drain failure must survive cleanup: {other:?}"),
                    }
                    assert_eq!(
                        *events.lock().unwrap(),
                        ["start", "first", "second", "tail", "on_stop"]
                    );
                    assert_eq!(payload_drops.load(Ordering::SeqCst), 0);
                    assert!(!actor.sender().is_alive());
                })
                .await
                .expect("graceful drain with secondary panics must finish");
            });
            assert!(rt.is_quiescent(), "{flavor}: actor region drained");
            eprintln!(
                "ACTOR_PAYLOAD scenario=graceful_drain backend={flavor} opaque_first={opaque_first} parked=true tail_handled=true on_stop=true first_panic_preserved=true payload_drops=0 quiescent=true"
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod managed_gen_server {
    use super::*;
    use asupersync::channel::mpsc;
    use asupersync::cx::registry::{NameLeaseError, NameRegistry};
    use asupersync::cx::ChildRegion;
    use asupersync::gen_server::{CastOverflowPolicy, GenServerReadiness, ManagedGenServerConfig};
    use asupersync::runtime::RootDrainOutcome;
    use asupersync::supervision::{
        BackoffStrategy, ManagedSupervisorError, NameCollisionPolicy, NameRegistrationPolicy,
        SupervisionConfig,
    };
    use asupersync::types::{Budget, CancelReason, Outcome};
    use std::cell::Cell;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
    use std::task::Poll;

    type Setup =
        Box<dyn FnOnce(Cx) -> Pin<Box<dyn Future<Output = ChildRegion> + Send>> + Send>;
    type Hook = Box<dyn FnOnce(Cx) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;
    type Events = Arc<Mutex<Vec<(usize, &'static str, u64)>>>;

    fn native<F, Fut>(scenario: F)
    where
        F: Fn(Cx) -> Fut + Copy + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (send, receive) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let result = catch_unwind(AssertUnwindSafe(|| {
                for workers in [1, 2] {
                    for sharded in [false, true] {
                        let builder = if workers == 1 {
                            RuntimeBuilder::current_thread()
                        } else {
                            RuntimeBuilder::new().worker_threads(workers)
                        };
                        let runtime = builder.with_sharded_state(sharded).build().unwrap();
                        // A live non-root task owns checked call obligations.
                        in_child_region(&runtime, scenario);
                        let drained = runtime.shutdown_drained(Duration::from_secs(5));
                        assert_eq!(drained.outcome, RootDrainOutcome::Quiescent, "{drained:?}");
                        assert_eq!(drained.live_tasks, 0);
                        assert_eq!(drained.pending_spawns, 0);
                        assert_eq!(drained.pending_obligations, 0);
                        eprintln!(
                            "MANAGED_GEN_SERVER workers={workers} sharded={sharded} \
                             quiescent=true live_tasks=0 pending_spawns=0 pending_obligations=0"
                        );
                    }
                }
            }));
            let _ = send.send(result);
        });
        let result = receive
            .recv_timeout(Duration::from_secs(45))
            .expect("managed GenServer lifecycle must finish");
        thread.join().unwrap();
        if let Err(payload) = result {
            resume_unwind(payload);
        }
    }

    // The witness is sent only after the real channel future returns Pending.
    // No timer or self-wake substitutes for an actual parked lifecycle phase.
    async fn pending_gate(mut gate: oneshot::Receiver<()>, entered: oneshot::Sender<()>) {
        let mut wait = pin!(gate.recv_uninterruptible());
        let mut entered = Some(entered);
        poll_fn(|task| match wait.as_mut().poll(task) {
            Poll::Pending => {
                if let Some(entered) = entered.take() {
                    entered.send_blocking(()).unwrap();
                }
                Poll::Pending
            }
            Poll::Ready(result) => {
                assert!(entered.is_none(), "gate must first be observed Pending");
                Poll::Ready(result)
            }
        })
        .await
        .unwrap();
    }

    #[derive(Debug)]
    enum Request {
        Crash,
        Read(u64),
    }

    struct Probe {
        generation: usize,
        count: Cell<u64>,
        events: Events,
        setup: Option<Setup>,
        startup: Option<Hook>,
        stop: Option<Hook>,
        cleanup: Option<ChildRegion>,
        crash: Option<(oneshot::Receiver<()>, oneshot::Sender<()>)>,
        identities: Arc<Mutex<Vec<(usize, TaskId, RegionId)>>>,
    }

    impl std::fmt::Debug for Probe {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ManagedGenServerProbe")
                .field("generation", &self.generation)
                .field("count", &self.count.get())
                .finish_non_exhaustive()
        }
    }

    impl Probe {
        fn new(generation: usize, events: Events) -> Self {
            Self {
                generation,
                count: Cell::new(0),
                events,
                setup: None,
                startup: None,
                stop: None,
                cleanup: None,
                crash: None,
                identities: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl GenServer for Probe {
        type Call = Request;
        type Reply = (usize, u64);
        type Cast = u64;
        type Info = u64;

        fn on_start(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            let cx = cx.clone();
            Box::pin(async move {
                if let Some(setup) = self.setup.take() {
                    self.cleanup = Some(setup(cx.clone()).await);
                }
                if let Some(startup) = self.startup.take() {
                    startup(cx.clone()).await;
                }
                self.identities.lock().unwrap().push((
                    self.generation,
                    cx.task_id(),
                    cx.region_id(),
                ));
            })
        }

        fn handle_call(
            &mut self,
            _cx: &Cx,
            request: Request,
            reply: Reply<Self::Reply>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                match request {
                    Request::Crash => {
                        self.events
                            .lock()
                            .unwrap()
                            .push((self.generation, "crash", 0));
                        let (gate, entered) = self.crash.take().expect("one failing call");
                        pending_gate(gate, entered).await;
                        assert!(!reply.is_closed(), "failed caller still owns its receipt");
                        // Keep the linear Reply alive across Pending and unwind.
                        // Its destructor must abort, preserving this panic.
                        panic!("managed GenServer handler panic");
                    }
                    Request::Read(label) => {
                        self.events
                            .lock()
                            .unwrap()
                            .push((self.generation, "read", label));
                        assert!(matches!(
                            reply.send((self.generation, self.count.get())),
                            ReplyOutcome::Committed(_)
                        ));
                    }
                }
            })
        }

        fn handle_cast(
            &mut self,
            _cx: &Cx,
            value: u64,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.count.set(self.count.get() + value);
            self.events
                .lock()
                .unwrap()
                .push((self.generation, "cast", value));
            Box::pin(async {})
        }

        fn on_stop(&mut self, cx: &Cx) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            let stop = self.stop.take();
            let cx = cx.clone();
            Box::pin(async move {
                if let Some(stop) = stop {
                    stop(cx).await;
                }
            })
        }

        fn handle_info(
            &mut self,
            _cx: &Cx,
            value: u64,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.count.set(self.count.get() + value);
            self.events
                .lock()
                .unwrap()
                .push((self.generation, "info", value));
            Box::pin(async {})
        }

        fn cast_overflow_policy(&self) -> CastOverflowPolicy {
            panic!("managed mailbox policy comes from explicit configuration")
        }
    }

    fn config(restarts: u32) -> ManagedGenServerConfig {
        ManagedGenServerConfig::new(
            4,
            SupervisionConfig::new(restarts, Duration::from_secs(60))
                .with_backoff(BackoffStrategy::None),
            Budget::INFINITE,
        )
    }

    fn registration(collision: NameCollisionPolicy) -> NameRegistrationPolicy {
        NameRegistrationPolicy::Register {
            name: "managed-service".into(),
            collision,
        }
    }

    #[test]
    fn restart_keeps_queued_calls_without_replay_and_waits_for_generation_cleanup() {
        native(|cx| async move {
            let events = Arc::new(Mutex::new(Vec::new()));
            let identities = Arc::new(Mutex::new(Vec::new()));
            let starts = Arc::new(AtomicUsize::new(0));
            let child_retired = Arc::new(AtomicBool::new(false));
            let finalizer_retired = Arc::new(AtomicBool::new(false));
            let (release_child, child_gate) = oneshot::channel();
            let (child_cleaning, mut child_cleaning_rx) = oneshot::channel();
            let (release_finalizer, finalizer_gate) = oneshot::channel();
            let (finalizing, mut finalizing_rx) = oneshot::channel();
            let child_done = Arc::clone(&child_retired);
            let cleanup_child = Arc::clone(&child_retired);
            let finalizer_done = Arc::clone(&finalizer_retired);
            let mut setup: Option<Setup> = Some(Box::new(move |cx| {
                Box::pin(async move {
                    let region = cx
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    region
                        .defer_async(async move {
                            assert!(cleanup_child.load(Ordering::Acquire));
                            pending_gate(finalizer_gate, finalizing).await;
                            finalizer_done.store(true, Ordering::Release);
                        })
                        .await
                        .unwrap();
                    let (parked, mut parked_rx) = oneshot::channel();
                    let (keep_alive, mut receiver) = mpsc::channel::<()>(1);
                    let task = region
                        .cx()
                        .spawn(move |cx| async move {
                            let _keep_alive = keep_alive;
                            let mut receive = pin!(receiver.recv(&cx));
                            poll_fn(|task| {
                                assert!(receive.as_mut().poll(task).is_pending());
                                Poll::Ready(())
                            })
                            .await;
                            parked.send_blocking(()).unwrap();
                            assert_eq!(receive.await, Err(mpsc::RecvError::Cancelled));
                            pending_gate(child_gate, child_cleaning).await;
                            child_done.store(true, Ordering::Release);
                        })
                        .unwrap();
                    drop(task); // The region, not its observer, owns this child.
                    parked_rx.recv_uninterruptible().await.unwrap();
                    region
                })
            }));
            let (release_crash, crash_gate) = oneshot::channel();
            let (crashing, mut crashing_rx) = oneshot::channel();
            let mut crash = Some((crash_gate, crashing));
            let factories = Arc::clone(&starts);
            let recorded = Arc::clone(&events);
            let recorded_ids = Arc::clone(&identities);
            let old_child = Arc::clone(&child_retired);
            let old_finalizer = Arc::clone(&finalizer_retired);
            // Both the factory and each server are Send but not Sync.
            let attempt = Cell::new(0usize);
            let mut handle = cx
                .spawn_managed_gen_server(
                    move || {
                        attempt.set(attempt.get() + 1);
                        let generation = attempt.get();
                        if generation > 1 {
                            assert!(old_child.load(Ordering::Acquire));
                            assert!(old_finalizer.load(Ordering::Acquire));
                        }
                        factories.fetch_add(1, Ordering::AcqRel);
                        let mut server = Probe::new(generation, Arc::clone(&recorded));
                        server.identities = Arc::clone(&recorded_ids);
                        server.setup = setup.take();
                        server.crash = crash.take();
                        server
                    },
                    config(2),
                )
                .unwrap();
            let sender = handle.server_ref();
            let first = handle.wait_ready(&cx).await.unwrap();
            assert_eq!(first.generation, 1);
            assert_eq!(first.phase, GenServerReadiness::Ready);
            let first_id = identities.lock().unwrap()[0];
            assert_ne!(first_id.1, handle.task_id());
            assert_ne!(first_id.2, cx.region_id());

            let mut failed = sender.begin_call(&cx, Request::Crash).await.unwrap();
            crashing_rx.recv(&cx).await.unwrap();
            assert!(!failed.is_finished());
            sender.try_cast(7).unwrap();
            let mut first_tail = sender.begin_call(&cx, Request::Read(11)).await.unwrap();
            release_crash.send_blocking(()).unwrap();
            assert!(matches!(
                failed.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            assert!(matches!(failed.try_recv(), Err(CallReceiptError::Consumed)));
            child_cleaning_rx.recv(&cx).await.unwrap();
            assert_eq!(starts.load(Ordering::Acquire), 1);
            assert_eq!(handle.readiness().phase, GenServerReadiness::Starting);
            assert!(!sender.is_closed());
            assert!(!child_retired.load(Ordering::Acquire));
            assert!(!finalizer_retired.load(Ordering::Acquire));
            assert!(!first_tail.is_finished());
            let mut joining = Box::pin(handle.join(&cx));
            poll_fn(|task| {
                assert!(joining.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(joining);

            release_child.send_blocking(()).unwrap();
            finalizing_rx.recv(&cx).await.unwrap();
            assert!(child_retired.load(Ordering::Acquire));
            assert_eq!(starts.load(Ordering::Acquire), 1);
            assert!(!finalizer_retired.load(Ordering::Acquire));
            assert!(!handle.is_finished());
            sender.try_info(5).unwrap();
            let mut second_tail = sender.begin_call(&cx, Request::Read(12)).await.unwrap();
            release_finalizer.send_blocking(()).unwrap();
            let second = handle
                .wait_ready_after(&cx, first.generation)
                .await
                .unwrap();
            assert_eq!(second.generation, 2);
            assert_eq!(first_tail.wait(&cx).await.unwrap(), (2, 7));
            assert_eq!(second_tail.wait(&cx).await.unwrap(), (2, 12));
            let second_id = identities.lock().unwrap()[1];
            assert_ne!(second_id.1, first_id.1);
            assert_ne!(second_id.2, first_id.2);
            assert_eq!(
                &*events.lock().unwrap(),
                &[
                    (1, "crash", 0),
                    (2, "cast", 7),
                    (2, "read", 11),
                    (2, "info", 5),
                    (2, "read", 12),
                ]
            );
            handle.stop();
            let report = handle.join(&cx).await.unwrap();
            assert!(report.task_outcome.is_ok());
            assert!(matches!(report.supervision.outcome, Outcome::Ok(())));
            assert_eq!(report.supervision.started, 2);
            assert_eq!(report.supervision.joined, 2);
            assert_eq!(report.supervision.restart_batches, 1);
            assert_eq!(report.supervision.children[0].generation.number, 2);
            assert!(report.supervision.children[0].region_outcome.is_some());
            assert!(report.supervision.region_outcome.is_some());
            let server = report.server.unwrap().unwrap();
            assert_eq!(server.generation, 2);
            assert_eq!(server.count.get(), 12);
            assert!(sender.is_closed());
            assert_eq!(handle.readiness().phase, GenServerReadiness::Stopped);
            assert!(matches!(
                handle.join(&cx).await,
                Err(JoinError::PolledAfterCompletion)
            ));
        });
    }

    #[test]
    fn failed_cleanup_forbids_replacement_and_preserves_the_failed_call() {
        native(|cx| async move {
            // Cleanup failure mandates parent escalation even under Stop.
            // Isolate that parent so the observing scenario keeps its own Cx.
            let parent = cx
                .open_child_region(ChildRegionSpec::inherit())
                .await
                .unwrap();
            let finalizer_ran = Arc::new(AtomicBool::new(false));
            let cleanup_ran = Arc::clone(&finalizer_ran);
            let mut setup: Option<Setup> = Some(Box::new(move |cx| {
                Box::pin(async move {
                    let region = cx
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    region
                        .defer_async(async move {
                            cleanup_ran.store(true, Ordering::Release);
                            panic!("managed GenServer finalizer panic");
                        })
                        .await
                        .unwrap();
                    region
                })
            }));
            let (release, gate) = oneshot::channel();
            let (entered, mut entered_rx) = oneshot::channel();
            let mut crash = Some((gate, entered));
            let starts = Arc::new(AtomicUsize::new(0));
            let factories = Arc::clone(&starts);
            let mut handle = parent
                .cx()
                .spawn_managed_gen_server(
                    move || {
                        let generation = factories.fetch_add(1, Ordering::AcqRel) + 1;
                        let mut server = Probe::new(generation, Arc::new(Mutex::new(Vec::new())));
                        server.setup = setup.take();
                        server.crash = crash.take();
                        server
                    },
                    config(5),
                )
                .unwrap();
            let sender = handle.server_ref();
            handle.wait_ready(&cx).await.unwrap();
            let mut failed = sender.begin_call(&cx, Request::Crash).await.unwrap();
            entered_rx.recv(&cx).await.unwrap();
            release.send_blocking(()).unwrap();
            assert!(matches!(
                failed.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            let report = handle.join(&cx).await.unwrap();
            assert!(finalizer_ran.load(Ordering::Acquire));
            assert_eq!(starts.load(Ordering::Acquire), 1);
            assert_eq!(report.supervision.started, 1);
            assert_eq!(report.supervision.joined, 1);
            assert_eq!(report.supervision.restart_batches, 0);
            assert_eq!(report.supervision.escalations, 1);
            assert!(matches!(
                report.supervision.outcome,
                Outcome::Panicked(ref panic)
                    if panic.message() == "managed GenServer finalizer panic"
            ));
            assert!(matches!(
                report.supervision.children[0].cleanup_outcome,
                Some(Outcome::Panicked(ref panic))
                    if panic.message() == "managed GenServer finalizer panic"
            ));
            assert!(report.supervision.children[0].region_outcome.is_some());
            assert!(report.supervision.region_outcome.is_some());
            assert!(matches!(
                report.server,
                Some(Err(JoinError::Panicked(ref panic)))
                    if panic.message() == "managed GenServer handler panic"
            ));
            assert!(sender.is_closed());
            assert_eq!(handle.readiness().phase, GenServerReadiness::Stopped);
            parent.close().await.unwrap();
        });
    }

    #[test]
    fn abort_and_parent_cancellation_during_startup_wait_for_async_cleanup() {
        native(|cx| async move {
            for cancel_parent in [false, true] {
                let parent = cx
                    .open_child_region(ChildRegionSpec::inherit())
                    .await
                    .unwrap();
                let (entered, mut entered_rx) = oneshot::channel();
                let (cleaning, mut cleaning_rx) = oneshot::channel();
                let (release, gate) = oneshot::channel();
                let retired = Arc::new(AtomicBool::new(false));
                let init_retired = Arc::clone(&retired);
                let mut startup: Option<Hook> = Some(Box::new(move |cx| {
                    Box::pin(async move {
                        let (keep_alive, mut receiver) = mpsc::channel::<()>(1);
                        let _keep_alive = keep_alive;
                        let mut receive = pin!(receiver.recv(&cx));
                        poll_fn(|task| {
                            assert!(receive.as_mut().poll(task).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        entered.send_blocking(()).unwrap();
                        assert_eq!(receive.await, Err(mpsc::RecvError::Cancelled));
                        assert!(cx.checkpoint().is_err());
                        // The server runs in a region below the cancelled
                        // parent: its own reason names that relation, and the
                        // request itself is the root cause.
                        let reason = cx.cancel_reason().unwrap();
                        let expected = if cancel_parent {
                            CancelKind::ParentCancelled
                        } else {
                            CancelKind::User
                        };
                        assert_eq!(reason.kind, expected);
                        assert_eq!(reason.root_cause().kind, CancelKind::User);
                        pending_gate(gate, cleaning).await;
                        init_retired.store(true, Ordering::Release);
                    })
                }));
                let stopped = Arc::new(AtomicBool::new(false));
                let stopped_by_hook = Arc::clone(&stopped);
                let mut stop: Option<Hook> = Some(Box::new(move |cx| {
                    Box::pin(async move {
                        assert!(
                            cx.checkpoint().is_ok(),
                            "stop hook retains cleanup masking"
                        );
                        stopped_by_hook.store(true, Ordering::Release);
                    })
                }));
                let starts = Arc::new(AtomicUsize::new(0));
                let factories = Arc::clone(&starts);
                let events = Arc::new(Mutex::new(Vec::new()));
                let recorded = Arc::clone(&events);
                let mut handle = parent
                    .cx()
                    .spawn_managed_gen_server(
                        move || {
                            let generation = factories.fetch_add(1, Ordering::AcqRel) + 1;
                            let mut server = Probe::new(generation, Arc::clone(&recorded));
                            server.startup = startup.take();
                            server.stop = stop.take();
                            server
                        },
                        config(5),
                    )
                    .unwrap();
                let sender = handle.server_ref();
                entered_rx.recv(&cx).await.unwrap();
                assert_eq!(handle.readiness().phase, GenServerReadiness::Starting);
                sender.try_cast(99).unwrap();
                let mut queued = sender.begin_call(&cx, Request::Read(9)).await.unwrap();
                if cancel_parent {
                    parent
                        .cancel(CancelReason::user("cancel managed server parent"))
                        .unwrap();
                } else {
                    handle.abort();
                }
                cleaning_rx.recv(&cx).await.unwrap();
                assert!(!retired.load(Ordering::Acquire));
                assert!(!stopped.load(Ordering::Acquire));
                assert!(!handle.is_finished());
                assert_eq!(starts.load(Ordering::Acquire), 1);
                let mut joining = Box::pin(handle.join(&cx));
                poll_fn(|task| {
                    assert!(joining.as_mut().poll(task).is_pending());
                    Poll::Ready(())
                })
                .await;
                drop(joining);
                release.send_blocking(()).unwrap();
                assert!(matches!(
                    queued.wait(&cx).await,
                    Err(CallReceiptError::NoReply)
                ));
                let report = handle.join(&cx).await.unwrap();
                assert!(retired.load(Ordering::Acquire));
                assert!(stopped.load(Ordering::Acquire));
                assert_eq!(starts.load(Ordering::Acquire), 1);
                assert_eq!(report.supervision.started, 1);
                assert_eq!(report.supervision.joined, 1);
                assert_eq!(report.supervision.restart_batches, 0);
                assert!(matches!(
                    report.supervision.outcome,
                    Outcome::Cancelled(ref reason) if reason.kind == CancelKind::User
                ));
                assert!(
                    report.task_outcome.is_ok(),
                    "the running controller acknowledges cancellation before publishing its report"
                );
                assert!(
                    matches!(report.server, Some(Ok(_))),
                    "server cleanup result remains separate from controller cancellation"
                );
                assert!(report.supervision.children[0].region_outcome.is_some());
                assert!(report.supervision.region_outcome.is_some());
                assert!(
                    events.lock().unwrap().is_empty(),
                    "abort must discard queued work"
                );
                assert!(sender.is_closed());
                parent.close().await.unwrap();
            }
        });
    }

    #[test]
    fn graceful_stop_during_startup_finishes_accepted_calls_and_casts() {
        native(|cx| async move {
            let (entered, mut entered_rx) = oneshot::channel();
            let (release, gate) = oneshot::channel();
            let mut startup: Option<Hook> = Some(Box::new(move |cx| {
                Box::pin(async move {
                    pending_gate(gate, entered).await;
                    assert!(cx.checkpoint().is_ok(), "graceful stop does not cancel init");
                })
            }));
            let stopped = Arc::new(AtomicBool::new(false));
            let stopped_by_hook = Arc::clone(&stopped);
            let mut stop: Option<Hook> = Some(Box::new(move |cx| {
                Box::pin(async move {
                    assert!(cx.checkpoint().is_ok());
                    stopped_by_hook.store(true, Ordering::Release);
                })
            }));
            let starts = Arc::new(AtomicUsize::new(0));
            let factories = Arc::clone(&starts);
            let events = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&events);
            let mut handle = cx
                .spawn_managed_gen_server(
                    move || {
                        let generation = factories.fetch_add(1, Ordering::AcqRel) + 1;
                        let mut server = Probe::new(generation, Arc::clone(&recorded));
                        server.startup = startup.take();
                        server.stop = stop.take();
                        server
                    },
                    config(5),
                )
                .unwrap();
            let sender = handle.server_ref();
            entered_rx.recv(&cx).await.unwrap();
            sender.try_cast(7).unwrap();
            let mut queued = sender.begin_call(&cx, Request::Read(1)).await.unwrap();
            handle.stop();
            assert!(sender.is_closed());
            let mut joining = Box::pin(handle.join(&cx));
            poll_fn(|task| {
                assert!(joining.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(joining);
            assert!(!stopped.load(Ordering::Acquire));
            release.send_blocking(()).unwrap();
            assert_eq!(queued.wait(&cx).await.unwrap(), (1, 7));
            let report = handle.join(&cx).await.unwrap();
            assert_eq!(starts.load(Ordering::Acquire), 1);
            assert!(stopped.load(Ordering::Acquire));
            assert!(report.task_outcome.is_ok());
            assert!(matches!(report.supervision.outcome, Outcome::Ok(())));
            assert_eq!(report.supervision.started, 1);
            assert_eq!(report.supervision.joined, 1);
            assert_eq!(report.supervision.restart_batches, 0);
            assert_eq!(report.server.unwrap().unwrap().count.get(), 7);
            assert_eq!(
                &*events.lock().unwrap(),
                &[(1, "cast", 7), (1, "read", 1)]
            );
        });
    }

    #[test]
    fn stop_and_abort_wake_actual_restart_backoff_without_another_factory() {
        native(|cx| async move {
            for abort in [false, true] {
                let driver = cx.timer_driver().expect("native timer driver");
                let timers_before = driver.pending_count();
                let mut settings = config(5);
                settings.supervision.backoff = BackoffStrategy::Fixed(Duration::from_secs(3600));
                let starts = Arc::new(AtomicUsize::new(0));
                let factories = Arc::clone(&starts);
                let mut handle = cx
                    .spawn_managed_gen_server(
                        move || -> Probe {
                            factories.fetch_add(1, Ordering::AcqRel);
                            panic!("managed GenServer factory panic");
                        },
                        settings,
                    )
                    .unwrap();
                let sender = handle.server_ref();
                assert!(
                    yield_until(|| {
                        starts.load(Ordering::Acquire) == 1
                            && driver.pending_count() > timers_before
                            && driver.next_deadline().is_some_and(|deadline| {
                                deadline > driver.now().saturating_add_nanos(1_800_000_000_000)
                            })
                    })
                    .await,
                    "actual hour-long restart timer must be registered"
                );
                assert!(!handle.is_finished());
                assert_eq!(handle.readiness().phase, GenServerReadiness::Starting);
                if abort {
                    handle.abort();
                } else {
                    handle.stop();
                }
                let report = handle.join(&cx).await.unwrap();
                assert_eq!(starts.load(Ordering::Acquire), 1);
                assert_eq!(report.supervision.started, 1);
                assert_eq!(report.supervision.joined, 1);
                assert!(matches!(report.supervision.outcome, Outcome::Cancelled(_)));
                assert!(
                    report.task_outcome.is_ok(),
                    "backoff cancellation is acknowledged before controller retirement"
                );
                assert!(matches!(
                    report.server,
                    Some(Err(JoinError::Panicked(ref panic)))
                        if panic.message() == "managed GenServer factory panic"
                ));
                assert_eq!(driver.pending_count(), timers_before, "backoff timer retired");
                assert!(sender.is_closed());
                assert_eq!(handle.readiness().phase, GenServerReadiness::Stopped);
            }
        });
    }

    #[test]
    fn configured_cast_eviction_never_discards_a_queued_call() {
        native(|cx| async move {
            let (entered, mut entered_rx) = oneshot::channel();
            let (release, gate) = oneshot::channel();
            let mut startup: Option<Hook> =
                Some(Box::new(move |_| Box::pin(pending_gate(gate, entered))));
            let mut settings = config(1).with_cast_overflow_policy(CastOverflowPolicy::DropOldest);
            settings.mailbox_capacity = 3;
            let events = Arc::new(Mutex::new(Vec::new()));
            let recorded = Arc::clone(&events);
            let mut handle = cx
                .spawn_managed_gen_server(
                    move || {
                        let mut server = Probe::new(1, Arc::clone(&recorded));
                        server.startup = startup.take();
                        server
                    },
                    settings,
                )
                .unwrap();
            let sender = handle.server_ref();
            entered_rx.recv(&cx).await.unwrap();
            let mut queued = sender.begin_call(&cx, Request::Read(1)).await.unwrap();
            sender.try_cast(1).unwrap();
            sender.try_cast(2).unwrap();
            sender.try_cast(3).unwrap();
            assert_eq!(sender.evicted_count(), 1);
            assert!(!queued.is_finished());
            release.send_blocking(()).unwrap();
            handle.wait_ready(&cx).await.unwrap();
            assert_eq!(queued.wait(&cx).await.unwrap(), (1, 0));
            handle.stop();
            let report = handle.join(&cx).await.unwrap();
            assert!(report.task_outcome.is_ok());
            assert!(matches!(report.supervision.outcome, Outcome::Ok(())));
            assert_eq!(report.server.unwrap().unwrap().count.get(), 5);
            assert_eq!(
                &*events.lock().unwrap(),
                &[(1, "read", 1), (1, "cast", 2), (1, "cast", 3)]
            );
            assert_eq!(sender.evicted_count(), 1);
            assert!(sender.is_closed());
        });
    }

    #[test]
    fn named_restart_retains_old_identity_until_cleanup_and_releases_terminal_name() {
        native(|cx| async move {
            let registry = Arc::new(parking_lot::Mutex::new(NameRegistry::new()));
            let identities = Arc::new(Mutex::new(Vec::new()));
            let starts = Arc::new(AtomicUsize::new(0));
            let cleaned = Arc::new(AtomicBool::new(false));
            let finalizer_cleaned = Arc::clone(&cleaned);
            let (release_cleanup, cleanup_gate) = oneshot::channel();
            let (cleaning, mut cleaning_rx) = oneshot::channel();
            let mut setup: Option<Setup> = Some(Box::new(move |cx| {
                Box::pin(async move {
                    let region = cx
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    region
                        .defer_async(async move {
                            pending_gate(cleanup_gate, cleaning).await;
                            finalizer_cleaned.store(true, Ordering::Release);
                        })
                        .await
                        .unwrap();
                    region
                })
            }));
            let (release_crash, crash_gate) = oneshot::channel();
            let (crashing, mut crashing_rx) = oneshot::channel();
            let mut crash = Some((crash_gate, crashing));
            let factory_registry = Arc::clone(&registry);
            let recorded_ids = Arc::clone(&identities);
            let factories = Arc::clone(&starts);
            let previous_cleaned = Arc::clone(&cleaned);
            let mut handle = cx
                .spawn_managed_gen_server_with_registry(
                    move || {
                        let task = Cx::current().expect("actual generation task").task_id();
                        assert_eq!(
                            factory_registry.lock().whereis("managed-service"),
                            Some(task),
                            "registration must precede the factory"
                        );
                        let generation = factories.fetch_add(1, Ordering::AcqRel) + 1;
                        if generation > 1 {
                            assert!(previous_cleaned.load(Ordering::Acquire));
                        }
                        let mut server = Probe::new(generation, Arc::new(Mutex::new(Vec::new())));
                        server.identities = Arc::clone(&recorded_ids);
                        server.setup = setup.take();
                        server.crash = crash.take();
                        let registry = Arc::clone(&factory_registry);
                        server.startup = Some(Box::new(move |cx| {
                            Box::pin(async move {
                                assert!(cx.has_registry());
                                assert_eq!(
                                    registry.lock().whereis("managed-service"),
                                    Some(cx.task_id())
                                );
                            })
                        }));
                        server
                    },
                    config(2),
                    Arc::clone(&registry),
                    registration(NameCollisionPolicy::Fail),
                )
                .unwrap();
            let sender = handle.server_ref();
            let first = handle.wait_ready(&cx).await.unwrap();
            let first_id = identities.lock().unwrap()[0];
            assert_eq!(first.generation, 1);
            assert_eq!(registry.lock().whereis("managed-service"), Some(first_id.1));
            assert_ne!(first_id.1, handle.task_id());
            let mut failed = sender.begin_call(&cx, Request::Crash).await.unwrap();
            crashing_rx.recv(&cx).await.unwrap();
            release_crash.send_blocking(()).unwrap();
            assert!(matches!(
                failed.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            cleaning_rx.recv(&cx).await.unwrap();
            assert_eq!(starts.load(Ordering::Acquire), 1);
            assert!(!cleaned.load(Ordering::Acquire));
            assert_eq!(handle.readiness().phase, GenServerReadiness::Starting);
            assert_eq!(registry.lock().whereis("managed-service"), Some(first_id.1));
            let mut joining = Box::pin(handle.join(&cx));
            poll_fn(|task| {
                assert!(joining.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(joining);

            release_cleanup.send_blocking(()).unwrap();
            let second = handle
                .wait_ready_after(&cx, first.generation)
                .await
                .unwrap();
            let second_id = identities.lock().unwrap()[1];
            assert_eq!(second.generation, 2);
            assert_eq!(second.phase, GenServerReadiness::Ready);
            assert_ne!(second_id.1, first_id.1);
            assert_ne!(second_id.2, first_id.2);
            assert_eq!(registry.lock().whereis("managed-service"), Some(second_id.1));
            assert!(matches!(
                registry.lock().unregister("managed-service", first_id.1),
                Err(NameLeaseError::PermissionDenied { .. })
            ));
            assert_eq!(sender.call(&cx, Request::Read(1)).await.unwrap(), (2, 0));
            handle.stop();
            let report = handle.join(&cx).await.unwrap();
            assert!(report.task_outcome.is_ok());
            assert!(matches!(report.supervision.outcome, Outcome::Ok(())));
            assert_eq!(report.supervision.started, 2);
            assert_eq!(report.supervision.joined, 2);
            assert_eq!(report.supervision.restart_batches, 1);
            assert_eq!(report.supervision.children[0].generation.task, second_id.1);
            assert!(report.supervision.children[0].region_outcome.is_some());
            assert!(report.supervision.region_outcome.is_some());
            assert_eq!(report.server.unwrap().unwrap().generation, 2);
            assert!(sender.is_closed());
            assert!(registry.lock().is_empty());
            assert_eq!(registry.lock().waiter_count(), 0);
            assert!(registry.lock().take_granted().is_empty());
        });
    }

    #[test]
    fn named_collision_refusal_and_cancelled_wait_preserve_live_owner_and_fifo_successor() {
        native(|cx| async move {
            let registry = Arc::new(parking_lot::Mutex::new(NameRegistry::new()));
            let incumbent_ids = Arc::new(Mutex::new(Vec::new()));
            let recorded_ids = Arc::clone(&incumbent_ids);
            let (release_cleanup, cleanup_gate) = oneshot::channel();
            let (cleaning, mut cleaning_rx) = oneshot::channel();
            let cleaned = Arc::new(AtomicBool::new(false));
            let cleanup_finished = Arc::clone(&cleaned);
            let mut setup: Option<Setup> = Some(Box::new(move |cx| {
                Box::pin(async move {
                    let region = cx
                        .open_child_region(ChildRegionSpec::inherit())
                        .await
                        .unwrap();
                    region
                        .defer_async(async move {
                            pending_gate(cleanup_gate, cleaning).await;
                            cleanup_finished.store(true, Ordering::Release);
                        })
                        .await
                        .unwrap();
                    region
                })
            }));
            let mut incumbent = cx
                .spawn_managed_gen_server_with_registry(
                    move || {
                        let mut server = Probe::new(1, Arc::new(Mutex::new(Vec::new())));
                        server.identities = Arc::clone(&recorded_ids);
                        server.setup = setup.take();
                        server
                    },
                    config(1),
                    Arc::clone(&registry),
                    registration(NameCollisionPolicy::Fail),
                )
                .unwrap();
            incumbent.wait_ready(&cx).await.unwrap();
            let incumbent_id = incumbent_ids.lock().unwrap()[0].1;
            assert_eq!(registry.lock().whereis("managed-service"), Some(incumbent_id));
            let refused_starts = Arc::new(AtomicUsize::new(0));
            let refused_factories = Arc::clone(&refused_starts);
            let mut refused = cx
                .spawn_managed_gen_server_with_registry(
                    move || {
                        refused_factories.fetch_add(1, Ordering::AcqRel);
                        Probe::new(1, Arc::new(Mutex::new(Vec::new())))
                    },
                    config(0),
                    Arc::clone(&registry),
                    registration(NameCollisionPolicy::Fail),
                )
                .unwrap();
            let refused_sender = refused.server_ref();
            let report = refused.join(&cx).await.unwrap();
            assert!(matches!(
                report.supervision.outcome,
                Outcome::Err(ManagedSupervisorError::Registration {
                    error: NameLeaseError::NameTaken { current_holder, .. },
                    ..
                }) if current_holder == incumbent_id
            ));
            assert!(report.task_outcome.is_ok());
            assert_eq!(report.supervision.started, 0);
            assert_eq!(report.supervision.joined, 1);
            assert!(report.supervision.children[0].region_outcome.is_some());
            assert!(report.server.is_none());
            assert_eq!(refused_starts.load(Ordering::Acquire), 0);
            assert!(refused_sender.is_closed());
            assert_eq!(refused.readiness().generation, 0);
            assert_eq!(refused.readiness().phase, GenServerReadiness::Stopped);
            assert_eq!(registry.lock().whereis("managed-service"), Some(incumbent_id));
            assert_eq!(
                incumbent.server_ref().call(&cx, Request::Read(1)).await.unwrap(),
                (1, 0)
            );

            let cancelled_starts = Arc::new(AtomicUsize::new(0));
            let cancelled_factories = Arc::clone(&cancelled_starts);
            let mut cancelled = cx
                .spawn_managed_gen_server_with_registry(
                    move || {
                        cancelled_factories.fetch_add(1, Ordering::AcqRel);
                        Probe::new(1, Arc::new(Mutex::new(Vec::new())))
                    },
                    config(1),
                    Arc::clone(&registry),
                    registration(NameCollisionPolicy::Wait),
                )
                .unwrap();
            assert!(yield_until(|| registry.lock().waiter_count() == 1).await);
            let cancelled_sender = cancelled.server_ref();
            let mut cancelled_call = cancelled_sender
                .begin_call(&cx, Request::Read(2))
                .await
                .unwrap();
            let mut waiting = Box::pin(cancelled.join(&cx));
            poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(waiting);
            assert_eq!(cancelled_starts.load(Ordering::Acquire), 0);

            let successor_starts = Arc::new(AtomicUsize::new(0));
            let successor_factories = Arc::clone(&successor_starts);
            let successor_ids = Arc::new(Mutex::new(Vec::new()));
            let recorded_ids = Arc::clone(&successor_ids);
            let incumbent_cleaned = Arc::clone(&cleaned);
            let mut successor = cx
                .spawn_managed_gen_server_with_registry(
                    move || {
                        assert!(incumbent_cleaned.load(Ordering::Acquire));
                        successor_factories.fetch_add(1, Ordering::AcqRel);
                        let mut server = Probe::new(1, Arc::new(Mutex::new(Vec::new())));
                        server.identities = Arc::clone(&recorded_ids);
                        server
                    },
                    config(1),
                    Arc::clone(&registry),
                    registration(NameCollisionPolicy::Wait),
                )
                .unwrap();
            assert!(yield_until(|| registry.lock().waiter_count() == 2).await);
            let successor_sender = successor.server_ref();
            let mut queued = successor_sender
                .begin_call(&cx, Request::Read(3))
                .await
                .unwrap();
            cancelled.abort();
            let report = cancelled.join(&cx).await.unwrap();
            assert!(matches!(report.supervision.outcome, Outcome::Cancelled(_)));
            assert!(report.task_outcome.is_ok());
            assert_eq!(report.supervision.started, 0);
            assert_eq!(report.supervision.joined, 1);
            assert!(report.server.is_none());
            assert_eq!(cancelled_starts.load(Ordering::Acquire), 0);
            assert!(matches!(
                cancelled_call.wait(&cx).await,
                Err(CallReceiptError::NoReply)
            ));
            assert!(cancelled_sender.is_closed());
            assert_eq!(registry.lock().waiter_count(), 1);
            assert_eq!(registry.lock().whereis("managed-service"), Some(incumbent_id));
            assert_eq!(successor_starts.load(Ordering::Acquire), 0);

            incumbent.stop();
            cleaning_rx.recv(&cx).await.unwrap();
            assert!(!cleaned.load(Ordering::Acquire));
            assert_eq!(registry.lock().whereis("managed-service"), Some(incumbent_id));
            assert_eq!(registry.lock().waiter_count(), 1);
            assert_eq!(successor_starts.load(Ordering::Acquire), 0);
            assert!(!queued.is_finished());
            let mut waiting = Box::pin(successor.join(&cx));
            poll_fn(|task| {
                assert!(waiting.as_mut().poll(task).is_pending());
                Poll::Ready(())
            })
            .await;
            drop(waiting);
            assert!(!incumbent.is_finished());
            release_cleanup.send_blocking(()).unwrap();
            let old_report = incumbent.join(&cx).await.unwrap();
            assert!(matches!(old_report.supervision.outcome, Outcome::Ok(())));
            assert!(old_report.supervision.children[0].region_outcome.is_some());
            let ready = successor.wait_ready(&cx).await.unwrap();
            assert_eq!(ready.generation, 1);
            assert_eq!(ready.phase, GenServerReadiness::Ready);
            let successor_id = successor_ids.lock().unwrap()[0].1;
            assert_ne!(successor_id, incumbent_id);
            assert_ne!(successor_id, successor.task_id());
            assert_eq!(registry.lock().whereis("managed-service"), Some(successor_id));
            assert_eq!(registry.lock().waiter_count(), 0);
            assert_eq!(queued.wait(&cx).await.unwrap(), (1, 0));
            successor.stop();
            let report = successor.join(&cx).await.unwrap();
            assert!(report.task_outcome.is_ok());
            assert!(matches!(report.supervision.outcome, Outcome::Ok(())));
            assert_eq!(report.supervision.started, 1);
            assert_eq!(report.supervision.joined, 1);
            assert_eq!(successor_starts.load(Ordering::Acquire), 1);
            assert_eq!(cancelled_starts.load(Ordering::Acquire), 0);
            assert_eq!(refused_starts.load(Ordering::Acquire), 0);
            assert!(successor_sender.is_closed());
            assert!(registry.lock().is_empty());
            assert_eq!(registry.lock().waiter_count(), 0);
            assert!(registry.lock().take_granted().is_empty());
        });
    }
}
