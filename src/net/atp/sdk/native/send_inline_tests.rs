//! Native retirement and result retention at a controlled send boundary.
//!
//! These exercise the real native spawn/join classification with a controlled
//! completed transport result. They prove ownership and retention, not network
//! verification; actual public TLS/UDP transfers are in atp_native_sdk_transfer.

use super::*;
use crate::net::atp::sdk::{AtpSdk, SessionConfig};
use crate::net::atp::transport_quic::{QuicConfig, QuicTransportError, ReceiveReceipt};
use crate::runtime::RuntimeBuilder;
use crate::sync::Notify;
use std::task::Waker;
use std::time::{Duration, Instant};

fn native(workers: usize, future: impl Future<Output = ()> + Send + 'static) {
    let runtime = if workers == 1 {
        RuntimeBuilder::current_thread()
    } else {
        RuntimeBuilder::multi_thread()
            .worker_threads(workers)
            .with_sharded_state(true)
    }
    .build()
    .expect("native send operation runtime");
    let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(future);
    runtime.block_on(runtime.handle().spawn(future));
    let started = Instant::now();
    while !runtime.is_quiescent() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "send worker must drain"
        );
        runtime.block_on(crate::runtime::yield_now());
    }
    assert!(
        runtime
            .task_inspector(Default::default())
            .list_tasks()
            .is_empty()
    );
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

fn client() -> NativeTransferClient {
    AtpSdk::new_in_process(SessionConfig {
        max_concurrent_transfers: 1,
        ..SessionConfig::default()
    })
    .native_transfers(QuicConfig::default().use_transport_authenticated_symbols())
    .expect("native admission domain")
}

fn completed_send() -> SendReport {
    SendReport {
        transfer_id: "retained-send-id".to_string(),
        bytes_sent: 17,
        files: 1,
        symbols_sent: 0,
        feedback_rounds: 0,
        merkle_root_hex: "retained-merkle-root".to_string(),
        receipt: ReceiveReceipt {
            committed: true,
            bytes_received: 17,
            files: 1,
            sha_ok: true,
            merkle_ok: true,
            symbols_accepted: 0,
            feedback_rounds: 0,
            decode_count: 0,
            decode_micros: 0,
            reason: None,
            committed_paths: vec!["destination/payload.bin".to_string()],
        },
        peer: "127.0.0.1:1234".parse().unwrap(),
    }
}

fn assert_outcome(terminal: &NativeSendTerminal, reason: &CancelReason, failed: bool) {
    assert!(matches!(&terminal.join, Err(JoinError::Cancelled(actual)) if actual == reason));
    if failed {
        assert!(matches!(
            terminal.outcome.as_ref(),
            Some(Err(NativeTransferError::Transport(QuicTransportError::Source(message))))
                if message == "source changed after transmission"
        ));
    } else {
        let report = terminal
            .outcome
            .as_ref()
            .expect("returned transport result retained")
            .as_ref()
            .expect("successful transport result retained");
        let expected = completed_send();
        assert_eq!(report.transfer_id, expected.transfer_id);
        assert_eq!(report.bytes_sent, expected.bytes_sent);
        assert_eq!(report.files, expected.files);
        assert_eq!(report.merkle_root_hex, expected.merkle_root_hex);
        assert_eq!(report.receipt, expected.receipt);
        assert_eq!(report.peer, expected.peer);
    }
}

#[test]
fn native_send_operation_retains_outcomes_when_late_cancellation_wins_the_join() {
    for workers in [1, 2] {
        for failed in [false, true] {
            native(workers, async move {
                let cx = Cx::current().unwrap();
                let scope = cx.scope();
                let client = client();
                let admission = client.admit().unwrap();
                let parked = Arc::new(Notify::new());
                let release = Arc::new(Notify::new());
                let worker_parked = Arc::clone(&parked);
                let worker_release = Arc::clone(&release);
                let progress = NativeSendProgress {
                    raw_bytes_queued: 17,
                    total_raw_bytes: 17,
                };
                let mut operation = NativeSendOperation::spawn_worker(
                    &cx,
                    &scope,
                    move |_child, state| async move {
                        state.lock().progress = Some(progress);
                        let outcome = if failed {
                            Err(QuicTransportError::Source(
                                "source changed after transmission".to_string(),
                            )
                            .into())
                        } else {
                            Ok(completed_send())
                        };
                        // Park with an actual native waker, retaining the result
                        // without acknowledging cancellation, like blocking I/O.
                        let mut waiting = Box::pin(worker_release.notified());
                        poll_fn(|ctx| {
                            assert!(waiting.as_mut().poll(ctx).is_pending());
                            worker_parked.notify_one();
                            Poll::Ready(())
                        })
                        .await;
                        waiting.await;
                        drop(admission);
                        outcome
                    },
                )
                .unwrap();
                crate::time::timeout(cx.now(), Duration::from_secs(10), parked.notified())
                    .await
                    .expect("send worker parked before completion");
                assert_eq!(client.active_transfers(), 1);
                assert_eq!(operation.progress(), Some(progress));
                assert!(operation.terminal().is_none(), "full progress is not a receipt");
                {
                    let mut wait = Box::pin(operation.finish());
                    assert!(
                        wait.as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                }
                assert!(operation.terminal().is_none(), "dropping a wait changed the worker");
                let reason = CancelReason::user("cancel after native transport outcome");
                {
                    let mut cancel = Box::pin(operation.cancel_and_wait(reason.clone()));
                    assert!(
                        cancel
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                    release.notify_one();
                    let terminal = crate::time::timeout(cx.now(), Duration::from_secs(10), cancel)
                        .await
                        .expect("cancelled send worker must retire");
                    assert_outcome(terminal, &reason, failed);
                }
                assert_eq!(client.active_transfers(), 0);
                for _ in 0..3 {
                    assert_eq!(operation.progress(), Some(progress));
                    assert_outcome(operation.terminal().unwrap(), &reason, failed);
                    assert_outcome(operation.finish().await, &reason, failed);
                }
                assert_outcome(
                    operation
                        .cancel_and_wait(CancelReason::user("already terminal"))
                        .await,
                    &reason,
                    failed,
                );
            });
        }
    }
}

#[test]
fn native_send_operation_drop_requests_cancellation_and_scope_drains_worker() {
    for workers in [1, 2] {
        native(workers, async move {
            let cx = Cx::current().unwrap();
            let scope = cx.scope();
            let client = client();
            let admission = client.admit().unwrap();
            let parked = Arc::new(Notify::new());
            let retired = Arc::new(Notify::new());
            let worker_parked = Arc::clone(&parked);
            let worker_retired = Arc::clone(&retired);
            let operation = NativeSendOperation::spawn_worker(
                &cx,
                &scope,
                move |child, _state| async move {
                    let mut cancelled = Box::pin(child.cancelled());
                    poll_fn(|ctx| {
                        assert!(cancelled.as_mut().poll(ctx).is_pending());
                        worker_parked.notify_one();
                        Poll::Ready(())
                    })
                    .await;
                    cancelled.await;
                    let _ = child.checkpoint();
                    drop(admission);
                    worker_retired.notify_one();
                    Err(QuicTransportError::Cancelled.into())
                },
            )
            .unwrap();
            crate::time::timeout(cx.now(), Duration::from_secs(10), parked.notified())
                .await
                .expect("send worker parked on cancellation");
            assert_eq!(client.active_transfers(), 1);
            drop(operation);
            crate::time::timeout(cx.now(), Duration::from_secs(10), retired.notified())
                .await
                .expect("operation drop requests worker cancellation");
            assert_eq!(client.active_transfers(), 0);
        });
    }
}

#[test]
fn native_send_operation_cancelled_before_first_poll_skips_transport_factory() {
    native(1, async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        let client = client();
        let admission = client.admit().unwrap();
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_called = Arc::clone(&called);
        let mut operation = NativeSendOperation::spawn_worker(
            &cx,
            &scope,
            move |_child, _state| {
                worker_called.store(true, std::sync::atomic::Ordering::SeqCst);
                async move {
                    drop(admission);
                    Ok(completed_send())
                }
            },
        )
        .unwrap();

        // No yield occurs between admission and cancellation on this
        // current-thread runtime, so the factory cannot have run yet.
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(client.active_transfers(), 1);
        let reason = CancelReason::user("cancel before native send starts");
        let terminal = operation.cancel_and_wait(reason.clone()).await;
        assert!(matches!(&terminal.join, Err(JoinError::Cancelled(actual)) if actual == &reason));
        assert!(terminal.outcome.is_none());
        assert!(
            !called.load(std::sync::atomic::Ordering::SeqCst),
            "a pre-start cancellation invoked the transport factory",
        );
        assert_eq!(client.active_transfers(), 0);
        assert!(operation.progress().is_none());

        for _ in 0..3 {
            let terminal = operation.finish().await;
            assert!(matches!(&terminal.join, Err(JoinError::Cancelled(actual)) if actual == &reason));
            assert!(terminal.outcome.is_none());
        }
        let next = client.admit().expect("cancelled send released its slot");
        assert_eq!(client.active_transfers(), 1);
        drop(next);
        assert_eq!(client.active_transfers(), 0);
    });
}
