use super::*;
use crate::net::atp::transport_quic::{QuicTransportError, ReceiveReport};
use crate::runtime::{JoinError, RuntimeBuilder};
use crate::sync::Notify;
use crate::types::CancelReason;
use std::time::Duration;

#[test]
fn observer_preserves_both_kinds_of_receive_result_across_late_cancellation() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let future: Pin<Box<dyn Future<Output = ()> + Send>> = Box::pin(async {
        let cx = Cx::current().unwrap();
        let scope = cx.scope();
        for committed in [true, false] {
            let ready = Arc::new(Notify::new());
            let release = Arc::new(Notify::new());
            let worker_ready = Arc::clone(&ready);
            let worker_release = Arc::clone(&release);
            let (mut worker, observer) = NativeReceiveObserver::spawn(
                &cx,
                &scope,
                move |_child| async move {
                    // Control the interval between obtaining the transport result
                    // and the runtime classifying the worker's return.
                    let result = if committed {
                        Ok(NativeReceiveOutcome {
                            report: ReceiveReport {
                                transfer_id: "completed".into(),
                                bytes_received: 9,
                                files: 1,
                                committed: true,
                                symbols_accepted: 0,
                                feedback_rounds: 0,
                                decode_count: 0,
                                decode_micros: 0,
                                committed_paths: vec!["published.bin".into()],
                                peer: "127.0.0.1:12345".parse().unwrap(),
                            },
                            receipt_error: Some(QuicTransportError::Quic("peer closed".into())),
                            cleanup_error: None,
                            mirror: None,
                        })
                    } else {
                        Err(QuicTransportError::Integrity("digest mismatch".into()).into())
                    };
                    worker_ready.notify_one();
                    worker_release.notified().await;
                    result
                },
            )
            .unwrap();

            crate::time::timeout(cx.now(), Duration::from_secs(5), ready.notified())
                .await
                .expect("receive reached its return boundary");
            assert!(observer.outcome().is_none());
            let second = observer.clone();
            let reason = CancelReason::user("late receive cancellation");
            worker.abort_with_reason(reason.clone());
            release.notify_one();
            assert!(matches!(worker.join(&cx).await, Err(JoinError::Cancelled(r)) if r == reason));
            let retained = observer.outcome().expect("actual result retained");
            assert!(std::ptr::eq(retained, second.outcome().unwrap()));
            if committed {
                let outcome = retained.as_ref().unwrap();
                assert!(outcome.report.committed);
                assert_eq!(outcome.report.bytes_received, 9);
                assert_eq!(
                    outcome.report.committed_paths,
                    [std::path::PathBuf::from("published.bin")]
                );
                assert!(matches!(
                    &outcome.receipt_error, Some(QuicTransportError::Quic(s)) if s == "peer closed"
                ));
            } else {
                assert!(matches!(retained, Err(NativeTransferError::Transport(
                    QuicTransportError::Integrity(s)
                )) if s == "digest mismatch"));
            }
        }
    });
    runtime.block_on(runtime.handle().spawn(future));
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
}
