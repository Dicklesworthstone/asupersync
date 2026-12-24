//! Dynamic supervision: start and stop named workers while others keep running.
//!
//! Every worker has its own small supervisor, so a restart never touches its
//! neighbours. Run with `cargo run --example dynamic_workers`.
//!
//! One task owns the supervisor here. When many tasks submit workers, use
//! `Cx::spawn_dynamic_supervisor_mailbox` (docs/dynamic_supervisor_service.md).

use asupersync::channel::oneshot;
use asupersync::cx::{DynamicSupervisorConfig, DynamicWorkerConfig};
use asupersync::supervision::{
    BackoffStrategy, ManagedGeneration, ManagedRestartMode, SupervisionConfig,
};
use asupersync::{Cx, Outcome, main};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Restart after an error, up to three times a minute, without a pause.
fn policy() -> DynamicWorkerConfig {
    DynamicWorkerConfig::new(
        ManagedRestartMode::Transient,
        SupervisionConfig::new(3, Duration::from_secs(60)).with_backoff(BackoffStrategy::None),
    )
}

#[main]
async fn main(cx: &Cx) {
    let mut workers = cx
        .open_dynamic_supervisor::<&'static str>(DynamicSupervisorConfig::new(8))
        .await
        .expect("open the supervisor");

    // A service that runs until it is asked to stop.
    let (started, mut has_started) = oneshot::channel();
    let started = Arc::new(Mutex::new(Some(started)));
    let service = workers
        .start_worker("service", policy(), move |cx: Cx, _: ManagedGeneration| {
            let started = started.lock().expect("start signal").take();
            async move {
                if let Some(started) = started {
                    assert!(started.send_blocking(()).is_ok());
                }
                cx.cancelled().await;
                let _ = cx.checkpoint();
                Outcome::Cancelled(cx.cancel_reason().expect("the reason of the stop"))
            }
        })
        .await
        .expect("start the service");
    has_started.recv(cx).await.expect("the service runs");

    // A job that fails once. Its second generation succeeds.
    let job = workers
        .start_worker(
            "import",
            policy(),
            |_: Cx, generation: ManagedGeneration| async move {
                if generation.number == 1 {
                    Outcome::Err("the file is locked")
                } else {
                    Outcome::Ok(())
                }
            },
        )
        .await
        .expect("start the job");
    let import = workers.wait_child(&job).await.expect("wait for the job");
    let report = import.supervisor.expect("the job's supervisor finished");
    assert!(report.outcome.is_ok(), "{:?}", report.outcome);
    println!(
        "import: {} attempts, {} restart",
        report.started, report.restart_batches
    );
    assert_eq!((report.started, report.restart_batches), (2, 1));

    // The service never noticed. Stopping it waits until its task has ended.
    let stopped = workers
        .terminate_child(&service)
        .await
        .expect("stop the service");
    assert!(stopped.stop_requested && stopped.close.is_ok());
    let report = stopped
        .supervisor
        .expect("the service's supervisor finished");
    println!(
        "service: {} attempt, {} restarts",
        report.started, report.restart_batches
    );
    assert_eq!((report.started, report.restart_batches), (1, 0));

    let report = workers.shutdown().await;
    assert!(report.close.is_ok(), "{:?}", report.close);
    assert!(report.children.is_empty(), "both workers were collected");
}
