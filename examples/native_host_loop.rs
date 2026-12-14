//! Embed a caller-driven runtime in a native application's event loop.
//!
//! Run with `cargo run --example native_host_loop`.
//!
//! The runtime starts no scheduler thread, and blocking-pool admission is
//! forbidden. This example's application explicitly creates one producer thread
//! to demonstrate a wake arriving while the host is waiting for external work.
//!
//! Integration recipe:
//! Bind `runtime.native_host()` before the first turn to allow local futures
//! containing `Rc` or other thread-bound application state.
//! 1. Install a short, nonblocking wake callback. A one-slot channel coalesces
//!    repeated notifications without blocking a task's waker or growing a queue.
//! 2. Clear the previous notification **before** each bounded `pump` call. A wake
//!    racing with that call must remain latched for the subsequent wait.
//! 3. If the budget is exhausted or the next-wake hint is zero, schedule another
//!    host turn immediately. Otherwise wait for either a notification or the
//!    reported deadline, whichever comes first.
//! 4. Request root drain, then keep pumping bounded turns until the progress
//!    snapshot certifies quiescence, including asynchronous finalizers and
//!    cleanup retirement. Detach the notifier only after that drain finishes.
//!    A completed join is polled only to retrieve its value here; neither
//!    `block_on` nor a blocking root-drain call supplies hidden progress.
//!
//! A GUI or game loop can post its own event from the callback and use its own
//! timer in place of this channel wait. Keep task polls and callbacks nonblocking:
//! the turn budget counts scheduler steps, not elapsed time inside user code.

#[cfg(not(target_arch = "wasm32"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    native::run()
}

#[cfg(target_arch = "wasm32")]
fn main() {
    eprintln!("native_host_loop requires a native target; use the browser host pump on wasm32");
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use asupersync::Cx;
    use asupersync::channel::oneshot;
    use asupersync::runtime::{
        BlockingAdmissionPolicy, NativeLocalHost, RuntimeBuilder,
    };
    use asupersync::time::sleep;
    use std::cell::Cell;
    use std::error::Error;
    use std::future::Future;
    use std::io;
    use std::rc::Rc;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    const STEPS_PER_TURN: usize = 32;
    const HOST_TIMEOUT: Duration = Duration::from_secs(5);
    const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

    pub fn run() -> Result<(), Box<dyn Error>> {
        let runtime = RuntimeBuilder::caller_driven()
            .blocking_admission_policy(BlockingAdmissionPolicy::Forbidden)
            .build()?;
        let host = runtime.native_host()?;
        let cleanup_finished = Arc::new(AtomicBool::new(false));
        let cleanup_observed = Arc::clone(&cleanup_finished);
        runtime
            .configure_prepared_cleanup(1)
            .map_err(|error| io::Error::other(format!("cleanup preparation failed: {error:?}")))?;
        runtime
            .prepare_async_cleanup(async move {
                let cx = Cx::current().expect("cleanup has a runtime context");
                // Cleanup can suspend too. The host must keep servicing its
                // own event loop while the finalizer waits for this timer.
                sleep(cx.now(), Duration::from_millis(15)).await;
                cleanup_observed.store(true, Ordering::Release);
            })
            .map_err(|(error, _future)| {
                io::Error::other(format!("cleanup registration failed: {error:?}"))
            })?;
        let (wake_sender, wake_receiver) = mpsc::sync_channel(1);
        runtime.set_wake_notifier(Arc::new(move || {
            // Full means a turn is already requested. Disconnected means the
            // host has gone away. Neither case should block the waking thread.
            let _ = wake_sender.try_send(());
        }))?;

        // A GUI can keep its widget state in Rc without moving it to a
        // scheduler thread or wrapping submission inside a Send parent task.
        let updates = Rc::new(Cell::new(0_usize));
        let task_updates = Rc::clone(&updates);
        let (sender, mut receiver) = oneshot::channel::<&'static str>();
        let task = host.try_spawn_local(async move {
            let cx = Cx::current().expect("the host pump installs the task context");
            let started = Instant::now();
            sleep(cx.now(), Duration::from_millis(25)).await;
            task_updates.set(task_updates.get() + 1);
            let message = receiver.recv(&cx).await;
            task_updates.set(task_updates.get() + 1);
            (message, started.elapsed())
        })?;
        let producer = std::thread::Builder::new()
            .name("native-host-producer".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(75));
                // If the host timed out and cancelled its receiver, publication
                // can fail normally. The producer still exits and is joined.
                let _ = sender.send_blocking("message from the external producer");
            })?;

        let driven = drive_until(&host, &wake_receiver, HOST_TIMEOUT, || task.is_finished());

        // Perform cleanup even when the host loop reports a deadline or driver
        // error. Cancellation is requested once; each subsequent cleanup turn
        // returns control to the host under the same scheduler-step budget.
        let drained = (|| -> Result<usize, Box<dyn Error>> {
            host.request_root_drain()?;
            drive_until(&host, &wake_receiver, DRAIN_TIMEOUT, || {
                host.root_drain_progress().is_quiescent()
            })
        })();
        let progress = host.root_drain_progress();
        let detached = runtime.clear_wake_notifier();
        let producer_joined = producer
            .join()
            .map_err(|_| io::Error::other("the external producer panicked"));
        producer_joined?;
        detached?;
        let drain_turns = drained?;
        if !progress.is_quiescent() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "root drain remains incomplete: {} live tasks, {} pending obligations, \
                     {} live regions; cancellation={}, prepared_cleanup={}, heap_retirement={}",
                    progress.live_tasks,
                    progress.pending_obligations,
                    progress.live_regions,
                    progress.has_outstanding_cancel_dispatches,
                    progress.has_prepared_cleanup_retirements,
                    progress.has_heap_retirements,
                ),
            )
            .into());
        }

        let turns = driven?;
        assert!(cleanup_finished.load(Ordering::Acquire));
        let (message, elapsed) = completed(task)?
            .map_err(|error| io::Error::other(format!("local host task failed: {error:?}")))?;
        println!(
            "Received {:?} after {elapsed:?} in {turns} bounded host turns; \
             {} local state updates; root drained in {drain_turns} bounded cleanup turns.",
            message?,
            updates.get()
        );
        Ok(())
    }

    /// Drive until the application condition holds, with no unbounded host wait.
    fn drive_until(
        host: &NativeLocalHost<'_>,
        wakes: &Receiver<()>,
        timeout: Duration,
        finished: impl Fn() -> bool,
    ) -> Result<usize, Box<dyn Error>> {
        let deadline = Instant::now() + timeout;
        let mut turns = 0;
        loop {
            if Instant::now() >= deadline {
                return Err(host_timeout().into());
            }

            // Capacity is one: one receive drains every already-latched wake.
            // Doing this after pumping could erase a newly published wake and
            // leave the host asleep while a task is ready.
            match wakes.try_recv() {
                Ok(()) | Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => return Err(host_disconnected().into()),
            }

            let report = host.pump(STEPS_PER_TURN)?;
            let report_observed = Instant::now();
            turns += 1;
            if report_observed >= deadline {
                return Err(host_timeout().into());
            }
            if finished() {
                return Ok(turns);
            }
            if report.budget_exhausted || report.next_wake_after == Some(Duration::ZERO) {
                continue;
            }

            let now = Instant::now();
            let remaining = deadline
                .checked_duration_since(now)
                .ok_or_else(host_timeout)?;
            let since_report = now.saturating_duration_since(report_observed);
            // None means no runtime deadline is currently known. The global
            // host timeout still bounds that otherwise indefinite idle wait.
            // Account for host work since the report before arming its timer.
            let wait = report.next_wake_after.map_or(remaining, |next| {
                next.saturating_sub(since_report).min(remaining)
            });
            match wakes.recv_timeout(wait) {
                Ok(()) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Err(host_disconnected().into()),
            }
        }
    }

    fn completed<F: Future>(future: F) -> io::Result<F::Output> {
        let mut future = std::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(output) => Ok(output),
            Poll::Pending => Err(io::Error::other(
                "the host stopped before the task completed",
            )),
        }
    }

    fn host_timeout() -> io::Error {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "the host loop exceeded its allotted time",
        )
    }

    fn host_disconnected() -> io::Error {
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            "the host wake notifier disconnected",
        )
    }
}
