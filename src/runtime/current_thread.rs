//! Current-thread `block_on` driver (GH#58, br-asupersync-94jh37).
//!
//! On a [`RuntimeBuilder::current_thread`](crate::runtime::RuntimeBuilder::current_thread)
//! runtime the thread that calls [`Runtime::block_on`](crate::runtime::Runtime::block_on)
//! becomes the runtime's single scheduler worker for the life of that call.
//!
//! # Topology
//!
//! - The runtime owns exactly one [`ThreeLaneWorker`]. Outside `block_on` it
//!   runs on the runtime's background worker thread, so work spawned through
//!   a [`RuntimeHandle`](crate::runtime::RuntimeHandle) keeps making progress
//!   between `block_on` calls. When `block_on` starts, the caller borrows the
//!   worker ([`CurrentThreadDriver::acquire`]): the background thread leaves
//!   its dispatch loop at the next dispatch boundary, hands the worker over,
//!   and parks until it is returned. While the worker is on loan every
//!   spawned task, admission turn, wheel timer and reactor turn of the
//!   runtime runs on the calling thread.
//! - A runtime built for the caller-driven topology (`LegacyProfile::caller_driven`)
//!   has no background thread at all: [`CurrentThreadDriver::hold_worker`] leaves
//!   the worker in the driver's `Returned` slot, so every `block_on` (and every
//!   root drain) borrows it directly and the calling thread is the only thread
//!   that ever runs it. Work spawned through a handle therefore waits for the
//!   next `block_on` or drain.
//! - The root future is polled in place on the calling thread (it need not
//!   be `Send` or `'static`), interleaved with the worker's dispatch loop:
//!   the driver polls the root whenever the root waker fired, gives the
//!   worker one dispatch turn, and otherwise runs
//!   [`ThreeLaneWorker::run_loop_until`] — dispatch, spawn admission, timers,
//!   reactor turns and parking exactly as a worker thread would — until the
//!   root waker fires again. The root waker unparks the worker's parker and
//!   wakes the reactor so a wake from any thread ends the park promptly.
//! - The root is a real task for the life of the call: a `!Send` accounting
//!   task is admitted through the worker's local lane into the root region.
//!   Its admission-minted [`Cx`] is installed as the ambient
//!   `Cx::current()` of the root future, so the root carries a registered
//!   task id, spawn and `spawn_local` authority, and observes root-region
//!   cancellation through its checkpoints. The task stays live until the
//!   root future completes, so
//!   [`Runtime::is_quiescent`](crate::runtime::Runtime::is_quiescent) is
//!   false while the root runs.
//! - After the root completes, `block_on` drops the root future in place
//!   with its task context still installed, then retires the task (one direct poll
//!   of its record, independent of queue order) and then drains runnable
//!   work with a bounded policy: dispatch turns continue until nothing is
//!   runnable (no dispatchable task, ready finalizer, queued command, or
//!   already-arrived reactor readiness) or [`POST_ROOT_DRAIN_TURNS`] stop-predicate
//!   checks were spent, never waiting on timers or I/O. A cancellation-blind
//!   self-waking task therefore cannot keep `block_on` from returning. Remaining
//!   `Send` work continues on the background thread once it resumes the worker;
//!   local tasks wait until their owning thread drives the runtime again.
//! - A root panic is caught around the poll and destructor; the task is retired, the
//!   worker is returned, and the original payload is re-raised on the caller
//!   (`block_on` propagates root panics exactly as before).
//!
//! # `!Send` tasks and thread affinity
//!
//! A local task's future lives in the thread-local store of the thread that
//! admitted it (keyed per runtime, see [`crate::runtime::local`]) and can
//! only be polled there. The loan protocol therefore never moves the worker
//! away from a thread that still holds live local tasks of this runtime: the
//! background thread refuses a handover while its store or lane is
//! non-empty (that `block_on` call falls back to the caller-polled path), and
//! a local task admitted on a `block_on` caller that is woken while the
//! worker runs elsewhere is recorded by the worker — every such wake, no cap
//! — and re-scheduled the next time its owning thread drives the worker
//! (another `block_on`, or the root-region drain of the entry macros, which
//! also drives from the caller). On runtime shutdown the calling thread's
//! store of this runtime is retired (abort-by-drop of whatever is parked).
//!
//! # Nesting
//!
//! A root may call `block_on` again on its own runtime: while the driver
//! polls the root in place it parks the worker in a per-thread re-entrancy
//! slot, so the nested call drives the same worker on the same thread (its
//! own accounting task, its own bounded drain) and hands it back before the outer poll
//! resumes; this nests to any depth. Distinct runtimes nest the same way on
//! one thread, including back into an outer one (A -> B -> A, which drives
//! the outer runtime's parked worker). Every piece of thread-local worker
//! state is a scoped guard (scheduler, fast queue, local-ready queue, worker id, lane owner,
//! local-store key, ambient `Cx`) restored when the inner drive ends, each
//! runtime's `!Send` futures live in their own per-runtime store, and
//! local-spawn requests parked by an outer root of a different runtime are
//! set aside for the duration of the inner drive. Same-runtime re-entry
//! keeps those requests available so the nested root can join them.
//! A `block_on` from inside a task poll (the worker is busy executing), from
//! the background thread, or
//! concurrently from another thread cannot borrow the worker; it polls its
//! future directly, as before.
//!
//! The worker is stored type-erased while it is handed around. `RuntimeInner`
//! owns the driver, and every future that captures a `RuntimeHandle` must
//! prove `RuntimeInner: Send + Sync`; keeping `ThreeLaneWorker` out of that
//! type keeps those auto-trait proofs shallow (the `Send` bound on the
//! worker is proven once, at the erasure). Its allocation is retained across
//! handovers and root polls.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::{Pin, pin};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::ThreadId;
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

use crate::cx::Cx;
use crate::runtime::io_driver::IoDriverHandle;
use crate::runtime::local::ScopedLocalStoreKey;
use crate::runtime::reactor::Reactor;
use crate::runtime::scheduler::three_lane::{ScopedWorkerId, ThreeLaneScheduler, ThreeLaneWorker};
use crate::runtime::scheduler::worker::Parker;
use crate::runtime::spawn_mailbox::{self, ScopedLocalSpawnLaneOwner, SpawnGateway, SpawnMailbox};
use crate::runtime::state::SpawnError;
use crate::runtime::task_handle::TaskHandle;
#[cfg(target_arch = "wasm32")]
use crate::time::HostInstant as Instant;

/// Sleep slice for the parked background thread between re-checks of the
/// scheduler shutdown flag while its worker is on loan. The shutdown hooks
/// notify the thread directly; this bounds the wait for a shutdown signal
/// that bypasses them.
#[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
const BACKGROUND_WAIT_SLICE: Duration = Duration::from_millis(100);

/// Park slice of the degraded root loop after a shutdown signal, when no
/// worker dispatch is possible and only wheel timers are pumped.
const SHUTDOWN_ROOT_PARK_SLICE: Duration = Duration::from_millis(1);

/// Observation cadence of the caller-driven root-region drain between idle
/// dispatch turns (matches the background observation loop it replaces).
const DRAIN_IDLE_SLICE: Duration = Duration::from_millis(1);

/// Stop-predicate check budget of the post-root drain: `block_on` returns once
/// nothing is runnable or this many checks were spent, whichever is first.
/// The worker can check more than once per dispatch turn.
pub const POST_ROOT_DRAIN_TURNS: u32 = 64;

/// Observation from a bounded, non-parking native host turn.
///
/// Step counts describe successful scheduler pump steps, which can include
/// admission or lifecycle work as well as task polls. An idle turn does not
/// establish that the runtime is quiescent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum DriverPumpOutcome {
    Idle,
    Progress(usize),
    BudgetExhausted(usize),
    Busy,
    Closed,
}

/// Why a native local host cannot bind this driver to its calling thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum DriverHostBindError {
    Busy,
    Closed,
}

/// How often (in dispatch turns) the caller-driven root-region drain
/// re-checks its deadline while runnable work keeps it busy.
const DRAIN_DEADLINE_CHECK_TURNS: u32 = 16;

/// The worker while it is handed between threads or parked for re-entry;
/// see the module docs for why it is type-erased.
type ErasedWorker = Box<dyn Any + Send>;

fn erase_worker(worker: Box<ThreeLaneWorker>) -> ErasedWorker {
    worker
}

fn recover_worker(erased: ErasedWorker) -> Box<ThreeLaneWorker> {
    erased
        .downcast::<ThreeLaneWorker>()
        .expect("worker slots only ever hold a ThreeLaneWorker")
}

/// Where the runtime's single worker currently is.
enum WorkerSlot {
    /// The background thread is running the worker.
    Background,
    /// This caller asked the background thread to yield the worker.
    Requested(ThreadId),
    /// The background thread stopped and left the worker for this caller.
    #[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
    Offered(ThreadId, ErasedWorker),
    /// A `block_on` caller is driving the worker.
    Loaned,
    /// The caller handed the worker back; the background thread resumes it.
    Returned(ErasedWorker),
    /// Shutdown was signalled; the worker is never offered again.
    Closed,
}

/// Loan protocol between the background worker thread and `block_on`.
pub struct CurrentThreadDriver {
    slot: Mutex<WorkerSlot>,
    /// An explicit native local host permanently binds an unused caller-driven
    /// runtime. Unbound runtimes retain their ordinary cross-thread loan rules.
    /// Publication is serialized with acquisition by the worker-slot mutex.
    #[cfg(not(target_arch = "wasm32"))]
    native_host_owner: std::sync::OnceLock<ThreadId>,
    /// Read and written only while holding the worker-slot mutex. Even an idle
    /// nonzero turn may have serviced owner-local work, so binding must precede
    /// the first acquisition rather than infer ownership from empty queues.
    #[cfg(not(target_arch = "wasm32"))]
    has_driven: AtomicBool,
    changed: Condvar,
    /// Raised while a `block_on` caller waits for the worker; the background
    /// thread's dispatch loop stops at its next boundary when it sees it.
    handover_requested: AtomicBool,
    /// Set by the runtime after spawn publication finishes. A scheduler stop
    /// alone does not authorize a borrower to take the task tables.
    retirement_requested: AtomicBool,
    /// Identity of the background worker thread, for the nested-`block_on`
    /// fallback (that thread can never wait for itself to yield the worker).
    background_thread: Mutex<Option<ThreadId>>,
    /// Worker parked by a drive while it polls its root in place, so a
    /// nested `block_on` of this runtime from that root (same thread) can
    /// drive it too; tagged with the driving thread.
    reentrant: Mutex<Option<(ThreadId, ErasedWorker)>>,
    /// This runtime's spawn gateway: identifies the runtime whose worker is
    /// active on a thread (the thread's local-spawn lane owner).
    gateway: Option<Arc<SpawnGateway>>,
    /// Key of this runtime's per-thread local-task stores (the worker's
    /// [`ThreeLaneWorker::local_store_key`]), retired on shutdown.
    store_key: usize,
}

impl CurrentThreadDriver {
    #[cfg(any(test, not(target_arch = "wasm32")))]
    pub fn new(gateway: Option<Arc<SpawnGateway>>, store_key: usize) -> Self {
        Self {
            slot: Mutex::new(WorkerSlot::Background),
            #[cfg(not(target_arch = "wasm32"))]
            native_host_owner: std::sync::OnceLock::new(),
            #[cfg(not(target_arch = "wasm32"))]
            has_driven: AtomicBool::new(false),
            changed: Condvar::new(),
            handover_requested: AtomicBool::new(false),
            retirement_requested: AtomicBool::new(false),
            background_thread: Mutex::new(None),
            reentrant: Mutex::new(None),
            gateway,
            store_key,
        }
    }

    /// Keeps `worker` in the driver for a runtime that starts no worker thread
    /// at all (the caller-driven topology of `LegacyProfile::caller_driven`).
    ///
    /// The slot becomes `Returned`, the state the loan protocol already
    /// reaches whenever a borrower hands the worker back before the background
    /// thread resumes it, so the first `block_on` takes it through the
    /// `acquire` fast path and no thread is ever asked to hand it over. Nothing
    /// ever runs the worker between `block_on` calls. A driver that is no
    /// longer in its initial state (already closed, or already holding a
    /// worker) keeps its state and the offered worker is dropped outside the
    /// slot lock, as every other retirement is.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn hold_worker(&self, worker: ThreeLaneWorker) {
        let rejected = {
            let mut slot = self.lock_slot();
            if matches!(*slot, WorkerSlot::Background) {
                *slot = WorkerSlot::Returned(erase_worker(Box::new(worker)));
                None
            } else {
                Some(worker)
            }
        };
        self.changed.notify_all();
        drop(rejected);
    }

    /// Permanently binds an unused caller-driven worker to this native thread.
    ///
    /// The first binding requires a returned worker that has never been driven.
    /// A zero-budget probe does not count as a drive. Subsequent binding on the
    /// same thread is idempotent, including during that owner's active loan;
    /// another thread cannot bind or borrow the worker. No thread-local value
    /// retains the driver, and dropping a host does not remove this binding.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn try_bind_native_host(&self) -> Result<(), DriverHostBindError> {
        let slot = match self.slot.try_lock() {
            Ok(slot) => slot,
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Err(DriverHostBindError::Busy),
        };
        if matches!(*slot, WorkerSlot::Closed) {
            return Err(DriverHostBindError::Closed);
        }
        let requester = std::thread::current().id();
        if let Some(owner) = self.native_host_owner.get() {
            return if *owner == requester {
                Ok(())
            } else {
                Err(DriverHostBindError::Busy)
            };
        }
        if !matches!(*slot, WorkerSlot::Returned(_)) || self.has_driven.load(Ordering::Relaxed) {
            return Err(DriverHostBindError::Busy);
        }
        self.native_host_owner
            .set(requester)
            .map_err(|_| DriverHostBindError::Busy)
    }

    /// Whether this is the explicitly bound native local host's thread.
    /// The immutable identity remains valid between turns and after host drop.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn native_host_is_owned_by_current_thread(&self) -> bool {
        self.native_host_owner
            .get()
            .is_some_and(|owner| *owner == std::thread::current().id())
    }

    /// Runs at most `max_steps` scheduling steps without parking or waiting
    /// for a worker handover.
    ///
    /// Only a worker already held in the `Returned` slot can be borrowed.
    /// Reentrant and concurrent calls report `Busy`; they never take a
    /// worker from the separate `block_on` reentrancy slot. A zero budget
    /// performs no scheduler, timer, or reactor work.
    ///
    /// A thread that owns this runtime's `!Send` tasks or queued local
    /// admissions must drive them on that same thread on subsequent turns.
    /// The worker's ordinary scoped TLS guards select the owner's stores.
    /// An explicitly bound native host rejects every foreign-thread turn,
    /// including zero-budget probes.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn try_pump(&self, max_steps: usize) -> DriverPumpOutcome {
        let worker = {
            let mut slot = match self.slot.try_lock() {
                Ok(slot) => slot,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return DriverPumpOutcome::Busy,
            };
            match &*slot {
                WorkerSlot::Closed => return DriverPumpOutcome::Closed,
                WorkerSlot::Returned(_) => {}
                _ => return DriverPumpOutcome::Busy,
            }
            if self
                .native_host_owner
                .get()
                .is_some_and(|owner| *owner != std::thread::current().id())
            {
                return DriverPumpOutcome::Busy;
            }
            if max_steps == 0 {
                return DriverPumpOutcome::BudgetExhausted(0);
            }
            self.has_driven.store(true, Ordering::Relaxed);
            let WorkerSlot::Returned(worker) = std::mem::replace(&mut *slot, WorkerSlot::Loaned)
            else {
                unreachable!("only a returned worker can start a host turn");
            };
            recover_worker(worker)
        };
        let mut loan = WorkerLoan {
            driver: self,
            worker: Some(worker),
            return_to: LoanReturn::Background,
        };
        let worker = loan
            .worker
            .as_mut()
            .expect("worker stays on loan for the whole host turn");
        if worker.shutdown.load(Ordering::Acquire) {
            return DriverPumpOutcome::Closed;
        }
        worker.prepare_host_turn();

        // run_pump_step installs all worker TLS for each dispatch. Do not use
        // with_thread_context here: its block_on exit cleanup rejects queued
        // local spawns, while a host-turn boundary must retain those requests.
        for completed in 0..max_steps {
            if worker.shutdown.load(Ordering::Acquire) {
                return DriverPumpOutcome::Closed;
            }
            if !worker.run_pump_step() {
                return if completed == 0 {
                    DriverPumpOutcome::Idle
                } else {
                    DriverPumpOutcome::Progress(completed)
                };
            }
        }
        DriverPumpOutcome::BudgetExhausted(max_steps)
    }

    fn lock_slot(&self) -> MutexGuard<'_, WorkerSlot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn on_background_thread(&self) -> bool {
        self.background_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some_and(|id| id == std::thread::current().id())
    }

    /// True while this runtime's worker is active on the calling thread
    /// (its dispatch loop or a drive owns the thread's local-spawn lane).
    fn worker_active_on_this_thread(&self) -> bool {
        self.gateway
            .as_deref()
            .is_some_and(spawn_mailbox::local_spawn_lane_is_owned_by)
    }

    pub(super) fn request_stopped_task_retirement(&self) {
        self.retirement_requested.store(true, Ordering::Release);
    }

    /// Marks the driver closed and wakes every waiter. Called from the
    /// runtime's shutdown paths next to `ThreeLaneScheduler::shutdown`; a
    /// worker still held by the driver is dropped here, one on loan is
    /// dropped when the borrower returns it. Also retires the calling
    /// thread's store of this runtime's `!Send` tasks (abort-by-drop of
    /// whatever is still parked there); stores held by other threads are
    /// released when those threads exit.
    pub fn shutdown(&self) {
        let retired = {
            let mut slot = self.lock_slot();
            let retired = std::mem::replace(&mut *slot, WorkerSlot::Closed);
            self.changed.notify_all();
            retired
        };
        // Worker-owned callbacks can re-enter shutdown from their destructors.
        // Publish Closed first, then retire the worker without the slot lock.
        drop(retired);
        crate::runtime::local::retire_local_store(self.store_key);
    }

    /// Body of the runtime's background worker thread: runs the worker until
    /// a `block_on` caller asks for it, offers it (unless this thread still
    /// owns live local tasks, which must be polled here), waits for it to
    /// come back, and repeats; exits once the scheduler shutdown flag is set.
    #[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
    pub fn run_background(&self, worker: ThreeLaneWorker, on_start: impl FnOnce()) {
        // Cover the startup hook as well as dispatch: a dead background
        // thread can never answer a loan request. Install its identity first
        // too, so a hook that calls block_on never waits for itself.
        let _close_on_exit = BackgroundExit(self);
        *self
            .background_thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(std::thread::current().id());
        let shutdown = Arc::clone(&worker.shutdown);
        let _store_key = ScopedLocalStoreKey::new(worker.local_store_key());
        // The dispatch loop's owner guard ends before the handoff check.
        // Keep this thread's queued local admissions visible across that gap.
        let _lane_owner = worker
            .spawn_mailbox
            .as_ref()
            .map(|mailbox| ScopedLocalSpawnLaneOwner::new(Arc::clone(mailbox)));
        // Every return below ends this thread. This runtime's `spawn_local`
        // requests still on its lane then resolve as cancelled here instead of
        // being dropped unresolved by thread exit (br-asupersync-01oghn M1).
        let _cancel_on_exit = worker
            .spawn_mailbox
            .as_ref()
            .map(|mailbox| spawn_mailbox::CancelLocalSpawnsOnExit(Arc::clone(mailbox)));
        on_start();
        let mut worker = Box::new(worker);
        loop {
            worker.run_loop_until(
                &mut || self.handover_requested.load(Ordering::Acquire),
                false,
            );
            if shutdown.load(Ordering::Acquire) {
                self.shutdown();
                return;
            }

            // A `!Send` task admitted on this thread can only be polled here:
            // the worker cannot leave until every such task has finished.
            let can_offer = crate::runtime::local::local_task_count() == 0
                && spawn_mailbox::local_spawn_lane_is_empty();
            let mut slot = self.lock_slot();
            match *slot {
                WorkerSlot::Requested(owner) if can_offer => {
                    *slot = WorkerSlot::Offered(owner, erase_worker(worker));
                    self.changed.notify_all();
                }
                WorkerSlot::Requested(_) => {
                    // Refused: the requester falls back to polling its root
                    // on its own thread while this worker keeps running.
                    *slot = WorkerSlot::Background;
                    self.handover_requested.store(false, Ordering::Release);
                    self.changed.notify_all();
                    continue;
                }
                WorkerSlot::Closed => return,
                // Only a requester holding `Requested` raises the flag; a
                // stale flag means the requester already went away.
                _ => {
                    self.handover_requested.store(false, Ordering::Release);
                    continue;
                }
            }

            loop {
                match std::mem::replace(&mut *slot, WorkerSlot::Loaned) {
                    WorkerSlot::Returned(returned) => {
                        *slot = WorkerSlot::Background;
                        worker = recover_worker(returned);
                        self.changed.notify_all();
                        break;
                    }
                    WorkerSlot::Closed => {
                        *slot = WorkerSlot::Closed;
                        return;
                    }
                    other => *slot = other,
                }
                if shutdown.load(Ordering::Acquire) {
                    // An unclaimed offer can still own user callbacks.
                    drop(slot);
                    self.shutdown();
                    return;
                }
                let (guard, _) = self
                    .changed
                    .wait_timeout(slot, BACKGROUND_WAIT_SLICE)
                    .unwrap_or_else(PoisonError::into_inner);
                slot = guard;
            }
            drop(slot);
        }
    }

    /// Borrows the worker from the background thread for the calling
    /// thread, or returns `None` when it cannot be borrowed (the background
    /// thread itself, a concurrent borrower, a refused handover, or
    /// shutdown).
    fn acquire(
        &self,
        scheduler: &ThreeLaneScheduler,
        wait_bound: Option<(Instant, Duration)>,
    ) -> Option<Box<ThreeLaneWorker>> {
        if self.on_background_thread() {
            return None;
        }
        let requester = std::thread::current().id();
        let mut slot = self.lock_slot();
        #[cfg(not(target_arch = "wasm32"))]
        if self
            .native_host_owner
            .get()
            .is_some_and(|owner| *owner != requester)
        {
            return None;
        }
        match std::mem::replace(&mut *slot, WorkerSlot::Loaned) {
            // Fast path: the previous borrower handed the worker back and the
            // background thread has not resumed it yet.
            WorkerSlot::Returned(worker) => {
                #[cfg(not(target_arch = "wasm32"))]
                self.has_driven.store(true, Ordering::Relaxed);
                return Some(recover_worker(worker));
            }
            WorkerSlot::Background => *slot = WorkerSlot::Requested(requester),
            other => {
                *slot = other;
                return None;
            }
        }
        self.handover_requested.store(true, Ordering::Release);
        // The background thread may be parked or blocked in the reactor.
        scheduler.wake_all();
        loop {
            match std::mem::replace(&mut *slot, WorkerSlot::Loaned) {
                WorkerSlot::Offered(owner, worker) if owner == requester => {
                    #[cfg(not(target_arch = "wasm32"))]
                    self.has_driven.store(true, Ordering::Relaxed);
                    self.handover_requested.store(false, Ordering::Release);
                    return Some(recover_worker(worker));
                }
                WorkerSlot::Requested(owner) if owner == requester => {
                    *slot = WorkerSlot::Requested(owner);
                }
                WorkerSlot::Closed => {
                    *slot = WorkerSlot::Closed;
                    self.handover_requested.store(false, Ordering::Release);
                    return None;
                }
                // A refusal can be followed by a new request and even an
                // offer before this waiter reacquires the mutex. Only wait
                // for our own request; never consume another caller's offer
                // or clear its handover flag.
                other => {
                    *slot = other;
                    return None;
                }
            }
            slot = if let Some((started, bound)) = wait_bound {
                let remaining = bound.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    // Only our own Requested slot reaches this wait. Withdraw
                    // it under the mutex, before the background worker can
                    // publish an offer and park waiting for a borrower.
                    *slot = WorkerSlot::Background;
                    self.handover_requested.store(false, Ordering::Release);
                    return None;
                }
                self.changed
                    .wait_timeout(slot, remaining)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            } else {
                self.changed
                    .wait(slot)
                    .unwrap_or_else(PoisonError::into_inner)
            };
        }
    }

    /// Hands the worker back to the background thread.
    fn release(&self, worker: Box<ThreeLaneWorker>) {
        let retired = {
            let mut slot = self.lock_slot();
            if matches!(*slot, WorkerSlot::Closed) {
                Some(worker)
            } else {
                *slot = WorkerSlot::Returned(erase_worker(worker));
                None
            }
        };
        self.changed.notify_all();
        drop(retired);
    }

    /// Parks the worker for a nested `block_on` from the root being polled
    /// on this thread.
    fn park_reentrant(&self, worker: Box<ThreeLaneWorker>) {
        let mut parked = self
            .reentrant
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        debug_assert!(parked.is_none(), "re-entrancy slot already holds a worker");
        *parked = Some((std::thread::current().id(), erase_worker(worker)));
    }

    /// Takes the worker parked for re-entry by a drive on this thread, if any.
    fn take_reentrant(&self) -> Option<Box<ThreeLaneWorker>> {
        let mut parked = self
            .reentrant
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let owned_here = parked
            .as_ref()
            .is_some_and(|(owner, _)| *owner == std::thread::current().id());
        if !owned_here {
            return None;
        }
        parked.take().map(|(_, worker)| recover_worker(worker))
    }

    /// Obtains the worker for a drive on the calling thread: re-entrantly
    /// from a root of this runtime being polled here, otherwise from the
    /// background thread. `None` means the caller must poll directly.
    ///
    /// The re-entrancy slot is checked first, whoever owns the lane: it only
    /// yields a worker parked by a drive on this thread, and that drive's
    /// root can be further up the stack under another runtime's drive
    /// (A -> B -> A), where the lane belongs to B and the background thread
    /// no longer has the worker to lend.
    fn borrow_for_drive(&self, scheduler: &ThreeLaneScheduler) -> Option<WorkerLoan<'_>> {
        if let Some(worker) = self.take_reentrant() {
            return Some(WorkerLoan {
                driver: self,
                worker: Some(worker),
                return_to: LoanReturn::Reentrant,
            });
        }
        if self.worker_active_on_this_thread() {
            // A task of this runtime is being polled: its worker is busy.
            return None;
        }
        let worker = self.acquire(scheduler, None)?;
        Some(WorkerLoan {
            driver: self,
            worker: Some(worker),
            return_to: LoanReturn::Background,
        })
    }

    /// Drives `future` to completion on the calling thread as the runtime's
    /// worker, then drains runnable work under the bounded policy. Returns
    /// `Err(future)` untouched when the worker cannot be borrowed, so the
    /// caller can fall back to polling it directly.
    ///
    /// `request_cx` is the runtime-wired ambient context `block_on` built;
    /// it is the parent of the root accounting task and the fallback ambient `Cx`
    /// when that task cannot be admitted.
    ///
    /// # Panics
    ///
    /// Re-raises a panic of the root future after the worker has been
    /// returned.
    pub fn drive<F: Future>(
        &self,
        scheduler: &ThreeLaneScheduler,
        request_cx: &Cx,
        future: F,
        retire_stopped: impl FnOnce(),
    ) -> Result<F::Output, F> {
        let Some(mut loan) = self.borrow_for_drive(scheduler) else {
            return Err(future);
        };
        let outcome = loan.with_thread_context(|driver, worker| {
            drive_root_on(driver, worker, request_cx, future, retire_stopped)
        });
        drop(loan);
        match outcome {
            Ok(output) => Ok(output),
            Err(payload) => resume_unwind(payload),
        }
    }

    /// Caller-driven root-region drain: runs the worker on this thread in
    /// idle-returning turns until `drained` holds (`Some(true)`) or `bound`
    /// elapses since `started` (`Some(false)`), re-checking the deadline
    /// inside busy dispatch runs and observing `drained` between turns at
    /// the same cadence as the background observation loop. Returns `None`
    /// when the worker cannot be borrowed, in which case the caller's own
    /// observation loop applies.
    pub fn drain_until(
        &self,
        scheduler: &ThreeLaneScheduler,
        started: Instant,
        bound: Duration,
        drained: &mut dyn FnMut() -> bool,
    ) -> Option<bool> {
        if self.worker_active_on_this_thread() {
            return None;
        }
        let worker = self.acquire(scheduler, Some((started, bound)))?;
        let mut loan = WorkerLoan {
            driver: self,
            worker: Some(worker),
            return_to: LoanReturn::Background,
        };
        Some(loan.with_thread_context(|_, worker| {
            let worker = worker
                .as_mut()
                .expect("worker stays on loan for the whole drain");
            loop {
                let mut turns = 0_u32;
                worker.run_loop_until(
                    &mut || {
                        turns = turns.wrapping_add(1);
                        turns % DRAIN_DEADLINE_CHECK_TURNS == 0 && started.elapsed() >= bound
                    },
                    true,
                );
                if drained() {
                    return true;
                }
                if started.elapsed() >= bound {
                    return false;
                }
                std::thread::sleep(DRAIN_IDLE_SLICE);
            }
        }))
    }
}

/// Close the loan protocol even when a worker hook or dispatch unwinds.
#[cfg_attr(not(feature = "native-runtime"), allow(dead_code))]
struct BackgroundExit<'a>(&'a CurrentThreadDriver);

impl Drop for BackgroundExit<'_> {
    fn drop(&mut self) {
        self.0.shutdown();
    }
}

/// Where a loaned worker goes back when the loan ends.
enum LoanReturn {
    /// To the background thread (the ordinary `block_on`).
    Background,
    /// To the re-entrancy slot of the outer drive on this thread.
    Reentrant,
}

/// Returns the borrowed worker on every exit path, including unwinds.
struct WorkerLoan<'a> {
    driver: &'a CurrentThreadDriver,
    worker: Option<Box<ThreeLaneWorker>>,
    return_to: LoanReturn,
}

impl WorkerLoan<'_> {
    /// Runs `f` with this thread set up as the worker's thread: worker id
    /// and lane owner (so `Cx::spawn_local` from the root parks on this
    /// thread's lane), and the runtime's local-store key. Owned requests stay
    /// queued under their runtime identity; legacy unowned outer requests are
    /// set aside during a different runtime's drive. `f`
    /// receives the loan's worker slot; it may take the worker out
    /// temporarily (re-entrancy) but must put it back.
    fn with_thread_context<R>(
        &mut self,
        f: impl FnOnce(&CurrentThreadDriver, &mut Option<Box<ThreeLaneWorker>>) -> R,
    ) -> R {
        let (worker_id, mailbox, store_key): (usize, Option<Arc<SpawnMailbox>>, usize) = {
            let worker = self
                .worker
                .as_ref()
                .expect("worker stays on loan for the whole drive");
            (
                worker.id,
                worker.spawn_mailbox.clone(),
                worker.local_store_key(),
            )
        };
        let _store_key = ScopedLocalStoreKey::new(store_key);
        let _worker_id = ScopedWorkerId::new(worker_id);
        let _lane_owner = mailbox.map(ScopedLocalSpawnLaneOwner::new);
        // A nested root of this runtime can join a local request queued by
        // its outer root, so it must be able to admit that request. Only
        // isolate unowned requests when borrowing a different runtime's worker.
        let isolate_lane = !matches!(self.return_to, LoanReturn::Reentrant);
        let outer_requests = if isolate_lane {
            spawn_mailbox::take_unowned_local_spawn_lane()
        } else {
            Default::default()
        };

        let result = f(self.driver, &mut self.worker);

        if isolate_lane {
            // Resolve only this runtime's requests left by a curtailed drive.
            // Other runtimes retain their requests under their own identities.
            // A same-runtime outer drive can still admit requests left by its
            // nested drive and must retain them.
            let mut orphaned = Vec::new();
            spawn_mailbox::drain_local_spawn_lane(usize::MAX, &mut orphaned);
            // Failing a request drops its pending-spawn credit on its region.
            // Advance those regions afterwards, as admission denial does: a
            // Closing region may have been waiting on nothing else
            // (br-asupersync-01oghn L1).
            let regions: Vec<_> = orphaned.iter().map(|request| request.region).collect();
            for request in orphaned {
                request.resolve_failed(SpawnError::RuntimeUnavailable);
            }
            if !regions.is_empty()
                && let Some(worker) = self.worker.as_ref()
            {
                worker.advance_released_spawn_regions(&regions);
            }
            spawn_mailbox::restore_local_spawn_lane(outer_requests);
        }
        result
    }
}

impl Drop for WorkerLoan<'_> {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            match self.return_to {
                LoanReturn::Background => self.driver.release(worker),
                LoanReturn::Reentrant => self.driver.park_reentrant(worker),
            }
        }
    }
}

/// Polls the root in place, interleaved with the worker loop, until it
/// completes; the registered task brackets the root's lifetime in accounting.
/// Then retires that task and drains runnable work under the bounded policy.
/// While the root is being polled the worker sits in the driver's
/// re-entrancy slot so a nested `block_on` from the root can drive it.
fn drive_root_on<F: Future>(
    driver: &CurrentThreadDriver,
    slot: &mut Option<Box<ThreeLaneWorker>>,
    request_cx: &Cx,
    future: F,
    retire_stopped: impl FnOnce(),
) -> std::thread::Result<F::Output> {
    let root_waker = {
        let worker = slot
            .as_ref()
            .expect("worker stays on loan for the whole drive");
        Arc::new(RootWaker {
            woken: AtomicBool::new(true),
            parker: worker.parker.clone(),
            io: worker
                .io_driver
                .as_ref()
                .map(IoDriverHandle::downgrade_reactor),
        })
    };
    let waker = Waker::from(Arc::clone(&root_waker));
    let mut ctx = Context::from_waker(&waker);
    // Pin an Option so the actual !Unpin future can be dropped in place
    // before retiring its accounting task, without moving it or allocating a box.
    let mut future = pin!(Some(future));

    // Phase 1: admit the accounting task and take its admission-minted Cx. The
    // first dispatch turn drains the lane, admits the task on this worker
    // and polls it once; the task publishes its Cx on that poll.
    let registration = RootRegistration::spawn(request_cx);
    if let Ok(task) = registration.as_ref() {
        loaned(slot).run_loop_until(&mut || task.cx_available() || task.is_finished(), false);
    }
    let root_cx = registration
        .as_ref()
        .ok()
        .and_then(RootRegistration::take_cx)
        .unwrap_or_else(|| request_cx.clone());
    let root_cx_guard = Cx::set_current(Some(root_cx.clone()));
    let cancel_wake = super::builder::CallerCancelWake::new(&root_cx, &waker);

    // Phase 2: poll the root whenever its waker fired; run the worker
    // (dispatch, admission, timers, reactor, park) in between.
    let result = loop {
        if loaned(slot).shutdown.load(Ordering::Acquire) {
            break drive_root_after_shutdown(
                loaned(slot),
                &root_waker,
                &root_cx,
                &mut ctx,
                future.as_mut().as_pin_mut().expect("root is still live"),
                &driver.retirement_requested,
                retire_stopped,
            );
        }
        if root_waker.take_woken() {
            let parked = slot
                .take()
                .expect("worker stays on loan for the whole drive");
            driver.park_reentrant(parked);
            let polled = catch_unwind(AssertUnwindSafe(|| {
                root_cx.consume_root_poll();
                let polled = future
                    .as_mut()
                    .as_pin_mut()
                    .expect("root is still live")
                    .poll(&mut ctx);
                root_cx.flush_root_cancel_wakes();
                polled
            }));
            *slot = Some(
                driver
                    .take_reentrant()
                    .expect("a nested drive hands the worker back before the root poll returns"),
            );
            match polled {
                Ok(Poll::Ready(output)) => break Ok(output),
                Ok(Poll::Pending) => {}
                Err(payload) => break Err(payload),
            }
            // One dispatch turn between root polls keeps a self-waking root
            // from starving spawned work.
            loaned(slot).run_once();
        } else {
            loaned(slot).run_loop_until(&mut || root_waker.is_woken(), false);
        }
    };
    // Drop is user code too: keep its task Cx/accounting live and make the
    // worker available to nested block_on calls from the destructor. Catch
    // a destructor panic so retirement and worker return still happen;
    // preserve the original poll panic if both operations panic.
    driver.park_reentrant(slot.take().expect("worker stays on loan through root drop"));
    let dropped = catch_unwind(AssertUnwindSafe(|| future.set(None)));
    *slot = Some(
        driver
            .take_reentrant()
            .expect("a nested drive hands the worker back before root drop returns"),
    );
    let result = result.and_then(|output| dropped.map(|()| output));
    drop(cancel_wake);
    drop(root_cx_guard);

    // Phase 3: retire the task with one direct poll of its record (so the
    // root leaves task accounting regardless of queue order), then drain
    // runnable work: until idle or the predicate-check budget is spent, never waiting
    // on timers or I/O. A shutdown cuts this short like any other task.
    if let Ok(task) = registration.as_ref() {
        task.finish_now(loaned(slot));
    }
    let mut turns = 0_u32;
    loaned(slot).run_loop_until(
        &mut || {
            turns = turns.saturating_add(1);
            turns > POST_ROOT_DRAIN_TURNS
        },
        true,
    );
    result
}

/// The loaned worker; it is only ever absent while the root is being polled.
fn loaned(slot: &mut Option<Box<ThreeLaneWorker>>) -> &mut ThreeLaneWorker {
    slot.as_deref_mut()
        .expect("worker stays on loan for the whole drive")
}

/// Degraded root loop once the scheduler is shut down while the root is
/// still pending: no worker dispatch is possible, so only wheel timers are
/// pumped between polls, matching the caller-polled fallback path.
fn drive_root_after_shutdown<F: Future>(
    worker: &ThreeLaneWorker,
    root_waker: &Arc<RootWaker>,
    root_cx: &Cx,
    ctx: &mut Context<'_>,
    mut future: Pin<&mut F>,
    retirement_requested: &AtomicBool,
    retire_stopped: impl FnOnce(),
) -> std::thread::Result<F::Output> {
    let mut retire_stopped = Some(retire_stopped);
    loop {
        // The single worker is between polls and exclusively on loan here.
        // A scheduler-only stop may precede the runtime's publication fence.
        // Resolve stopped child joins as soon as retirement becomes legal.
        if retirement_requested.load(Ordering::Acquire)
            && let Some(retire) = retire_stopped.take()
        {
            retire();
        }
        if let Some(timer) = worker.timer_driver.as_ref() {
            let _ = timer.process_timers();
        }
        if root_waker.take_woken() {
            match catch_unwind(AssertUnwindSafe(|| {
                root_cx.consume_root_poll();
                let polled = future.as_mut().poll(ctx);
                root_cx.flush_root_cancel_wakes();
                polled
            })) {
                Ok(Poll::Ready(output)) => return Ok(output),
                Ok(Poll::Pending) => {}
                Err(payload) => return Err(payload),
            }
        }
        worker.parker.park_timeout(SHUTDOWN_ROOT_PARK_SLICE);
    }
}

/// Waker of the in-place root future: records the wake and ends whatever
/// idle wait the driving thread is in (worker park or reactor turn).
struct RootWaker {
    woken: AtomicBool,
    parker: Parker,
    // A parked socket can retain this waker after block_on and its runtime
    // have returned. Keeping a driver handle here would form the cycle
    // driver -> slab waker -> driver, so later polls can arm an undriven
    // reactor instead of adopting the new runtime (GH#85).
    io: Option<Weak<dyn Reactor>>,
}

impl RootWaker {
    fn take_woken(&self) -> bool {
        self.woken.swap(false, Ordering::AcqRel)
    }

    fn is_woken(&self) -> bool {
        self.woken.load(Ordering::Acquire)
    }
}

impl Wake for RootWaker {
    fn wake(self: Arc<Self>) {
        Self::wake_by_ref(&self);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if self.woken.swap(true, Ordering::AcqRel) {
            return;
        }
        self.parker.unpark();
        if let Some(io) = self.io.as_ref().and_then(Weak::upgrade) {
            let _ = io.wake();
        }
    }
}

/// State shared between the driver and the accounting task on the driving
/// thread (the task is a `!Send` local task, so `Rc` is sufficient).
struct RootRegistrationShared {
    /// The task's admission-minted Cx, published on its first poll.
    cx: RefCell<Option<Cx>>,
    /// Set by the driver once the root future completed; the task's next
    /// poll then completes it.
    done: Cell<bool>,
}

/// The root's task record: a local task in the root region that stays
/// pending until the driver marks the root complete.
struct RootRegistration {
    shared: Rc<RootRegistrationShared>,
    handle: TaskHandle<()>,
}

impl RootRegistration {
    fn spawn(parent: &Cx) -> Result<Self, SpawnError> {
        let shared = Rc::new(RootRegistrationShared {
            cx: RefCell::new(None),
            done: Cell::new(false),
        });
        let task_shared = Rc::clone(&shared);
        let handle = parent.spawn_root_accounting(move |cx: Cx| async move {
            *task_shared.cx.borrow_mut() = Some(cx);
            // No waker registration: the driver polls this record directly
            // once the root completed (`finish_now`).
            std::future::poll_fn(|_| {
                if task_shared.done.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        })?;
        Ok(Self { shared, handle })
    }

    fn cx_available(&self) -> bool {
        self.shared.cx.borrow().is_some()
    }

    fn take_cx(&self) -> Option<Cx> {
        self.shared.cx.borrow_mut().take()
    }

    fn is_finished(&self) -> bool {
        self.handle.is_finished()
    }

    /// Completes the task's record now: marks it done and dispatches it
    /// through the worker's ordinary execute path on this thread.
    fn finish_now(&self, worker: &mut ThreeLaneWorker) {
        self.shared.done.set(true);
        if !self.is_finished() {
            worker.execute(self.handle.task_id());
        }
    }
}

#[cfg(test)]
#[path = "current_thread_inline_tests.rs"]
mod tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod host_pump_tests {
    use super::*;
    use crate::runtime::RuntimeState;
    use crate::runtime::spawn_mailbox::LocalSpawnRequest;
    use crate::sync::ContendedMutex;
    use crate::types::{Budget, Outcome, RegionId};
    use std::sync::atomic::AtomicUsize;

    struct PumpFixture {
        driver: Arc<CurrentThreadDriver>,
        scheduler: ThreeLaneScheduler,
        state: Arc<ContendedMutex<RuntimeState>>,
        mailbox: Arc<SpawnMailbox>,
        root: RegionId,
    }

    impl PumpFixture {
        fn new() -> Self {
            let mut state = RuntimeState::new();
            let root = state.create_root_region(Budget::INFINITE);
            let state = Arc::new(ContendedMutex::new("host_pump_test", state));
            let mailbox = Arc::new(SpawnMailbox::new());
            let mut scheduler = ThreeLaneScheduler::new(1, &state);
            scheduler.attach_spawn_mailbox(Arc::clone(&mailbox));
            let driver = Arc::new(CurrentThreadDriver::new(None, scheduler.local_store_key()));
            driver.hold_worker(scheduler.take_workers().pop().expect("one native worker"));
            Self {
                driver,
                scheduler,
                state,
                mailbox,
                root,
            }
        }
    }

    impl Drop for PumpFixture {
        fn drop(&mut self) {
            self.driver.shutdown();
        }
    }

    #[test]
    fn host_pump_bounds_self_waking_work_and_preserves_it_for_later_turns() {
        let fixture = PumpFixture::new();
        let polls = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&polls);
        let (task, handle) = fixture
            .state
            .lock()
            .unwrap()
            .create_task(
                fixture.root,
                Budget::INFINITE,
                std::future::poll_fn(move |cx| {
                    let poll = observed.fetch_add(1, Ordering::SeqCst) + 1;
                    if poll == 4 {
                        Poll::Ready(37_u32)
                    } else {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }),
            )
            .expect("create self-waking task");
        fixture.scheduler.spawn(task, 0);

        assert_eq!(
            fixture.driver.try_pump(0),
            DriverPumpOutcome::BudgetExhausted(0)
        );
        assert_eq!(polls.load(Ordering::SeqCst), 0);
        assert_eq!(
            fixture.driver.try_pump(2),
            DriverPumpOutcome::BudgetExhausted(2)
        );
        assert_eq!(polls.load(Ordering::SeqCst), 2);
        assert!(!handle.is_finished());

        assert_eq!(fixture.driver.try_pump(8), DriverPumpOutcome::Progress(2));
        assert_eq!(polls.load(Ordering::SeqCst), 4);
        assert!(handle.is_finished());
        assert_eq!(fixture.state.lock().unwrap().live_task_count(), 0);
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Idle);
    }

    #[test]
    fn host_pump_returns_busy_without_waiting_or_requesting_a_handover() {
        let fixture = PumpFixture::new();
        let slot = fixture.driver.lock_slot();
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Busy);
        assert!(!fixture.driver.handover_requested.load(Ordering::Acquire));
        drop(slot);

        let worker = {
            let mut slot = fixture.driver.lock_slot();
            let WorkerSlot::Returned(worker) =
                std::mem::replace(&mut *slot, WorkerSlot::Loaned)
            else {
                panic!("fixture starts with a returned worker");
            };
            worker
        };
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Busy);
        assert!(!fixture.driver.handover_requested.load(Ordering::Acquire));
        *fixture.driver.lock_slot() = WorkerSlot::Returned(worker);
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Idle);

        fixture.driver.shutdown();
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Closed);
    }

    #[test]
    fn host_pump_reentrant_call_is_busy_and_returns_the_worker() {
        let fixture = PumpFixture::new();
        let nested = Arc::new(Mutex::new(None));
        let observed = Arc::clone(&nested);
        let driver = Arc::clone(&fixture.driver);
        let (task, handle) = fixture
            .state
            .lock()
            .unwrap()
            .create_task(fixture.root, Budget::INFINITE, async move {
                *observed.lock().unwrap() = Some(driver.try_pump(1));
            })
            .expect("create reentrant pump task");
        fixture.scheduler.spawn(task, 0);

        assert_eq!(
            fixture.driver.try_pump(1),
            DriverPumpOutcome::BudgetExhausted(1)
        );
        assert!(handle.is_finished());
        assert_eq!(*nested.lock().unwrap(), Some(DriverPumpOutcome::Busy));
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Idle);
    }

    #[test]
    fn host_pump_retains_local_spawns_queued_by_the_last_poll_of_a_turn() {
        let fixture = PumpFixture::new();
        let pending = fixture
            .state
            .lock()
            .unwrap()
            .region(fixture.root)
            .expect("root region")
            .pending_spawn_handle();
        let reservation = pending.clone();
        let mailbox = Arc::clone(&fixture.mailbox);
        let root = fixture.root;
        let completed = Arc::new(AtomicUsize::new(0));
        let local_completed = Arc::clone(&completed);
        let failed = Arc::new(AtomicBool::new(false));
        let local_failed = Arc::clone(&failed);
        let (parent, parent_handle) = fixture
            .state
            .lock()
            .unwrap()
            .create_task(root, Budget::INFINITE, async move {
                let local_value = Rc::new(19_u32);
                spawn_mailbox::enqueue_local_spawn_for_mailbox(
                    LocalSpawnRequest {
                        task_id: mailbox.allocate_task_id(),
                        region: root,
                        budget: Budget::INFINITE,
                        factory: Box::new(move |_| {
                            Box::pin(async move {
                                assert_eq!(*local_value, 19);
                                local_completed.fetch_add(1, Ordering::Release);
                                Outcome::Ok(())
                            })
                        }),
                        on_unadmitted_cancel: None,
                        on_admission_error: Some(Box::new(move |_| {
                            local_failed.store(true, Ordering::Release);
                        })),
                        pending_reservation: Some(reservation.reserve()),
                        admitted_slot: None,
                    },
                    &mailbox,
                );
            })
            .expect("create parent task");
        fixture.scheduler.spawn(parent, 0);

        assert_eq!(
            fixture.driver.try_pump(1),
            DriverPumpOutcome::BudgetExhausted(1)
        );
        assert!(parent_handle.is_finished());
        assert_eq!(
            completed.load(Ordering::Acquire),
            0,
            "child awaits its host turn"
        );
        assert_eq!(
            pending.count(),
            1,
            "the pending local admission is still owned"
        );
        assert!(!failed.load(Ordering::Acquire));

        assert_eq!(fixture.driver.try_pump(4), DriverPumpOutcome::Progress(1));
        assert_eq!(completed.load(Ordering::Acquire), 1);
        assert_eq!(pending.count(), 0);
        assert!(!failed.load(Ordering::Acquire));
        assert_eq!(fixture.state.lock().unwrap().live_task_count(), 0);
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Idle);
    }

    #[test]
    fn native_host_binding_rejects_foreign_turns_and_worker_acquisition() {
        let fixture = PumpFixture::new();
        assert_eq!(fixture.driver.try_bind_native_host(), Ok(()));
        assert!(fixture.driver.native_host_is_owned_by_current_thread());
        let driver = Arc::clone(&fixture.driver);
        let scheduler = &fixture.scheduler;
        std::thread::scope(|scope| {
            scope
                .spawn(move || {
                    assert!(!driver.native_host_is_owned_by_current_thread());
                    assert_eq!(
                        driver.try_bind_native_host(),
                        Err(DriverHostBindError::Busy)
                    );
                    assert_eq!(driver.try_pump(0), DriverPumpOutcome::Busy);
                    assert_eq!(driver.try_pump(1), DriverPumpOutcome::Busy);
                    assert!(driver.acquire(scheduler, None).is_none());
                    let mut observations = 0;
                    assert_eq!(
                        driver.drain_until(
                            scheduler,
                            Instant::now(),
                            Duration::ZERO,
                            &mut || {
                                observations += 1;
                                true
                            },
                        ),
                        None
                    );
                    assert_eq!(observations, 0);
                })
                .join()
                .expect("foreign native host requests fail without stealing the worker");
        });
        assert!(matches!(*fixture.driver.lock_slot(), WorkerSlot::Returned(_)));
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Idle);
    }

    #[test]
    fn first_native_host_binding_must_precede_actual_drive_acquisition() {
        let probe = PumpFixture::new();
        let slot = probe.driver.lock_slot();
        assert_eq!(
            probe.driver.try_bind_native_host(),
            Err(DriverHostBindError::Busy),
            "binding never waits for the worker-slot mutex"
        );
        drop(slot);
        assert_eq!(probe.driver.try_pump(0), DriverPumpOutcome::BudgetExhausted(0));
        assert_eq!(probe.driver.try_bind_native_host(), Ok(()));
        probe.driver.shutdown();
        assert_eq!(
            probe.driver.try_bind_native_host(),
            Err(DriverHostBindError::Closed)
        );

        let pumped = PumpFixture::new();
        assert_eq!(pumped.driver.try_pump(1), DriverPumpOutcome::Idle);
        assert_eq!(
            pumped.driver.try_bind_native_host(),
            Err(DriverHostBindError::Busy),
            "even an idle nonzero turn fixes the existing unbound drive contract"
        );

        let acquired = PumpFixture::new();
        let worker = acquired
            .driver
            .acquire(&acquired.scheduler, None)
            .expect("an unused caller-driven worker is available");
        acquired.driver.release(worker);
        assert_eq!(
            acquired.driver.try_bind_native_host(),
            Err(DriverHostBindError::Busy),
            "block_on acquisition prevents a later first binding"
        );

        let drained = PumpFixture::new();
        assert_eq!(
            drained.driver.drain_until(
                &drained.scheduler,
                Instant::now(),
                Duration::ZERO,
                &mut || true,
            ),
            Some(true)
        );
        assert_eq!(
            drained.driver.try_bind_native_host(),
            Err(DriverHostBindError::Busy),
            "root-drain acquisition also prevents a later first binding"
        );
    }

    #[test]
    fn native_host_binding_is_idempotent_through_same_thread_reentry() {
        let fixture = PumpFixture::new();
        assert_eq!(fixture.driver.try_bind_native_host(), Ok(()));
        assert_eq!(fixture.driver.try_bind_native_host(), Ok(()));
        let mut outer = fixture
            .driver
            .borrow_for_drive(&fixture.scheduler)
            .expect("the bound owner can borrow its worker");
        assert_eq!(fixture.driver.try_bind_native_host(), Ok(()));
        fixture.driver.park_reentrant(
            outer
                .worker
                .take()
                .expect("the outer root parks its borrowed worker"),
        );
        {
            let nested = fixture
                .driver
                .borrow_for_drive(&fixture.scheduler)
                .expect("same-thread root reentry retains the worker");
            assert!(matches!(&nested.return_to, LoanReturn::Reentrant));
            assert_eq!(fixture.driver.try_bind_native_host(), Ok(()));
            assert_eq!(fixture.driver.try_pump(0), DriverPumpOutcome::Busy);
        }
        outer.worker = fixture.driver.take_reentrant();
        assert!(outer.worker.is_some(), "the nested loan returned its worker");
        drop(outer);
        assert_eq!(fixture.driver.try_bind_native_host(), Ok(()));
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Idle);
        assert!(fixture.driver.native_host_is_owned_by_current_thread());
    }

    #[test]
    fn initial_native_host_binding_has_one_thread_winner() {
        let fixture = PumpFixture::new();
        let start = Arc::new(std::sync::Barrier::new(3));
        #[allow(clippy::needless_collect)] // both must run before this thread waits for them
        let contenders: Vec<_> = (0..2)
            .map(|_| {
                let driver = Arc::clone(&fixture.driver);
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    start.wait();
                    (std::thread::current().id(), driver.try_bind_native_host())
                })
            })
            .collect();
        start.wait();
        let results: Vec<_> = contenders
            .into_iter()
            .map(|thread| thread.join().expect("binding contender returns"))
            .collect();
        assert_eq!(results.iter().filter(|(_, result)| result.is_ok()).count(), 1);
        let winner = results
            .iter()
            .find_map(|(thread, result)| result.is_ok().then_some(*thread))
            .expect("one thread bound the unused worker");
        assert_eq!(fixture.driver.native_host_owner.get(), Some(&winner));
        assert!(results.iter().all(|(_, result)| {
            matches!(result, Ok(()) | Err(DriverHostBindError::Busy))
        }));
        assert_eq!(
            fixture.driver.try_bind_native_host(),
            Err(DriverHostBindError::Busy),
            "owner exit does not make a permanently bound runtime transferable"
        );
        assert_eq!(fixture.driver.try_pump(0), DriverPumpOutcome::Busy);
        assert_eq!(Arc::strong_count(&fixture.driver), 1, "binding retains no driver");
    }

    #[test]
    fn unbound_send_work_can_still_move_between_host_threads() {
        let fixture = PumpFixture::new();
        let polled_on = Arc::new(Mutex::new(Vec::new()));
        let observed = Arc::clone(&polled_on);
        let (task, handle) = fixture
            .state
            .lock()
            .unwrap()
            .create_task(
                fixture.root,
                Budget::INFINITE,
                std::future::poll_fn(move |cx| {
                    let mut threads = observed.lock().unwrap();
                    threads.push(std::thread::current().id());
                    if threads.len() == 1 {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        Poll::Ready(29_u32)
                    }
                }),
            )
            .expect("create movable Send work");
        fixture.scheduler.spawn(task, 0);
        let driver = Arc::clone(&fixture.driver);
        let first_thread = std::thread::spawn(move || {
            assert_eq!(driver.try_pump(1), DriverPumpOutcome::BudgetExhausted(1));
            std::thread::current().id()
        })
        .join()
        .expect("first unbound host thread returns its worker");
        assert!(!handle.is_finished());
        assert_eq!(
            fixture.driver.try_pump(1),
            DriverPumpOutcome::BudgetExhausted(1)
        );
        assert!(handle.is_finished());
        assert_eq!(
            polled_on.lock().unwrap().as_slice(),
            &[first_thread, std::thread::current().id()]
        );
        assert!(!fixture.driver.native_host_is_owned_by_current_thread());
        assert_eq!(fixture.driver.try_pump(1), DriverPumpOutcome::Idle);
        assert_eq!(
            fixture.driver.try_bind_native_host(),
            Err(DriverHostBindError::Busy),
            "using the unbound drive contract does not silently create a binding"
        );
    }
}
