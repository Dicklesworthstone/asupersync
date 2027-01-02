//! Steps in which a host chooses the task (br-asupersync-8a41ym).
//!
//! `step_inner` begins a step, chooses and polls in one go. Here a host makes
//! the choice, so the step stays open in between. Everything else, down to the
//! count of steps, is what the runtime's own loops do: a recorded run of a host
//! must replay with [`LabRuntime::run_forced_schedule`].

use super::{LabRuntime, LabScheduler};
use crate::runtime::scheduler::DispatchLane;
use crate::runtime::scheduler::priority::DispatchRank;
use crate::types::{TaskId, Time};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;

/// A step that has begun and whose task is not chosen yet.
#[derive(Debug)]
pub(super) struct OpenStep {
    /// The random number of this step. Only a choice of the runtime uses it.
    pub(super) rng_value: u64,
}

/// What [`LabRuntime::open_step`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only an open step has choices"]
pub enum StepOpening {
    /// The step is open. [`LabRuntime::ready_choices`] lists what may run.
    Open,
    /// The runtime needed the step for itself, for a cancellation that another
    /// one set off, for example. No task was polled. Open the next step.
    Spent,
    /// Nothing can run and nothing waits, so no step was begun. Advance the
    /// time to the next timer, or wait for a wake from outside.
    Idle,
}

/// A task that may run in the open step, as [`LabRuntime::ready_choices`]
/// lists it. It is valid for that step only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyChoice {
    task: TaskId,
    lane: DispatchLane,
    rank: DispatchRank,
    step: u64,
}

impl ReadyChoice {
    /// The task.
    #[must_use]
    pub const fn task(&self) -> TaskId {
        self.task
    }

    /// The lane that the task waits in.
    #[must_use]
    pub const fn lane(&self) -> DispatchLane {
        self.lane
    }

    /// The priority or the deadline that puts the task first in its lane.
    #[must_use]
    pub const fn rank(&self) -> DispatchRank {
        self.rank
    }

    /// The step that this choice belongs to.
    #[must_use]
    pub const fn step(&self) -> u64 {
        self.step
    }
}

/// Why a host could not list the choices of a step, or make one.
///
/// No task has been polled when a function returns this error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HostStepError {
    /// No step is open.
    #[error("no step is open, call LabRuntime::open_step first")]
    NoOpenStep,
    /// The runtime is set up in a way that leaves a host no exact choice.
    #[error("a host cannot choose the tasks of this runtime: {reason}")]
    Unsupported {
        /// What stands in the way.
        reason: &'static str,
    },
    /// More tasks may run than the caller admits.
    #[error("{found} tasks may run in this step, the caller admits {max_entries}")]
    TooManyChoices {
        /// How many tasks may run.
        found: usize,
        /// The caller's limit.
        max_entries: usize,
    },
    /// The choice was listed in an earlier step.
    #[error("the choice is from step {chosen}, the open step is {open}")]
    StaleChoice {
        /// The step in which the choice was listed.
        chosen: u64,
        /// The step that is open.
        open: u64,
    },
    /// The task may not run in this step, or not from that lane.
    #[error("task {task} may not run in this step as the choice says")]
    NotReady {
        /// The task of the choice.
        task: TaskId,
    },
    /// A waker outlived its task and has scheduled it again. Opening the step
    /// once more uses the wake up.
    #[error("task {task} has ended, open the step again to use up its late wake")]
    TaskEnded {
        /// The task that has ended.
        task: TaskId,
    },
    /// The queues of the scheduler contradict each other.
    #[error("the queues of the lab scheduler contradict each other")]
    SchedulerInvariant,
}

/// Cancellations that somebody has requested and no step has handed out yet.
///
/// [`LabRuntime::open_step`] hands them out, before any task can be chosen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingCancellations {
    /// The tasks that enter the cancel lane, each with its priority there, in
    /// the order in which they enter.
    pub tasks: Vec<(TaskId, u8)>,
    /// Requests of task handles that the runtime has not looked at yet.
    pub handle_requests: usize,
    /// Region commands that the runtime has not looked at yet. Those that
    /// cancel or close a region cancel its tasks. The others are counted too.
    pub region_commands: usize,
}

impl PendingCancellations {
    /// Whether nothing waits.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty() && self.handle_requests == 0 && self.region_commands == 0
    }
}

/// A task that has entered the scheduler of a lab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScheduleEntry {
    /// The task.
    pub task: TaskId,
    /// The lane that it has entered.
    pub lane: DispatchLane,
}

impl LabRuntime {
    /// Begins a step whose task the caller chooses.
    ///
    /// For a program with a scheduler of its own that runs this runtime under
    /// it and wants every choice to be one of its decisions:
    ///
    /// 1. `open_step` takes in what waits for a step: spawned tasks,
    ///    cancellations, due timers and I/O.
    /// 2. [`Self::ready_choices`] lists the tasks that may run. The lanes,
    ///    priorities and deadlines decide that as always. The caller chooses
    ///    where the runtime would draw a random number.
    /// 3. [`Self::step_choice`] runs one of them, which ends the step.
    ///
    /// Time does not move by itself, and `LabConfig::max_steps` bounds only the
    /// `run` functions.
    ///
    /// Opening a step that is open already takes in what has arrived since. It
    /// stays the same step. Any other function that steps the runtime, such as
    /// [`Self::step_for_test`], lets the runtime choose in the open step.
    ///
    /// A run that [`Self::start_forced_schedule_recording`] has recorded
    /// replays with [`Self::run_forced_schedule`]. The recording does not hold
    /// what the host did to the runtime between the steps. A replay refuses the
    /// step where that makes a difference, and so it does if the host has moved
    /// the time while a task could run.
    ///
    /// # Errors
    ///
    /// [`HostStepError::Unsupported`] with several virtual workers, with chaos,
    /// and while the runtime follows a production schedule.
    ///
    /// # Examples
    ///
    /// ```
    /// use asupersync::lab::{LabConfig, LabRuntime, StepOpening};
    /// use asupersync::types::Budget;
    /// use std::sync::{Arc, Mutex};
    ///
    /// let mut lab = LabRuntime::new(LabConfig::new(7));
    /// let region = lab.state.create_root_region(Budget::INFINITE);
    /// let order = Arc::new(Mutex::new(Vec::new()));
    /// for name in ["first", "second"] {
    ///     let order = Arc::clone(&order);
    ///     let (task, _handle) = lab
    ///         .state
    ///         .create_task(region, Budget::INFINITE, async move {
    ///             order.lock().unwrap().push(name);
    ///         })
    ///         .unwrap();
    ///     lab.scheduler.lock().schedule(task, 0);
    /// }
    ///
    /// loop {
    ///     match lab.open_step()? {
    ///         StepOpening::Open => {
    ///             let choices = lab.ready_choices(16)?;
    ///             lab.step_choice(choices[choices.len() - 1])?;
    ///         }
    ///         StepOpening::Spent => {}
    ///         StepOpening::Idle => break,
    ///     }
    /// }
    /// assert_eq!(*order.lock().unwrap(), ["second", "first"]);
    /// # Ok::<(), asupersync::lab::HostStepError>(())
    /// ```
    pub fn open_step(&mut self) -> Result<StepOpening, HostStepError> {
        self.check_host_can_choose()?;
        let opened = self.open_step.take();
        if opened.is_none() && !self.has_work_for_a_step() {
            // As in the run loops, what is due fires before a step is counted.
            let deadline = self.next_auto_advance_deadline();
            if deadline.is_some_and(|deadline| deadline <= self.now()) {
                let _ = self.pump_due_system_events();
                self.announce_entries();
            }
            if !self.has_work_for_a_step() {
                return Ok(StepOpening::Idle);
            }
        }
        let Some(rng_value) = self.begin_step(opened) else {
            return Ok(StepOpening::Spent);
        };

        let now = self.now();
        // One lock for the look and the removal, as in `step_choice`.
        let mut scheduler = self.scheduler.lock();
        let choices = scheduler.host_choices(now, self.steps())?;
        if let Some(&late) = choices.iter().find(|choice| self.has_ended(choice.task)) {
            // The late wake takes the step, as it does when the runtime
            // chooses. There is nothing to poll, so it is no choice for a host.
            scheduler.take_host_choice(late.task, late.lane, now)?;
            drop(scheduler);
            self.run_chosen(late.task, late.lane, 0, now);
            return Ok(StepOpening::Spent);
        }
        if choices.is_empty() {
            // A step that finds nothing to run ends a row of cancellations.
            scheduler.cancel_streak[0] = 0;
            drop(scheduler);
            self.check_deadline_monitor();
            return Ok(StepOpening::Spent);
        }
        drop(scheduler);
        self.open_step = Some(OpenStep { rng_value });
        Ok(StepOpening::Open)
    }

    /// Lists the tasks that may run in the open step, ordered by their ids.
    ///
    /// Polls nothing and changes nothing. The list is complete or it is an
    /// error.
    ///
    /// # Errors
    ///
    /// - [`HostStepError::NoOpenStep`] before [`Self::open_step`].
    /// - [`HostStepError::TooManyChoices`] if more than `max_entries` tasks may
    ///   run.
    /// - [`HostStepError::TaskEnded`] if a late wake has arrived for a task
    ///   that has ended.
    pub fn ready_choices(&self, max_entries: usize) -> Result<Vec<ReadyChoice>, HostStepError> {
        if self.open_step.is_none() {
            return Err(HostStepError::NoOpenStep);
        }
        let choices = self
            .scheduler
            .lock()
            .host_choices(self.now(), self.steps())?;
        if choices.len() > max_entries {
            return Err(HostStepError::TooManyChoices {
                found: choices.len(),
                max_entries,
            });
        }
        match choices.iter().find(|choice| self.has_ended(choice.task)) {
            Some(choice) => Err(HostStepError::TaskEnded { task: choice.task }),
            None => Ok(choices),
        }
    }

    /// Runs `choice` and ends the open step.
    ///
    /// # Errors
    ///
    /// The step stays open and nothing is polled if `choice` is from an earlier
    /// step ([`HostStepError::StaleChoice`]), if the task has ended
    /// ([`HostStepError::TaskEnded`]), or if [`Self::ready_choices`] would not
    /// list it now ([`HostStepError::NotReady`]).
    pub fn step_choice(&mut self, choice: ReadyChoice) -> Result<(), HostStepError> {
        if self.open_step.is_none() {
            return Err(HostStepError::NoOpenStep);
        }
        if choice.step != self.steps() {
            return Err(HostStepError::StaleChoice {
                chosen: choice.step,
                open: self.steps(),
            });
        }
        if self.has_ended(choice.task) {
            return Err(HostStepError::TaskEnded { task: choice.task });
        }
        let now = self.now();
        {
            // One lock for the check and the removal: another thread may wake
            // or cancel a task at any time.
            let mut scheduler = self.scheduler.lock();
            if !scheduler.host_choices(now, choice.step)?.contains(&choice) {
                return Err(HostStepError::NotReady { task: choice.task });
            }
            scheduler.take_host_choice(choice.task, choice.lane, now)?;
        }
        self.open_step = None;
        self.run_chosen(choice.task, choice.lane, 0, now);
        Ok(())
    }

    /// The cancellations that the next [`Self::open_step`] hands out.
    ///
    /// Polls nothing and changes nothing. Between two steps this shows a
    /// cancellation before the cancelled task can run. In an open step it shows
    /// what has arrived too late for the choices of that step. Open the step
    /// again to have it handed out first.
    #[must_use]
    pub fn pending_cancellations(&self) -> PendingCancellations {
        PendingCancellations {
            tasks: self.state.deferred_cancel_tasks(),
            handle_requests: self.spawn_mailbox.handle_cancel_count(),
            region_commands: self.spawn_mailbox.region_command_count(),
        }
    }

    /// Calls `callback` for every task that enters the scheduler, from now on
    /// and instead of an earlier callback.
    ///
    /// A wake calls it on the thread that wakes, before `wake` returns. What
    /// the runtime schedules itself, and what somebody schedules through
    /// [`Self::scheduler`], is reported by the step that comes next or is
    /// running, on the thread that steps.
    ///
    /// The lock of the scheduler is free during the call. A task that is
    /// scheduled already does not enter again, except that each cancellation of
    /// it is reported.
    pub fn on_schedule<F>(&mut self, callback: F)
    where
        F: Fn(ScheduleEntry) + Send + Sync + 'static,
    {
        let callback = ScheduleCallback(AssertUnwindSafe(Arc::new(callback)));
        let earlier = self
            .scheduler
            .lock()
            .announcements
            .callback
            .replace(callback);
        // The lock is free again: dropping a closure can run foreign code.
        drop(earlier);
    }

    fn check_host_can_choose(&self) -> Result<(), HostStepError> {
        let reason = if self.config.worker_count > 1 {
            "it has more than one virtual worker"
        } else if self.config.has_chaos() {
            "chaos can skip the chosen task"
        } else if self.production_replay.is_some() {
            "it follows a production schedule"
        } else if self.poll_cancellation.is_some() {
            "a cancellation campaign can skip the chosen task"
        } else {
            return Ok(());
        };
        Err(HostStepError::Unsupported { reason })
    }

    /// The condition on which the run loops take a step.
    fn has_work_for_a_step(&self) -> bool {
        self.candidate_has_runnable_work()
            || self.has_pending_dispatch_commands()
            || self.state.has_pending_obligation_posts()
    }

    fn has_ended(&self, task: TaskId) -> bool {
        self.state
            .task(task)
            .is_none_or(|record| record.state.is_terminal())
    }

    /// Reports the entries that no wake has reported itself.
    pub(super) fn announce_entries(&self) {
        let announcement = self.scheduler.lock().announcements.take_from(0);
        if let Some(announcement) = announcement {
            announcement.make();
        }
    }
}

impl LabScheduler {
    /// Where each scheduled task waits on the one worker.
    fn host_lanes(
        &self,
        now: Time,
    ) -> Result<BTreeMap<TaskId, (DispatchLane, DispatchRank)>, HostStepError> {
        let [worker] = self.workers.as_slice() else {
            return Err(HostStepError::Unsupported {
                reason: "it has more than one virtual worker",
            });
        };
        worker
            .exact_lanes(now)
            .filter(|lanes| lanes.len() == self.scheduled.len())
            .ok_or(HostStepError::SchedulerInvariant)
    }

    /// The tasks among which [`Self::pop_for_worker`] would draw, ordered by
    /// their ids. A task that a cancellation has promoted counts in the cancel
    /// lane only, which is where [`Self::take_forced`] takes it from.
    fn host_choices(&self, now: Time, step: u64) -> Result<Vec<ReadyChoice>, HostStepError> {
        let lanes = self.host_lanes(now)?;
        let first_in = |wanted: DispatchLane| {
            let mut first: Option<(DispatchLane, DispatchRank)> = None;
            for &(lane, rank) in lanes.values() {
                if lane == wanted
                    && rank.is_due(now)
                    && first.is_none_or(|(_, first)| rank.is_ahead_of(first))
                {
                    first = Some((lane, rank));
                }
            }
            first
        };
        let cancel = first_in(DispatchLane::Cancel);
        // After too many cancellations in a row the other lanes come first.
        let cancel_first = self.cancel_streak[0] < self.cancel_streak_limit;
        let first = cancel
            .filter(|_| cancel_first)
            .or_else(|| first_in(DispatchLane::Timed))
            .or_else(|| first_in(DispatchLane::Ready))
            .or(cancel);
        Ok(lanes
            .iter()
            .filter(|(_, place)| Some(**place) == first)
            .map(|(&task, &(lane, rank))| ReadyChoice {
                task,
                lane,
                rank,
                step,
            })
            .collect())
    }

    fn take_host_choice(
        &mut self,
        task: TaskId,
        lane: DispatchLane,
        now: Time,
    ) -> Result<(), HostStepError> {
        self.take_forced(task, 0, lane, now, 0)
            .map_err(|_| HostStepError::SchedulerInvariant)
    }
}

/// The callback of [`LabRuntime::on_schedule`].
///
/// `AssertUnwindSafe` only keeps [`LabScheduler`] what it was without one. No
/// code of the lab relies on the state of a callback after a panic.
struct ScheduleCallback(AssertUnwindSafe<Arc<dyn Fn(ScheduleEntry) + Send + Sync>>);

impl Clone for ScheduleCallback {
    fn clone(&self) -> Self {
        Self(AssertUnwindSafe(Arc::clone(&self.0.0)))
    }
}

impl fmt::Debug for ScheduleCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScheduleCallback")
    }
}

/// Entries that the callback has not been called for yet. Whoever schedules
/// holds the lock of the scheduler, so the call has to wait until it is free.
#[derive(Debug, Default)]
pub(super) struct Announcements {
    callback: Option<ScheduleCallback>,
    waiting: Vec<ScheduleEntry>,
}

struct Announcement {
    callback: ScheduleCallback,
    entries: Vec<ScheduleEntry>,
}

impl Announcements {
    pub(super) fn note(&mut self, task: TaskId, lane: DispatchLane) {
        if self.callback.is_some() {
            self.waiting.push(ScheduleEntry { task, lane });
        }
    }

    fn take_from(&mut self, first: usize) -> Option<Announcement> {
        let callback = self.callback.as_ref()?;
        let entries = self.waiting.split_off(first);
        (!entries.is_empty()).then(|| Announcement {
            callback: callback.clone(),
            entries,
        })
    }
}

impl Announcement {
    fn make(self) {
        let callback = &*self.callback.0.0;
        for entry in self.entries {
            callback(entry);
        }
    }
}

/// Schedules for a waker. Its own entries, and no others, are reported here, on
/// the thread that wakes and after the lock is free.
pub(super) fn enter_from_wake(
    scheduler: &Mutex<LabScheduler>,
    enter: impl FnOnce(&mut LabScheduler),
) {
    let announcement = {
        let mut scheduler = scheduler.lock();
        let first = scheduler.announcements.waiting.len();
        enter(&mut scheduler);
        scheduler.announcements.take_from(first)
    };
    if let Some(announcement) = announcement {
        announcement.make();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::pedantic, clippy::nursery)]

    use super::super::compact_task_id;
    use super::*;
    use crate::lab::LabConfig;
    use crate::types::{Budget, RegionId};
    use crate::util::{ArenaIndex, DetRng};

    fn task(index: usize) -> TaskId {
        TaskId::from_arena(ArenaIndex::new(u32::try_from(index).unwrap(), 0))
    }

    /// The list for the exact explorer is the reference. It comes from another
    /// function and gives up on some states, so both kinds must occur here.
    #[test]
    fn a_host_gets_the_choices_that_the_exact_explorer_lists() {
        let mut compared = 0;
        let mut promoted = 0;
        for seed in 0..200 {
            let mut rng = DetRng::new(seed);
            let mut scheduler = LabScheduler::new(1, seed);
            let mut now = Time::ZERO;
            for step in 0..120 {
                let subject = task(rng.next_usize(12));
                let priority = u8::try_from(rng.next_usize(3)).unwrap();
                match rng.next_usize(6) {
                    0 | 1 => scheduler.schedule(subject, priority),
                    2 => scheduler.schedule_cancel(subject, priority),
                    3 => {
                        let later = rng.next_u64() % 4;
                        scheduler.schedule_timed(subject, now.saturating_add_nanos(later));
                    }
                    4 => {
                        now = now.saturating_add_nanos(1);
                        // As after many cancellations in a row, which chance
                        // would hardly ever bring together.
                        scheduler.cancel_streak[0] = scheduler.cancel_streak_limit;
                    }
                    _ => {
                        let _ = scheduler.pop_for_worker(0, rng.next_u64(), now);
                    }
                }
                let listed = scheduler.host_choices(now, step).unwrap();
                assert_eq!(
                    listed.is_empty(),
                    !scheduler.has_runnable_work(now),
                    "seed {seed}, step {step}"
                );
                match scheduler.exact_exploration_choices(now, step, usize::MAX, &[]) {
                    Ok(reference) => {
                        let reference: Vec<_> = reference
                            .iter()
                            .map(|choice| (compact_task_id(choice.task), choice.lane))
                            .collect();
                        let listed: Vec<_> = listed
                            .iter()
                            .map(|choice| (choice.task, choice.lane))
                            .collect();
                        assert_eq!(listed, reference, "seed {seed}, step {step}");
                        compared += 1;
                    }
                    Err(reason) => {
                        promoted += usize::from(reason.starts_with("cancel promotions"));
                    }
                }
                // Each listed choice is one that the scheduler really gives.
                if let Some(&choice) = listed.get(rng.next_usize(listed.len().max(1)))
                    && rng.next_bool()
                {
                    scheduler
                        .take_host_choice(choice.task, choice.lane, now)
                        .unwrap();
                    assert!(!scheduler.scheduled.contains(&choice.task));
                }
            }
        }
        assert!(compared > 1_000, "only {compared} states were compared");
        assert!(promoted > 0, "no state had a promotion behind other lanes");
    }

    /// A cancellation leaves the entry of a task behind in its old lane, and the
    /// entry counts again once the task is scheduled anew. The scheduler draws
    /// such a task as ready although a deadline lies ahead, in either order.
    #[test]
    fn a_deadline_ahead_hides_no_ready_entry_of_the_same_task() {
        let now = Time::ZERO;
        let build = |ready_first: bool| {
            let mut scheduler = LabScheduler::new(1, 0);
            let enter = |scheduler: &mut LabScheduler, ready: bool| {
                if ready {
                    scheduler.schedule(task(1), 5);
                } else {
                    scheduler.schedule_timed(task(1), Time::from_nanos(9));
                }
            };
            enter(&mut scheduler, ready_first);
            scheduler.schedule_cancel(task(1), 5);
            assert_eq!(
                scheduler.pop_for_worker(0, 0, now),
                Some((task(1), DispatchLane::Cancel))
            );
            enter(&mut scheduler, !ready_first);
            scheduler
        };
        for ready_first in [true, false] {
            let mut drawn = build(ready_first);
            let listed: Vec<_> = drawn
                .host_choices(now, 0)
                .unwrap()
                .iter()
                .map(|choice| (choice.task, choice.lane))
                .collect();
            assert_eq!(listed, [(task(1), DispatchLane::Ready)], "{ready_first}");
            assert_eq!(drawn.pop_for_worker(0, 0, now), Some(listed[0]));

            let mut hosted = build(ready_first);
            hosted
                .take_host_choice(task(1), DispatchLane::Ready, now)
                .unwrap();
            assert!(hosted.host_choices(now, 1).unwrap().is_empty());
            assert!(!hosted.has_runnable_work(now));
        }
    }

    /// Two tasks that end when they are polled, and what has run so far.
    fn two_tasks() -> (LabRuntime, RegionId, [TaskId; 2], Arc<Mutex<Vec<usize>>>) {
        let mut lab = LabRuntime::new(LabConfig::new(0x8A41));
        let region = lab.state.create_root_region(Budget::INFINITE);
        let ran = Arc::new(Mutex::new(Vec::new()));
        let tasks = [0, 1].map(|name| {
            let ran = Arc::clone(&ran);
            let (task, _handle) = lab
                .state
                .create_task(region, Budget::INFINITE, async move {
                    ran.lock().push(name);
                })
                .unwrap();
            lab.scheduler.lock().schedule(task, 0);
            task
        });
        (lab, region, tasks, ran)
    }

    /// Refuses `choice` in the open step and leaves everything as it was.
    fn refuse(lab: &mut LabRuntime, choice: ReadyChoice) -> HostStepError {
        let before = (lab.steps(), lab.dispatches, lab.ready_choices(8));
        let error = lab.step_choice(choice).unwrap_err();
        assert_eq!(
            (lab.steps(), lab.dispatches, lab.ready_choices(8)),
            before,
            "a refused choice changes nothing"
        );
        error
    }

    /// The step number alone refuses an old choice. These have the right one,
    /// so that each of the other checks has to refuse by itself.
    #[test]
    fn a_choice_of_the_right_step_is_refused_for_the_wrong_task_lane_or_rank() {
        let (mut lab, region, [first, second], ran) = two_tasks();
        assert_eq!(lab.open_step(), Ok(StepOpening::Open));
        let choices = lab.ready_choices(8).unwrap();
        let old = choices[0];
        assert_eq!((old.task, choices[1].task), (first, second));

        for wrong in [
            ReadyChoice {
                lane: DispatchLane::Cancel,
                ..old
            },
            ReadyChoice {
                lane: DispatchLane::Timed,
                rank: DispatchRank::Deadline(Time::ZERO),
                ..old
            },
            ReadyChoice {
                rank: DispatchRank::Priority(1),
                ..old
            },
        ] {
            let error = refuse(&mut lab, wrong);
            assert_eq!(error, HostStepError::NotReady { task: first });
        }
        lab.step_choice(old).unwrap();
        assert_eq!(*ran.lock(), [0]);

        // The first task has ended, and another one takes its slot.
        let reused = Arc::clone(&ran);
        let (successor, _handle) = lab
            .state
            .create_task(region, Budget::INFINITE, async move {
                reused.lock().push(2);
            })
            .unwrap();
        assert_eq!(
            successor.arena_index().index(),
            first.arena_index().index(),
            "the slot is reused"
        );
        assert_ne!(successor, first, "with another generation");
        lab.scheduler.lock().schedule(successor, 0);
        assert_eq!(lab.open_step(), Ok(StepOpening::Open));
        let ended = ReadyChoice {
            step: lab.steps(),
            ..old
        };
        let error = refuse(&mut lab, ended);
        assert_eq!(error, HostStepError::TaskEnded { task: first });
        assert_eq!(*ran.lock(), [0], "neither the old task nor its successor");
    }

    #[test]
    fn a_late_wake_does_not_overtake_a_cancellation() {
        let (mut lab, _region, [first, second], ran) = two_tasks();
        assert_eq!(lab.open_step(), Ok(StepOpening::Open));
        let choices = lab.ready_choices(8).unwrap();
        lab.step_choice(choices[0]).unwrap();
        {
            let mut scheduler = lab.scheduler.lock();
            scheduler.schedule(first, 0);
            scheduler.schedule_cancel(second, 0);
        }

        assert_eq!(lab.open_step(), Ok(StepOpening::Open));
        let choices = lab.ready_choices(8).unwrap();
        assert_eq!(choices.len(), 1, "{choices:?}");
        assert_eq!(
            (choices[0].task, choices[0].lane),
            (second, DispatchLane::Cancel)
        );
        lab.step_choice(choices[0]).unwrap();
        assert_eq!(*ran.lock(), [0, 1]);

        assert_eq!(lab.open_step(), Ok(StepOpening::Spent), "the late wake");
        assert_eq!(lab.open_step(), Ok(StepOpening::Idle));
    }

    /// The first run is the reference: the runtime itself takes the step.
    #[test]
    fn a_step_with_nothing_to_run_ends_a_row_of_cancellations() {
        for by_host in [false, true] {
            let (mut lab, _region, tasks, ran) = two_tasks();
            assert_eq!(lab.open_step(), Ok(StepOpening::Open));
            {
                let mut scheduler = lab.scheduler.lock();
                for task in tasks {
                    scheduler
                        .take_host_choice(task, DispatchLane::Ready, Time::ZERO)
                        .unwrap();
                }
                scheduler.cancel_streak[0] = scheduler.cancel_streak_limit;
            }

            if by_host {
                assert_eq!(lab.open_step(), Ok(StepOpening::Spent));
            } else {
                lab.step_for_test();
            }

            assert!(ran.lock().is_empty());
            assert_eq!(lab.scheduler.lock().cancel_streak[0], 0, "{by_host}");
        }
    }

    /// Without a callback nothing is kept, so a long run does not grow.
    #[test]
    fn entries_are_kept_only_for_a_callback() {
        let mut scheduler = LabScheduler::new(1, 1);
        scheduler.schedule(task(1), 0);
        scheduler.schedule_cancel(task(1), 0);
        scheduler.schedule_timed(task(2), Time::ZERO);
        assert!(scheduler.announcements.waiting.is_empty());
        assert!(scheduler.announcements.take_from(0).is_none());
    }
}
