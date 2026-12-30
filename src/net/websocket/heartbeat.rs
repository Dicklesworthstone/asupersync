//! Connection-owned heartbeat state. Polling recv drives it; no detached task.

use super::WsError;
use crate::bytes::Bytes;
use crate::cx::Cx;
use crate::time::{Sleep, TimerDriverHandle};
use crate::types::Time;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

#[derive(Default)]
pub(super) struct Heartbeat {
    clock: Option<TimerDriverHandle>,
    started: bool,
    interval: Option<Duration>,
    next_ping: Option<Time>,
    outstanding: Option<(Bytes, Time)>,
    pending_ping: Option<Bytes>,
    sequence: u64,
    failed: bool,
    /// When peer bytes last reached the read buffer. A Pong is judged by this
    /// arrival time, not by when the application next calls recv to decode it.
    last_read: Option<Time>,
    /// The read buffer held no complete frame when last decoded.
    drained: bool,
    /// The timer of the last read wait, still armed. The deadline stays the
    /// same for a whole interval, so on ping-pong traffic the next wait finds
    /// it ready to use instead of registering one per message
    /// (br-asupersync-rqa2l2).
    timer: Option<Sleep>,
}

#[derive(Clone)]
pub(super) struct HeartbeatDeadline {
    at: Time,
    clock: Option<TimerDriverHandle>,
}

impl HeartbeatDeadline {
    /// A driverless first receive retains the shared wall-clock pump; neither
    /// time reads nor registration may follow a later Cx.
    fn sleep(&self) -> Sleep {
        match self.clock.as_ref() {
            Some(clock) => Sleep::with_timer_driver(self.at, clock.clone()),
            None => Sleep::with_wall_clock(self.at),
        }
    }
}

impl Heartbeat {
    fn now(&self) -> Time {
        self.clock
            .as_ref()
            .map_or_else(crate::time::raw_wall_now, TimerDriverHandle::now)
    }

    pub(super) fn failed(&self) -> bool {
        self.failed
    }

    pub(super) fn fail(&mut self) {
        self.failed = true;
    }

    /// `buffered` is whether the connection's read buffer holds undecoded bytes.
    pub(super) fn update(
        &mut self,
        cx: &Cx,
        interval: Option<Duration>,
        open: bool,
        buffered: bool,
    ) -> Result<Option<Bytes>, WsError> {
        if self.failed {
            return Err(timeout_error());
        }
        if !open || interval.is_none() {
            self.interval = None;
            self.next_ping = None;
            self.outstanding = None;
            self.pending_ping = None;
            return Ok(None);
        }
        if !self.started {
            self.clock = cx.timer_driver();
            self.started = true;
        }
        let interval = interval
            .expect("enabled heartbeat")
            .max(Duration::from_millis(1));
        self.interval = Some(interval);
        let now = self.now();
        if let Some((_, deadline)) = &self.outstanding {
            if now >= *deadline {
                // The Pong may have been read in time, behind a message the
                // application took first: decode what arrived before the
                // deadline before declaring the peer dead.
                if buffered && !self.drained && self.last_read.is_some_and(|at| at < *deadline) {
                    return Ok(None);
                }
                self.fail();
                return Err(timeout_error());
            }
            return Ok(self.pending_ping.clone());
        }
        let next = *self.next_ping.get_or_insert(now + interval);
        if now < next {
            return Ok(None);
        }
        self.sequence = self.sequence.wrapping_add(1);
        let mut payload = [0_u8; 16];
        payload[..8].copy_from_slice(b"asup-hb:");
        payload[8..].copy_from_slice(&self.sequence.to_be_bytes());
        let payload = Bytes::copy_from_slice(&payload);
        // Start the response allowance before writing. Backpressure must not
        // postpone the heartbeat deadline forever. The payload and deadline
        // survive cancellation of a borrowing recv future.
        self.outstanding = Some((payload.clone(), now + interval));
        self.pending_ping = Some(payload.clone());
        self.next_ping = None;
        Ok(Some(payload))
    }

    pub(super) fn received_pong(&mut self, payload: &[u8]) {
        // The frame was read no later than the last read into the buffer.
        let arrived = self.last_read.unwrap_or_else(|| self.now());
        if self.pending_ping.is_none()
            && self
                .outstanding
                .as_ref()
                .is_some_and(|(expected, deadline)| {
                    expected.as_ref() == payload && arrived < *deadline
                })
        {
            self.outstanding = None;
            self.drained = false;
            self.next_ping = self.interval.map(|interval| self.now() + interval);
        }
    }

    /// Records that peer bytes reached the read buffer now.
    pub(super) fn note_read(&mut self) {
        if self.started {
            self.last_read = Some(self.now());
        }
        self.drained = false;
    }

    /// Records that the read buffer holds no complete frame: nothing read in
    /// time is left to decode.
    pub(super) fn note_drained(&mut self) {
        self.drained = true;
    }

    pub(super) fn ping_queued(&mut self) {
        self.pending_ping = None;
    }

    /// Takes the timer out for one read wait. Return it with
    /// [`Self::keep_timer`] when bytes arrived. A receive that is dropped while
    /// it waits takes the registration with it.
    pub(super) fn take_timer(&mut self) -> Option<Sleep> {
        self.timer.take()
    }

    pub(super) fn keep_timer(&mut self, timer: Option<Sleep>) {
        self.timer = timer;
    }

    pub(super) fn deadline(&self) -> Option<HeartbeatDeadline> {
        let at = self
            .outstanding
            .as_ref()
            .map(|(_, deadline)| *deadline)
            .or(self.next_ping)?;
        Some(HeartbeatDeadline {
            at,
            clock: self.clock.clone(),
        })
    }

    pub(super) fn write_deadline(&self) -> Option<HeartbeatDeadline> {
        let at = if let Some((_, deadline)) = &self.outstanding {
            *deadline
        } else {
            // A pending automatic Pong can precede our first Ping. Its write
            // must still finish within the same interval + response allowance.
            self.next_ping? + self.interval?
        };
        Some(HeartbeatDeadline {
            at,
            clock: self.clock.clone(),
        })
    }
}

pub(super) fn timeout_error() -> WsError {
    WsError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "WebSocket heartbeat timed out",
    ))
}

/// Timer completion is distinct from I/O completion so an idle read can wake
/// to send its scheduled Ping. The wait retains no timer registration, whether
/// it ends or is dropped; its absolute deadline remains in the connection's
/// Heartbeat.
/// The caller pins the operation so this wrapper stores only its borrow,
/// instead of retaining both an owned argument and a pinned copy across await.
pub(super) async fn wait_until<T, F>(
    cx: &Cx,
    deadline: Option<HeartbeatDeadline>,
    mut future: Pin<&mut F>,
) -> Result<Option<T>, WsError>
where
    F: Future<Output = Result<T, WsError>> + ?Sized,
{
    let mut cancelled = std::pin::pin!(cx.cancelled());
    let mut timer = None;
    poll_fn(|task| {
        let cancelled = cancelled.as_mut();
        poll_wait(
            task,
            cx,
            cancelled,
            deadline.as_ref(),
            &mut timer,
            future.as_mut(),
        )
    })
    .await
}

/// [`wait_until`] with a timer that outlives the wait. When the operation
/// finishes first, `timer` is still armed and serves the next wait. After a
/// deadline or without one, it is empty.
pub(super) async fn wait_with_timer<T, F>(
    cx: &Cx,
    deadline: Option<HeartbeatDeadline>,
    timer: &mut Option<Sleep>,
    mut future: Pin<&mut F>,
) -> Result<Option<T>, WsError>
where
    F: Future<Output = Result<T, WsError>> + ?Sized,
{
    let mut cancelled = std::pin::pin!(cx.cancelled());
    poll_fn(|task| {
        let cancelled = cancelled.as_mut();
        poll_wait(
            task,
            cx,
            cancelled,
            deadline.as_ref(),
            timer,
            future.as_mut(),
        )
    })
    .await
}

fn poll_wait<T, F>(
    task: &mut Context<'_>,
    cx: &Cx,
    cancelled: Pin<&mut impl Future>,
    deadline: Option<&HeartbeatDeadline>,
    timer: &mut Option<Sleep>,
    future: Pin<&mut F>,
) -> Poll<Result<Option<T>, WsError>>
where
    F: Future<Output = Result<T, WsError>> + ?Sized,
{
    // Timer and transport effects belong to the explicit receiver context,
    // never a different ambient caller.
    let _ambient = Cx::set_current(Some(cx.clone()));
    if cancelled.poll(task).is_ready() && cx.checkpoint().is_err() {
        return Poll::Ready(Err(WsError::Io(io::Error::new(
            io::ErrorKind::Interrupted,
            "cancelled",
        ))));
    }
    // An elapsed deadline still wins over ready transport I/O. Use the
    // connection's retained clock, including an explicitly chosen wall
    // clock, without allocating or registering a Sleep for ready traffic.
    if deadline.is_some_and(|deadline| {
        let now = deadline
            .clock
            .as_ref()
            .map_or_else(crate::time::raw_wall_now, TimerDriverHandle::now);
        now >= deadline.at
    }) {
        *timer = None;
        return Poll::Ready(Ok(None));
    }
    if let Poll::Ready(result) = future.poll(task) {
        // Transport effects may already have committed. As with a timer
        // checked before I/O, a deadline crossed inside this poll is
        // observed by the next heartbeat update, not by discarding output.
        return Poll::Ready(result.map(Some));
    }
    let Some(deadline) = deadline else {
        *timer = None;
        return Poll::Pending;
    };
    // Arm only after Pending, and poll immediately: the deadline may have
    // passed during transport polling. Sleep's registration and readiness
    // handshake covers a concurrent timer-driver advance. A kept timer may
    // be armed for an earlier deadline, because a Pong only moves it later:
    // let it fire then, once per interval, instead of arming it per message.
    drop(timer.take_if(|kept| kept.deadline() > deadline.at));
    let armed = timer.get_or_insert_with(|| deadline.sleep());
    // Not `Sleep::poll`: that also ends for a cancellation, which would look
    // like a silent peer here. `cancelled` above reports it as what it is.
    while Pin::new(&mut *armed).poll_deadline(task).is_ready() {
        if armed.deadline() >= deadline.at {
            *timer = None;
            return Poll::Ready(Ok(None));
        }
        armed.reset(deadline.at);
    }
    Poll::Pending
}

#[cfg(test)]
#[path = "heartbeat_inline_tests.rs"]
mod tests;
