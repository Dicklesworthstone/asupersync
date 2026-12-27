//! Process-isolated Unix signal subscriptions: real OS delivery and dispositions.
//! Bridge plan R26a / br-asupersync-bi2462. The parent never installs handlers.
#![cfg(unix)]

use asupersync::signal::{Signal, SignalKind, ctrl_c, signal};
use std::future::Future;
use std::os::unix::process::ExitStatusExt;
use std::pin::Pin;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

const CASE: &str = "ASUPERSYNC_SIGNAL_SUBSCRIPTION_ISOLATION_CASE";
const CHILD_COMPLETE: i32 = 73; // Reject zero-selected children and early exit(0).
const CHILD_BOUND: Duration = Duration::from_secs(10);
const DELIVERY_BOUND: Duration = Duration::from_secs(3);

// Reap even when an assertion or a watchdog fails; never leave a test child alive.
struct ChildOwner(Option<Child>);

impl Drop for ChildOwner {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn child_status(test: &str, case: &str) -> ExitStatus {
    let child = Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CASE, case)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn isolated signal test");
    let mut owner = ChildOwner(Some(child));
    let started = Instant::now();
    loop {
        if let Some(status) = owner.0.as_mut().unwrap().try_wait().expect("child status") {
            drop(owner.0.take());
            eprintln!(
                "signal_subscription case={case} status={status:?} elapsed={:?}",
                started.elapsed()
            );
            return status;
        }
        assert!(
            started.elapsed() < CHILD_BOUND,
            "signal child {case} exceeded watchdog"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

struct WakeProbe {
    thread: thread::Thread,
    notified: AtomicBool,
    wakes: AtomicUsize,
}

impl Wake for WakeProbe {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::AcqRel);
        self.notified.store(true, Ordering::Release);
        self.thread.unpark();
    }
}

impl WakeProbe {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            thread: thread::current(),
            notified: AtomicBool::new(false),
            wakes: AtomicUsize::new(0),
        })
    }

    fn wait(&self, until: Instant) {
        while !self.notified.swap(false, Ordering::AcqRel) {
            let remaining = until.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "parked signal receiver was never woken"
            );
            thread::park_timeout(remaining);
        }
    }
}

fn receive_all(streams: &mut [Signal], raw: &[i32]) {
    let probe = WakeProbe::new();
    let waker = Waker::from(Arc::clone(&probe));
    let mut task = Context::from_waker(&waker);
    let mut waits: Vec<_> = streams
        .iter_mut()
        .map(|stream| Box::pin(stream.recv()))
        .collect();
    for wait in &mut waits {
        assert!(
            wait.as_mut().poll(&mut task).is_pending(),
            "receiver must park before delivery"
        );
    }
    assert_eq!(
        probe.wakes.load(Ordering::Acquire),
        0,
        "no ready signal before raise"
    );
    eprintln!("signal_subscription parked={} raising={raw:?}", waits.len());
    for &number in raw {
        signal_hook::low_level::raise(number).expect("raise real OS signal");
    }
    let until = Instant::now() + DELIVERY_BOUND;
    let mut complete = vec![false; waits.len()];
    while complete.iter().any(|done| !done) {
        assert!(
            Instant::now() < until,
            "signal fanout exceeded the delivery bound"
        );
        // No timer-driven repoll can conceal a lost wake: require an actual
        // notification before every sweep after the initial Pending witness.
        probe.wait(until);
        for (wait, done) in waits.iter_mut().zip(&mut complete) {
            if !*done {
                match wait.as_mut().poll(&mut task) {
                    Poll::Ready(Some(())) => *done = true,
                    Poll::Ready(None) => panic!("signal stream unexpectedly closed"),
                    Poll::Pending => {}
                }
            }
        }
    }
    eprintln!(
        "signal_subscription received={} wakes={}",
        complete.len(),
        probe.wakes.load(Ordering::Acquire)
    );
    drop(waits);
    for stream in streams {
        let mut extra = std::pin::pin!(stream.recv());
        assert!(
            extra.as_mut().poll(&mut task).is_pending(),
            "one raise must not duplicate a delivery"
        );
    }
}

fn raw_signal(name: &str) -> i32 {
    match name {
        "term" => signal_hook::consts::SIGTERM,
        "hup" => signal_hook::consts::SIGHUP,
        "usr1" => signal_hook::consts::SIGUSR1,
        "alarm" => signal_hook::consts::SIGALRM,
        _ => panic!("unknown signal scenario {name}"),
    }
}

/// A launcher such as nohup (RCH workers included) can start this process
/// with the signal under test ignored or blocked, and every child inherits
/// that. Restore the default disposition and unmasked delivery BEFORE any
/// asupersync call, so a case measures asupersync's registrations rather than
/// the launcher. Resetting after a subscription would erase an eagerly
/// installed handler and hide the very defect this test guards.
fn restore_default_delivery(raw: i32) {
    start_delivery(raw, false);
}

#[allow(unsafe_code)]
fn start_delivery(raw: i32, ignored: bool) {
    use nix::sys::signal::{SigHandler, SigSet, SigmaskHow, Signal, signal, sigprocmask};
    let kind = Signal::try_from(raw).expect("known signal number");
    let disposition = if ignored {
        SigHandler::SigIgn
    } else {
        SigHandler::SigDfl
    };
    // SAFETY: SIG_DFL and SIG_IGN install no handler code, and this fresh child
    // has not registered any handler yet.
    unsafe { signal(kind, disposition) }.expect("set the disposition to start with");
    let mut unblocked = SigSet::empty();
    unblocked.add(kind);
    sigprocmask(SigmaskHow::SIG_UNBLOCK, Some(&unblocked), None).expect("unmask the signal");
}

#[test]
fn ctrl_c_leaves_unrequested_termination_signals_alone() {
    if let Ok(case) = std::env::var(CASE) {
        let (mode, name) = case.split_once(':').expect("child mode and signal");
        let raw = raw_signal(name);
        restore_default_delivery(raw);
        // Keep the actual Ctrl-C future alive across the unrelated signal.
        let mut wait = std::pin::pin!(ctrl_c());
        match mode {
            "baseline" => {}
            "subscribed" => assert!(
                wait.as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            ),
            _ => panic!("unknown child mode {mode}"),
        }
        eprintln!("signal_subscription mode={mode} unrelated_signal={raw} raising=true");
        signal_hook::low_level::raise(raw).expect("raise unrelated signal");
        // An eager all-signals dispatcher swallows the signal and reaches this
        // distinct failure code. Correct code dies from the original signal.
        std::process::exit(91);
    }
    for name in ["term", "hup", "usr1", "alarm"] {
        let expected = Some(raw_signal(name));
        for mode in ["baseline", "subscribed"] {
            let case = format!("{mode}:{name}");
            let status = child_status("ctrl_c_leaves_unrequested_termination_signals_alone", &case);
            assert_eq!(
                status.signal(),
                expected,
                "case={case}: registration changed termination behavior"
            );
        }
    }
}

#[test]
fn late_and_duplicate_subscriptions_receive_without_capturing_other_kinds() {
    if let Ok(case) = std::env::var(CASE) {
        assert_eq!(case, "delivery");
        // Start the iterator on one kind. Register a different kind only after
        // it has already dispatched a real signal, not just after construction.
        let mut interrupts = [signal(SignalKind::Interrupt).unwrap()];
        receive_all(&mut interrupts, &[signal_hook::consts::SIGINT]);
        let mut users = [
            signal(SignalKind::User1).unwrap(),
            signal(SignalKind::User1).unwrap(),
        ];
        receive_all(&mut users, &[signal_hook::consts::SIGUSR1]);
        // Cancelling a borrowed receive drops its waiter, not its stream.
        {
            let mut cancelled_wait = std::pin::pin!(users[0].recv());
            assert!(
                cancelled_wait
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        receive_all(&mut users, &[signal_hook::consts::SIGUSR1]);
        let [first, second] = users;
        drop(first);
        receive_all(&mut [second], &[signal_hook::consts::SIGUSR1]);
        let mut second_kind = [signal(SignalKind::User2).unwrap()];
        receive_all(&mut second_kind, &[signal_hook::consts::SIGUSR2]);
        std::process::exit(CHILD_COMPLETE);
    }
    assert_eq!(
        child_status(
            "late_and_duplicate_subscriptions_receive_without_capturing_other_kinds",
            "delivery"
        )
        .code(),
        Some(CHILD_COMPLETE),
        "the child must finish its actual signal assertions, not just exit successfully",
    );
}

#[test]
fn concurrent_first_subscriptions_share_delivery_without_losing_a_kind() {
    if let Ok(case) = std::env::var(CASE) {
        assert_eq!(case, "concurrent");
        let start = Arc::new(Barrier::new(8));
        // All eight threads must exist before any join: they rendezvous on the
        // barrier, so spawning and joining lazily would deadlock this child.
        let mut handles = Vec::with_capacity(8);
        for index in 0..8 {
            let start = Arc::clone(&start);
            handles.push(thread::spawn(move || {
                start.wait();
                let kind = if index % 2 == 0 {
                    SignalKind::User1
                } else {
                    SignalKind::User2
                };
                signal(kind).expect("concurrent subscription")
            }));
        }
        let mut streams: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("subscription thread"))
            .collect();
        receive_all(
            &mut streams,
            &[signal_hook::consts::SIGUSR1, signal_hook::consts::SIGUSR2],
        );
        std::process::exit(CHILD_COMPLETE);
    }
    assert_eq!(
        child_status(
            "concurrent_first_subscriptions_share_delivery_without_losing_a_kind",
            "concurrent"
        )
        .code(),
        Some(CHILD_COMPLETE),
        "the concurrent child must finish all parked receives",
    );
}

// Records that it was woken, then panics.
struct PanicOnWake(AtomicBool);

impl Wake for PanicOnWake {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
        panic!("hostile waker: this panic is the test's input");
    }
}

#[test]
fn a_panicking_waker_does_not_end_signal_delivery_for_the_process() {
    if let Ok(case) = std::env::var(CASE) {
        assert_eq!(case, "panicking_waker");
        restore_default_delivery(signal_hook::consts::SIGUSR1);
        let mut stream = signal(SignalKind::User1).unwrap();
        {
            let hostile = Arc::new(PanicOnWake(AtomicBool::new(false)));
            let waker = Waker::from(Arc::clone(&hostile));
            let mut first = std::pin::pin!(stream.recv());
            assert!(
                first
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            signal_hook::low_level::raise(signal_hook::consts::SIGUSR1).expect("raise SIGUSR1");
            // Wait for the dispatcher thread to wake the hostile waker. Polling
            // `first` before that would replace the waker and skip the panic.
            let until = Instant::now() + DELIVERY_BOUND;
            while !hostile.0.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < until,
                    "the dispatcher never woke the parked receiver"
                );
                thread::sleep(Duration::from_millis(2));
            }
            let delivered = first.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(
                matches!(delivered, Poll::Ready(Some(()))),
                "the first delivery is received"
            );
        }
        // The waker's panic used to end the dispatcher thread, so this second
        // delivery was never seen.
        receive_all(&mut [stream], &[signal_hook::consts::SIGUSR1]);
        std::process::exit(CHILD_COMPLETE);
    }
    assert_eq!(
        child_status(
            "a_panicking_waker_does_not_end_signal_delivery_for_the_process",
            "panicking_waker"
        )
        .code(),
        Some(CHILD_COMPLETE),
        "a waker's panic must not stop later signal deliveries",
    );
}

/// The descriptors that are open in this process.
fn open_descriptors() -> Vec<i32> {
    let listed: Vec<i32> = std::fs::read_dir("/dev/fd")
        .expect("list the open descriptors")
        .map(|entry| {
            let name = entry.expect("descriptor entry").file_name();
            name.to_str().unwrap().parse().expect("descriptor number")
        })
        .collect();
    // The listing itself had a descriptor, which is closed by now.
    listed
        .into_iter()
        .filter(|number| std::fs::symlink_metadata(format!("/dev/fd/{number}")).is_ok())
        .collect()
}

/// Parks a future; the probe sees the wake that ends its wait.
fn park<F: Future>(wait: Pin<&mut F>) -> Arc<WakeProbe> {
    let probe = WakeProbe::new();
    let waker = Waker::from(Arc::clone(&probe));
    assert!(
        wait.poll(&mut Context::from_waker(&waker)).is_pending(),
        "receiver must park before the fault"
    );
    probe
}

/// The result of a parked future, which is polled again only after a real wake.
fn after_wake<F: Future>(mut wait: Pin<&mut F>, probe: &Arc<WakeProbe>) -> F::Output {
    let waker = Waker::from(Arc::clone(probe));
    let until = Instant::now() + DELIVERY_BOUND;
    loop {
        probe.wait(until);
        if let Poll::Ready(output) = wait.as_mut().poll(&mut Context::from_waker(&waker)) {
            return output;
        }
    }
}

/// Waits until a thread of this process is in a system call on `descriptor`. The dispatcher has
/// nothing else to do there than to wait, so from then on the fault meets it in its read.
#[cfg(target_os = "linux")]
fn until_a_thread_waits_on(descriptor: i32) {
    let descriptor = format!("{descriptor:#x}");
    let until = Instant::now() + DELIVERY_BOUND;
    loop {
        let threads = std::fs::read_dir("/proc/self/task").expect("the threads");
        // The number of the call and its first argument come first.
        let waits = threads.flatten().any(|thread| {
            std::fs::read_to_string(thread.path().join("syscall"))
                .is_ok_and(|call| call.split_whitespace().nth(1) == Some(descriptor.as_str()))
        });
        if waits {
            return;
        }
        assert!(Instant::now() < until, "no thread waits on {descriptor}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// The child: loses the self-pipe of its dispatcher while three receivers are
/// parked, then raises `raw`. Returns whether it is still alive after that.
fn lose_the_self_pipe(fault: &str, before_us: &str, name: &str) {
    let raw = raw_signal(name);
    let started = Instant::now();
    restore_default_delivery(signal_hook::consts::SIGINT);
    start_delivery(raw, before_us == "ignored");
    let foreign = Arc::new(AtomicBool::new(false));
    match before_us {
        "default" | "ignored" => {}
        "handled" => {
            signal_hook::flag::register(raw, Arc::clone(&foreign)).expect("foreign handler");
        }
        _ => panic!("unknown disposition {before_us}"),
    }

    let before = open_descriptors();
    let mut interrupted = std::pin::pin!(ctrl_c());
    let interrupted_probe = park(interrupted.as_mut());
    let kind = match name {
        "term" => SignalKind::Terminate,
        "hup" => SignalKind::Hangup,
        _ => panic!("no kind for {name}"),
    };
    let mut stream = signal(kind).expect("subscribe");
    // Its default effect is to be ignored, so raising it is harmless whether
    // the dispatcher still lives or not.
    let mut resized = signal(SignalKind::WindowChange).expect("subscribe to SIGWINCH");
    let own: Vec<i32> = open_descriptors()
        .into_iter()
        .filter(|number| !before.contains(number))
        .collect();
    let [read_end, write_end] = own[..] else {
        panic!("the dispatcher opened {own:?} instead of one pair");
    };
    {
        let mut received = std::pin::pin!(stream.recv());
        let received_probe = park(received.as_mut());
        let mut resize = std::pin::pin!(resized.recv());
        let resize_probe = park(resize.as_mut());
        #[cfg(target_os = "linux")]
        until_a_thread_waits_on(read_end);
        match fault {
            // What a program does that closes all its descriptors in bulk.
            "both_ends" => {
                nix::unistd::close(read_end).expect("close the read end");
                nix::unistd::close(write_end).expect("close the write end");
            }
            // The read that is waiting returns once more, the next one fails.
            "read_end" => {
                nix::unistd::close(read_end).expect("close the read end");
                signal_hook::low_level::raise(signal_hook::consts::SIGWINCH)
                    .expect("raise SIGWINCH");
            }
            _ => panic!("unknown fault {fault}"),
        }
        let received = after_wake(received, &received_probe);
        let resize = after_wake(resize, &resize_probe);
        let interrupted = after_wake(interrupted, &interrupted_probe);
        eprintln!(
            "signal_subscription pid={} fault={fault} received={received:?} resize={resize:?} \
             ctrl_c={interrupted:?} elapsed={:?}",
            std::process::id(),
            started.elapsed()
        );
        assert_eq!(received, None, "the stream must end");
        // Linux finishes the read that was waiting, so this signal still counts.
        #[cfg(target_os = "linux")]
        assert_eq!(resize, (fault == "read_end").then_some(()));
        let error = interrupted.expect_err("ctrl_c must not report a Ctrl+C");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert_names_the_cause(fault, &error.to_string());
    }

    // New registrations are refused at once, also by ctrl_c.
    let refused = signal(SignalKind::User1).expect_err("a new stream must be refused");
    assert_names_the_cause(fault, &refused.to_string());
    let mut again = std::pin::pin!(ctrl_c());
    match again.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(Err(error)) => assert_names_the_cause(fault, &error.to_string()),
        other => panic!("ctrl_c on a dead dispatcher: {other:?}"),
    }

    eprintln!("signal_subscription fault={fault} raising={raw}");
    signal_hook::low_level::raise(raw).expect("raise the signal");
    assert_eq!(
        foreign.load(Ordering::SeqCst),
        before_us == "handled",
        "the handler that was there first runs, and only then"
    );
}

fn assert_names_the_cause(fault: &str, text: &str) {
    // Linux lets the waiting read go on, so it sees that the other end is gone.
    // macOS wakes it with EBADF as soon as its own end is closed.
    let cause = if fault == "both_ends" && cfg!(target_os = "linux") {
        "self-pipe EOF".to_owned()
    } else {
        format!("self-pipe OS error {}", libc::EBADF)
    };
    assert!(text.contains(&cause), "{text:?} does not name {cause:?}");
}

#[test]
fn a_dispatcher_that_lost_its_pipe_gives_the_signals_back() {
    if let Ok(case) = std::env::var(CASE) {
        let mut parts = case.split(':');
        let mut part = || parts.next().expect("fault, disposition and signal");
        lose_the_self_pipe(part(), part(), part());
        std::process::exit(CHILD_COMPLETE);
    }
    let mut wrong = Vec::new();
    for fault in ["both_ends", "read_end"] {
        for (before_us, name) in [
            ("default", "term"),
            ("default", "hup"),
            ("ignored", "hup"),
            ("handled", "term"),
        ] {
            let case = format!("{fault}:{before_us}:{name}");
            let test = "a_dispatcher_that_lost_its_pipe_gives_the_signals_back";
            let status = child_status(test, &case);
            // Only a signal that had its default effect before ends the child.
            let as_expected = if before_us == "default" {
                status.signal() == Some(raw_signal(name))
            } else {
                status.code() == Some(CHILD_COMPLETE)
            };
            if !as_expected {
                wrong.push(format!("{case}: {status:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
