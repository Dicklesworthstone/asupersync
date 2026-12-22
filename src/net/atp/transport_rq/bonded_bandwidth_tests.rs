//! Regression coverage for the J6 bandwidth cap on bonded donor data planes.
//! Fixtures use a virtual owner clock and fixed symbol bytes. The UDP case
//! also exercises the actual connected socket batch used by the donor.
//!
//! Replay with `RCH_REQUIRE_REMOTE=1 rch exec -- env
//! CARGO_TARGET_DIR=/tmp/rch_target_bonded_bandwidth cargo test --lib
//! --features test-internals net::atp::transport_rq::bonded::bandwidth_tests`.

use super::*;
use crate::io::{AsyncRead, AsyncWrite};
use crate::time::{TimerDriverHandle, VirtualClock};
use crate::types::{Budget, RegionId, TaskId, Time};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Wake, Waker};

fn virtual_owner() -> (Cx, Arc<VirtualClock>, TimerDriverHandle) {
    let clock = Arc::new(VirtualClock::new());
    let driver = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
    let cx = Cx::new_with_drivers(
        RegionId::new_for_test(0, 1),
        TaskId::new_for_test(0, 1),
        Budget::INFINITE,
        None,
        None,
        None,
        Some(driver.clone()),
        None,
    );
    (cx, clock, driver)
}

fn drive_with_clock<F: Future>(
    future: F,
    clock: &VirtualClock,
    driver: &TimerDriverHandle,
) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut task = Context::from_waker(Waker::noop());
    for _ in 0..5_000 {
        if let Poll::Ready(result) = future.as_mut().poll(&mut task) {
            return result;
        }
        clock.advance(1_000_000);
        let _ = driver.process_timers();
    }
    panic!("bonded send did not complete in five virtual seconds");
}

fn symbol(kind: SymbolKind, esi: u32) -> Symbol {
    Symbol::new(
        SymbolId::new(ObjectId::new_for_test(91), 0, esi),
        vec![0x5a; 16],
        kind,
    )
}

fn pacer(config: &RqConfig) -> RqSprayPacer {
    RqSprayPacer::new_round0(RqSprayPacing::cold_start(config.symbol_size), config, false)
}

#[derive(Default)]
struct WriteLog {
    bytes: Vec<u8>,
    writes: Vec<(Time, usize)>,
    largest_request: usize,
    flushes: usize,
}

struct ShortWriteIo {
    owner: Cx,
    log: Arc<Mutex<WriteLog>>,
    max_write: usize,
    fail_after: Option<usize>,
}

impl AsyncRead for ShortWriteIo {
    fn poll_read(
        self: Pin<&mut Self>,
        _task: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for ShortWriteIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _task: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut log = self.log.lock().unwrap();
        let remaining = self
            .fail_after
            .map_or(usize::MAX, |limit| limit.saturating_sub(log.bytes.len()));
        if remaining == 0 {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "fixture connection failed",
            )));
        }
        let written = bytes.len().min(self.max_write).min(remaining);
        log.largest_request = log.largest_request.max(bytes.len());
        log.bytes.extend_from_slice(&bytes[..written]);
        log.writes.push((self.owner.now(), written));
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.log.lock().unwrap().flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _task: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn bonded_zero_cap_is_rejected_before_source_or_connection() {
    let options = BondedSendOptions::new().with_bandwidth_limit(Some(0));
    let descriptor = BondTransferDescriptor {
        transfer_id: String::new(),
        root_name: String::new(),
        is_directory: false,
        total_bytes: 0,
        merkle_root_hex: String::new(),
        metadata: None,
        entries: Vec::new(),
        symbol_size: 0,
        max_block_size: 0,
        auth_key_id: None,
    };
    let endpoint = "127.0.0.1:9".parse().unwrap();
    let assignment = DonorAssignment::new_static(0, 1, vec![endpoint], None);
    let source = Path::new("missing-bonded-bandwidth-source");
    let cx = Cx::for_testing();
    let results = [
        futures_lite::future::block_on(donate_bonded_with_options(
            &cx,
            &descriptor,
            endpoint,
            source,
            RqConfig::default(),
            options,
        ))
        .map(|_| ()),
        futures_lite::future::block_on(donate_bonded_over_control_with_options(
            &cx,
            &descriptor,
            endpoint,
            source,
            RqConfig::default(),
            options,
        ))
        .map(|_| ()),
        futures_lite::future::block_on(donate_path_with_options(
            &cx,
            &descriptor,
            &assignment,
            endpoint,
            source,
            RqConfig::default(),
            options,
        ))
        .map(|_| ()),
    ];
    for result in results {
        assert!(
            matches!(result, Err(RqError::Io(ref error)) if error.kind() == std::io::ErrorKind::InvalidInput),
            "zero cap must precede descriptor validation, source reads, and networking: {result:?}"
        );
    }
}

#[test]
fn bonded_control_cap_preserves_framing_and_charges_short_writes() {
    let (cx, clock, driver) = virtual_owner();
    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut control = FrameTransport::new(ShortWriteIo {
        owner: cx.clone(),
        log: Arc::clone(&log),
        max_write: 3,
        fail_after: None,
    });
    let config = RqConfig::default();
    let mut pacing = pacer(&config);
    let auth = SecurityContext::for_testing(214);
    let source = symbol(SymbolKind::Source, 0);
    let datagram = encode_bonded_donor_datagram(7, 0, &source, Some(&auth));
    let expected = Frame::new(ProtocolVersion::CURRENT, FrameType::ObjectData, datagram)
        .unwrap()
        .to_wire_bytes()
        .unwrap();
    let mut limiter = BandwidthLimiter::new(Some(1_000)).unwrap();
    let mut sent = 0;
    let mut dropped = 0;

    drive_with_clock(
        send_bonded_control_datagram(
            &cx,
            &mut control,
            &mut sent,
            &mut dropped,
            7,
            0,
            &source,
            &config,
            &mut pacing,
            Some(&auth),
            &mut limiter,
        ),
        &clock,
        &driver,
    )
    .unwrap();

    let observed = log.lock().unwrap();
    assert_eq!(observed.bytes, expected);
    assert!(observed.bytes.len() > AUTH_DGRAM_HEADER + 16);
    assert!(observed.largest_request <= limiter.write_quantum(expected.len()));
    assert_eq!(observed.flushes, 1);
    assert_eq!(sent, 1);
    let mut previous_bytes = 0_u64;
    for &(time, bytes) in &observed.writes {
        assert_eq!(time, Time::from_millis(previous_bytes));
        previous_bytes += u64::try_from(bytes).unwrap();
    }
    let final_write = observed.writes.last().unwrap().1;
    assert_eq!(
        limiter.delay(cx.now()),
        Duration::from_millis(final_write as u64)
    );
    assert_eq!(driver.pending_count(), 0);
}

#[test]
fn bonded_control_failed_partial_frame_counts_only_emitted_bytes() {
    let (cx, clock, driver) = virtual_owner();
    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut control = FrameTransport::new(ShortWriteIo {
        owner: cx.clone(),
        log: Arc::clone(&log),
        max_write: 3,
        fail_after: Some(7),
    });
    let config = RqConfig::default();
    let mut pacing = pacer(&config);
    let auth = SecurityContext::for_testing(214);
    let source = symbol(SymbolKind::Source, 0);
    let mut limiter = BandwidthLimiter::new(Some(1_000)).unwrap();
    let mut sent = 0;
    let mut dropped = 0;
    let result = drive_with_clock(
        send_bonded_control_datagram(
            &cx,
            &mut control,
            &mut sent,
            &mut dropped,
            7,
            0,
            &source,
            &config,
            &mut pacing,
            Some(&auth),
            &mut limiter,
        ),
        &clock,
        &driver,
    );
    assert!(
        matches!(result, Err(RqError::Io(ref error)) if error.kind() == std::io::ErrorKind::BrokenPipe)
    );
    let observed = log.lock().unwrap();
    assert_eq!(observed.bytes.len(), 7);
    assert_eq!(
        observed.writes,
        vec![
            (Time::ZERO, 3),
            (Time::from_millis(3), 3),
            (Time::from_millis(6), 1)
        ]
    );
    assert_eq!(cx.now(), Time::from_millis(7));
    assert_eq!(observed.flushes, 0);
    assert_eq!(sent, 0, "a partial frame is not a completed symbol");
    assert_eq!(limiter.delay(cx.now()), Duration::ZERO);
    assert_eq!(driver.pending_count(), 0);
}

#[derive(Default)]
struct WakeCount(crate::sync::atomic::AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn bonded_control_cancelled_pacing_wakes_and_keeps_partial_auth_terminal() {
    let (cx, _clock, driver) = virtual_owner();
    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut control = FrameTransport::new(ShortWriteIo {
        owner: cx.clone(),
        log: Arc::clone(&log),
        max_write: 3,
        fail_after: None,
    });
    let auth = SecurityContext::for_testing(214);
    control
        .enable_authenticated_control(
            &auth,
            RqDeltaSessionContext {
                session_id: [7; 32],
                destination_root: [9; 32],
            },
            "bonded-pacing-cancellation",
            ControlRole::Sender,
        )
        .unwrap();
    let config = RqConfig::default();
    let mut pacing = pacer(&config);
    let source = symbol(SymbolKind::Source, 0);
    let mut limiter = BandwidthLimiter::new(Some(1_000)).unwrap();
    let mut sent = 0;
    let mut dropped = 0;
    let counter = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&counter));
    let mut task = Context::from_waker(&waker);
    let mut send = Box::pin(send_bonded_control_datagram(
        &cx,
        &mut control,
        &mut sent,
        &mut dropped,
        7,
        0,
        &source,
        &config,
        &mut pacing,
        Some(&auth),
        &mut limiter,
    ));
    assert!(send.as_mut().poll(&mut task).is_pending());
    assert_eq!(log.lock().unwrap().bytes.len(), 3);
    assert_eq!(driver.pending_count(), 1);
    cx.set_cancel_requested(true);
    assert!(counter.0.load(Ordering::SeqCst) > 0);
    assert!(matches!(
        send.as_mut().poll(&mut task),
        Poll::Ready(Err(RqError::Cancelled))
    ));
    drop(send);

    assert_eq!(sent, 0);
    assert_eq!(limiter.delay(cx.now()), Duration::from_millis(3));
    assert_eq!(driver.pending_count(), 0);
    assert!(control.ensure_healthy().is_err());
    let wakes = counter.0.load(Ordering::SeqCst);
    cx.set_cancel_requested(false);
    cx.set_cancel_requested(true);
    assert_eq!(
        counter.0.load(Ordering::SeqCst),
        wakes,
        "retired pacing must leave no cancellation registration"
    );
}

#[test]
fn bonded_default_keeps_unlimited_control_writes() {
    assert_eq!(BondedSendOptions::new(), BondedSendOptions::default());
    assert_eq!(BondedSendOptions::default().bandwidth_limit(), None);
    let (cx, _clock, driver) = virtual_owner();
    let log = Arc::new(Mutex::new(WriteLog::default()));
    let mut control = FrameTransport::new(ShortWriteIo {
        owner: cx.clone(),
        log: Arc::clone(&log),
        max_write: usize::MAX,
        fail_after: None,
    });
    let config = RqConfig::default();
    let mut pacing = pacer(&config);
    let source = symbol(SymbolKind::Source, 0);
    let mut limiter =
        BandwidthLimiter::new(BondedSendOptions::default().bandwidth_limit()).unwrap();
    let mut sent = 0;
    let mut dropped = 0;
    futures_lite::future::block_on(send_bonded_control_datagram(
        &cx,
        &mut control,
        &mut sent,
        &mut dropped,
        7,
        0,
        &source,
        &config,
        &mut pacing,
        None,
        &mut limiter,
    ))
    .unwrap();
    let observed = log.lock().unwrap();
    assert_eq!(observed.writes.len(), 1);
    assert_eq!(observed.flushes, 1);
    assert_eq!(sent, 1);
    assert_eq!(cx.now(), Time::ZERO);
    assert_eq!(limiter.delay(cx.now()), Duration::ZERO);
    assert_eq!(driver.pending_count(), 0);
}

#[test]
fn bonded_datagram_cap_spans_udp_fanout_and_repair_pacer() {
    let (cx, clock, driver) = virtual_owner();
    let mut receivers = Vec::new();
    let mut sockets = Vec::new();
    for _ in 0..2 {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_nonblocking(true).unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(receiver.local_addr().unwrap()).unwrap();
        sockets.push(UdpSocket::from_std(sender).unwrap());
        receivers.push(receiver);
    }
    let config = RqConfig::default();
    let auth = SecurityContext::for_testing(214);
    let mut pacing = pacer(&config);
    let mut limiter = BandwidthLimiter::new(Some(1_000)).unwrap();
    let mut batch = RqPendingSendBatch::new(sockets.len());
    let mut acceleration = UdpSendAccelerationReport::default();
    let mut rr = 0;
    let mut sent = 0;
    let mut dropped = 0;
    let source = symbol(SymbolKind::Source, 0);
    let repair = symbol(SymbolKind::Repair, 1);
    let source_bytes = encode_bonded_donor_datagram(7, 0, &source, Some(&auth));
    let repair_bytes = encode_bonded_donor_datagram(7, 0, &repair, Some(&auth));
    futures_lite::future::block_on(queue_bonded_donor_datagram(
        &cx,
        &mut sockets,
        &mut rr,
        &mut sent,
        &mut dropped,
        7,
        0,
        &source,
        &config,
        &mut pacing,
        Some(&auth),
        &mut batch,
        &mut acceleration,
        &mut limiter,
    ))
    .unwrap();
    assert_eq!(
        sent, 1,
        "the capped first datagram must be flushed immediately"
    );
    let mut received = vec![0; source_bytes.len() + 1];
    let len = receivers[0].recv(&mut received).unwrap();
    assert_eq!(&received[..len], source_bytes.as_slice());
    assert_eq!(
        limiter.delay(cx.now()),
        Duration::from_millis(source_bytes.len() as u64)
    );

    // Repair rounds create a new congestion pacer and send batch, but keep
    // the transfer's byte debt. The next socket gets no independent allowance.
    let mut repair_pacing = pacer(&config);
    let mut repair_batch = RqPendingSendBatch::new(sockets.len());
    let mut send = Box::pin(queue_bonded_donor_datagram(
        &cx,
        &mut sockets,
        &mut rr,
        &mut sent,
        &mut dropped,
        7,
        0,
        &repair,
        &config,
        &mut repair_pacing,
        Some(&auth),
        &mut repair_batch,
        &mut acceleration,
        &mut limiter,
    ));
    let mut task = Context::from_waker(Waker::noop());
    assert!(send.as_mut().poll(&mut task).is_pending());
    assert_eq!(
        receivers[1].recv(&mut received).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let delay_ns = u64::try_from(source_bytes.len()).unwrap() * 1_000_000;
    clock.advance(delay_ns - 1);
    assert_eq!(driver.process_timers(), 0);
    assert!(send.as_mut().poll(&mut task).is_pending());
    assert_eq!(
        receivers[1].recv(&mut received).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    clock.advance(1);
    assert!(driver.process_timers() > 0);
    assert!(matches!(send.as_mut().poll(&mut task), Poll::Ready(Ok(()))));
    drop(send);

    let len = receivers[1].recv(&mut received).unwrap();
    assert_eq!(&received[..len], repair_bytes.as_slice());
    assert_eq!(sent, 2);
    assert_eq!(
        acceleration.payload_bytes,
        (source_bytes.len() + repair_bytes.len()) as u64
    );
    assert_eq!(
        limiter.delay(cx.now()),
        Duration::from_millis(repair_bytes.len() as u64)
    );
    assert_eq!(driver.pending_count(), 0);

    let mut dropped_config = config;
    dropped_config.debug_drop_one_in = 1;
    let debt = limiter.delay(cx.now());
    futures_lite::future::block_on(queue_bonded_donor_datagram(
        &cx,
        &mut sockets,
        &mut rr,
        &mut sent,
        &mut dropped,
        7,
        0,
        &repair,
        &dropped_config,
        &mut repair_pacing,
        Some(&auth),
        &mut repair_batch,
        &mut acceleration,
        &mut limiter,
    ))
    .unwrap();
    assert_eq!(sent, 2, "simulated drops emit no UDP bytes");
    assert_eq!(
        limiter.delay(cx.now()),
        debt,
        "unsent bytes must not consume the cap"
    );
}
