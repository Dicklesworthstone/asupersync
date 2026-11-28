//! Behavioral proof that `fs::File`'s poll-based traits (`AsyncRead`,
//! `AsyncWrite`, `AsyncSeek`) offload their syscalls to the blocking pool
//! instead of running them on the async worker thread.
//!
//! The observable: on a single-worker runtime, a peer task keeps a counter
//! moving only while the worker is free during the file transfer. With pool
//! offload, pending 128 KiB chunk hops let the peer advance throughout one
//! `read_exact` of a 48 MiB buffer (384 chunks), on an explicitly sized pool
//! and on a bare builder's default pool. On a runtime built without a
//! blocking pool (`blocking_threads(0, 0)`) the
//! offload degrades to the inline fallback: the only yields left are
//! `ReadExact`'s cooperative one every 32 polls (about 12 for this file), so
//! the peer advances an order of magnitude less. That contrast is the planted
//! negative and documents the pool requirement. A round-trip test proves
//! chunked writes, read-ahead left by an abandoned poll, the owned `seek`
//! (which must reconcile that read-ahead), and a write after read-ahead keep
//! the bytes and the cursor consistent.
//!
//! No-claim: this does not prove throughput, io_uring behaviour, or
//! semantics on non-regular files.

use std::io::SeekFrom;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use asupersync::Cx;
use asupersync::fs::{File, OpenOptions};
use asupersync::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use asupersync::runtime::{RuntimeBuilder, yield_now};

const BIG: usize = 48 * 1024 * 1024;

fn scratch_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "asupersync-fs-poll-offload-{}-{}",
        std::process::id(),
        name
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir.join("data.bin")
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Reads `BIG` bytes through `read_exact` from a task that shares the single
/// worker with a peer task counting its own polls. Returns how many times the
/// peer ran strictly between the start and end of the reader's single
/// `read_exact` call, as observed by the reader itself.
///
/// The reader must be a spawned task: a `current_thread` runtime still drives
/// the `block_on` future on the caller's thread, separately from the worker
/// that runs spawned tasks, so blocking inside `block_on` would not starve
/// the peer and would prove nothing.
fn peer_progress_during_read_exact(
    runtime: asupersync::runtime::Runtime,
    path: &std::path::Path,
) -> usize {
    let path = path.to_path_buf();
    runtime.block_on(async move {
        let cx = Cx::current().expect("root cx");
        let stop = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicUsize::new(0));
        let (peer_stop, peer_ticks) = (Arc::clone(&stop), Arc::clone(&ticks));
        let mut peer = cx
            .spawn(move |_task_cx| async move {
                while !peer_stop.load(Ordering::SeqCst) {
                    peer_ticks.fetch_add(1, Ordering::SeqCst);
                    yield_now().await;
                }
            })
            .expect("spawn peer");

        let reader_ticks = Arc::clone(&ticks);
        let mut reader = cx
            .spawn(move |_task_cx| async move {
                // Let the peer start so that "ticks during the read" is
                // meaningful, then measure from inside this task only.
                for _ in 0..3 {
                    yield_now().await;
                }
                let mut file = File::open(&path).await.expect("open");
                let mut buf = vec![0u8; BIG];
                let before = reader_ticks.load(Ordering::SeqCst);
                file.read_exact(&mut buf).await.expect("read_exact");
                let after = reader_ticks.load(Ordering::SeqCst);
                assert_eq!(buf, pattern(BIG), "bytes must round-trip exactly");
                after - before
            })
            .expect("spawn reader");

        let progress = reader.join(&cx).await.expect("join reader");
        stop.store(true, Ordering::SeqCst);
        peer.join(&cx).await.expect("join peer");
        progress
    })
}

#[test]
fn read_exact_lets_a_peer_task_run_when_a_blocking_pool_exists() {
    let path = scratch_path("offload");
    std::fs::write(&path, pattern(BIG)).expect("write fixture");
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 2)
        .build()
        .expect("runtime with a blocking pool");
    let progress = peer_progress_during_read_exact(runtime, &path);
    assert!(
        progress >= 100,
        "the peer task must advance roughly once per 128 KiB chunk (384 chunks) while the read is offloaded; ticks = {progress}"
    );
}

/// br-asupersync-issue65-criticisms-kpmoy5.1.15: a builder that names no
/// blocking pool gets the on-demand default, so file I/O leaves the worker.
#[test]
fn read_exact_lets_a_peer_task_run_on_a_bare_builder() {
    let path = scratch_path("bare");
    std::fs::write(&path, pattern(BIG)).expect("write fixture");
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("runtime with the default blocking pool");
    let progress = peer_progress_during_read_exact(runtime, &path);
    assert!(
        progress >= 100,
        "the default pool must offload the read so the peer advances once per 128 KiB chunk (384 chunks); ticks = {progress}"
    );
}

#[test]
fn read_exact_starves_the_peer_without_a_blocking_pool_planted_negative() {
    let path = scratch_path("inline");
    std::fs::write(&path, pattern(BIG)).expect("write fixture");
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(0, 0)
        .build()
        .expect("runtime without a blocking pool");
    let progress = peer_progress_during_read_exact(runtime, &path);
    assert!(
        progress <= 40,
        "without a pool the syscalls run inline; only ReadExact's cooperative yield every 32 polls (about 12 here) lets the peer run; ticks = {progress}"
    );
}

#[cfg(feature = "test-internals")]
#[derive(Clone, Copy, Debug)]
enum RestrictedFileOperation {
    Read,
    Write,
    Seek,
}

/// Hold the actual file cursor operation on a blocking worker, then wake a
/// sibling on the sole async worker. The controller releases the operation even
/// on failure, so the old inline implementation fails without stranding a test
/// worker. No disk speed or number of cooperative yields is used as evidence.
#[cfg(feature = "test-internals")]
fn restricted_file_operation_keeps_worker_available(operation: RestrictedFileOperation) {
    use asupersync::channel::oneshot;
    use asupersync::cx::cap;
    use asupersync::fs::FileCursorOperationProbe;
    use std::future::{Future, poll_fn};

    let path = scratch_path(&format!("restricted-{operation:?}"));
    std::fs::write(&path, b"abcdef").expect("write restricted fixture");
    let native_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open restricted fixture");
    let probe = Arc::new(FileCursorOperationProbe::new());
    let mut file = File::from_std(native_file);
    file.install_cursor_operation_probe_for_test(Arc::clone(&probe));
    let (wake_peer, mut peer_woken) = oneshot::channel();
    let (peer_progress, observed_peer_progress) = std::sync::mpsc::channel();
    let controller_probe = Arc::clone(&probe);
    let controller = std::thread::spawn(move || {
        let blocked = controller_probe.wait_until_first_blocked(Duration::from_secs(5));
        let signalled = wake_peer.send_blocking(()).is_ok();
        let peer_thread = observed_peer_progress
            .recv_timeout(Duration::from_secs(5))
            .ok();
        controller_probe.release_first();
        (blocked, signalled, peer_thread)
    });
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("native runtime with one async worker and one blocking worker");
    let (io_thread, was_pending) = runtime.block_on(async move {
        let cx = Cx::current().expect("native root context");
        let mut peer = cx
            .spawn(move |peer_cx| async move {
                peer_woken.recv(&peer_cx).await.expect("controller wake");
                // Only sent after the controller observed the blocked syscall.
                let _ = peer_progress.send(std::thread::current().id());
            })
            .expect("spawn sibling before restricting I/O context");
        let mut io_task = cx
            .spawn(move |task_cx| async move {
                let io_thread = std::thread::current().id();
                let restricted = task_cx.restrict::<cap::None>();
                let mut operation_future = std::pin::pin!(async {
                    match operation {
                        RestrictedFileOperation::Read => {
                            let mut bytes = [0; 3];
                            file.read_exact(&mut bytes).await.expect("restricted read");
                            assert_eq!(&bytes, b"abc");
                        }
                        RestrictedFileOperation::Write => {
                            file.write_all(b"XYZ").await.expect("restricted write");
                        }
                        RestrictedFileOperation::Seek => {
                            assert_eq!(
                                AsyncSeekExt::seek(&mut file, SeekFrom::Start(3))
                                    .await
                                    .expect("restricted trait seek"),
                                3
                            );
                        }
                    }
                });
                let mut was_pending = false;
                poll_fn(|task| {
                    let _guard = restricted.clone().set_current_restricted();
                    let ambient = Cx::current().expect("restricted ambient context");
                    assert!(!ambient.capabilities().spawn);
                    assert!(ambient.blocking_pool_handle().is_none());
                    let poll = operation_future.as_mut().poll(task);
                    was_pending |= poll.is_pending();
                    poll
                })
                .await;
                (io_thread, was_pending)
            })
            .expect("spawn file task");
        let result = io_task.join(&cx).await.expect("join file task");
        peer.join(&cx).await.expect("join sibling");
        result
    });
    let (blocked, signalled, peer_thread) = controller.join().expect("join controller");
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
    assert!(blocked, "the file operation must reach the cursor gate");
    assert!(signalled, "the controller must wake the sibling");
    assert!(
        was_pending,
        "the blocked file operation must return Pending"
    );
    assert_eq!(
        peer_thread,
        Some(io_thread),
        "the sibling must run on the same async worker before the file gate is released"
    );
    assert_eq!(probe.acquisition_count(), 1);
    let expected: &[u8] = match operation {
        RestrictedFileOperation::Write => b"XYZdef",
        RestrictedFileOperation::Read | RestrictedFileOperation::Seek => b"abcdef",
    };
    assert_eq!(
        std::fs::read(path).expect("read completed fixture"),
        expected
    );
    eprintln!(
        "bead=asupersync-bi2462.118 operation={operation:?} blocked={blocked} pending={was_pending} sibling_before_release=true cursor_acquisitions=1"
    );
}

#[cfg(feature = "test-internals")]
#[test]
fn restricted_read_offloads_while_a_native_sibling_progresses() {
    restricted_file_operation_keeps_worker_available(RestrictedFileOperation::Read);
}

#[cfg(feature = "test-internals")]
#[test]
fn restricted_write_offloads_while_a_native_sibling_progresses() {
    restricted_file_operation_keeps_worker_available(RestrictedFileOperation::Write);
}

#[cfg(feature = "test-internals")]
#[test]
fn restricted_seek_offloads_while_a_native_sibling_progresses() {
    restricted_file_operation_keeps_worker_available(RestrictedFileOperation::Seek);
}

/// Separate native tasks poll one File through a serializing adapter, as a
/// borrowing split or a custom duplex adapter may do. The reader parks after
/// the writer, while the actual write syscall is held at a witnessed gate.
/// Neither task may depend on the other task's wake to make progress.
#[cfg(feature = "test-internals")]
#[test]
fn interleaved_native_file_reader_and_writer_both_resume_without_rescue() {
    use asupersync::channel::oneshot;
    use asupersync::fs::FileCursorOperationProbe;
    use asupersync::io::{AsyncRead, AsyncWrite, ReadBuf};
    use std::future::poll_fn;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Poll, Waker};

    let path = scratch_path("native-distinct-file-waiters");
    std::fs::write(&path, b".....tail").expect("write duplex fixture");
    let native_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open duplex fixture");
    let probe = Arc::new(FileCursorOperationProbe::new());
    let mut file = File::from_std(native_file);
    file.install_cursor_operation_probe_for_test(Arc::clone(&probe));
    let file = Arc::new(Mutex::new(file));
    let writer_waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
    let reader_waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
    let (start_reader, mut reader_start) = oneshot::channel();
    let (reader_parked, reader_parked_rx) = std::sync::mpsc::channel();
    let (completed, completed_rx) = std::sync::mpsc::channel();
    let controller_probe = Arc::clone(&probe);
    let rescue_writer = Arc::clone(&writer_waker);
    let rescue_reader = Arc::clone(&reader_waker);
    let controller = std::thread::spawn(move || {
        struct Release(Arc<FileCursorOperationProbe>);
        impl Drop for Release {
            fn drop(&mut self) {
                self.0.release_first();
            }
        }
        let _release = Release(Arc::clone(&controller_probe));
        let write_blocked = controller_probe.wait_until_first_blocked(Duration::from_secs(5));
        let reader_started = start_reader.send_blocking(()).is_ok();
        let read_parked = reader_parked_rx
            .recv_timeout(Duration::from_secs(5))
            .is_ok();
        controller_probe.release_first();
        let mut needed_rescue = false;
        for _ in 0..2 {
            if completed_rx.recv_timeout(Duration::from_secs(5)).is_err() {
                needed_rescue = true;
                // A deliberately broken build must fail the wake oracle
                // without leaving a parked task or blocking worker behind.
                for slot in [&rescue_writer, &rescue_reader] {
                    let waker = slot.lock().expect("rescue slot").take();
                    if let Some(waker) = waker {
                        waker.wake();
                    }
                }
                break;
            }
        }
        (write_blocked, reader_started, read_parked, needed_rescue)
    });

    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("native runtime with one blocking worker");
    runtime.block_on(async move {
        let cx = Cx::current().expect("root context");
        let writer_file = Arc::clone(&file);
        let writer_completed = completed.clone();
        let mut writer = cx
            .spawn(move |_task_cx| async move {
                let written = poll_fn(|task| {
                    let result = Pin::new(&mut *writer_file.lock().expect("write adapter"))
                        .poll_write(task, b"hello");
                    if result.is_pending() {
                        *writer_waker.lock().expect("writer rescue slot") =
                            Some(task.waker().clone());
                    }
                    result
                })
                .await;
                let _ = writer_completed.send(());
                assert_eq!(written.expect("native write"), 5);
            })
            .expect("spawn writer");
        let reader_file = Arc::clone(&file);
        let mut reader = cx
            .spawn(move |task_cx| async move {
                reader_start
                    .recv(&task_cx)
                    .await
                    .expect("start after the write blocks");
                let mut bytes = [0; 4];
                let mut first_pending = Some(reader_parked);
                let read = poll_fn(|task| {
                    let mut buf = ReadBuf::new(&mut bytes);
                    let result = Pin::new(&mut *reader_file.lock().expect("read adapter"))
                        .poll_read(task, &mut buf);
                    match result {
                        Poll::Pending => {
                            *reader_waker.lock().expect("reader rescue slot") =
                                Some(task.waker().clone());
                            if let Some(signal) = first_pending.take() {
                                let _ = signal.send(());
                            }
                            Poll::Pending
                        }
                        Poll::Ready(result) => Poll::Ready(result.map(|()| buf.filled().len())),
                    }
                })
                .await;
                let _ = completed.send(());
                assert_eq!(read.expect("native read"), 4);
                assert_eq!(&bytes, b"tail");
            })
            .expect("spawn reader");
        writer.join(&cx).await.expect("join writer");
        reader.join(&cx).await.expect("join reader");
    });
    let (write_blocked, reader_started, read_parked, needed_rescue) =
        controller.join().expect("join controller");
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
    assert!(
        write_blocked && reader_started && read_parked,
        "both tasks reached the witnessed pending state"
    );
    assert!(
        !needed_rescue,
        "one File poll replaced another task's syscall wake"
    );
    assert_eq!(
        probe.acquisition_count(),
        2,
        "one write and one read, with no duplicate write"
    );
    assert_eq!(
        std::fs::read(path).expect("read completed file"),
        b"hellotail"
    );
}

#[test]
fn chunked_writes_read_ahead_and_relative_seek_stay_consistent() {
    let path = scratch_path("roundtrip");
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with a blocking pool");
    let expected = pattern(3 * 128 * 1024 + 7777);
    let path_for_task = path.clone();
    runtime.block_on(async move {
        // Read + write: `File::create` alone opens write-only.
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path_for_task)
            .await
            .expect("create read/write");
        // Larger than one pool chunk, so write_all crosses several hops.
        file.write_all(&expected).await.expect("write_all");
        file.flush().await.expect("flush");

        // Create real read-ahead: queue a large read behind the occupied
        // blocking worker, then abandon that future before it completes. The
        // next, smaller read observes the completed syscall and must keep the
        // surplus bytes as read-ahead instead of dropping them.
        file.seek(SeekFrom::Start(0)).await.expect("seek start");
        let mut abandoned = vec![0u8; 128 * 1024];
        abandon_queued_io(file.read_exact(&mut abandoned)).await;
        let mut head = [0u8; 100];
        file.read_exact(&mut head).await.expect("read head");
        assert_eq!(&head[..], &expected[..100]);
        let pos = file
            .seek(SeekFrom::Current(50))
            .await
            .expect("relative seek past read-ahead");
        assert_eq!(
            pos, 150,
            "cursor must be measured from the caller's position"
        );
        let mut mid = [0u8; 64];
        file.read_exact(&mut mid)
            .await
            .expect("read after relative seek");
        assert_eq!(&mid[..], &expected[150..214]);

        // Write after a read left read-ahead behind: the write must land at
        // the caller's cursor, not past the read-ahead.
        file.seek(SeekFrom::Start(1000)).await.expect("seek 1000");
        abandon_queued_io(file.read_exact(&mut abandoned)).await;
        let mut probe = [0u8; 10];
        file.read_exact(&mut probe).await.expect("read probe");
        assert_eq!(&probe[..], &expected[1000..1010]);
        file.write_all(b"XYZ").await.expect("write after read");
        file.flush().await.expect("flush");
        let all = std::fs::read(&path_for_task).expect("reread file");
        assert_eq!(
            &all[1010..1013],
            b"XYZ",
            "write must land at the caller's cursor"
        );
        assert_eq!(&all[..1010], &expected[..1010]);
        assert_eq!(&all[1013..], &expected[1013..]);
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

async fn abandon_queued_io(future: impl std::future::Future) {
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let mut blocker = Box::pin(asupersync::runtime::spawn_blocking(move || {
        started_tx.send(()).expect("signal occupied pool worker");
        release_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("release occupied pool worker");
    }));
    std::future::poll_fn(|cx| {
        assert!(blocker.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    started_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("pool worker is occupied before submitting I/O");
    {
        let mut future = std::pin::pin!(future);
        std::future::poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending(), "I/O is queued");
            std::task::Poll::Ready(())
        })
        .await;
    }
    release_tx.send(()).expect("release queued I/O");
    blocker.await;
}

/// br-asupersync-pxg07b/e66q35: a relative seek has the same completion
/// ownership requirement as a write. An interleaved operation may collect its
/// syscall, but must not cause the seek's retry to move the cursor again.
#[test]
fn relative_seek_retry_survives_interleaved_file_operations() {
    for operation in [
        "read",
        "write",
        "flush",
        "sync_all",
        "sync_data",
        "position",
        "owned_read",
    ] {
        let path = scratch_path(&format!("seek-retry-{operation}"));
        std::fs::write(&path, b"abcdefghijklmnop").expect("write seek fixture");
        let mut observer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open cursor observer");
        let mut file = File::from_std(observer.try_clone().expect("share OS cursor"));
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .build()
            .expect("runtime with one blocking worker");
        runtime.block_on(async move {
            // The helper proves the first seek is queued before releasing its
            // worker; no timing assumption decides who collects completion.
            abandon_queued_io(AsyncSeekExt::seek(&mut file, SeekFrom::Current(5))).await;
            let position = match operation {
                "read" => {
                    let mut bytes = [0; 2];
                    file.read_exact(&mut bytes).await.expect("interleaved read");
                    assert_eq!(&bytes, b"fg");
                    7
                }
                "write" => {
                    file.write_all(b"XY").await.expect("interleaved write");
                    assert_eq!(
                        std::fs::read(&path).expect("written bytes"),
                        b"abcdeXYhijklmnop"
                    );
                    7
                }
                "flush" => {
                    file.flush().await.expect("interleaved flush");
                    5
                }
                "sync_all" => {
                    file.sync_all().await.expect("interleaved sync_all");
                    5
                }
                "sync_data" => {
                    file.sync_data().await.expect("interleaved sync_data");
                    5
                }
                "position" => {
                    assert_eq!(file.stream_position().await.expect("observe position"), 5);
                    5
                }
                "owned_read" => {
                    let (bytes, count) = file
                        .read_into_vec(vec![0; 2])
                        .await
                        .expect("owned read");
                    assert_eq!(count, 2);
                    assert_eq!(&bytes, b"fg");
                    7
                }
                _ => unreachable!(),
            };
            assert_eq!(
                std::io::Seek::stream_position(&mut observer).expect("physical cursor"),
                position
            );
            assert_eq!(
                AsyncSeekExt::seek(&mut file, SeekFrom::Current(5))
                    .await
                    .expect("retry seek"),
                5,
                "the seek reports its original result after {operation}"
            );
            assert_eq!(
                std::io::Seek::stream_position(&mut observer).expect("cursor after retry"),
                position,
                "the relative seek must not execute twice"
            );
            assert_eq!(
                AsyncSeekExt::seek(&mut file, SeekFrom::Current(5))
                    .await
                    .expect("new seek"),
                position + 5,
                "the result is consumed exactly once"
            );
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
    }
}

#[test]
fn failed_relative_seek_retry_keeps_its_error_after_an_interleaved_read() {
    let path = scratch_path("failed-seek-retry");
    std::fs::write(&path, b"abcdef").expect("write seek fixture");
    let mut observer = std::fs::File::open(&path).expect("open cursor observer");
    let mut file = File::from_std(observer.try_clone().expect("share OS cursor"));
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with one blocking worker");
    runtime.block_on(async move {
        assert_eq!(file.seek(SeekFrom::Start(2)).await.expect("initial seek"), 2);
        abandon_queued_io(AsyncSeekExt::seek(&mut file, SeekFrom::Current(-3))).await;
        let observed = file.flush().await.expect_err("seek before zero must fail");
        assert_eq!(observed.kind(), std::io::ErrorKind::InvalidInput);
        let mut bytes = [0; 2];
        file.read_exact(&mut bytes)
            .await
            .expect("read after failed seek");
        assert_eq!(&bytes, b"cd");
        assert_eq!(
            std::io::Seek::stream_position(&mut observer).expect("physical cursor"),
            4
        );

        // Repeating the syscall now would succeed at position 1, hiding the
        // original failure and unexpectedly moving the file's cursor.
        let retried = AsyncSeekExt::seek(&mut file, SeekFrom::Current(-3))
            .await
            .expect_err("retry returns the original failure");
        assert_eq!(retried.kind(), observed.kind());
        assert_eq!(retried.raw_os_error(), observed.raw_os_error());
        assert_eq!(
            std::io::Seek::stream_position(&mut observer).expect("cursor after failure"),
            4
        );
        assert_eq!(
            AsyncSeekExt::seek(&mut file, SeekFrom::Current(-3))
                .await
                .expect("new valid seek"),
            1
        );
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

/// A queued write must preserve its failure even if another direction first
/// observes it and removes the condition that made it fail.
#[cfg(unix)]
#[test]
fn failed_write_settled_by_flush_is_reported_to_the_writer() {
    use std::io::{Read, Write};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let (socket, mut peer) = UnixStream::pair().expect("connected pair");
    peer.write_all(b"ab").expect("seed two read-ahead bytes");
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    let fd: OwnedFd = socket.into();
    let mut file = File::from_std(std::fs::File::from(fd));
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with one blocking worker");
    runtime.block_on(async move {
        let mut two = [0; 2];
        abandon_queued_io(file.read(&mut two)).await;
        let mut one = [0; 1];
        file.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"a");

        // The write must first seek back over the unread 'b'. A socket
        // cannot seek, so flush observes the original failed write.
        abandon_queued_io(file.write(b"X")).await;
        let observed = file.flush().await.expect_err("rewind on a socket fails");
        file.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"b");

        // Now an actual write would succeed. Only a fresh operation may
        // send the byte after the writer receives its original failure.
        let retry = file.write(b"X").await.expect_err("original write failed");
        assert_eq!(retry.kind(), observed.kind());
        assert_eq!(retry.raw_os_error(), observed.raw_os_error());
        assert_eq!(file.write(b"X").await.unwrap(), 1);
        drop(file);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"X");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

#[test]
fn acknowledging_a_collected_seek_preserves_a_later_write_completion() {
    let path = scratch_path("seek-retry-with-write-credit");
    std::fs::write(&path, b"abcdefghijklmnop").expect("write seek fixture");
    let std_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open file");
    let mut file = File::from_std(std_file);
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with one blocking worker");
    runtime.block_on(async move {
        abandon_queued_io(AsyncSeekExt::seek(&mut file, SeekFrom::Current(5))).await;
        file.flush().await.expect("collect seek completion");
        abandon_queued_io(file.write(b"XY")).await;
        file.flush().await.expect("collect write completion");
        assert_eq!(file.stream_position().await.expect("cursor after write"), 7);
        assert_eq!(
            std::fs::read(&path).expect("written bytes"),
            b"abcdeXYhijklmnop"
        );

        assert_eq!(
            AsyncSeekExt::seek(&mut file, SeekFrom::Current(5))
                .await
                .expect("retry seek"),
            5
        );
        assert_eq!(file.write(b"XY").await.expect("retry write"), 2);
        assert_eq!(
            file.stream_position().await.expect("cursor after retries"),
            7
        );
        assert_eq!(
            std::fs::read(&path).expect("bytes after retries"),
            b"abcdeXYhijklmnop"
        );
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

#[test]
fn explicit_cursor_changes_end_a_previous_trait_seek_retry() {
    for collected in [false, true] {
        for operation in ["seek", "rewind", "resize", "failed_seek", "abandoned_seek"] {
            let path = scratch_path(&format!("seek-credit-{collected}-{operation}"));
            std::fs::write(&path, b"abcdefghijklmnop").expect("write seek fixture");
            let std_file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect("open file");
            let mut file = File::from_std(std_file);
            let runtime = RuntimeBuilder::current_thread()
                .blocking_threads(1, 1)
                .build()
                .expect("runtime with one blocking worker");
            runtime.block_on(async move {
                abandon_queued_io(AsyncSeekExt::seek(&mut file, SeekFrom::Current(5))).await;
                if collected {
                    file.flush().await.expect("collect seek completion");
                }
                let position = match operation {
                    "seek" => file.seek(SeekFrom::Start(2)).await.expect("owned seek"),
                    "rewind" => {
                        file.rewind().await.expect("owned rewind");
                        0
                    }
                    "resize" => {
                        file.set_len(20).await.expect("resize");
                        5
                    }
                    "failed_seek" => {
                        file.seek(SeekFrom::Current(-6))
                            .await
                            .expect_err("invalid owned seek");
                        5
                    }
                    "abandoned_seek" => {
                        abandon_queued_io(file.seek(SeekFrom::Start(2))).await;
                        5
                    }
                    _ => unreachable!(),
                };
                assert_eq!(
                    file.stream_position().await.expect("cursor after change"),
                    position
                );
                assert_eq!(
                    AsyncSeekExt::seek(&mut file, SeekFrom::Current(5))
                        .await
                        .expect("new trait seek"),
                    position + 5,
                    "an explicit {operation} ends the old seek even if it fails or is abandoned"
                );
                assert_eq!(
                    file.stream_position().await.expect("new cursor"),
                    position + 5
                );
            });
            assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
        }
    }
}

/// Hold a real native write after it owns the cursor gate. Each replacement
/// reaches that still-pending write and is dropped before its own effect can
/// start. Collecting the original later must not suppress a new identical write.
#[cfg(feature = "test-internals")]
#[test]
fn cancelled_file_replacements_do_not_suppress_a_later_identical_write() {
    use asupersync::fs::FileCursorOperationProbe;
    use asupersync::io::{AsyncSeek, AsyncWrite};
    use std::future::{Future, poll_fn};
    use std::pin::Pin;
    use std::task::Poll;

    struct ReleaseProbe(Arc<FileCursorOperationProbe>);
    impl Drop for ReleaseProbe {
        fn drop(&mut self) {
            self.0.release_first();
        }
    }

    for operation in ["seek", "rewind", "resize", "trait_seek", "write"] {
        let path = scratch_path(&format!("native-superseded-write-{operation}"));
        std::fs::write(&path, b"abcdefghijklmnop").expect("write fixture");
        let std_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open file");
        let mut file = File::from_std(std_file);
        let probe = Arc::new(FileCursorOperationProbe::new());
        file.install_cursor_operation_probe_for_test(Arc::clone(&probe));
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .build()
            .expect("native runtime with one blocking worker");
        runtime.block_on(async move {
            let _release = ReleaseProbe(Arc::clone(&probe));
            poll_fn(|cx| {
                assert!(Pin::new(&mut file).poll_write(cx, b"hello").is_pending());
                Poll::Ready(())
            })
            .await;
            assert!(
                probe.wait_until_first_blocked(Duration::from_secs(5)),
                "the original write owns the cursor gate before the replacement"
            );
            assert_eq!(probe.acquisition_count(), 1);
            {
                let mut replacement: Pin<Box<dyn Future<Output = std::io::Result<()>> + '_>> =
                    match operation {
                        "seek" => Box::pin(async {
                            file.seek(SeekFrom::Start(2)).await.map(|_| ())
                        }),
                        "rewind" => Box::pin(file.rewind()),
                        "resize" => Box::pin(file.set_len(20)),
                        "trait_seek" => Box::pin(async {
                            poll_fn(|cx| {
                                Pin::new(&mut file).poll_seek(cx, SeekFrom::Start(2))
                            })
                            .await
                            .map(|_| ())
                        }),
                        "write" => Box::pin(async {
                            file.write(b"different").await.map(|_| ())
                        }),
                        _ => unreachable!(),
                    };
                poll_fn(|cx| {
                    assert!(
                        replacement.as_mut().poll(cx).is_pending(),
                        "the replacement waits for the blocked original write"
                    );
                    Poll::Ready(())
                })
                .await;
            }
            assert_eq!(probe.acquisition_count(), 1);
            assert_eq!(
                std::fs::read(&path).expect("bytes while write is blocked"),
                b"abcdefghijklmnop"
            );

            probe.release_first();
            file.flush().await.expect("collect original write");
            assert_eq!(
                std::fs::read(&path).expect("first committed bytes"),
                b"hellofghijklmnop"
            );
            assert_eq!(file.stream_position().await.expect("first cursor"), 5);

            assert_eq!(file.write(b"hello").await.expect("new identical write"), 5);
            file.flush().await.expect("flush new write");
            assert_eq!(
                file.stream_position().await.expect("second cursor"),
                10,
                "dropping {operation} cannot silently discard the new write"
            );
            assert_eq!(
                std::fs::read(&path).expect("both committed writes"),
                b"hellohelloklmnop"
            );
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
    }
}

fn check_poll_seek_after_abandoned_read(
    name: &str,
    seek: SeekFrom,
    expected_position: Option<usize>,
    abandon_seek: bool,
) {
    let path = scratch_path(name);
    let expected = pattern(1024);
    std::fs::write(&path, &expected).expect("write seek fixture");
    let mut observer = std::fs::File::open(&path).expect("open cursor observer");
    let mut file = File::from_std(observer.try_clone().expect("share OS cursor"));
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with a blocking pool");

    runtime.block_on(async move {
        let mut abandoned = [0u8; 1024];
        abandon_queued_io(file.read(&mut abandoned)).await;
        let mut prefix = [0u8; 7];
        file.read_exact(&mut prefix)
            .await
            .expect("resume small read");
        assert_eq!(prefix, expected[..7]);
        assert_eq!(
            std::io::Seek::stream_position(&mut observer).expect("physical cursor"),
            1024,
            "the read completed and left 1017 real unread bytes"
        );

        // UFCS is intentional: File::seek is an owned-method path with a
        // different implementation. Exercise the AsyncSeek trait adapter.
        let result = if abandon_seek {
            abandon_queued_io(AsyncSeekExt::seek(&mut file, seek)).await;
            // A different trait operation must settle the abandoned seek,
            // including reporting its error, before another read can start.
            match file.flush().await {
                Ok(()) => AsyncSeekExt::stream_position(&mut file).await,
                Err(error) => Err(error),
            }
        } else {
            AsyncSeekExt::seek(&mut file, seek).await
        };
        let resume_at = match expected_position {
            Some(position) => {
                assert_eq!(result.expect("valid trait seek"), position as u64);
                position
            }
            None => {
                assert!(result.is_err(), "invalid seek must fail: {seek:?}");
                7
            }
        };
        let mut tail = Vec::new();
        file.read_to_end(&mut tail).await.expect("read after seek");
        assert_eq!(
            tail,
            expected[resume_at..],
            "seek must not lose unread bytes"
        );
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

#[test]
fn poll_seek_rejected_relative_preserves_unread_bytes() {
    check_poll_seek_after_abandoned_read(
        "seek-rejected-relative",
        SeekFrom::Current(-8),
        None,
        false,
    );
}

#[test]
fn poll_seek_extreme_relative_preserves_unread_bytes() {
    check_poll_seek_after_abandoned_read(
        "seek-extreme-relative",
        SeekFrom::Current(i64::MIN),
        None,
        false,
    );
}

#[test]
fn poll_seek_rejected_end_preserves_unread_bytes() {
    check_poll_seek_after_abandoned_read("seek-rejected-end", SeekFrom::End(-1025), None, false);
}

#[test]
fn poll_seek_valid_positions_account_for_unread_bytes() {
    for (name, seek, position) in [
        ("seek-relative", SeekFrom::Current(-2), 5),
        ("seek-absolute", SeekFrom::Start(12), 12),
        ("seek-end", SeekFrom::End(-4), 1020),
    ] {
        check_poll_seek_after_abandoned_read(name, seek, Some(position), false);
    }
}

#[test]
fn poll_seek_abandoned_operation_settles_before_next_read() {
    check_poll_seek_after_abandoned_read(
        "seek-abandoned-valid",
        SeekFrom::Current(3),
        Some(10),
        true,
    );
    check_poll_seek_after_abandoned_read(
        "seek-abandoned-invalid",
        SeekFrom::Current(-8),
        None,
        true,
    );
}

#[test]
fn poll_seek_rejected_with_both_reader_and_file_buffers_preserves_bytes() {
    for (name, seek) in [
        ("buffered-seek-relative", SeekFrom::Current(-8)),
        ("buffered-seek-extreme", SeekFrom::Current(i64::MIN)),
        ("buffered-seek-end", SeekFrom::End(-1025)),
    ] {
        let path = scratch_path(name);
        let expected = pattern(1024);
        std::fs::write(&path, &expected).expect("write nested-buffer fixture");
        let mut observer = std::fs::File::open(&path).expect("open cursor observer");
        let file = File::from_std(observer.try_clone().expect("share OS cursor"));
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .build()
            .expect("runtime with a blocking pool");
        runtime.block_on(async move {
            let mut reader = BufReader::with_capacity(16, file);
            let mut abandoned = [0u8; 1024];
            abandon_queued_io(reader.read(&mut abandoned)).await;
            let mut prefix = [0u8; 7];
            reader.read_exact(&mut prefix).await.expect("read prefix");
            assert_eq!(prefix, expected[..7]);
            assert_eq!(reader.buffer(), &expected[7..16], "outer read-ahead");
            assert_eq!(
                std::io::Seek::stream_position(&mut observer).expect("physical cursor"),
                1024,
                "the inner File also retains unread bytes"
            );
            assert!(AsyncSeekExt::seek(&mut reader, seek).await.is_err());
            let mut tail = Vec::new();
            reader
                .read_to_end(&mut tail)
                .await
                .expect("read nested tail");
            assert_eq!(tail, expected[7..], "both buffers must resume without loss");
        });
        assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
    }
}

/// A write or seek whose future was dropped while queued still commits, but
/// its result belongs to nobody. The next trait call on the handle passed
/// different bytes or a different position, so it must not receive the
/// abandoned operation's count. Before this was checked, write_all(b"BBBBBBBB")
/// received the abandoned write's Ok(4) and wrote only "BBBB", and seek(Start(0))
/// returned Ok(2) with the cursor left at 2.
#[test]
fn abandoned_write_and_seek_are_not_credited_to_the_next_call() {
    let path = scratch_path("abandoned-write-seek");
    let std_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&path)
        .expect("open write fixture");
    let mut file = File::from_std(std_file);
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with a blocking pool");
    let check_path = path.clone();
    runtime.block_on(async move {
        abandon_queued_io(file.write_all(b"AAAA")).await;
        file.write_all(b"BBBBBBBB")
            .await
            .expect("write after an abandoned write");
        file.flush().await.expect("flush");
        assert_eq!(
            std::fs::read(&check_path).expect("read back"),
            b"AAAABBBBBBBB",
            "the abandoned write lands and the next write is written in full"
        );

        abandon_queued_io(AsyncSeekExt::seek(&mut file, SeekFrom::Start(2))).await;
        let position = AsyncSeekExt::seek(&mut file, SeekFrom::Start(0))
            .await
            .expect("seek after an abandoned seek");
        assert_eq!(position, 0, "the new seek reports its own position");
        let mut head = [0u8; 4];
        file.read_exact(&mut head).await.expect("read from 0");
        assert_eq!(&head, b"AAAA");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

#[derive(Clone, Copy)]
enum WriteObserver {
    SyncAll,
    SyncData,
    Position,
    Read,
}

/// An owned observer must preserve the result of the write it settles, not
/// only a result that an earlier trait flush already preserved. Queueing the
/// write behind an occupied pool worker proves the original call was Pending.
fn check_owned_observer_preserves_write_retry(name: &str, observer: WriteObserver) {
    let path = scratch_path(name);
    std::fs::write(&path, b"prior_____tail").expect("write fixture");
    let std_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open write fixture");
    let mut file = File::from_std(std_file);
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with one blocking worker");
    runtime.block_on(async move {
        assert_eq!(file.seek(SeekFrom::Start(5)).await.expect("seek"), 5);
        abandon_queued_io(file.write_all(b"hello")).await;
        let position = match observer {
            WriteObserver::SyncAll => {
                file.sync_all().await.expect("sync settles pending write");
                10
            }
            WriteObserver::SyncData => {
                file.sync_data().await.expect("sync settles pending write");
                10
            }
            WriteObserver::Position => {
                assert_eq!(file.stream_position().await.expect("observe cursor"), 10);
                10
            }
            WriteObserver::Read => {
                let (bytes, read) = file.read_into_vec(vec![0; 4]).await.expect("owned read");
                assert_eq!(read, 4);
                assert_eq!(bytes, b"tail");
                14
            }
        };
        assert_eq!(std::fs::read(&path).expect("settled bytes"), b"priorhellotail");
        assert_eq!(file.stream_position().await.expect("settled cursor"), position);

        assert_eq!(file.write(b"hello").await.expect("retry original write"), 5);
        file.flush().await.expect("flush retry");
        assert_eq!(
            std::fs::read(&path).expect("bytes after retry"),
            b"priorhellotail",
            "an observer must not cause the committed write to execute twice"
        );
        assert_eq!(file.stream_position().await.expect("retry cursor"), position);

        // The receipt is consumed once. A second identical write really is
        // new work and must reach the file at the current cursor.
        file.write_all(b"hello").await.expect("new identical write");
        file.flush().await.expect("flush new write");
        let expected: &[u8] = if position == 14 {
            b"priorhellotailhello"
        } else {
            b"priorhellohello"
        };
        assert_eq!(std::fs::read(&path).expect("new write bytes"), expected);
        assert_eq!(file.stream_position().await.expect("new cursor"), position + 5);
    });
    let report = runtime.shutdown_drained(Duration::from_secs(5));
    assert_eq!(report.outcome, asupersync::runtime::RootDrainOutcome::Quiescent);
    assert_eq!(report.live_tasks, 0);
    assert_eq!(report.pending_spawns, 0);
    assert_eq!(report.pending_obligations, 0);
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

#[test]
fn sync_all_preserves_the_pending_write_it_settles() {
    check_owned_observer_preserves_write_retry("pending-write-sync-all", WriteObserver::SyncAll);
}

#[test]
fn sync_data_preserves_the_pending_write_it_settles() {
    check_owned_observer_preserves_write_retry("pending-write-sync-data", WriteObserver::SyncData);
}

#[test]
fn stream_position_preserves_the_pending_write_it_settles() {
    check_owned_observer_preserves_write_retry("pending-write-position", WriteObserver::Position);
}

#[test]
fn owned_read_preserves_the_pending_write_it_settles() {
    check_owned_observer_preserves_write_retry("pending-write-owned-read", WriteObserver::Read);
}

/// Establish the native state behind br-asupersync-pxg07b/e66q35: a queued
/// write loses its borrowing future, then flush settles its syscall while
/// preserving the count for a possible retry. The public cursor and file
/// contents witness completion before the next operation changes anything.
fn with_settled_write<F, Fut>(name: &str, scenario: F)
where
    F: FnOnce(File, std::path::PathBuf) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let path = scratch_path(name);
    std::fs::write(&path, b"prior").expect("write prefix fixture");
    let std_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open write fixture");
    let mut file = File::from_std(std_file);
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with one blocking worker");
    runtime.block_on(async move {
        assert_eq!(file.seek(SeekFrom::End(0)).await.expect("seek to end"), 5);
        abandon_queued_io(file.write_all(b"hello")).await;
        file.flush().await.expect("settle the queued write");
        assert_eq!(
            std::fs::read(&path).expect("read settled write"),
            b"priorhello"
        );
        assert_eq!(file.stream_position().await.expect("settled cursor"), 10);
        scenario(file, path).await;
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}

#[test]
fn settled_write_is_not_reused_after_owned_seek() {
    for abandon_seek in [false, true] {
        with_settled_write(
            &format!("settled-write-owned-seek-{abandon_seek}"),
            move |mut file, path| async move {
                let (position, expected): (u64, &[u8]) = if abandon_seek {
                    // Unlike poll-trait I/O retained by File, the owned
                    // operation is cancelled before the occupied worker can
                    // claim it. Starting it still ends the old write's retry.
                    abandon_queued_io(file.seek(SeekFrom::Start(15))).await;
                    (10, b"priorhellohello")
                } else {
                    assert_eq!(file.seek(SeekFrom::Start(15)).await.expect("seek"), 15);
                    (15, b"priorhello\0\0\0\0\0hello")
                };
                assert_eq!(file.stream_position().await.expect("seek cursor"), position);
                file.write_all(b"hello").await.expect("new identical write");
                file.flush().await.expect("flush new write");
                assert_eq!(std::fs::read(&path).expect("read back"), expected);
                assert_eq!(
                    file.stream_position().await.expect("new cursor"),
                    position + 5
                );
            },
        );
    }
}

#[test]
fn settled_write_is_not_reused_after_owned_rewind() {
    for abandon_rewind in [false, true] {
        with_settled_write(
            &format!("settled-write-owned-rewind-{abandon_rewind}"),
            move |mut file, path| async move {
                let (position, expected): (u64, &[u8]) = if abandon_rewind {
                    abandon_queued_io(file.rewind()).await;
                    (10, b"priorhellohello")
                } else {
                    file.rewind().await.expect("rewind");
                    (0, b"hellohello")
                };
                assert_eq!(
                    file.stream_position().await.expect("rewind cursor"),
                    position
                );
                file.write_all(b"hello").await.expect("new identical write");
                file.flush().await.expect("flush new write");
                assert_eq!(std::fs::read(&path).expect("read back"), expected);
                assert_eq!(
                    file.stream_position().await.expect("new cursor"),
                    position + 5
                );
            },
        );
    }
}

#[test]
fn settled_write_is_not_reused_after_resize() {
    for abandon_resize in [false, true] {
        with_settled_write(
            &format!("settled-write-resize-{abandon_resize}"),
            move |mut file, path| async move {
                let (length, expected): (u64, &[u8]) = if abandon_resize {
                    abandon_queued_io(file.set_len(0)).await;
                    (10, b"priorhellohello")
                } else {
                    file.set_len(0).await.expect("truncate");
                    (0, b"\0\0\0\0\0\0\0\0\0\0hello")
                };
                assert_eq!(
                    file.metadata().await.expect("resized metadata").len(),
                    length
                );
                assert_eq!(file.stream_position().await.expect("resize cursor"), 10);
                file.write_all(b"hello").await.expect("new identical write");
                file.flush().await.expect("flush new write");
                assert_eq!(std::fs::read(&path).expect("read back"), expected);
                assert_eq!(file.stream_position().await.expect("new cursor"), 15);
            },
        );
    }
}

#[test]
fn settled_write_is_not_reused_after_failed_owned_change() {
    for resize in [false, true] {
        with_settled_write(
            &format!("settled-write-failed-change-{resize}"),
            move |mut file, path| async move {
                if resize {
                    file.set_len(u64::MAX)
                        .await
                        .expect_err("a size beyond the signed file-offset range is refused");
                } else {
                    file.seek(SeekFrom::Current(-11))
                        .await
                        .expect_err("a seek before offset zero is refused");
                }
                assert_eq!(file.stream_position().await.expect("unchanged cursor"), 10);
                assert_eq!(file.metadata().await.expect("unchanged metadata").len(), 10);
                file.write_all(b"hello").await.expect("new identical write");
                file.flush().await.expect("flush new write");
                assert_eq!(std::fs::read(&path).expect("read back"), b"priorhellohello");
                assert_eq!(file.stream_position().await.expect("new cursor"), 15);
            },
        );
    }
}

/// The original br-asupersync-pxg07b repair must keep suppressing a duplicate
/// write when the other direction merely reads, flushes, syncs or inspects the
/// cursor. None of those operations declares a new write position or extent.
#[test]
fn settled_write_retry_survives_reads_flushes_and_syncs() {
    with_settled_write("settled-write-retry-control", |mut file, path| async move {
        let mut byte = [0; 1];
        assert_eq!(file.read(&mut byte).await.expect("read at EOF"), 0);
        file.flush().await.expect("interleaved flush");
        file.sync_all().await.expect("interleaved sync_all");
        file.sync_data().await.expect("interleaved sync_data");
        assert_eq!(file.stream_position().await.expect("unchanged cursor"), 10);
        let (_, read) = file
            .read_into_vec(vec![0; 1])
            .await
            .expect("owned read at EOF");
        assert_eq!(read, 0);
        file.write_all(b"hello")
            .await
            .expect("retry original write");
        file.flush().await.expect("flush retry");
        assert_eq!(std::fs::read(&path).expect("read back"), b"priorhello");
        assert_eq!(file.stream_position().await.expect("unchanged cursor"), 10);
    });
}

/// A write behind unconsumed read-ahead rewinds and writes in one job, so an
/// abandoned write still lands at the caller's cursor once it is settled.
#[test]
fn abandoned_write_after_read_ahead_lands_at_the_logical_cursor() {
    let path = scratch_path("abandoned-write-after-read-ahead");
    let expected = pattern(1024);
    std::fs::write(&path, &expected).expect("write fixture");
    let std_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open fixture");
    let mut file = File::from_std(std_file);
    let runtime = RuntimeBuilder::current_thread()
        .blocking_threads(1, 1)
        .build()
        .expect("runtime with a blocking pool");
    let check_path = path.clone();
    runtime.block_on(async move {
        let mut abandoned = [0u8; 1024];
        abandon_queued_io(file.read(&mut abandoned)).await;
        let mut prefix = [0u8; 7];
        file.read_exact(&mut prefix)
            .await
            .expect("resume small read");
        assert_eq!(prefix, expected[..7], "1017 read-ahead bytes stay unread");

        abandon_queued_io(file.write_all(b"XYZ")).await;
        file.flush()
            .await
            .expect("flush settles the abandoned write");
        let mut wanted = expected.clone();
        wanted[7..10].copy_from_slice(b"XYZ");
        assert_eq!(
            std::fs::read(&check_path).expect("read back"),
            wanted,
            "the abandoned write landed at the caller's cursor, not past the read-ahead"
        );
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(10)));
}
