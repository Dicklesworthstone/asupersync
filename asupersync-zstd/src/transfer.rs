//! Resumable, runtime-neutral asynchronous compression transfers.
//!
//! The caller supplies the source, sink, and their nonblocking poll functions.
//! The codec therefore remains std-only and creates no I/O authority or tasks.

use crate::{DecodeError, EncodeParams, StreamEncoder, StreamProgress, StreamStatus};
use std::future::poll_fn;
use std::io;
use std::task::{Context, Poll};

mod decode;
pub use decode::DecodeTransfer;

const BUFFER_SIZE: usize = 8192;
const POLL_STEPS: usize = 32;

/// Bytes accepted at the two I/O boundaries, including progress before a wait
/// or error. These are source/sink bytes, not estimates of codec progress.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferProgress {
    /// Bytes consumed from the source (plain for encoding, encoded for decoding).
    pub bytes_read: u64,
    /// Bytes accepted by the sink (encoded for encoding, plain for decoding).
    pub bytes_written: u64,
}

trait Transform {
    fn process(&mut self, input: &[u8], output: &mut [u8]) -> io::Result<StreamProgress>;
    fn finish(&mut self, output: &mut [u8]) -> io::Result<StreamProgress>;
}

impl Transform for StreamEncoder {
    fn process(&mut self, input: &[u8], output: &mut [u8]) -> io::Result<StreamProgress> {
        self.encode(input, output)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
    }

    fn finish(&mut self, output: &mut [u8]) -> io::Result<StreamProgress> {
        Ok(Self::finish(self, output))
    }
}

/// A terminal error, returned again on every later poll. A decoder error is
/// kept as itself, so the returned error's source still downcasts to it.
#[derive(Debug)]
struct Failed {
    kind: io::ErrorKind,
    message: String,
    decode: Option<DecodeError>,
}

impl Failed {
    fn error(&self) -> io::Error {
        self.decode.map_or_else(
            || io::Error::new(self.kind, self.message.clone()),
            |error| io::Error::new(self.kind, error),
        )
    }
}

struct Transfer<C> {
    codec: C,
    input: Box<[u8; BUFFER_SIZE]>,
    input_position: usize,
    input_length: usize,
    output: Box<[u8; BUFFER_SIZE]>,
    output_position: usize,
    output_length: usize,
    eof: bool,
    codec_finished: bool,
    complete: bool,
    progress: TransferProgress,
    failed: Option<Failed>,
}

/// Shows positions and state, never the bytes in the two I/O buffers.
impl<C: core::fmt::Debug> core::fmt::Debug for Transfer<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Transfer")
            .field("codec", &self.codec)
            .field(
                "input_buffered",
                &self.input_length.saturating_sub(self.input_position),
            )
            .field(
                "output_pending",
                &self.output_length.saturating_sub(self.output_position),
            )
            .field("eof", &self.eof)
            .field("codec_finished", &self.codec_finished)
            .field("complete", &self.complete)
            .field("progress", &self.progress)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<C: Transform> Transfer<C> {
    fn new(codec: C) -> Self {
        Self {
            codec,
            input: Box::new([0; BUFFER_SIZE]),
            input_position: 0,
            input_length: 0,
            output: Box::new([0; BUFFER_SIZE]),
            output_position: 0,
            output_length: 0,
            eof: false,
            codec_finished: false,
            complete: false,
            progress: TransferProgress::default(),
            failed: None,
        }
    }

    // I/O Interrupted is resumable (including cooperative cancellation). Do
    // not retry it in a tight loop or poison a retained session. All other
    // errors are terminal: replaying after an ambiguous failure is unsafe.
    fn fail<T>(&mut self, error: io::Error, resumable: bool) -> Poll<io::Result<T>> {
        if !resumable || error.kind() != io::ErrorKind::Interrupted {
            self.failed = Some(Failed {
                kind: error.kind(),
                message: error.to_string(),
                decode: error
                    .get_ref()
                    .and_then(|source| source.downcast_ref::<DecodeError>())
                    .copied(),
            });
        }
        Poll::Ready(Err(error))
    }

    fn poll<S, D, R, W, F>(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut S,
        destination: &mut D,
        read: &mut R,
        write: &mut W,
        flush: &mut F,
    ) -> Poll<io::Result<TransferProgress>>
    where
        S: ?Sized,
        D: ?Sized,
        R: FnMut(&mut S, &mut Context<'_>, &mut [u8]) -> Poll<io::Result<usize>>,
        W: FnMut(&mut D, &mut Context<'_>, &[u8]) -> Poll<io::Result<usize>>,
        F: FnMut(&mut D, &mut Context<'_>) -> Poll<io::Result<()>>,
    {
        if let Some(failed) = &self.failed {
            return Poll::Ready(Err(failed.error()));
        }
        if self.complete {
            return Poll::Ready(Ok(self.progress));
        }
        for _ in 0..POLL_STEPS {
            // Never accept another source read while output is backpressured.
            if self.output_position < self.output_length {
                let pending = &self.output[self.output_position..self.output_length];
                let count = match write(destination, cx, pending) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return self.fail(error, true),
                    Poll::Ready(Ok(0)) => {
                        return self.fail(io::ErrorKind::WriteZero.into(), false);
                    }
                    Poll::Ready(Ok(count)) if count <= pending.len() => count,
                    Poll::Ready(Ok(_)) => {
                        return self.fail(
                            io::Error::new(io::ErrorKind::InvalidData, "sink overreported a write"),
                            false,
                        );
                    }
                };
                self.output_position += count;
                let Some(total) = self.progress.bytes_written.checked_add(count as u64) else {
                    return self.fail(io::Error::other("transfer byte count overflow"), false);
                };
                self.progress.bytes_written = total;
                continue;
            }
            if self.codec_finished {
                return match flush(destination, cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(error)) => self.fail(error, true),
                    Poll::Ready(Ok(())) => {
                        self.complete = true;
                        Poll::Ready(Ok(self.progress))
                    }
                };
            }

            let buffered = self.input_length - self.input_position;
            let step = if self.eof && buffered == 0 {
                self.codec.finish(&mut self.output[..])
            } else {
                self.codec.process(
                    &self.input[self.input_position..self.input_length],
                    &mut self.output[..],
                )
            };
            let step = match step {
                Ok(step) => step,
                Err(error) => return self.fail(error, false),
            };
            if step.input_read > buffered || step.output_written > BUFFER_SIZE {
                return self.fail(io::Error::other("invalid codec progress"), false);
            }
            self.input_position += step.input_read;
            self.output_position = 0;
            self.output_length = step.output_written;
            self.codec_finished = step.status == StreamStatus::Finished;
            if step.input_read != 0 || step.output_written != 0 || self.codec_finished {
                continue;
            }
            // Frame boundaries may change codec state without moving bytes.
            // They are not transport EOF; bounded polling handles empty frames.
            if step.status == StreamStatus::FrameFinished {
                continue;
            }
            if self.eof
                || self.input_position != self.input_length
                || step.status != StreamStatus::NeedInput
            {
                return self.fail(io::Error::other("codec made no progress"), false);
            }
            self.input_position = 0;
            self.input_length = 0;
            match read(source, cx, &mut self.input[..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return self.fail(error, true),
                Poll::Ready(Ok(0)) => self.eof = true,
                Poll::Ready(Ok(count)) if count <= BUFFER_SIZE => {
                    self.input_length = count;
                    let Some(total) = self.progress.bytes_read.checked_add(count as u64) else {
                        return self.fail(io::Error::other("transfer byte count overflow"), false);
                    };
                    self.progress.bytes_read = total;
                }
                Poll::Ready(Ok(_)) => {
                    return self.fail(
                        io::Error::new(io::ErrorKind::InvalidData, "source overreported a read"),
                        false,
                    );
                }
            }
        }
        // A perpetually ready source/sink must not monopolize the executor.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A caller-owned asynchronous source-to-sink Zstandard encoding session.
///
/// Retain the session AND the same source/sink when dropping a `run` future:
/// read-ahead, pending compressed output, partial writes, EOF and flush state
/// stay in the session, so a new `run` resumes instead of losing or replaying
/// bytes. Cooperative cancellation must come from the supplied callbacks;
/// this session never inspects an ambient runtime context. The guarantee
/// assumes each callback consumes/commits bytes only
/// when returning `Ready(Ok(n))`, never on `Pending` or `Err`. The callbacks
/// must register the supplied waker before returning `Pending`.
///
/// Storage is the encoder's bounded workspace plus two 8 KiB I/O buffers.
/// Every poll performs at most 32 state-machine iterations, then self-wakes.
/// Input is emitted when a frame fills or source EOF seals a partial frame;
/// this transfer is not an interactive per-message flush protocol.
/// Codec work within an iteration is bounded by the configured frame size,
/// not by a wall-clock deadline. No tasks, threads or ambient I/O are created.
///
/// EOF finalizes the codec before flushing the sink. Completion does not
/// shut down or drop the sink: the caller retains connection/file ownership.
/// Dropping this session is not finalization and discards its pending bytes.
/// A returned `Interrupted` I/O error is resumable; other errors are terminal.
/// The bytes already accepted by the sink are not rolled back on failure.
///
/// Poll callbacks receive their I/O object separately, so the write and flush
/// callbacks can use the SAME sink without competing mutable captures. For an
/// Asupersync writer they can call `Pin::new(sink).poll_write(cx, bytes)` and
/// `Pin::new(sink).poll_flush(cx)`. A reader callback wraps its output slice
/// in `asupersync::io::ReadBuf` and returns the filled length on success.
#[derive(Debug)]
pub struct EncodeTransfer {
    inner: Transfer<StreamEncoder>,
}

impl EncodeTransfer {
    /// Creates a session with an explicit plain-frame bound (1 through 8 MiB).
    pub fn new(params: EncodeParams, frame_size: usize) -> Result<Self, crate::StreamEncodeError> {
        Ok(Self {
            inner: Transfer::new(StreamEncoder::new(params, frame_size)?),
        })
    }

    /// Encode every frame with the same prepared dictionary. The index can be
    /// shared across concurrent transfers, each with independent I/O progress.
    pub fn with_dictionary(
        params: EncodeParams,
        frame_size: usize,
        dictionary: impl Into<std::sync::Arc<crate::DictionaryEncoder>>,
    ) -> Result<Self, crate::StreamEncodeError> {
        Ok(Self {
            inner: Transfer::new(StreamEncoder::with_dictionary(
                params, frame_size, dictionary,
            )?),
        })
    }

    /// Snapshot of I/O progress, also available after cancellation or failure.
    pub fn progress(&self) -> TransferProgress {
        self.inner.progress
    }

    /// Whether final output AND the sink flush have completed successfully.
    pub fn is_finished(&self) -> bool {
        self.inner.complete
    }

    /// Drives the retained session once. `read` returns zero only at EOF.
    /// An empty source is encoded as a valid empty frame. Success is idempotent
    /// and subsequent calls do not touch either endpoint.
    pub fn poll_transfer<S, D, R, W, F>(
        &mut self,
        cx: &mut Context<'_>,
        source: &mut S,
        destination: &mut D,
        read: &mut R,
        write: &mut W,
        flush: &mut F,
    ) -> Poll<io::Result<TransferProgress>>
    where
        S: ?Sized,
        D: ?Sized,
        R: FnMut(&mut S, &mut Context<'_>, &mut [u8]) -> Poll<io::Result<usize>>,
        W: FnMut(&mut D, &mut Context<'_>, &[u8]) -> Poll<io::Result<usize>>,
        F: FnMut(&mut D, &mut Context<'_>) -> Poll<io::Result<()>>,
    {
        self.inner.poll(cx, source, destination, read, write, flush)
    }

    /// Runs until EOF, codec finalization, and sink flush. Dropping this
    /// borrowing future leaves the session ready to resume with the same I/O.
    pub async fn run<S, D, R, W, F>(
        &mut self,
        source: &mut S,
        destination: &mut D,
        mut read: R,
        mut write: W,
        mut flush: F,
    ) -> io::Result<TransferProgress>
    where
        S: ?Sized,
        D: ?Sized,
        R: FnMut(&mut S, &mut Context<'_>, &mut [u8]) -> Poll<io::Result<usize>>,
        W: FnMut(&mut D, &mut Context<'_>, &[u8]) -> Poll<io::Result<usize>>,
        F: FnMut(&mut D, &mut Context<'_>) -> Poll<io::Result<()>>,
    {
        poll_fn(|cx| self.poll_transfer(cx, source, destination, &mut read, &mut write, &mut flush))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::{DecodeTransfer, EncodeTransfer, TransferProgress};
    use crate::{
        DecodeError, DecodeLimits, EncodeParams, Level, StreamEncoder, decode_all, encode_all,
    };
    use std::future::Future;
    use std::io;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn complete<F: Future>(future: F) -> F::Output {
        let wake_count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut cx = Context::from_waker(&waker);
        let mut future = pin!(future);
        for _ in 0..500_000 {
            let before = wake_count.0.load(Ordering::Relaxed);
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(result) => return result,
                Poll::Pending => assert!(
                    wake_count.0.load(Ordering::Relaxed) > before,
                    "the scripted callbacks or transfer budget must arrange another poll"
                ),
            }
        }
        panic!("transfer did not terminate within the test poll budget");
    }

    fn alternating_wait(state: &mut Option<bool>, cx: &Context<'_>) -> bool {
        let Some(pending) = state else {
            return false;
        };
        let wait = *pending;
        *pending = !wait;
        if wait {
            cx.waker().wake_by_ref();
        }
        wait
    }

    struct Source {
        bytes: Vec<u8>,
        offset: usize,
        chunk: usize,
        calls: usize,
        interrupt_at: Option<usize>,
        alternate_pending: Option<bool>,
    }

    impl Source {
        fn new(bytes: &[u8], chunk: usize) -> Self {
            Self {
                bytes: bytes.to_vec(),
                offset: 0,
                chunk,
                calls: 0,
                interrupt_at: None,
                alternate_pending: None,
            }
        }
        fn read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
            assert!(!out.is_empty(), "an empty buffer cannot establish EOF");
            self.calls += 1;
            if self.interrupt_at.is_some_and(|at| self.offset >= at) {
                self.interrupt_at = None;
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            if alternating_wait(&mut self.alternate_pending, cx) {
                return Poll::Pending;
            }
            let n = out
                .len()
                .min(self.chunk)
                .min(self.bytes.len() - self.offset);
            out[..n].copy_from_slice(&self.bytes[self.offset..self.offset + n]);
            self.offset += n;
            Poll::Ready(Ok(n))
        }
    }

    #[derive(Default)]
    struct Sink {
        bytes: Vec<u8>,
        chunk: usize,
        calls: usize,
        flushes: usize,
        blocked: bool,
        flush_blocked: bool,
        interrupt_at: Option<usize>,
        alternate_pending: Option<bool>,
    }

    impl Sink {
        fn new(chunk: usize) -> Self {
            Self {
                chunk,
                ..Self::default()
            }
        }
        fn write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            assert_ne!(bytes.len(), 0, "a write is never asked to write nothing");
            self.calls += 1;
            if self.interrupt_at.is_some_and(|at| self.bytes.len() >= at) {
                self.interrupt_at = None;
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            if self.blocked {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if alternating_wait(&mut self.alternate_pending, cx) {
                return Poll::Pending;
            }
            let n = bytes.len().min(self.chunk);
            self.bytes.extend_from_slice(&bytes[..n]);
            Poll::Ready(Ok(n))
        }
        fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            if self.flush_blocked {
                cx.waker().wake_by_ref();
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    fn run(
        session: &mut EncodeTransfer,
        source: &mut Source,
        sink: &mut Sink,
    ) -> io::Result<TransferProgress> {
        complete(session.run(source, sink, Source::read, Sink::write, Sink::flush))
    }

    #[test]
    fn encodes_a_known_wire_frame_through_pending_single_byte_io() {
        let params = EncodeParams {
            level: Level::Store,
            checksum: false,
        };
        let mut session = EncodeTransfer::new(params, 2).unwrap();
        let mut source = Source::new(b"hi", 1);
        source.alternate_pending = Some(false);
        let mut sink = Sink::new(1);
        sink.alternate_pending = Some(false);
        let result = run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(
            sink.bytes,
            [0x28, 0xb5, 0x2f, 0xfd, 0x20, 2, 0x11, 0, 0, b'h', b'i']
        );
        assert_eq!(result.bytes_read, 2);
        assert_eq!(result.bytes_written, 11);
        assert!(session.is_finished());
        assert_eq!(sink.flushes, 1);
    }

    #[test]
    fn fragmented_transfers_preserve_every_frame_and_byte() {
        let input: Vec<u8> = (0..4097).map(|i| u8::try_from(i % 251).unwrap()).collect();
        for level in [Level::Store, Level::Fast] {
            for frame_size in [31, 1024] {
                let params = EncodeParams::new(level);
                let expected: Vec<u8> = input
                    .chunks(frame_size)
                    .flat_map(|chunk| encode_all(chunk, &params))
                    .collect();
                let mut session = EncodeTransfer::new(params, frame_size).unwrap();
                let mut source = Source::new(&input, 257);
                source.alternate_pending = Some(false);
                let mut sink = Sink::new(3);
                sink.alternate_pending = Some(false);
                let result = run(&mut session, &mut source, &mut sink).unwrap();
                assert_eq!(sink.bytes, expected);
                assert_eq!(
                    decode_all(&sink.bytes, &DecodeLimits::new(input.len())).unwrap(),
                    input
                );
                assert_eq!(result.bytes_read, input.len() as u64);
                assert_eq!(result.bytes_written, sink.bytes.len() as u64);
            }
        }
    }

    #[test]
    fn dropped_future_keeps_read_ahead_and_backpressured_output() {
        let input = b"the source may advance before the sink can write";
        let params = EncodeParams::new(Level::Fast);
        let mut session = EncodeTransfer::new(params, 8).unwrap();
        let mut source = Source::new(input, input.len());
        let mut sink = Sink::new(2);
        sink.blocked = true;
        {
            let future = session.run(
                &mut source,
                &mut sink,
                Source::read,
                Sink::write,
                Sink::flush,
            );
            let mut future = pin!(future);
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert_eq!(
            source.calls, 1,
            "backpressure forbids read-ahead beyond one read"
        );
        assert_eq!(source.offset, input.len());
        assert_eq!(session.progress().bytes_read, input.len() as u64);
        assert_eq!(session.progress().bytes_written, 0);
        assert_eq!(sink.bytes, Vec::<u8>::new());
        sink.blocked = false;
        run(&mut session, &mut source, &mut sink).unwrap();
        let expected: Vec<u8> = input
            .chunks(8)
            .flat_map(|part| encode_all(part, &params))
            .collect();
        assert_eq!(sink.bytes, expected);
    }

    #[test]
    fn interrupted_partial_write_resumes_without_replaying_accepted_bytes() {
        let params = EncodeParams::new(Level::Store);
        let mut session = EncodeTransfer::new(params, 64).unwrap();
        let mut source = Source::new(b"hello", 2);
        let mut sink = Sink::new(2);
        sink.interrupt_at = Some(2);
        assert_eq!(
            run(&mut session, &mut source, &mut sink)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(session.progress().bytes_written, 2);
        assert!(!session.is_finished());
        run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, encode_all(b"hello", &params));
        assert_eq!(session.progress().bytes_written, sink.bytes.len() as u64);
    }

    #[test]
    fn interrupted_read_keeps_a_partially_filled_plain_frame() {
        let params = EncodeParams::new(Level::Store);
        let mut session = EncodeTransfer::new(params, 64).unwrap();
        let mut source = Source::new(b"partial frame", 4);
        source.interrupt_at = Some(4);
        let mut sink = Sink::new(64);
        assert_eq!(
            run(&mut session, &mut source, &mut sink)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(session.progress().bytes_read, 4);
        assert_eq!(sink.bytes, Vec::<u8>::new());
        run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, encode_all(b"partial frame", &params));
    }

    #[test]
    fn empty_stream_finalizes_once_and_waits_for_the_sink_flush() {
        let params = EncodeParams::new(Level::Store);
        let mut session = EncodeTransfer::new(params, 64).unwrap();
        let mut source = Source::new(&[], 1);
        let mut sink = Sink::new(64);
        sink.flush_blocked = true;
        {
            let future = session.run(
                &mut source,
                &mut sink,
                Source::read,
                Sink::write,
                Sink::flush,
            );
            let mut future = pin!(future);
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert!(!session.is_finished());
        assert_eq!(sink.bytes, encode_all(&[], &params));
        assert_eq!(sink.flushes, 1);
        assert_eq!(source.calls, 1);
        sink.flush_blocked = false;
        let result = run(&mut session, &mut source, &mut sink).unwrap();
        let counts = (source.calls, sink.calls, sink.flushes);
        assert_eq!(run(&mut session, &mut source, &mut sink).unwrap(), result);
        assert_eq!((source.calls, sink.calls, sink.flushes), counts);
        assert_eq!(sink.bytes, encode_all(&[], &params));
    }

    #[test]
    fn write_zero_is_terminal_and_retry_does_not_touch_io() {
        let mut session = EncodeTransfer::new(EncodeParams::new(Level::Store), 3).unwrap();
        let mut source = Source::new(b"abc", 3);
        let mut sink = Sink::new(0);
        assert_eq!(
            run(&mut session, &mut source, &mut sink)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WriteZero
        );
        let counts = (source.calls, sink.calls, sink.flushes);
        sink.chunk = 64;
        assert_eq!(
            run(&mut session, &mut source, &mut sink)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WriteZero
        );
        assert_eq!((source.calls, sink.calls, sink.flushes), counts);
        assert_eq!(session.progress().bytes_written, 0);
    }

    #[test]
    fn invalid_callback_counts_fail_closed() {
        let mut session = EncodeTransfer::new(EncodeParams::new(Level::Store), 3).unwrap();
        let mut source = Source::new(b"abc", 3);
        let mut sink = Sink::new(64);
        let error = complete(session.run(
            &mut source,
            &mut sink,
            |_: &mut Source, _: &mut Context<'_>, out: &mut [u8]| Poll::Ready(Ok(out.len() + 1)),
            Sink::write,
            Sink::flush,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(session.progress(), TransferProgress::default());
        assert_eq!(sink.calls, 0);

        let mut session = EncodeTransfer::new(EncodeParams::new(Level::Store), 3).unwrap();
        let error = complete(session.run(
            &mut source,
            &mut sink,
            Source::read,
            |_: &mut Sink, _: &mut Context<'_>, bytes: &[u8]| Poll::Ready(Ok(bytes.len() + 1)),
            Sink::flush,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(session.progress().bytes_written, 0);
    }

    #[test]
    fn always_ready_io_yields_instead_of_monopolizing_a_worker() {
        let input: Vec<u8> = (0..200_000)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let params = EncodeParams::new(Level::Store);
        let mut session = EncodeTransfer::new(params, 1024).unwrap();
        let mut source = Source::new(&input, 8192);
        let mut sink = Sink::new(8192);
        let wake_count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut cx = Context::from_waker(&waker);
        {
            let mut future = pin!(session.run(
                &mut source,
                &mut sink,
                Source::read,
                Sink::write,
                Sink::flush
            ));
            assert!(future.as_mut().poll(&mut cx).is_pending());
        }
        assert!(wake_count.0.load(Ordering::Relaxed) > 0);
        assert!(session.progress().bytes_read < input.len() as u64);
        run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(
            decode_all(&sink.bytes, &DecodeLimits::new(input.len())).unwrap(),
            input
        );
    }

    fn decode_run(
        session: &mut DecodeTransfer,
        source: &mut Source,
        sink: &mut Sink,
    ) -> io::Result<TransferProgress> {
        complete(session.run(source, sink, Source::read, Sink::write, Sink::flush))
    }

    #[test]
    fn dictionary_transfers_resume_across_frames_and_enforce_the_cumulative_limit() {
        use crate::{Dictionary, DictionaryEncoder};

        let bytes = include_bytes!("../tests/vectors/dictionary_v1.zdict");
        let dictionary = Dictionary::parse(bytes, bytes.len()).unwrap();
        let prepared = Arc::new(DictionaryEncoder::new(dictionary.clone()));
        let record = &bytes[bytes.len() - 47..];
        let plain = record.repeat(3);
        let params = EncodeParams::new(Level::Fast);
        let mut encoder =
            EncodeTransfer::with_dictionary(params, record.len(), Arc::clone(&prepared)).unwrap();
        let mut source = Source::new(&plain, 5);
        let mut wire = Sink::new(3);
        wire.interrupt_at = Some(3);
        assert_eq!(
            run(&mut encoder, &mut source, &mut wire)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        run(&mut encoder, &mut source, &mut wire).unwrap();
        assert_eq!(wire.bytes, prepared.encode_all(record, &params).repeat(3));

        let mut reader = Source::new(&wire.bytes, 1);
        let mut output = Sink::new(2);
        let mut decoder =
            DecodeTransfer::with_dictionary(DecodeLimits::new(plain.len()), dictionary.clone());
        reader.alternate_pending = Some(false);
        output.interrupt_at = Some(record.len() + 1);
        assert_eq!(
            decode_run(&mut decoder, &mut reader, &mut output)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        decode_run(&mut decoder, &mut reader, &mut output).unwrap();
        assert_eq!(output.bytes, plain);
        assert_eq!(output.flushes, 1);

        let mut limited =
            DecodeTransfer::with_dictionary(DecodeLimits::new(plain.len() - 1), dictionary);
        let mut reader = Source::new(&wire.bytes, 1);
        let mut partial = Sink::new(2);
        let error = decode_run(&mut limited, &mut reader, &mut partial).unwrap_err();
        assert_eq!(
            error
                .get_ref()
                .and_then(|cause| cause.downcast_ref::<DecodeError>()),
            Some(&DecodeError::OutputTooLarge)
        );
        assert_eq!(partial.bytes, record.repeat(2));
        assert_eq!(partial.flushes, 0);
    }

    #[test]
    fn decoding_transfer_runs_every_existing_cli_reference_frame() {
        let fixtures = include_str!("../tests/vectors/frames_zstd_cli.txt");
        let mut seen = 0;
        for line in fixtures
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let length: usize = fields[1].parse().unwrap();
            let digest = u64::from_str_radix(fields[2], 16).unwrap();
            let wire: Vec<u8> = (0..fields[3].len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&fields[3][at..at + 2], 16).unwrap())
                .collect();
            let mut session = DecodeTransfer::new(DecodeLimits::new(length));
            let mut source = Source::new(&wire, 73);
            source.alternate_pending = Some(false);
            let mut sink = Sink::new(97);
            sink.alternate_pending = Some(false);
            let result = decode_run(&mut session, &mut source, &mut sink)
                .unwrap_or_else(|error| panic!("{}: {error}", fields[0]));
            assert_eq!(sink.bytes.len(), length, "{}", fields[0]);
            assert_eq!(crate::xxh64(&sink.bytes, 0), digest, "{}", fields[0]);
            assert_eq!(result.bytes_read, wire.len() as u64);
            assert_eq!(result.bytes_written, length as u64);
            assert_eq!(sink.flushes, 1);
            assert!(session.is_finished());
            seen += 1;
        }
        assert_eq!(seen, 264, "keep the complete independent reference corpus");
    }

    #[test]
    fn decoding_drop_preserves_pending_output_and_cross_poll_history() {
        let plain: Vec<u8> = (0..50_000)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect();
        let wire = encode_all(&plain, &EncodeParams::new(Level::Store));
        let mut session = DecodeTransfer::new(DecodeLimits::new(plain.len()));
        let mut source = Source::new(&wire, 1000);
        let mut sink = Sink::new(2);
        sink.blocked = true;
        // Drop and recreate the borrowing future at every budget yield until
        // the decoded block reaches the blocked sink.
        for _ in 0..100 {
            {
                let mut future = pin!(session.run(
                    &mut source,
                    &mut sink,
                    Source::read,
                    Sink::write,
                    Sink::flush
                ));
                assert!(
                    future
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
            }
            if sink.calls != 0 {
                break;
            }
        }
        assert!(
            sink.calls > 0,
            "reach real output backpressure, not just a budget yield"
        );
        assert_eq!(session.progress().bytes_written, 0);
        let reads = source.calls;
        {
            let mut future = pin!(session.run(
                &mut source,
                &mut sink,
                Source::read,
                Sink::write,
                Sink::flush
            ));
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        assert_eq!(
            source.calls, reads,
            "a blocked sink must stop further source reads"
        );
        sink.blocked = false;
        let result = decode_run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, plain);
        assert_eq!(result.bytes_read, wire.len() as u64);
        assert_eq!(result.bytes_written, plain.len() as u64);
    }

    #[test]
    fn decoding_interrupted_read_preserves_a_partial_header() {
        let plain = b"resume after partial magic";
        let wire = encode_all(plain, &EncodeParams::new(Level::Fast));
        let mut session = DecodeTransfer::new(DecodeLimits::new(plain.len()));
        let mut source = Source::new(&wire, 3);
        source.interrupt_at = Some(3);
        let mut sink = Sink::new(64);
        assert_eq!(
            decode_run(&mut session, &mut source, &mut sink)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(session.progress().bytes_read, 3);
        assert_eq!(sink.bytes, Vec::<u8>::new());
        decode_run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, plain);
    }

    #[test]
    fn decoding_interrupted_partial_write_does_not_duplicate_plaintext() {
        let plain = b"already delivered plaintext must not be delivered again";
        let wire = encode_all(plain, &EncodeParams::new(Level::Fast));
        let mut session = DecodeTransfer::new(DecodeLimits::new(plain.len()));
        let mut source = Source::new(&wire, 7);
        let mut sink = Sink::new(2);
        sink.interrupt_at = Some(2);
        assert_eq!(
            decode_run(&mut session, &mut source, &mut sink)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(sink.bytes, &plain[..2]);
        assert_eq!(session.progress().bytes_written, 2);
        decode_run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, plain);
        assert_eq!(session.progress().bytes_written, plain.len() as u64);
    }

    #[test]
    fn decoding_rejects_every_truncated_prefix_without_a_success_flush() {
        let wire = encode_all(b"not complete", &EncodeParams::new(Level::Store));
        for cut in 0..wire.len() {
            let mut session = DecodeTransfer::new(DecodeLimits::new(1024));
            let mut source = Source::new(&wire[..cut], 3);
            let mut sink = Sink::new(2);
            let error = decode_run(&mut session, &mut source, &mut sink).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "prefix {cut}");
            assert!(!session.is_finished(), "prefix {cut}");
            assert_eq!(sink.flushes, 0, "prefix {cut}");
        }
    }

    #[test]
    fn decoding_checksum_failure_keeps_earlier_output_explicitly_provisional() {
        let plain = b"checksum validation follows body delivery";
        let mut wire = encode_all(plain, &EncodeParams::new(Level::Store));
        *wire.last_mut().unwrap() ^= 1;
        let mut session = DecodeTransfer::new(DecodeLimits::new(plain.len()));
        let mut source = Source::new(&wire, wire.len());
        let mut sink = Sink::new(8192);
        let error = decode_run(&mut session, &mut source, &mut sink).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("checksum"));
        assert_eq!(
            sink.bytes, plain,
            "late failure cannot roll back already written bytes"
        );
        assert_eq!(sink.flushes, 0);
        assert!(!session.is_finished());
        let counts = (source.calls, sink.calls, sink.flushes);
        let again = decode_run(&mut session, &mut source, &mut sink).unwrap_err();
        assert_eq!(again.kind(), error.kind());
        assert_eq!(again.to_string(), error.to_string());
        assert_eq!((source.calls, sink.calls, sink.flushes), counts);
        for returned in [&error, &again] {
            let cause = returned
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<DecodeError>());
            assert_eq!(cause, Some(&DecodeError::ChecksumMismatch), "{returned:?}");
        }
    }

    #[test]
    fn decoding_corrupt_block_content_is_invalid_data_not_eof() {
        // A complete stream: one compressed block of one byte, holding empty
        // literals and no sequences section.
        let wire = [0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x0d, 0, 0, 0];
        let mut session = DecodeTransfer::new(DecodeLimits::new(1024));
        let mut source = Source::new(&wire, 3);
        let mut sink = Sink::new(3);
        let error = decode_run(&mut session, &mut source, &mut sink).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
        assert!(!session.is_finished());
        assert_eq!(sink.flushes, 0);
    }

    #[test]
    fn debug_output_never_shows_buffered_bytes() {
        let params = EncodeParams::new(Level::Store);
        let mut encoder = StreamEncoder::new(params, 1 << 20).unwrap();
        let accepted = encoder.encode(&vec![0x5a; 1 << 16], &mut []).unwrap();
        assert_eq!(accepted.input_read, 1 << 16);
        let shown = format!("{encoder:?}");
        assert!(
            shown.len() < 300 && shown.contains("buffered: 65536"),
            "{shown}"
        );
        let encoding = EncodeTransfer::new(params, 64).unwrap();
        let decoding = DecodeTransfer::new(DecodeLimits::new(64));
        for debug in [format!("{encoding:?}"), format!("{decoding:?}")] {
            assert!(debug.len() < 1000, "{debug}");
        }
    }

    #[test]
    fn decoding_output_limit_spans_concatenated_frames() {
        let params = EncodeParams::new(Level::Store);
        let mut wire = encode_all(b"first", &params);
        wire.extend_from_slice(&encode_all(b"second", &params));
        let mut session = DecodeTransfer::new(DecodeLimits::new(10));
        let mut source = Source::new(&wire, 8192);
        let mut sink = Sink::new(8192);
        let error = decode_run(&mut session, &mut source, &mut sink).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("output exceeds"));
        assert_eq!(sink.bytes, b"first");
        assert_eq!(session.progress().bytes_written, 5);
        assert_eq!(sink.flushes, 0);

        let mut session = DecodeTransfer::new(DecodeLimits::new(11));
        let mut source = Source::new(&wire, 1);
        let mut sink = Sink::new(1);
        decode_run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, b"firstsecond");
    }

    #[test]
    fn decoding_rejects_trailing_garbage_and_trailing_partial_magic() {
        let params = EncodeParams::new(Level::Store);
        for (suffix, kind) in [
            (b"garbage!".as_slice(), io::ErrorKind::InvalidData),
            (b"\x28".as_slice(), io::ErrorKind::UnexpectedEof),
        ] {
            let mut wire = encode_all(b"hi", &params);
            wire.extend_from_slice(suffix);
            let mut session = DecodeTransfer::new(DecodeLimits::new(2));
            let mut source = Source::new(&wire, 3);
            let mut sink = Sink::new(3);
            assert_eq!(
                decode_run(&mut session, &mut source, &mut sink)
                    .unwrap_err()
                    .kind(),
                kind
            );
            assert_eq!(sink.bytes, b"hi");
            assert!(!session.is_finished());
            assert_eq!(sink.flushes, 0);
        }
    }

    #[test]
    fn decoding_empty_frames_and_skippable_frames_respect_policy() {
        let empty = encode_all(&[], &EncodeParams::new(Level::Store));
        let skip = [0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 9, 8, 7];
        for wire in [empty.as_slice(), skip.as_slice()] {
            let mut session = DecodeTransfer::new(DecodeLimits::new(0));
            let mut source = Source::new(wire, 1);
            let mut sink = Sink::new(1);
            decode_run(&mut session, &mut source, &mut sink).unwrap();
            assert_eq!(sink.bytes, Vec::<u8>::new());
            assert!(session.is_finished());
            assert_eq!(sink.flushes, 1);
        }
        let limits = DecodeLimits {
            allow_skippable_frames: false,
            ..DecodeLimits::new(0)
        };
        let mut session = DecodeTransfer::new(limits);
        let mut source = Source::new(&skip, 1);
        let mut sink = Sink::new(1);
        assert_eq!(
            decode_run(&mut session, &mut source, &mut sink)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(sink.flushes, 0);
    }

    #[test]
    fn decoding_requires_content_size_and_enforces_window_before_output() {
        // A raw "hi" frame without a declared content size, window = 1024.
        let wire = [0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0x11, 0, 0, b'h', b'i'];
        for limits in [
            DecodeLimits {
                require_content_size: true,
                ..DecodeLimits::new(2)
            },
            DecodeLimits {
                max_window: 1023,
                ..DecodeLimits::new(2)
            },
        ] {
            let mut session = DecodeTransfer::new(limits);
            let mut source = Source::new(&wire, 1);
            let mut sink = Sink::new(2);
            assert_eq!(
                decode_run(&mut session, &mut source, &mut sink)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(sink.bytes, Vec::<u8>::new());
            assert_eq!(sink.flushes, 0);
        }
        let mut session = DecodeTransfer::new(DecodeLimits::new(2));
        let mut source = Source::new(&wire, 1);
        let mut sink = Sink::new(1);
        decode_run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, b"hi");
    }

    #[test]
    fn decoding_many_empty_frames_yields_and_continues_past_boundaries() {
        let params = EncodeParams::new(Level::Store);
        let empty = encode_all(&[], &params);
        let mut wire = empty.repeat(2000);
        wire.extend_from_slice(&encode_all(b"end", &params));
        let mut session = DecodeTransfer::new(DecodeLimits::new(3));
        let mut source = Source::new(&wire, 8192);
        let mut sink = Sink::new(8192);
        let wake_count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wake_count));
        {
            let mut future = pin!(session.run(
                &mut source,
                &mut sink,
                Source::read,
                Sink::write,
                Sink::flush
            ));
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
        }
        assert!(wake_count.0.load(Ordering::Relaxed) > 0);
        assert!(!session.is_finished());
        decode_run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!(sink.bytes, b"end");
        assert_eq!(session.progress().bytes_read, wire.len() as u64);
    }

    #[test]
    fn decoding_interrupted_final_flush_resumes_without_reading_or_writing_again() {
        let plain = b"flush is part of successful completion";
        let wire = encode_all(plain, &EncodeParams::new(Level::Store));
        let mut session = DecodeTransfer::new(DecodeLimits::new(plain.len()));
        let mut source = Source::new(&wire, 8192);
        let mut sink = Sink::new(8192);
        let error = complete(session.run(
            &mut source,
            &mut sink,
            Source::read,
            Sink::write,
            |sink: &mut Sink, _: &mut Context<'_>| {
                sink.flushes += 1;
                Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
            },
        ))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(!session.is_finished());
        assert_eq!(sink.bytes, plain);
        let counts = (source.calls, sink.calls);
        let result = decode_run(&mut session, &mut source, &mut sink).unwrap();
        assert_eq!((source.calls, sink.calls), counts);
        assert_eq!(sink.flushes, 2);
        let counts = (source.calls, sink.calls, sink.flushes);
        assert_eq!(
            decode_run(&mut session, &mut source, &mut sink).unwrap(),
            result
        );
        assert_eq!((source.calls, sink.calls, sink.flushes), counts);
    }
}
