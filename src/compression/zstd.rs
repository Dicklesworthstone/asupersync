//! Zstandard compression of async streams (br-asupersync-t1fblr.31).
//!
//! [`ZstdEncoder`] wraps an [`AsyncWrite`] and compresses everything written
//! through it. [`ZstdEncoderReader`] and [`ZstdDecoder`] wrap an [`AsyncRead`]
//! and produce compressed or decompressed bytes on demand. Each adapter polls
//! only its wrapped stream and codec, and yields after a bounded number of calls.
//!
//! # Wire format
//!
//! The encoder writes standard RFC 8878 frames. It cuts its input into
//! independent frames of at most `frame_size` bytes (1 MiB by default). Each
//! frame declares its content size and, by default, an XXH64 checksum, so
//! any Zstandard decoder (`zstd -d`, libzstd) reads the result. To compress
//! with shared history, use [`ZstdEncoder::with_dictionary`] and supply the
//! same dictionary to [`ZstdDecoder::with_dictionary`]. The decoder handles
//! concatenated and skippable frames with the same cumulative output limit.
//!
//! # Limits
//!
//! A [`ZstdDecoder`] always takes explicit [`DecodeLimits`]. They bound its
//! total output and each frame's window, so a small hostile input cannot
//! make it allocate or produce more than the caller allows.
//!
//! # Errors
//!
//! A stream that ends inside a frame, or contains no frame at all, fails
//! with [`io::ErrorKind::UnexpectedEof`]. Any other decoding failure,
//! including an exceeded limit, fails with [`io::ErrorKind::InvalidData`].
//! The [`DecodeError`] is the error's source. The first codec error is final.
//! Source I/O errors are returned unchanged. If the source permits a retry,
//! both reader adapters retain any source bytes reported alongside that error.
//!
//! # Cancel safety
//!
//! All codec state lives in the adapter. A dropped read or write future
//! therefore loses nothing, as long as the adapter is kept:
//! - `poll_write` takes input only when it returns `Ok(n)`. The encoder owns
//!   those bytes until they reach the wrapped writer.
//! - `poll_flush` and `poll_shutdown` can be retried after `Pending`.
//! - `poll_read` keeps whatever source input it consumed. A read that
//!   returns no bytes has delivered none.
//!
//! Dropping a [`ZstdEncoder`] discards its buffered input and does not end
//! the stream. Call `shutdown` first: it compresses the last frame and shuts
//! the wrapped writer down.
//!
//! Decoded bytes are provisional until their frame's checksum is verified.
//! After an error, treat everything read from that stream as untrusted.
//!
//! # Work per poll
//!
//! The encoder makes at most 32 codec or wrapped-writer calls per poll. The
//! allowance is shared by staging writes, encoding, flushing and shutdown;
//! an always-ready writer cannot keep a single poll draining indefinitely.
//! On exhaustion the encoder wakes itself before yielding. A codec call
//! can still compress a whole frame, so this bounds the number of operations,
//! not wall-clock time. Smaller frames reduce the maximum compression work
//! in one call, at some cost in ratio.
//! The decoder performs at most 32 codec steps per poll, each processing at
//! most one bounded block, and then wakes itself before yielding. Empty and
//! skippable frames therefore cannot keep a single read poll running forever.
//!
//! # Example
//!
//! ```
//! use asupersync::compression::zstd::{DecodeLimits, ZstdDecoder, ZstdEncoder};
//! use asupersync::io::{AsyncReadExt, AsyncWriteExt, duplex};
//! use asupersync::runtime::RuntimeBuilder;
//!
//! let runtime = RuntimeBuilder::current_thread().build().unwrap();
//! runtime.block_on(async {
//!     let (wire_in, wire_out) = duplex(64 * 1024);
//!     let mut encoder = ZstdEncoder::new(wire_in);
//!     encoder.write_all(b"hello, hello, hello").await.unwrap();
//!     encoder.shutdown().await.unwrap();
//!
//!     let mut decoder = ZstdDecoder::new(wire_out, DecodeLimits::new(1 << 20));
//!     let mut text = Vec::new();
//!     decoder.read_to_end(&mut text).await.unwrap();
//!     assert_eq!(text, b"hello, hello, hello");
//! });
//! ```

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use asupersync_zstd::{
    StreamDecoder, StreamEncodeError, StreamEncoder, StreamProgress, StreamStatus,
};

use crate::io::{AsyncRead, AsyncWrite, ReadBuf};

pub use asupersync_zstd::{
    DecodeError, DecodeLimits, Dictionary, DictionaryEncoder, EncodeParams, Level,
};

/// The frame size [`ZstdEncoder::new`] uses: 1 MiB.
pub const DEFAULT_FRAME_SIZE: usize = StreamEncoder::DEFAULT_FRAME_SIZE;

/// The largest frame size [`ZstdEncoder::with_params`] accepts: 8 MiB, the
/// default window limit of [`DecodeLimits`].
pub const MAX_FRAME_SIZE: usize = StreamEncoder::MAX_FRAME_SIZE;

/// Bytes each adapter stages between the codec and the wrapped stream.
const STAGING: usize = 32 * 1024;
const POLL_STEPS: usize = 32;

fn encode_error(error: StreamEncodeError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error)
}

fn decode_error(error: DecodeError) -> io::Error {
    let kind = if error == DecodeError::Truncated {
        io::ErrorKind::UnexpectedEof
    } else {
        io::ErrorKind::InvalidData
    };
    io::Error::new(kind, error)
}

/// Compresses everything written to it into Zstandard frames, which it writes
/// to the wrapped [`AsyncWrite`]. See the [module documentation](crate::compression::zstd).
pub struct ZstdEncoder<W> {
    inner: W,
    encoder: StreamEncoder,
    /// Compressed bytes not yet accepted by `inner`: `staged[written..filled]`.
    staged: Box<[u8]>,
    written: usize,
    filled: usize,
    /// `shutdown` started: input is refused and the last frame is draining.
    finishing: bool,
    /// The encoder produced its last byte (it may still be staged).
    finished: bool,
}

impl<W> ZstdEncoder<W> {
    /// Compresses into `inner` with [`Level::Fast`], content checksums and
    /// frames of [`DEFAULT_FRAME_SIZE`] bytes.
    #[must_use]
    pub fn new(inner: W) -> Self {
        let encoder = StreamEncoder::new(EncodeParams::new(Level::Fast), DEFAULT_FRAME_SIZE)
            .expect("the default frame size is in range");
        Self::with_encoder(inner, encoder)
    }

    /// Compresses into `inner` with `params`, cutting the input into frames of
    /// at most `frame_size` bytes.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] when `frame_size` is zero or larger
    /// than [`MAX_FRAME_SIZE`].
    pub fn with_params(inner: W, params: EncodeParams, frame_size: usize) -> io::Result<Self> {
        let encoder = StreamEncoder::new(params, frame_size).map_err(encode_error)?;
        Ok(Self::with_encoder(inner, encoder))
    }

    /// Compresses with a prepared dictionary for every frame, including a
    /// partial frame sealed by flush or shutdown. Pass an [`Arc`] to share
    /// the prepared index across writers.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::InvalidInput`] for a zero or oversized frame.
    pub fn with_dictionary(
        inner: W,
        params: EncodeParams,
        frame_size: usize,
        dictionary: impl Into<Arc<DictionaryEncoder>>,
    ) -> io::Result<Self> {
        let encoder =
            StreamEncoder::with_dictionary(params, frame_size, dictionary).map_err(encode_error)?;
        Ok(Self::with_encoder(inner, encoder))
    }

    fn with_encoder(inner: W, encoder: StreamEncoder) -> Self {
        Self {
            inner,
            encoder,
            staged: vec![0; STAGING].into_boxed_slice(),
            written: 0,
            filled: 0,
            finishing: false,
            finished: false,
        }
    }

    /// The wrapped writer.
    #[must_use]
    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// The wrapped writer. Writing to it directly corrupts the stream.
    pub fn get_mut(&mut self) -> &mut W {
        &mut self.inner
    }

    /// Returns the wrapped writer. Input not yet compressed, and compressed
    /// bytes not yet written, are lost: call `shutdown` first.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.inner
    }
}

impl<W: AsyncWrite + Unpin> ZstdEncoder<W> {
    /// Writes the staged compressed bytes to `inner`.
    fn poll_drain(&mut self, cx: &mut Context<'_>, remaining: &mut usize) -> Poll<io::Result<()>> {
        while self.written < self.filled {
            ready!(Self::poll_step(cx, remaining));
            let pending = self.filled - self.written;
            match Pin::new(&mut self.inner).poll_write(cx, &self.staged[self.written..self.filled])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                Poll::Ready(Ok(n)) if n > pending => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("writer reported {n} bytes written for {pending}"),
                    )));
                }
                Poll::Ready(Ok(n)) => self.written += n,
            }
        }
        self.written = 0;
        self.filled = 0;
        Poll::Ready(Ok(()))
    }

    /// Charges one codec or wrapped-writer call to the enclosing public poll.
    fn poll_step(cx: &Context<'_>, remaining: &mut usize) -> Poll<()> {
        if *remaining == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        *remaining -= 1;
        Poll::Ready(())
    }

    /// Stages what one codec call produced.
    fn stage(&mut self, output_written: usize) {
        self.written = 0;
        self.filled = output_written;
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ZstdEncoder<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Refused from the first `poll_shutdown`, even while it is still
        // draining staged bytes and has not reached the encoder yet.
        if this.finishing {
            return Poll::Ready(Err(encode_error(StreamEncodeError::Finished)));
        }
        let mut remaining = POLL_STEPS;
        loop {
            match this.poll_drain(cx, &mut remaining) {
                Poll::Ready(Ok(())) => {}
                other => return other.map_ok(|()| 0),
            }
            ready!(Self::poll_step(cx, &mut remaining));
            let progress = this
                .encoder
                .encode(buf, &mut this.staged)
                .map_err(encode_error)?;
            this.stage(progress.output_written);
            if progress.input_read > 0 || buf.is_empty() {
                return Poll::Ready(Ok(progress.input_read));
            }
            if progress.output_written == 0 {
                return Poll::Ready(Err(io::Error::other(
                    "zstd encoder accepted no input into an empty staging buffer",
                )));
            }
            // The encoder emitted the rest of an earlier frame and took no
            // input: write that out, then offer the input again.
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut remaining = POLL_STEPS;
        loop {
            match this.poll_drain(cx, &mut remaining) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            if this.finishing {
                break;
            }
            ready!(Self::poll_step(cx, &mut remaining));
            let progress = this.encoder.flush(&mut this.staged).map_err(encode_error)?;
            this.stage(progress.output_written);
            if progress.output_written == 0 {
                break;
            }
        }
        ready!(Self::poll_step(cx, &mut remaining));
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.finishing = true;
        let mut remaining = POLL_STEPS;
        loop {
            match this.poll_drain(cx, &mut remaining) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
            if this.finished {
                break;
            }
            ready!(Self::poll_step(cx, &mut remaining));
            let progress = this.encoder.finish(&mut this.staged);
            this.stage(progress.output_written);
            if progress.status == StreamStatus::Finished {
                this.finished = true;
            } else if progress.output_written == 0 {
                return Poll::Ready(Err(io::Error::other(
                    "zstd encoder made no progress finishing the stream",
                )));
            }
        }
        ready!(Self::poll_step(cx, &mut remaining));
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Shows the wrapped writer and buffer sizes, never buffered data.
impl<W: fmt::Debug> fmt::Debug for ZstdEncoder<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZstdEncoder")
            .field("inner", &self.inner)
            .field("encoder", &self.encoder)
            .field("staged", &(self.filled - self.written))
            .field("finishing", &self.finishing)
            .field("finished", &self.finished)
            .finish()
    }
}

/// Decompresses the Zstandard frames it reads from the wrapped
/// [`AsyncRead`], within explicit [`DecodeLimits`]. See the
/// [module documentation](crate::compression::zstd).
pub struct ZstdDecoder<R> {
    reader: CodecReader<R, StreamDecoder>,
}

/// Reads a plaintext source and yields independent Zstandard frames. Use this
/// when an upload, copier or protocol accepts a reader as its input.
///
/// The first compressed bytes become available when one frame fills or the
/// source returns EOF. Use a smaller frame size for a source with infrequent
/// writes. An empty source yields one valid empty frame. Read through EOF to
/// receive the final frame. Dropping a read future preserves progress as long
/// as the adapter is retained.
///
/// ```
/// use asupersync::compression::zstd::{DecodeLimits, ZstdDecoder, ZstdEncoderReader};
/// use asupersync::io::AsyncReadExt;
/// use asupersync::runtime::RuntimeBuilder;
///
/// let runtime = RuntimeBuilder::current_thread().build().unwrap();
/// runtime.block_on(async {
///     let input = &b"hello from a reader"[..];
///     let encoded = ZstdEncoderReader::new(input);
///     let mut decoded = ZstdDecoder::new(encoded, DecodeLimits::new(input.len()));
///     let mut recovered = Vec::new();
///     decoded.read_to_end(&mut recovered).await.unwrap();
///     assert_eq!(recovered, input);
/// });
/// ```
pub struct ZstdEncoderReader<R> {
    reader: CodecReader<R, StreamEncoder>,
}

impl<R> ZstdEncoderReader<R> {
    /// Use fast compression with checksums and one-MiB frames.
    #[must_use]
    pub fn new(inner: R) -> Self {
        Self::with_params(inner, EncodeParams::new(Level::Fast), DEFAULT_FRAME_SIZE)
            .expect("the default frame size is in range")
    }

    /// Set the compression parameters and plaintext frame size (1 byte through 8 MiB).
    pub fn with_params(inner: R, params: EncodeParams, frame_size: usize) -> io::Result<Self> {
        let codec = StreamEncoder::new(params, frame_size).map_err(encode_error)?;
        Ok(Self {
            reader: CodecReader::new(inner, codec),
        })
    }

    /// Use the same prepared dictionary for every frame, including the final frame.
    pub fn with_dictionary(
        inner: R,
        params: EncodeParams,
        frame_size: usize,
        dictionary: impl Into<Arc<DictionaryEncoder>>,
    ) -> io::Result<Self> {
        let codec =
            StreamEncoder::with_dictionary(params, frame_size, dictionary).map_err(encode_error)?;
        Ok(Self {
            reader: CodecReader::new(inner, codec),
        })
    }

    /// The plaintext source.
    #[must_use]
    pub fn get_ref(&self) -> &R {
        &self.reader.inner
    }

    /// The wrapped plaintext source. Reading from it directly skips bytes
    /// that would otherwise be included in the encoded stream.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.reader.inner
    }

    /// Returns the plaintext source. Unread compressed output and buffered
    /// plaintext are discarded.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.reader.inner
    }
}

struct CodecReader<R, C> {
    inner: R,
    codec: C,
    /// Source bytes awaiting the codec occupy `input[consumed..filled]`.
    input: Box<[u8]>,
    consumed: usize,
    filled: usize,
    /// The source reached end of file.
    eof: bool,
    /// The stream ended cleanly; every later read returns end of file.
    done: bool,
    /// A substituted input buffer makes the source's progress unknowable.
    read_buffer_replaced: bool,
}

impl<R> ZstdDecoder<R> {
    /// Decompresses what `inner` yields, within `limits`.
    #[must_use]
    pub fn new(inner: R, limits: DecodeLimits) -> Self {
        Self::with_decoder(inner, StreamDecoder::new(limits))
    }

    /// Decompresses frames using `dictionary` as their initial history.
    /// The output limit applies across the entire stream. A nonzero frame
    /// dictionary ID that differs from the supplied ID is an invalid-data error.
    #[must_use]
    pub fn with_dictionary(inner: R, limits: DecodeLimits, dictionary: Dictionary) -> Self {
        Self::with_decoder(inner, StreamDecoder::with_dictionary(limits, dictionary))
    }

    fn with_decoder(inner: R, decoder: StreamDecoder) -> Self {
        Self {
            reader: CodecReader::new(inner, decoder),
        }
    }

    /// The wrapped reader.
    #[must_use]
    pub fn get_ref(&self) -> &R {
        &self.reader.inner
    }

    /// The wrapped reader. Reading from it directly corrupts the stream.
    pub fn get_mut(&mut self) -> &mut R {
        &mut self.reader.inner
    }

    /// Returns the wrapped reader. Compressed bytes already read from it, and
    /// decoded bytes not yet returned, are lost.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.reader.inner
    }
}

impl<R, C> CodecReader<R, C> {
    fn new(inner: R, codec: C) -> Self {
        Self {
            inner,
            codec,
            input: vec![0; STAGING].into_boxed_slice(),
            consumed: 0,
            filled: 0,
            eof: false,
            done: false,
            read_buffer_replaced: false,
        }
    }
}

impl<R: AsyncRead + Unpin, C> CodecReader<R, C> {
    fn check_read_buffer(&self) -> io::Result<()> {
        if self.read_buffer_replaced {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zstd source replaced the read buffer it was given; endpoint effects are unknown",
            ))
        } else {
            Ok(())
        }
    }

    /// Preserve in-place input before interpreting the source's poll status.
    fn poll_refill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.consumed = 0;
        self.filled = 0;
        let start = self.input.as_ptr();
        let offered = self.input.len();
        let mut read = ReadBuf::new(&mut self.input);
        let result = Pin::new(&mut self.inner).poll_read(cx, &mut read);
        if !crate::io::transfer_session::filled_in_place(read.filled(), start, offered) {
            self.read_buffer_replaced = true;
            return Poll::Ready(self.check_read_buffer());
        }
        self.filled = read.filled().len();
        match result {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending if self.filled == 0 => Poll::Pending,
            Poll::Pending | Poll::Ready(Ok(())) => {
                // Only an empty successful read establishes EOF. A pending
                // read with bytes has already made progress we can process.
                self.eof = self.filled == 0;
                Poll::Ready(Ok(()))
            }
        }
    }
}

trait ReadCodec {
    fn process(&mut self, input: &[u8], output: &mut [u8]) -> io::Result<StreamProgress>;
    fn finish(&mut self, output: &mut [u8]) -> io::Result<StreamProgress>;
}

impl ReadCodec for StreamDecoder {
    fn process(&mut self, input: &[u8], output: &mut [u8]) -> io::Result<StreamProgress> {
        self.decode(input, output).map_err(decode_error)
    }

    fn finish(&mut self, output: &mut [u8]) -> io::Result<StreamProgress> {
        StreamDecoder::finish(self, output).map_err(decode_error)
    }
}

impl ReadCodec for StreamEncoder {
    fn process(&mut self, input: &[u8], output: &mut [u8]) -> io::Result<StreamProgress> {
        self.encode(input, output).map_err(encode_error)
    }

    fn finish(&mut self, output: &mut [u8]) -> io::Result<StreamProgress> {
        Ok(StreamEncoder::finish(self, output))
    }
}

impl<R: AsyncRead + Unpin, C: ReadCodec> CodecReader<R, C> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.done || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        self.check_read_buffer()?;
        for _ in 0..POLL_STEPS {
            if self.eof {
                let progress = self.codec.finish(buf.unfilled())?;
                buf.advance(progress.output_written);
                if progress.status == StreamStatus::Finished {
                    self.done = true;
                    return Poll::Ready(Ok(()));
                }
                if progress.output_written > 0 {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(io::Error::other(
                    "zstd codec made no progress at end of stream",
                )));
            }
            let progress = self
                .codec
                .process(&self.input[self.consumed..self.filled], buf.unfilled())?;
            self.consumed += progress.input_read;
            buf.advance(progress.output_written);
            if progress.output_written > 0 {
                return Poll::Ready(Ok(()));
            }
            if progress.input_read > 0 || progress.status == StreamStatus::FrameFinished {
                continue;
            }
            if self.consumed < self.filled {
                return Poll::Ready(Err(io::Error::other(
                    "zstd codec made no progress with input pending",
                )));
            }
            match self.poll_refill(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ZstdDecoder<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().reader.poll_read(cx, buf)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for ZstdEncoderReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().reader.poll_read(cx, buf)
    }
}

/// Shows the wrapped reader and buffer sizes, never buffered data.
impl<R: fmt::Debug> fmt::Debug for ZstdDecoder<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZstdDecoder")
            .field("inner", &self.reader.inner)
            .field("decoder", &self.reader.codec)
            .field("buffered", &(self.reader.filled - self.reader.consumed))
            .field("eof", &self.reader.eof)
            .field("done", &self.reader.done)
            .field("read_buffer_replaced", &self.reader.read_buffer_replaced)
            .finish()
    }
}

impl<R: fmt::Debug> fmt::Debug for ZstdEncoderReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZstdEncoderReader")
            .field("inner", &self.reader.inner)
            .field("encoder", &self.reader.codec)
            .field("buffered", &(self.reader.filled - self.reader.consumed))
            .field("done", &self.reader.done)
            .finish_non_exhaustive()
    }
}
