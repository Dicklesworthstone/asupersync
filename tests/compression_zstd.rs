//! The async Zstandard adapters on the native runtime (br-asupersync-t1fblr.31).
//!
//! These tests cover:
//! - round trips through a small in-memory pipe, in odd-sized pieces;
//! - frames that the codec's one-shot decoder reads;
//! - every frame of the reference zstd CLI corpus, read back through the
//!   decoder;
//! - explicit decode limits, truncation and garbage;
//! - flush delivering a decodable prefix;
//! - read and write futures dropped mid-stream on the same adapters, with
//!   nothing lost.
#![cfg(feature = "zstd")]
#![allow(missing_docs)]

use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use asupersync::compression::zstd::{
    DecodeError, DecodeLimits, Dictionary, DictionaryEncoder, EncodeParams, Level, MAX_FRAME_SIZE,
    ZstdDecoder, ZstdEncoder,
};
use asupersync::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, duplex};
use asupersync::runtime::{RuntimeBuilder, yield_now};
use futures_lite::future::zip;

/// Text-like bytes: words from a small vocabulary.
fn text(len: usize, seed: u64) -> Vec<u8> {
    const WORDS: [&str; 8] = [
        "region ",
        "obligation ",
        "cancel ",
        "scope ",
        "budget ",
        "trace ",
        "join ",
        "spawn\n",
    ];
    let mut state = seed;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.extend_from_slice(WORDS[usize::try_from(state >> 61).expect("3 bits")].as_bytes());
    }
    out.truncate(len);
    out
}

fn block_on<F: Future>(future: F) -> F::Output {
    RuntimeBuilder::current_thread()
        .build()
        .expect("runtime")
        .block_on(future)
}

/// Compresses `payload` into a `Vec` with frames of `frame_size` bytes.
fn compress(payload: &[u8], frame_size: usize) -> Vec<u8> {
    block_on(async {
        let mut encoder =
            ZstdEncoder::with_params(Vec::new(), EncodeParams::new(Level::Fast), frame_size)
                .expect("frame size");
        encoder.write_all(payload).await.expect("compress");
        encoder.shutdown().await.expect("finish");
        encoder.into_inner()
    })
}

/// Reads `wire` to its end through a decoder with `limits`.
fn decompress(wire: &[u8], limits: DecodeLimits) -> (Vec<u8>, io::Result<usize>) {
    block_on(async {
        let mut decoder = ZstdDecoder::new(wire, limits);
        let mut out = Vec::new();
        let result = decoder.read_to_end(&mut out).await;
        (out, result)
    })
}

fn decode_error(error: &io::Error) -> Option<DecodeError> {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<DecodeError>())
        .copied()
}

/// Never supplies backpressure or wakes the task itself. Any Pending from
/// the encoder must therefore arrange its own wake and preserve progress.
struct ReadyWriter {
    bytes: Vec<u8>,
    max_write: usize,
    writes: usize,
    flushes: usize,
    shutdowns: usize,
}

impl ReadyWriter {
    fn new(max_write: usize) -> Self {
        Self {
            bytes: Vec::new(),
            max_write,
            writes: 0,
            flushes: 0,
            shutdowns: 0,
        }
    }

    fn calls(&self) -> usize {
        self.writes + self.flushes + self.shutdowns
    }
}

impl AsyncWrite for ReadyWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = buf.len().min(this.max_write);
        this.bytes.extend_from_slice(&buf[..written]);
        this.writes += 1;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}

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

fn checked_encoder_poll<T>(
    encoder: &mut ZstdEncoder<ReadyWriter>,
    wakes: &WakeCount,
    cx: &mut Context<'_>,
    poll: impl FnOnce(Pin<&mut ZstdEncoder<ReadyWriter>>, &mut Context<'_>) -> Poll<io::Result<T>>,
) -> Poll<io::Result<T>> {
    let calls_before = encoder.get_ref().calls();
    let wakes_before = wakes.0.load(Ordering::Relaxed);
    let result = poll(Pin::new(&mut *encoder), cx);
    let calls = encoder.get_ref().calls() - calls_before;
    assert!(calls <= 32, "one encoder poll made {calls} writer calls");
    if result.is_pending() {
        assert!(
            wakes.0.load(Ordering::Relaxed) > wakes_before,
            "the always-ready writer cannot wake a yielded encoder"
        );
    }
    result
}

fn finish_encoder_operation<T>(
    encoder: &mut ZstdEncoder<ReadyWriter>,
    wakes: &WakeCount,
    cx: &mut Context<'_>,
    mut poll: impl FnMut(Pin<&mut ZstdEncoder<ReadyWriter>>, &mut Context<'_>) -> Poll<io::Result<T>>,
) -> (T, usize) {
    for pending_polls in 0..10_000 {
        if let Poll::Ready(result) = checked_encoder_poll(encoder, wakes, cx, &mut poll) {
            return (result.expect("encoder operation"), pending_polls);
        }
    }
    panic!("the encoder stopped making progress on an always-ready writer");
}

#[test]
fn encoder_yields_with_one_byte_ready_writes_without_losing_progress() {
    let wakes = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let params = EncodeParams::new(Level::Store);
    let mut encoder =
        ZstdEncoder::with_params(ReadyWriter::new(1), params, 4113).expect("frame size");
    let first = text(4113, 7);
    let second = text(512, 8);
    let third = text(777, 9);
    let mut expected = asupersync_zstd::encode_all(&first, &params);
    assert_eq!(
        expected.len() % 32,
        31,
        "the next write accepts input with the last operation in its poll"
    );

    let (accepted, pending) = finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| {
        enc.poll_write(cx, &first)
    });
    assert_eq!(accepted, first.len());
    assert_eq!(pending, 0, "accepted input must be reported immediately");
    assert_eq!(encoder.get_ref().writes, 0);

    let (accepted, pending) = finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| {
        enc.poll_write(cx, &second)
    });
    assert_eq!(accepted, second.len());
    assert!(pending > 0, "draining the earlier frame must yield");

    let ((), pending) =
        finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| enc.poll_flush(cx));
    assert!(pending > 0, "flushing through partial writes must yield");
    expected.extend_from_slice(&asupersync_zstd::encode_all(&second, &params));
    assert_eq!(
        encoder.get_ref().bytes,
        expected,
        "flush preserves the wire"
    );

    let (accepted, pending) = finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| {
        enc.poll_write(cx, &third)
    });
    assert_eq!(accepted, third.len());
    assert_eq!(pending, 0);

    let writes_before = encoder.get_ref().writes;
    let shutdown = checked_encoder_poll(&mut encoder, &wakes, &mut cx, |enc, cx| {
        enc.poll_shutdown(cx)
    });
    assert!(shutdown.is_pending());
    assert_eq!(
        encoder.get_ref().writes - writes_before,
        31,
        "the finish codec call and partial writes share the same budget"
    );
    let late = checked_encoder_poll(&mut encoder, &wakes, &mut cx, |enc, cx| {
        enc.poll_write(cx, b"late")
    });
    match late {
        Poll::Ready(Err(error)) => assert_eq!(error.kind(), io::ErrorKind::InvalidInput),
        other => panic!("shutdown must refuse input even while yielding: {other:?}"),
    }

    // Retrying flush during a suspended shutdown drains staged bytes without
    // invoking the codec's now-forbidden flush operation.
    let ((), pending) =
        finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| enc.poll_flush(cx));
    assert!(pending > 0);
    finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| {
        enc.poll_shutdown(cx)
    });
    assert_eq!(encoder.get_ref().flushes, 2);
    assert_eq!(encoder.get_ref().shutdowns, 1);
    expected.extend_from_slice(&asupersync_zstd::encode_all(&third, &params));
    assert_eq!(
        encoder.get_ref().bytes,
        expected,
        "retries preserve every byte"
    );

    let decoded = asupersync_zstd::decode_all(
        &expected,
        &DecodeLimits::new(first.len() + second.len() + third.len()),
    )
    .expect("standard frames");
    assert_eq!(decoded, [first, second, third].concat());
}

#[test]
fn encoder_yields_while_emitting_large_frames_to_a_ready_writer() {
    let payload = text(MAX_FRAME_SIZE, 10);
    let params = EncodeParams::new(Level::Store);
    for operation in ["write", "flush", "shutdown"] {
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        let mut encoder =
            ZstdEncoder::with_params(ReadyWriter::new(usize::MAX), params, MAX_FRAME_SIZE)
                .expect("largest frame size");
        // Write fills a complete frame; flush and shutdown must seal a
        // partial frame themselves. Store prevents text from shrinking.
        let input_len = payload.len() - usize::from(operation != "write");
        let (accepted, pending) =
            finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| {
                enc.poll_write(cx, &payload[..input_len])
            });
        assert_eq!(accepted, input_len);
        assert_eq!(pending, 0);
        assert_eq!(encoder.get_ref().writes, 0);

        let mut poll =
            |enc: Pin<&mut ZstdEncoder<ReadyWriter>>, cx: &mut Context<'_>| match operation {
                "write" => enc.poll_write(cx, b"+"),
                "flush" => enc.poll_flush(cx).map_ok(|()| 0),
                "shutdown" => enc.poll_shutdown(cx).map_ok(|()| 0),
                _ => unreachable!(),
            };
        let first = checked_encoder_poll(&mut encoder, &wakes, &mut cx, &mut poll);
        assert!(
            first.is_pending(),
            "{operation} must yield before draining 8 MiB"
        );
        assert_eq!(
            encoder.get_ref().writes,
            16,
            "{operation} shares 32 operations between codec calls and staging writes"
        );
        let (accepted, _) = finish_encoder_operation(&mut encoder, &wakes, &mut cx, poll);
        assert_eq!(accepted, usize::from(operation == "write"));
        finish_encoder_operation(&mut encoder, &wakes, &mut cx, |enc, cx| {
            enc.poll_shutdown(cx)
        });

        let mut expected = asupersync_zstd::encode_all(&payload[..input_len], &params);
        if operation == "write" {
            expected.extend_from_slice(&asupersync_zstd::encode_all(b"+", &params));
        }
        assert_eq!(
            encoder.get_ref().bytes,
            expected,
            "{operation} changed the wire"
        );
        let decoded = asupersync_zstd::decode_all(
            &expected,
            &DecodeLimits::new(input_len + usize::from(operation == "write")),
        )
        .expect("standard frames after resuming");
        assert_eq!(&decoded[..input_len], &payload[..input_len]);
        let suffix: &[u8] = if operation == "write" { b"+" } else { b"" };
        assert_eq!(&decoded[input_len..], suffix);
    }
}

#[test]
fn round_trip_through_a_small_pipe_in_odd_pieces() {
    let payload = text(600_000, 1);
    let received = block_on(async {
        let (wire_in, wire_out) = duplex(4096);
        // 64 KiB frames: the payload spans ten of them.
        let mut encoder =
            ZstdEncoder::with_params(wire_in, EncodeParams::new(Level::Fast), 64 * 1024)
                .expect("frame size");
        let mut decoder = ZstdDecoder::new(wire_out, DecodeLimits::new(payload.len()));
        let write = async {
            for piece in payload.chunks(1000) {
                encoder.write_all(piece).await?;
            }
            encoder.shutdown().await
        };
        let read = async {
            let mut received = Vec::new();
            let mut piece = [0_u8; 777];
            loop {
                let n = decoder.read(&mut piece).await?;
                if n == 0 {
                    return Ok::<_, io::Error>(received);
                }
                received.extend_from_slice(&piece[..n]);
            }
        };
        let (written, read) = zip(write, read).await;
        written.expect("compress");
        read.expect("decompress")
    });
    assert!(received == payload, "the round trip changed the bytes");
}

/// The wire is plain concatenated Zstandard frames, which the codec's
/// one-shot decoder reads, and it is much smaller than compressible input.
#[test]
fn the_encoder_writes_standard_frames() {
    let payload = text(300_000, 2);
    let wire = compress(&payload, 100_000);
    assert_eq!(&wire[..4], &[0x28, 0xb5, 0x2f, 0xfd], "a Zstandard frame");
    assert!(wire.len() < payload.len() / 4, "{} bytes", wire.len());
    let decoded = asupersync_zstd::decode_all(&wire, &DecodeLimits::new(payload.len()))
        .expect("one-shot decode");
    assert!(decoded == payload);
}

/// Every frame of the reference zstd 1.5.7 CLI corpus (levels, checksums,
/// long windows, block sizes) reads back to its recorded length and XXH64.
#[test]
fn the_decoder_reads_reference_cli_frames() {
    let corpus = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asupersync-zstd/tests/vectors/frames_zstd_cli.txt"
    ));
    let mut frames = 0;
    for line in corpus.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let length: usize = fields[1].parse().expect("length");
        let digest = u64::from_str_radix(fields[2], 16).expect("xxh64");
        let wire: Vec<u8> = (0..fields[3].len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&fields[3][at..at + 2], 16).expect("hex"))
            .collect();
        let (out, result) = decompress(&wire, DecodeLimits::new(length));
        assert_eq!(result.ok(), Some(length), "{}", fields[0]);
        assert_eq!(asupersync_zstd::xxh64(&out, 0), digest, "{}", fields[0]);
        frames += 1;
    }
    assert_eq!(frames, 264, "the whole corpus");
}

#[test]
fn an_empty_stream_round_trips_and_no_stream_is_an_error() {
    let wire = compress(b"", 1024);
    assert!(!wire.is_empty(), "an empty stream is still one frame");
    let (out, result) = decompress(&wire, DecodeLimits::new(0));
    assert_eq!(result.ok(), Some(0));
    assert!(out.is_empty());

    let (_, result) = decompress(b"", DecodeLimits::new(1024));
    let error = result.expect_err("no frame at all");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(decode_error(&error), Some(DecodeError::Truncated));
}

#[test]
fn the_decoder_stops_at_its_limits() {
    let payload = text(100_000, 3);
    let wire = compress(&payload, 1 << 20);

    let (out, result) = decompress(&wire, DecodeLimits::new(50_000));
    let error = result.expect_err("over the output limit");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(decode_error(&error), Some(DecodeError::OutputTooLarge));
    assert!(out.len() <= 50_000, "{} bytes delivered", out.len());

    // The frame declares a window of its content size, over 64 KiB.
    let narrow = DecodeLimits::new(payload.len()).with_max_window(64 * 1024);
    let (out, result) = decompress(&wire, narrow);
    assert_eq!(
        result.map_err(|error| decode_error(&error)).err(),
        Some(Some(DecodeError::WindowTooLarge))
    );
    assert!(out.is_empty(), "nothing is decoded from a refused frame");
}

#[test]
fn truncated_corrupt_and_trailing_garbage_streams_fail() {
    let payload = text(50_000, 4);
    let wire = compress(&payload, 1 << 20);
    let limits = DecodeLimits::new(payload.len());

    let (_, result) = decompress(&wire[..wire.len() / 2], limits);
    let error = result.expect_err("truncated");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);

    let (_, result) = decompress(b"plainly not a zstd frame", limits);
    let error = result.expect_err("garbage");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(decode_error(&error), Some(DecodeError::BadMagic));

    let mut trailing = wire.clone();
    trailing.extend_from_slice(b"junk");
    let (_, result) = decompress(&trailing, limits);
    let error = result.expect_err("trailing garbage");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);

    let mut flipped = wire;
    let middle = flipped.len() / 2;
    flipped[middle] ^= 0x55;
    let (_, result) = decompress(&flipped, limits);
    assert!(result.is_err(), "a corrupted frame is refused");
}

/// `flush` seals a frame, so the reader gets everything written so far while
/// the writer stays open. Writes after `shutdown` are refused.
#[test]
fn flush_delivers_a_decodable_prefix_and_shutdown_ends_input() {
    block_on(async {
        let (wire_in, wire_out) = duplex(64 * 1024);
        let mut encoder = ZstdEncoder::new(wire_in);
        let mut decoder = ZstdDecoder::new(wire_out, DecodeLimits::new(1024));

        encoder.write_all(b"first ").await.expect("write");
        encoder.flush().await.expect("flush");
        let mut first = [0_u8; 6];
        decoder
            .read_exact(&mut first)
            .await
            .expect("read the flushed frame");
        assert_eq!(&first, b"first ");

        encoder.write_all(b"second").await.expect("write");
        encoder.shutdown().await.expect("shutdown");
        let error = encoder
            .write(b"late")
            .await
            .expect_err("a write after shutdown");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        encoder
            .shutdown()
            .await
            .expect("a second shutdown is harmless");

        let mut rest = Vec::new();
        decoder.read_to_end(&mut rest).await.expect("read the rest");
        assert_eq!(rest, b"second");
    });
}

#[test]
fn dictionary_frames_cross_a_fragmented_pipe_and_flush_before_shutdown() {
    let trained = include_bytes!("../asupersync-zstd/tests/vectors/dictionary_v1.zdict");
    let dictionary = Dictionary::parse(trained, trained.len()).unwrap();
    let prepared = Arc::new(DictionaryEncoder::new(dictionary.clone()));
    let first =
        b"job=013 region=02 stream=object/17 action=commit stage=finalizing sequence=000027";
    let second = first.repeat(3);
    block_on(async {
        let (wire_in, wire_out) = duplex(13);
        let mut encoder = ZstdEncoder::with_dictionary(
            wire_in,
            EncodeParams::new(Level::DoubleFast),
            61,
            Arc::clone(&prepared),
        )
        .unwrap();
        let limits = DecodeLimits::new(first.len() + second.len());
        let mut decoder = ZstdDecoder::with_dictionary(wire_out, limits, dictionary);
        let mut prefix = vec![0; first.len()];
        let (write, read) = zip(
            async {
                for piece in first.chunks(7) {
                    encoder.write_all(piece).await?;
                }
                encoder.flush().await
            },
            decoder.read_exact(&mut prefix),
        )
        .await;
        write.unwrap();
        read.unwrap();
        assert_eq!(prefix.as_slice(), first);

        let mut suffix = Vec::new();
        let (write, read) = zip(
            async {
                for piece in second.chunks(5) {
                    encoder.write_all(piece).await?;
                }
                encoder.shutdown().await
            },
            decoder.read_to_end(&mut suffix),
        )
        .await;
        write.unwrap();
        read.unwrap();
        assert_eq!(suffix, second);
    });
}

#[test]
fn dictionary_adapters_enforce_frame_bounds_ids_and_cumulative_output() {
    let trained = include_bytes!("../asupersync-zstd/tests/vectors/dictionary_v1.zdict");
    let dictionary = Dictionary::parse(trained, trained.len()).unwrap();
    let prepared = Arc::new(DictionaryEncoder::new(dictionary.clone()));
    let params = EncodeParams::new(Level::Fast);
    assert_eq!(
        ZstdEncoder::with_dictionary(Vec::<u8>::new(), params, 0, Arc::clone(&prepared))
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput,
    );
    let record = b"job=013 region=02 stream=object/17 action=commit";
    let wire = prepared.encode_all(record, &params).repeat(2);
    let mut mismatched = trained.to_vec();
    mismatched[4] ^= 1;
    let other = Dictionary::parse(&mismatched, mismatched.len()).unwrap();
    block_on(async {
        for (dict, limit, expected) in [
            (
                other,
                record.len() * 2,
                DecodeError::Malformed("frame dictionary ID mismatch"),
            ),
            (
                dictionary,
                record.len() * 2 - 1,
                DecodeError::OutputTooLarge,
            ),
        ] {
            let mut decoder =
                ZstdDecoder::with_dictionary(wire.as_slice(), DecodeLimits::new(limit), dict);
            let error = decoder.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(decode_error(&error), Some(expected));
        }
    });
}

/// A shutdown dropped while it still drains earlier frames already ends the
/// input: a write after it is refused at once, not queued behind the drain.
#[test]
fn a_write_after_an_interrupted_shutdown_is_refused() {
    block_on(async {
        // Nobody reads the pipe, so the compressed frames cannot drain.
        let (wire_in, _wire_out) = duplex(256);
        let mut encoder = ZstdEncoder::with_params(wire_in, EncodeParams::new(Level::Store), 4096)
            .expect("frame size");
        let payload = text(4096, 6);
        let accepted = {
            let mut write = pin!(encoder.write(&payload));
            poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await
        };
        assert!(
            matches!(accepted, Poll::Ready(Ok(4096))),
            "a full frame is accepted and staged: {accepted:?}"
        );
        let shutdown = {
            let mut shutdown = pin!(encoder.shutdown());
            poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx))).await
        };
        assert!(shutdown.is_pending(), "the staged frame cannot drain");
        let late = {
            let mut write = pin!(encoder.write(b"late"));
            poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await
        };
        match late {
            Poll::Ready(Err(error)) => assert_eq!(error.kind(), io::ErrorKind::InvalidInput),
            other => panic!("a write after shutdown must be refused at once: {other:?}"),
        }
    });
}

/// Every write and read future is polled once and dropped whenever it is
/// still pending, then the operation is retried on the same adapter. The
/// pipe is tiny, so both sides are pending often. Nothing may be lost or
/// repeated.
#[test]
fn dropped_reads_and_writes_lose_nothing() {
    let payload = text(300_000, 5);
    let (received, dropped_writes, dropped_reads) = block_on(async {
        let (wire_in, wire_out) = duplex(256);
        let mut encoder =
            ZstdEncoder::with_params(wire_in, EncodeParams::new(Level::Fast), 32 * 1024)
                .expect("frame size");
        let mut decoder = ZstdDecoder::new(wire_out, DecodeLimits::new(payload.len()));
        let write = async {
            let mut dropped = 0_usize;
            let mut offset = 0;
            while offset < payload.len() {
                let end = (offset + 5000).min(payload.len());
                let step = {
                    let mut write = pin!(encoder.write(&payload[offset..end]));
                    poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await
                };
                match step {
                    Poll::Ready(written) => offset += written.expect("write"),
                    Poll::Pending => {
                        dropped += 1;
                        yield_now().await;
                    }
                }
            }
            loop {
                let step = {
                    let mut shutdown = pin!(encoder.shutdown());
                    poll_fn(|cx| Poll::Ready(shutdown.as_mut().poll(cx))).await
                };
                match step {
                    Poll::Ready(done) => {
                        done.expect("shutdown");
                        return dropped;
                    }
                    Poll::Pending => {
                        dropped += 1;
                        yield_now().await;
                    }
                }
            }
        };
        let read = async {
            let mut dropped = 0_usize;
            let mut received = Vec::new();
            let mut piece = [0_u8; 1000];
            loop {
                let step = {
                    let mut read = pin!(decoder.read(&mut piece));
                    poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await
                };
                match step {
                    Poll::Ready(read) => {
                        let n = read.expect("read");
                        if n == 0 {
                            return (received, dropped);
                        }
                        received.extend_from_slice(&piece[..n]);
                    }
                    Poll::Pending => {
                        dropped += 1;
                        yield_now().await;
                    }
                }
            }
        };
        let (dropped_writes, (received, dropped_reads)) = zip(write, read).await;
        (received, dropped_writes, dropped_reads)
    });
    assert!(
        received == payload,
        "dropped futures lost or repeated bytes"
    );
    assert!(
        dropped_writes > 0,
        "no write future was dropped while pending"
    );
    assert!(
        dropped_reads > 0,
        "no read future was dropped while pending"
    );
}

#[test]
fn encoder_reader_produces_independent_dictionary_frames_on_demand() {
    use asupersync::compression::zstd::ZstdEncoderReader;
    use asupersync::io::{AsyncRead, ReadBuf};

    let trained = include_bytes!("../asupersync-zstd/tests/vectors/dictionary_v1.zdict");
    let dictionary = Dictionary::parse(trained, trained.len()).unwrap();
    let prepared = Arc::new(DictionaryEncoder::new(dictionary.clone()));
    let params = EncodeParams::new(Level::Fast);
    let record = &trained[trained.len() - 73..];
    let input = [record, record, &record[..17]].concat();
    for plain in [input.as_slice(), &[]] {
        let mut reader =
            ZstdEncoderReader::with_dictionary(plain, params, record.len(), Arc::clone(&prepared))
                .unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut empty = ReadBuf::new(&mut []);
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut empty),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(*reader.get_ref(), plain);

        let mut wire = Vec::new();
        loop {
            let mut byte = [0; 2];
            let mut out = ReadBuf::new(&mut byte);
            out.put_slice(&[42]);
            match Pin::new(&mut reader).poll_read(&mut cx, &mut out) {
                Poll::Pending => continue,
                Poll::Ready(result) => result.unwrap(),
            }
            assert_eq!(out.filled()[0], 42);
            match out.filled() {
                [_] => break,
                [_, next] => wire.push(*next),
                _ => unreachable!(),
            }
        }
        assert!(reader.into_inner().is_empty());
        let expected = if plain.is_empty() {
            prepared.encode_all(&[], &params)
        } else {
            plain
                .chunks(record.len())
                .flat_map(|part| prepared.encode_all(part, &params))
                .collect()
        };
        assert_eq!(wire, expected);
        assert_eq!(
            asupersync_zstd::decode_all_with_dictionary(
                &wire,
                &DecodeLimits::new(plain.len()),
                &dictionary
            )
            .unwrap(),
            plain
        );
    }
    assert_eq!(
        ZstdEncoderReader::with_params(&b""[..], params, 0)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn encoder_reader_retains_input_across_cancelled_reads_and_source_errors() {
    use asupersync::compression::zstd::ZstdEncoderReader;
    use asupersync::io::{AsyncRead, ReadBuf};

    struct Source(usize);
    impl AsyncRead for Source {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0 += 1;
            match self.0 {
                1 => out.put_slice(b"ab"),
                2 => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                3 => {
                    out.put_slice(b"cd");
                    return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                }
                4 => out.put_slice(b"ef"),
                5 => {}
                _ => panic!("source polled after EOF"),
            }
            Poll::Ready(Ok(()))
        }
    }

    let mut reader = ZstdEncoderReader::new(Source(0));
    let mut cx = Context::from_waker(Waker::noop());
    let mut staging = [0; 3];
    let mut out = ReadBuf::new(&mut staging);
    {
        let read = poll_fn(|cx| Pin::new(&mut reader).poll_read(cx, &mut out));
        assert!(pin!(read).as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(reader.get_ref().0, 2);
    assert!(out.filled().is_empty());
    let Poll::Ready(Err(error)) = Pin::new(&mut reader).poll_read(&mut cx, &mut out) else {
        panic!("expected a retryable source error");
    };
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(out.filled().is_empty());

    let mut wire = Vec::new();
    loop {
        let mut out = ReadBuf::new(&mut staging);
        match Pin::new(&mut reader).poll_read(&mut cx, &mut out) {
            Poll::Pending => continue,
            Poll::Ready(result) => result.unwrap(),
        }
        if out.filled().is_empty() {
            break;
        }
        wire.extend_from_slice(out.filled());
    }
    assert_eq!(reader.get_ref().0, 5);
    assert_eq!(
        asupersync_zstd::decode_all(&wire, &DecodeLimits::new(6)).unwrap(),
        b"abcdef"
    );
}

#[test]
fn encoder_reader_drains_a_complete_frame_before_polling_a_stalled_source_again() {
    use asupersync::compression::zstd::ZstdEncoderReader;
    use asupersync::io::{AsyncRead, ReadBuf};

    struct Source(usize);
    impl AsyncRead for Source {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0 += 1;
            if self.0 == 1 {
                buf.put_slice(b"first");
                Poll::Ready(Ok(()))
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    let params = EncodeParams::new(Level::Store);
    let expected = asupersync_zstd::encode_all(b"first", &params);
    let mut reader = ZstdEncoderReader::with_params(Source(0), params, 5).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut byte = [0];
    for expected_byte in expected {
        let mut out = ReadBuf::new(&mut byte);
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut out),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(out.filled(), &[expected_byte]);
        assert_eq!(reader.get_ref().0, 1);
    }
    let mut out = ReadBuf::new(&mut byte);
    assert!(
        Pin::new(&mut reader)
            .poll_read(&mut cx, &mut out)
            .is_pending()
    );
    assert!(out.filled().is_empty());
    assert_eq!(reader.get_ref().0, 2);
}
