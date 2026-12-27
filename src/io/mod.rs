//! Async I/O traits, adapters, and capability infrastructure.
//!
//! This module provides minimal `AsyncRead` and `AsyncWrite` traits, a safe
//! `ReadBuf` type, and common adapters and extension futures. The design
//! mirrors `std::io` and `futures::io` but is intentionally small and cancel-aware.
//!
//! # I/O Capability Model
//!
//! A task may do I/O when its context has the I/O capability
//! (`cx.capabilities().io`). The entry points for sockets, files, processes and
//! the standard streams ask for it, and without it they refuse with
//! [`IoCapabilityDenied`](crate::cx::IoCapabilityDenied).
//!
//! An [`IoCap`] is not that permission. It is a provider of I/O that does not go
//! to the operating system: virtual I/O in the lab (see [`LabIoCap`]), or an
//! interface of the browser such as `fetch`. A native task has none; its I/O
//! goes through the reactor and the blocking pool of its runtime.
//!
//! # What can outlive a task
//!
//! - The reactors (epoll, kqueue, IOCP, the polls of io_uring, the browser) only
//!   report that a source is ready. The task then makes an ordinary system call
//!   with its own buffer. No such operation outlives the task, so its region has
//!   nothing to wait for and keeps no obligation.
//! - A blocking call on the pool, as of `fs::File`, owns its buffer and runs to
//!   its end once it has begun, also when its future is dropped. A region waits
//!   for it only if it was started through `fs::scoped::ScopedFs`.
//! - `fs::uring::IoUringFile` (Linux, feature `io-uring`) lends the buffer of a
//!   read or a write to the kernel. The region of the task finishes closing only
//!   after the kernel has completed the operation.
//!
//! # Cancel Safety
//!
//! ## Read operations
//! - `poll_read` is cancel-safe (partial data is discarded by the caller).
//! - `read_exact` is **not** cancel-safe (partial state is retained).
//! - `ReadExactSession::run` retains the filled prefix and offset across future
//!   drop and cooperative cancellation; keep the session to resume safely.
//! - `ReadExactVectoredSession::run` retains the same progress across a caller's
//!   scatter-buffer plan without concatenating destinations.
//! - `read_to_end` is cancel-safe (collected bytes remain in the buffer).
//! - `read_to_string` is **not** fully cancel-safe (bytes are preserved, but a partial UTF-8 sequence at the end may be lost if cancelled).
//! - `read_line` is cancel-safe for bytes already appended to the `String`; a
//!   trailing partial UTF-8 code point buffered internally is only preserved
//!   across polls, not across drop.
//!
//! ## Write operations
//! - `poll_write` is cancel-safe (partial writes are OK).
//! - `write_all` is **not** cancel-safe (partial writes may occur).
//! - `WriteAllSession::run` retains the accepted offset across future drop and
//!   cancellation, so retry sends only the remaining suffix, without duplication.
//! - `WriteAllVectoredSession::run` retains slice and byte offsets for header/body
//!   and other scatter/gather writes without concatenating the source payloads.
//! - `WritePermit` is cancel-safe (uncommitted data is discarded on drop).
//! - `flush` and `shutdown` are cancel-safe (can retry).
//!
//! ## Copy operations
//! - `copy` is **not drop-cancel-safe**: a dropped future can discard private
//!   read-ahead after the source advanced and before the writer committed it.
//! - `copy_buf` is drop-cancel-safe: it consumes caller-owned buffered input
//!   only after the corresponding write commits.
//! - `copy_with_progress` reports committed progress accurately but is **not
//!   drop-cancel-safe** for the same private-read-ahead reason as `copy`.
//! - `copy_bidirectional` is **not drop-cancel-safe**: either direction can
//!   discard one private buffer while its peer writer is pending.
//!
//! - `CopySession::run` and `BidirectionalCopySession::run` retain read-ahead
//!   and committed progress in their caller-owned sessions when a run is dropped.
//!   Retain the session, or extract its endpoints AND pending bytes for recovery.
//!
//! The unbuffered futures separately perform a bounded best-effort drain when
//! cooperative `Cx` cancellation is observed on a later poll. A race/select
//! that drops the future without polling it again cannot run that drain.
//!
//! # In-memory pipes and standard streams
//!
//! [`duplex()`] returns two connected [`DuplexStream`]s. Bytes written to one
//! are read from the other, through a buffer of at most `max_buf_size` bytes
//! per direction, and a full buffer makes the writer wait, as on a socket.
//! Closing follows a socket's half-close: once one end shuts down or is
//! dropped, the other reads what is buffered and then end-of-file, and a
//! write to an end whose peer is gone fails with `BrokenPipe`.
//!
//! [`stdin()`], [`stdout()`] and [`stderr()`] run each blocking call off the
//! async workers (on the runtime's blocking pool, or on a dedicated thread
//! when there is none): the standard streams cannot be made non-blocking
//! without changing them for every process that shares them. A read in flight
//! belongs to its [`Stdin`] handle, so a cancelled read loses no input as long
//! as the handle is kept.

#[cfg(feature = "full-runtime")]
pub mod browser_storage;
pub mod browser_stream;
mod buf_reader;
mod buf_stream;
mod buf_writer;
pub mod cap;
#[cfg(test)]
mod cap_tests;
mod copy;
pub mod copy_session;
mod duplex;
pub mod ext;
mod lines;
mod owned_split;
mod read;
mod read_buf;
mod read_line;
mod seek;
mod split;
#[cfg(not(target_arch = "wasm32"))]
mod stdio;
mod stream_adapters;
pub mod transfer_session;
mod write;
mod write_permit;

pub use copy::{
    AsyncBufRead, Copy, CopyBidirectional, CopyBuf, CopyWithProgress, copy, copy_bidirectional,
    copy_buf, copy_with_progress,
};
pub use copy_session::{
    BidirectionalCopyProgress, BidirectionalCopySession, CopySession, CopySessionProgress,
};
pub use duplex::{DuplexStream, duplex};
pub use ext::{
    AsyncReadExt, AsyncReadVectoredExt, Read, ReadBufFuture, ReadExact, ReadI8, ReadToEnd,
    ReadToString, ReadU8, ReadVectored,
};
pub use ext::{AsyncSeekExt, Seek};
pub use ext::{
    AsyncWriteExt, Buf, Flush, Shutdown, Write, WriteAll, WriteAllBuf, WriteBuf, WriteI8, WriteU8,
    WriteVectored,
};
pub use owned_split::{OwnedReadHalf, OwnedReuniteError, OwnedWriteHalf, split_owned};
pub use read::{AsyncRead, AsyncReadVectored, Chain, Take};
pub use read_buf::ReadBuf;
pub use seek::AsyncSeek;
pub use split::{ReadHalf, SplitStream, WriteHalf, split};
#[cfg(not(target_arch = "wasm32"))]
pub use stdio::{Stderr, Stdin, Stdout, stderr, stdin, stdout};
pub use stream_adapters::{ReaderStream, SinkWriter, StreamReader};
pub use transfer_session::{
    ReadExactSession, ReadExactVectoredSession, WriteAllSession, WriteAllVectoredSession,
};
pub use write::{AsyncWrite, AsyncWriteVectored};
pub use write_permit::WritePermit;

#[cfg(feature = "full-runtime")]
pub use browser_storage::{
    BrowserStorageAdapter, BrowserStorageError, StorageEvent, StorageEventOutcome,
};
pub use browser_stream::{
    BackpressureStrategy, BrowserBroadcastChannel, BrowserMessageChannel,
    BrowserMessageChannelPair, BrowserMessageError, BrowserMessagePayload, BrowserMessagePort,
    BrowserMessageState, BrowserReadableStream, BrowserStreamConfig, BrowserStreamError,
    BrowserStreamIoCap, BrowserStreamState, BrowserWritableStream, StreamStats,
};
#[cfg(target_arch = "wasm32")]
pub use browser_stream::{WasmReadableStreamSource, WasmWritableStreamSink};
pub use buf_reader::BufReader;
pub use buf_stream::BufStream;
pub use buf_writer::BufWriter;
pub use cap::{
    BrowserEntropyIoCap, BrowserFetchIoCap, BrowserHostApiIoCap, BrowserStorageIoCap,
    BrowserTimeIoCap, BrowserTransportAuthority, BrowserTransportCancellationPolicy,
    BrowserTransportIoCap, BrowserTransportKind, BrowserTransportPolicyError,
    BrowserTransportReconnectPolicy, BrowserTransportRequest, BrowserTransportSupport,
    EntropyAuthority, EntropyIoCap, EntropyOperation, EntropyPolicyError, EntropyRequest,
    EntropySourceKind, FetchAuthority, FetchCancellationPolicy, FetchIoCap, FetchMethod,
    FetchPolicyError, FetchRequest, FetchStreamPolicy, FetchTimeoutPolicy, HostApiAuthority,
    HostApiIoCap, HostApiPolicyError, HostApiRequest, HostApiSurface, IoCap, IoNotAvailable,
    LabIoCap, StorageAuthority, StorageBackend, StorageConsistencyPolicy, StorageIoCap,
    StorageOperation, StoragePolicyError, StorageQuotaPolicy, StorageRedactionPolicy,
    StorageRequest, TimeAuthority, TimeIoCap, TimeOperation, TimePolicyError, TimeRequest,
    TimeSourceKind, TransportIoCap,
};
pub use lines::Lines;
pub use read_line::{LineReader, ReadLine, ReadLineCancelSafe, read_line};
pub use std::io::SeekFrom;

#[cfg(all(unix, not(target_arch = "wasm32"), feature = "native-runtime"))]
mod async_fd;

/// Unix-specific I/O: readiness waits for arbitrary file descriptors.
#[cfg(all(unix, not(target_arch = "wasm32"), feature = "native-runtime"))]
pub mod unix {
    pub use super::async_fd::{AsyncFd, AsyncFdReadyGuard, AsyncFdReadyMutGuard, TryIoError};
}

#[cfg(feature = "full-runtime")]
pub mod replay;
#[cfg(feature = "full-runtime")]
pub mod replay_session;

#[cfg(all(feature = "full-runtime", not(target_arch = "wasm32")))]
pub mod replay_archive;

#[cfg(feature = "full-runtime")]
pub mod replay_group;

/// Joint multi-stream, clock, and entropy capture with ordered offline replay.
#[cfg(feature = "full-runtime")]
pub mod replay_group_session;
