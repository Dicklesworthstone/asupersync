//! Request-owned, bounded static-file responses for produced H1/H2 servers.

use super::{
    ByteRange, StaticFiles, etag_matches, guess_mime, open_static_file, parse_ranges,
};
use crate::Cx;
use crate::bytes::Bytes;
use crate::fs::scoped::ScopedFsError;
use crate::http::h1::{HttpError, OutgoingBodySender};
use crate::http::h2::listener::Http2BodySender;
use crate::web::extract::{FromRequestParts, Request};
use crate::web::handler::Handler;
use crate::web::response::{Http1StreamResponder, Http2StreamResponder, Response, StatusCode};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::time::SystemTime;

const RANGE_BOUNDARY: &str = "asupersync_range_boundary";

/// A static-file handler with bounded file reads and transport backpressure.
///
/// Created by [`StaticFiles::streaming_handler`]. Use a Router's
/// `into_http1_produced_handler` / `into_http1_produced_parts`, or its HTTP/2
/// produced-response adapter. An ordinary buffered adapter returns `500`
/// before accessing the filesystem. Only GET and HEAD are accepted.
///
/// Path checks, opening, hashing, and each file read run through the explicit
/// request's [`Cx::scoped_fs`]. A live native runtime, I/O and spawn authority,
/// and a blocking pool are required. Cancellation retains ownership of a
/// started filesystem operation until it retires; no detached reader or
/// background prefetch task is created. Reads stop while the bounded response
/// queue is full. The default is four queued frames of at most 64 KiB, plus
/// one application chunk and the transport's documented retained-DATA bound.
/// Multipart range metadata is bounded by the existing 64-range limit.
///
/// Strong ETags match the buffered handler. This requires a bounded hashing
/// pass before response headers, including HEAD and conditional requests;
/// a successful download reads the requested bytes again. Each selected
/// range is hashed in that first pass and verified before its final chunk is
/// sent. Size/mtime changes also fail closed. Replace deployed assets
/// atomically: an open descriptor is not a filesystem snapshot, and mutable
/// files may yield a failed stream after a visible prefix. The advertised
/// length never grows, and premature EOF never becomes successful completion.
///
/// Cache headers, MIME detection, validators, and single/multipart byte ranges
/// follow [`StaticFiles::handler`]. HEAD ignores Range and describes the full
/// selected representation. The streaming transport owns framing, so
/// custom Content-Length, Transfer-Encoding, and Trailer headers are ignored.
#[derive(Debug, Clone)]
pub struct StreamingStaticFilesHandler {
    config: StaticFiles,
    capacity: NonZeroUsize,
    chunk_size: NonZeroUsize,
}

impl StaticFiles {
    /// Serve static assets without buffering their complete contents.
    ///
    /// See [`StreamingStaticFilesHandler`] for required produced-server wiring,
    /// cancellation ownership, strong-ETag I/O cost, and concurrency limits.
    /// The existing [`Self::handler`] remains the buffered compatibility API.
    ///
    /// ```no_run
    /// use asupersync::web::{Router, static_files::StaticFiles};
    ///
    /// let files = StaticFiles::new("./public").streaming_handler();
    /// let router = Router::new().nest("/static", Router::new().fallback(files));
    /// let handler = router.into_http1_produced_handler();
    /// // Supply `handler` to Http1StreamingServer::with_config_produced or
    /// // Http1Listener::bind_produced_with_config.
    /// ```
    #[must_use]
    pub fn streaming_handler(&self) -> StreamingStaticFilesHandler {
        StreamingStaticFilesHandler {
            config: self.clone(),
            capacity: NonZeroUsize::new(4).expect("nonzero frame capacity"),
            chunk_size: NonZeroUsize::new(64 * 1024).expect("nonzero file chunk"),
        }
    }
}

impl StreamingStaticFilesHandler {
    /// Bound the number of queued response DATA frames (four by default).
    #[must_use]
    pub fn queue_capacity(mut self, frames: NonZeroUsize) -> Self {
        self.capacity = frames;
        self
    }

    /// Bound each hashing/read allocation and DATA frame (64 KiB by default).
    #[must_use]
    pub fn chunk_size(mut self, bytes: NonZeroUsize) -> Self {
        self.chunk_size = bytes;
        self
    }
}

enum Transport {
    Http1(Http1StreamResponder),
    Http2(Http2StreamResponder),
}

impl Handler for StreamingStaticFilesHandler {
    fn call(&self, cx: &Cx, req: Request) -> Pin<Box<dyn Future<Output = Response> + Send + '_>> {
        let cx = cx.clone();
        Box::pin(async move {
            let head_only = req.method.eq_ignore_ascii_case("HEAD");
            if !head_only && !req.method.eq_ignore_ascii_case("GET") {
                return Response::empty(StatusCode::METHOD_NOT_ALLOWED)
                    .header("allow", "GET, HEAD");
            }
            let transport = if let Ok(responder) = Http1StreamResponder::from_request_parts(&req) {
                Transport::Http1(responder)
            } else if let Ok(responder) = Http2StreamResponder::from_request_parts(&req) {
                Transport::Http2(responder)
            } else {
                return Response::empty(StatusCode::INTERNAL_SERVER_ERROR);
            };
            let conditions = Conditions {
                path: req.path.clone(),
                if_none_match: req.header("if-none-match").map(str::to_owned),
                // Range applies only to GET; HEAD describes the complete
                // selected representation even for an unsatisfiable range.
                if_range: req
                    .header("if-range")
                    .filter(|_| !head_only)
                    .map(str::to_owned),
                range: req.header("range").filter(|_| !head_only).map(str::to_owned),
            };
            let config = self.config.clone();
            let chunk_size = self.chunk_size;
            let prepared = cx
                .scoped_fs()
                .run_io(move |worker| prepare(&worker, &config, conditions, chunk_size.get()))
                .await;
            let Prepared { mut head, source } = match prepared {
                Ok(prepared) => prepared,
                Err(error) => {
                    let status = if cx.is_cancel_requested() {
                        StatusCode::CLIENT_CLOSED_REQUEST
                    } else if matches!(error, ScopedFsError::Io(_)) {
                        StatusCode::INTERNAL_SERVER_ERROR
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    };
                    return Response::empty(status);
                }
            };
            let Some(source) = source else {
                return head;
            };
            let length = source.length;
            let mut registered = match transport {
                Transport::Http1(responder) => responder.with_content_length_and_max_frame_bytes(
                    head.status,
                    self.capacity,
                    chunk_size,
                    length,
                    move |owner, sender| produce(owner, sender, source, chunk_size.get()),
                ),
                Transport::Http2(responder) => {
                    // H2's produced adapter permits representation length on
                    // HEAD only and suppresses the producer entirely there.
                    if head_only {
                        head.set_header("content-length", length.to_string());
                    }
                    responder.streaming(
                        head.status,
                        self.capacity,
                        chunk_size,
                        move |owner, sender| produce(owner, sender, source, chunk_size.get()),
                    )
                }
            };
            if registered.status != head.status {
                return registered;
            }
            registered.headers = head.headers;
            registered.set_cookies = head.set_cookies;
            registered
        })
    }
}

struct Conditions {
    path: String,
    if_none_match: Option<String>,
    if_range: Option<String>,
    range: Option<String>,
}

struct Prepared {
    head: Response,
    source: Option<Source>,
}

impl Prepared {
    fn response(head: Response) -> Self {
        Self { head, source: None }
    }
}

#[derive(Clone, Copy)]
struct FileStamp {
    length: u64,
    modified: Option<SystemTime>,
}

impl FileStamp {
    fn read(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "static asset is not a file",
            ));
        }
        Ok(Self {
            length: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }

    fn check(self, file: &File) -> io::Result<()> {
        let current = Self::read(file)?;
        if current.length != self.length || current.modified != self.modified {
            return Err(changed_file());
        }
        Ok(())
    }
}

struct Source {
    file: File,
    stamp: FileStamp,
    segments: Vec<Segment>,
    length: u64,
}

enum Segment {
    Literal(Bytes),
    File { range: ByteRange, digest: [u8; 32] },
}

fn checkpoint(cx: &Cx) -> io::Result<()> {
    cx.checkpoint()
        .map_err(|error| io::Error::new(io::ErrorKind::Interrupted, error))
}

fn changed_file() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "static asset changed while being served",
    )
}

fn prepare(
    cx: &Cx,
    config: &StaticFiles,
    conditions: Conditions,
    chunk_size: usize,
) -> io::Result<Prepared> {
    checkpoint(cx)?;
    let Some(path) = config.resolve_path(&conditions.path) else {
        return Ok(Prepared::response(Response::empty(StatusCode::NOT_FOUND)));
    };
    let Some(path) = config.validated_current_path(&path) else {
        return Ok(Prepared::response(Response::empty(StatusCode::NOT_FOUND)));
    };
    let Ok(mut file) = open_static_file(&path) else {
        return Ok(Prepared::response(Response::empty(StatusCode::NOT_FOUND)));
    };
    let stamp = FileStamp::read(&file)?;
    if stamp.length > config.max_file_size || stamp.length > usize::MAX as u64 {
        return Ok(Prepared::response(Response::empty(
            StatusCode::PAYLOAD_TOO_LARGE,
        )));
    }
    // Parsing early lets the same hash pass cover every selected range. No
    // range error is published until If-None-Match and If-Range are evaluated.
    let ranges = conditions
        .range
        .as_deref()
        .filter(|value| {
            value
                .trim()
                .split_once('=')
                .is_some_and(|(unit, _)| unit.eq_ignore_ascii_case("bytes"))
        })
        .map(|value| parse_ranges(value, stamp.length));
    let selected = ranges.as_ref().and_then(|ranges| ranges.as_ref().ok());
    let mut range_hashes =
        selected.map_or_else(Vec::new, |ranges| vec![Sha256::new(); ranges.len()]);
    let mut full_hash = Sha256::new();
    let buffer_length = chunk_size.min(stamp.length as usize).max(1);
    let mut buffer = vec![0; buffer_length];
    let mut offset = 0_u64;
    while offset < stamp.length {
        checkpoint(cx)?;
        let count = (stamp.length - offset).min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..count])?;
        full_hash.update(&buffer[..count]);
        if let Some(ranges) = selected {
            for (range, hash) in ranges.iter().zip(&mut range_hashes) {
                let start = (range.start as u64).max(offset);
                let end = (range.end as u64 + 1).min(offset + count as u64);
                if start < end {
                    hash.update(&buffer[(start - offset) as usize..(end - offset) as usize]);
                }
            }
        }
        offset += count as u64;
    }
    checkpoint(cx)?;
    if file.read(&mut buffer[..1])? != 0 {
        return Err(changed_file());
    }
    stamp.check(&file)?;
    let digest: [u8; 32] = full_hash.finalize().into();
    let mut etag = String::with_capacity(66);
    etag.push('"');
    for byte in digest {
        let _ = write!(etag, "{byte:02x}");
    }
    etag.push('"');
    let base = |status| {
        let mut head = config.apply_custom_headers(
            Response::empty(status)
                .header("etag", &etag)
                .header("accept-ranges", "bytes")
                .header("cache-control", format!("public, max-age={}", config.max_age)),
        );
        head.remove_header("content-length");
        head.remove_header("transfer-encoding");
        head.remove_header("trailer");
        head
    };
    if conditions
        .if_none_match
        .as_deref()
        .is_some_and(|value| etag_matches(value, &etag))
    {
        return Ok(Prepared::response(base(StatusCode::NOT_MODIFIED)));
    }
    let ranges = if conditions
        .if_range
        .as_deref()
        .is_some_and(|value| value.trim() != etag)
    {
        None
    } else {
        ranges
    };
    let mime = guess_mime(&path);
    let (head, segments, length) = match ranges {
        None => {
            let segments = if stamp.length == 0 {
                Vec::new()
            } else {
                vec![Segment::File {
                    range: ByteRange {
                        start: 0,
                        end: stamp.length as usize - 1,
                    },
                    digest,
                }]
            };
            (
                base(StatusCode::OK).header("content-type", mime),
                segments,
                stamp.length,
            )
        }
        Some(Err(_)) => {
            return Ok(Prepared::response(
                base(StatusCode::RANGE_NOT_SATISFIABLE)
                    .header("content-range", format!("bytes */{}", stamp.length)),
            ));
        }
        Some(Ok(ranges)) if ranges.len() == 1 => {
            let range = ranges.into_iter().next().expect("one selected range");
            let length = (range.end - range.start + 1) as u64;
            let head = base(StatusCode::PARTIAL_CONTENT)
                .header("content-type", mime)
                .header(
                    "content-range",
                    format!("bytes {}-{}/{}", range.start, range.end, stamp.length),
                );
            let digest = range_hashes.remove(0).finalize().into();
            (head, vec![Segment::File { range, digest }], length)
        }
        Some(Ok(ranges)) => {
            let mut segments = Vec::with_capacity(ranges.len() * 3 + 1);
            let mut length = 0_u64;
            for (range, hash) in ranges.into_iter().zip(range_hashes) {
                let prefix = format!(
                    "--{RANGE_BOUNDARY}\r\nContent-Type: {mime}\r\nContent-Range: bytes {}-{}/{}\r\n\r\n",
                    range.start, range.end, stamp.length,
                );
                length = length
                    .checked_add(prefix.len() as u64)
                    .and_then(|length| length.checked_add((range.end - range.start + 1) as u64))
                    .and_then(|length| length.checked_add(2))
                    .ok_or_else(|| io::Error::other("static range length overflow"))?;
                segments.push(Segment::Literal(Bytes::from(prefix)));
                segments.push(Segment::File {
                    range,
                    digest: hash.finalize().into(),
                });
                segments.push(Segment::Literal(Bytes::from_static(b"\r\n")));
            }
            let ending = format!("--{RANGE_BOUNDARY}--\r\n");
            length = length
                .checked_add(ending.len() as u64)
                .ok_or_else(|| io::Error::other("static range length overflow"))?;
            segments.push(Segment::Literal(Bytes::from(ending)));
            (
                base(StatusCode::PARTIAL_CONTENT).header(
                    "content-type",
                    format!("multipart/byteranges; boundary={RANGE_BOUNDARY}"),
                ),
                segments,
                length,
            )
        }
    };
    Ok(Prepared {
        head,
        source: Some(Source {
            file,
            stamp,
            segments,
            length,
        }),
    })
}

trait Sink: Send {
    fn data<'a>(
        &'a mut self,
        cx: &'a Cx,
        bytes: Bytes,
    ) -> impl Future<Output = Result<(), HttpError>> + Send + 'a;
    fn finish(&mut self, cx: &Cx) -> Result<(), HttpError>;
}

impl Sink for OutgoingBodySender {
    fn data<'a>(
        &'a mut self,
        cx: &'a Cx,
        bytes: Bytes,
    ) -> impl Future<Output = Result<(), HttpError>> + Send + 'a {
        self.send_bytes(cx, bytes)
    }
    fn finish(&mut self, cx: &Cx) -> Result<(), HttpError> {
        Self::finish(self, cx)
    }
}

impl Sink for Http2BodySender {
    fn data<'a>(
        &'a mut self,
        cx: &'a Cx,
        bytes: Bytes,
    ) -> impl Future<Output = Result<(), HttpError>> + Send + 'a {
        self.send_bytes(cx, bytes)
    }
    fn finish(&mut self, cx: &Cx) -> Result<(), HttpError> {
        Self::finish(self, cx)
    }
}

async fn produce<S: Sink>(
    cx: Cx,
    mut sender: S,
    source: Source,
    chunk_size: usize,
) -> Result<S, HttpError> {
    let Source {
        mut file,
        stamp,
        segments,
        ..
    } = source;
    for segment in segments {
        match segment {
            Segment::Literal(bytes) => {
                for offset in (0..bytes.len()).step_by(chunk_size) {
                    sender
                        .data(&cx, bytes.slice(offset..(offset + chunk_size).min(bytes.len())))
                        .await?;
                }
            }
            Segment::File { range, digest } => {
                let mut position = range.start as u64;
                let mut remaining = (range.end - range.start + 1) as u64;
                let mut hash = Sha256::new();
                while remaining > 0 {
                    let count = remaining.min(chunk_size as u64) as usize;
                    let read = cx
                        .scoped_fs()
                        .run_io(move |worker| {
                            checkpoint(&worker)?;
                            stamp.check(&file)?;
                            file.seek(SeekFrom::Start(position))?;
                            let mut bytes = vec![0; count];
                            file.read_exact(&mut bytes)?;
                            checkpoint(&worker)?;
                            stamp.check(&file)?;
                            Ok((file, bytes))
                        })
                        .await
                        .map_err(|error| {
                            if cx.is_cancel_requested() {
                                HttpError::BodyCancelled
                            } else {
                                HttpError::Io(io::Error::other(error.to_string()))
                            }
                        })?;
                    file = read.0;
                    hash.update(&read.1);
                    remaining -= count as u64;
                    position += count as u64;
                    if remaining == 0 {
                        let actual: [u8; 32] = hash.clone().finalize().into();
                        if actual != digest {
                            return Err(HttpError::Io(changed_file()));
                        }
                    }
                    sender.data(&cx, Bytes::from(read.1)).await?;
                }
            }
        }
    }
    sender.finish(&cx)?;
    Ok(sender)
}
