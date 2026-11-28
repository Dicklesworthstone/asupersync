//! Ordered decompression of native QUIC source-stream data already read.

use super::{
    AtpFrameCodec, BytesMut, CodecAccept, Cx, Decoder, Frame, QuicTransportError, codec,
    refuse_source_chunk, source_stream_frame_chunk, source_stream_frame_payload,
};
use crate::runtime::spawn_blocking::DrainedBlockingHandle;
use std::collections::VecDeque;
use std::sync::Arc;

pub(super) const MAX_SLOTS: u8 = 4;

pub(super) enum Slot {
    Inline(Frame),
    Running(DrainedBlockingHandle<Result<Vec<u8>, codec::ChunkCodecError>>),
}

impl Slot {
    pub(super) async fn bytes<'a>(
        &'a mut self,
        cx: &Cx,
        accept: &CodecAccept,
        index: u32,
        offset: u64,
        remaining: u64,
        scratch: &'a mut Vec<u8>,
    ) -> Result<&'a [u8], QuicTransportError> {
        match self {
            Self::Inline(frame) => {
                source_stream_frame_chunk(frame, accept, index, offset, remaining, scratch)
            }
            Self::Running(job) => {
                *scratch = job
                    .join_cancellable(cx)
                    .await
                    .map_err(|error| match error {
                        crate::runtime::JoinError::Cancelled(_) => QuicTransportError::Cancelled,
                        error => {
                            QuicTransportError::Frame(format!("join QUIC source decoder: {error}"))
                        }
                    })?
                    .map_err(|error| refuse_source_chunk(error.to_string()))?;
                Ok(scratch)
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Batch(VecDeque<Result<Slot, QuicTransportError>>);

impl Batch {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn pop(&mut self) -> Result<Slot, QuicTransportError> {
        self.0.pop_front().expect("batch holds the first frame")
    }

    /// Submit at most the negotiated number of slots, stopping before the next entry.
    /// A partial header or payload stays in the framing codec for the next read.
    pub(super) fn fill(
        &mut self,
        cx: &Cx,
        mut frame: Frame,
        frames: &mut AtpFrameCodec,
        pending: &mut BytesMut,
        accept: &CodecAccept,
        index: u32,
        mut offset: u64,
        mut remaining: u64,
    ) {
        debug_assert!(self.is_empty());
        let depth = usize::from(accept.decode_slots.clamp(1, MAX_SLOTS));
        if depth == 1 {
            self.0.push_back(Ok(Slot::Inline(frame)));
            return;
        }
        loop {
            let Some(record) = frame
                .header
                .extensions
                .get(&codec::CHUNK_CODEC_EXTENSION)
                .and_then(|bytes| codec::ChunkCodec::from_bytes(bytes))
            else {
                self.0.push_back(Ok(Slot::Inline(frame)));
                break;
            };
            let len = u64::from(record.raw_len);
            if record.codec != accept.codec
                || len == 0
                || len > remaining.min(u64::from(accept.max_chunk_raw))
                || !source_stream_frame_payload(&frame, index, offset)
                    .is_ok_and(|p| p.len() as u64 <= u64::from(accept.max_chunk_raw))
            {
                // Preserve the ordinary decoder's error and its order relative
                // to earlier workers. No work ahead uses this frame's geometry.
                self.0.push_back(Ok(Slot::Inline(frame)));
                break;
            }
            let shared = Arc::new(frame);
            let source = Arc::clone(&shared);
            let accepted = *accept;
            let job = cx.spawn_blocking_drained(move |_| {
                // Both the prefix and extension belong to the validated immutable frame.
                let mut raw = Vec::new();
                codec::decompress_chunk(
                    &source.header.extensions[&codec::CHUNK_CODEC_EXTENSION],
                    Some(&accepted),
                    remaining,
                    &source.payload()[12..],
                    &mut raw,
                )?;
                Ok(raw)
            });
            let Ok(job) = job else {
                self.0
                    .push_back(Ok(Slot::Inline(Arc::unwrap_or_clone(shared))));
                break;
            };
            self.0.push_back(Ok(Slot::Running(job)));
            remaining -= len;
            offset += len;
            if remaining == 0 || self.0.len() == depth {
                break;
            }
            match frames.decode(pending) {
                Ok(Some(next)) => frame = next,
                Ok(None) => break,
                Err(error) => {
                    self.0
                        .push_back(Err(QuicTransportError::Frame(error.to_string())));
                    break;
                }
            }
        }
    }
}

#[cfg(all(test, feature = "zstd", not(target_arch = "wasm32")))]
#[path = "native_link_source_decode_tests.rs"]
mod tests;
