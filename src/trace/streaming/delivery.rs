//! Resumable delivery of verified replay records to a trace evidence sink.

use super::{
    EvidenceSinkDecision, StreamingReplayError, TraceEvidenceChunk, TraceEvidenceSink,
    encode_evidence_record,
};
use crate::trace::verified::{
    VerifiedReplayPrefixCheckpoint, VerifiedTraceError, VerifiedTraceReader,
};
use std::num::NonZeroUsize;

/// A source or sink failure during verified evidence delivery.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceDeliveryError {
    /// The verified source could not supply the next chunk.
    #[error(transparent)]
    Source(#[from] VerifiedTraceError),
    /// An event exceeded the chunk limit, encoding failed, or the sink returned an error.
    #[error(transparent)]
    Stream(#[from] StreamingReplayError),
    /// Chunk preparation previously failed. Resume from the acknowledged checkpoint.
    #[error("evidence delivery stopped after a source or encoding error")]
    PreparationFailed,
}

/// Delivers one bounded chunk per call.
///
/// Only sink acceptance advances the exported checkpoint. Read-ahead,
/// backpressure, closure and sink errors leave the last acknowledged
/// checkpoint available for restart.
///
/// A live session retains its pending chunk and up to one encoded look-ahead
/// record. Retrying a refused chunk presents identical bytes and the same
/// absolute sequence number. A sink that can commit before returning an error
/// should deduplicate each record by the checkpoint's content digest and the
/// record's absolute sequence, or persist its effects and checkpoint atomically.
/// A different chunk limit on restart can change the record ranges in a chunk.
///
/// Keep the source immutable for the reader's lifetime. The reader verifies the
/// file on open and reads it again for delivery. Detecting a later mutation
/// cannot undo records already accepted by a sink.
///
/// ```no_run
/// # use asupersync::trace::{EvidenceSinkDecision, TraceEvidenceSink, TraceReadLimits,
/// #     VerifiedEvidenceDelivery, VerifiedTraceReader};
/// # use std::num::NonZeroUsize;
/// # fn deliver(sink: &mut impl TraceEvidenceSink) -> Result<(), Box<dyn std::error::Error>> {
/// let limits = TraceReadLimits::new(100_000, 16 * 1024 * 1024);
/// let reader = VerifiedTraceReader::open("run.trace", limits)?;
/// let mut delivery = VerifiedEvidenceDelivery::new(reader, NonZeroUsize::new(65536).unwrap())?;
/// while let Some(decision) = delivery.send_next(sink)? {
///     if decision != EvidenceSinkDecision::Accepted {
///         break;
///     }
/// }
/// let saved = delivery.checkpoint();
/// let reader = VerifiedTraceReader::resume_with_prefix("run.trace", saved, limits)?;
/// # Ok(()) }
/// ```
pub struct VerifiedEvidenceDelivery {
    reader: VerifiedTraceReader,
    acknowledged: VerifiedReplayPrefixCheckpoint,
    chunk_end: VerifiedReplayPrefixCheckpoint,
    limit: NonZeroUsize,
    chunk: Vec<u8>,
    record: Vec<u8>,
    lookahead: Option<usize>,
    failed: bool,
}

impl VerifiedEvidenceDelivery {
    /// Start at the reader's current position, including a resumed position.
    ///
    /// # Errors
    /// Refuses a reader whose last read failed.
    pub fn new(
        reader: VerifiedTraceReader,
        max_chunk_bytes: NonZeroUsize,
    ) -> Result<Self, VerifiedTraceError> {
        let acknowledged = reader.checkpoint_with_prefix()?;
        Ok(Self {
            reader,
            acknowledged,
            chunk_end: acknowledged,
            limit: max_chunk_bytes,
            chunk: Vec::new(),
            record: Vec::new(),
            lookahead: None,
            failed: false,
        })
    }

    /// Content- and prefix-bound position immediately after the last accepted chunk.
    #[must_use]
    pub const fn checkpoint(&self) -> VerifiedReplayPrefixCheckpoint {
        self.acknowledged
    }

    /// Offer exactly one chunk. Returns `None` once all events are accepted.
    /// Backpressure and closure retain the entire chunk for retry or handoff.
    ///
    /// # Errors
    /// A source or framing error stops preparation. Resume a new reader from
    /// [`Self::checkpoint`] after resolving the error. Sink errors retain the
    /// chunk and can be retried on this session.
    pub fn send_next(
        &mut self,
        sink: &mut impl TraceEvidenceSink,
    ) -> Result<Option<EvidenceSinkDecision>, EvidenceDeliveryError> {
        if self.failed {
            return Err(EvidenceDeliveryError::PreparationFailed);
        }
        if self.chunk.is_empty() {
            if let Err(error) = self.prepare_chunk() {
                self.failed = true;
                return Err(error);
            }
            if self.chunk.is_empty() {
                return Ok(None);
            }
        }
        let first = self.acknowledged.position();
        let decision = sink.push_trace_evidence(TraceEvidenceChunk {
            first_sequence: first,
            records: self.chunk_end.position() - first,
            payload: &self.chunk,
        })?;
        if decision == EvidenceSinkDecision::Accepted {
            self.acknowledged = self.chunk_end;
            self.chunk.clear();
        }
        Ok(Some(decision))
    }

    fn prepare_chunk(&mut self) -> Result<(), EvidenceDeliveryError> {
        let limit = self.limit.get();
        loop {
            let len = if let Some(len) = self.lookahead.take() {
                len
            } else {
                let Some(event) = self.reader.next_event()? else {
                    return Ok(());
                };
                encode_evidence_record(&event, &mut self.record, limit)?
            };
            if len > limit.saturating_sub(self.chunk.len()) {
                if self.chunk.is_empty() {
                    return Err(StreamingReplayError::EvidenceRecordTooLarge {
                        actual: len,
                        max: limit,
                    }
                    .into());
                }
                self.lookahead = Some(len);
                return Ok(());
            }
            let payload_len = u32::try_from(self.record.len()).expect("encoder admitted u32 frame");
            self.chunk.extend_from_slice(&payload_len.to_le_bytes());
            self.chunk.extend_from_slice(&self.record);
            self.chunk_end = self.reader.checkpoint_with_prefix()?;
            if self.chunk.len() == limit {
                return Ok(());
            }
        }
    }
}
