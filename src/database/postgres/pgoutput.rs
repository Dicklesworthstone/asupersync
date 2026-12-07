//! Borrowing decoders for PostgreSQL's `pgoutput` protocol versions 1 through 4.
//!
//! Decode the `data` portion of a replication `XLogData` event, after its WAL
//! envelope has been removed. Names and tuple payloads borrow that buffer;
//! only column and tuple descriptors are allocated. Counts and lengths are
//! checked against available input before allocation. Tuple text remains raw
//! bytes, keeping NULL, an unchanged TOAST value, and empty text distinct.
//!
//! The stateless helpers retain their version-1 contract. [`PgOutputDecoder`]
//! additionally decodes streamed and prepared transactions, retaining the active
//! segment across WAL envelopes so transaction IDs cannot be mistaken for
//! relation IDs. Streamed changes are provisional until Stream Commit; a
//! Stream Abort can discard a whole transaction or one of its subtransactions.
//! The consumer owns relation metadata, transaction assembly, and the decision
//! to acknowledge WAL progress. Version 3 exposes prepared transactions and
//! their later commit or rollback. Version 4 with parallel streaming additionally
//! exposes abort WAL positions and timestamps for caller-managed parallel apply.
//!
//! Wire reference: <https://www.postgresql.org/docs/current/protocol-logicalrep-message-formats.html>.

use super::replication::PgLsn;
use std::fmt;
use std::iter::FusedIterator;

/// A malformed or unsupported `pgoutput` payload.
///
/// Diagnostics expose offsets and format expectations, never row contents.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgOutputError {
    /// A fixed-width field, string terminator, or payload is incomplete.
    Truncated {
        /// Byte offset of the incomplete field.
        offset: usize,
        /// Minimum bytes required at that offset.
        needed: usize,
        /// Bytes actually available at that offset.
        remaining: usize,
    },
    /// A field or segment boundary violates the negotiated representation.
    Invalid {
        /// Byte offset of the invalid field.
        offset: usize,
        /// Static format expectation without server-supplied data.
        reason: &'static str,
    },
    /// This tag is not supported by the selected protocol decoder.
    UnsupportedMessage {
        /// Byte offset of the message tag.
        offset: usize,
        /// The unrecognized or newer-protocol tag.
        tag: u8,
    },
    /// Strict single-message decoding found additional bytes.
    TrailingBytes {
        /// Offset immediately after the complete message.
        offset: usize,
        /// Number of unconsumed bytes.
        remaining: usize,
    },
}

impl PgOutputError {
    /// Byte offset relative to the decoded buffer, or the iterator's input.
    #[must_use]
    pub const fn offset(&self) -> usize {
        match self {
            Self::Truncated { offset, .. }
            | Self::Invalid { offset, .. }
            | Self::UnsupportedMessage { offset, .. }
            | Self::TrailingBytes { offset, .. } => *offset,
        }
    }

    fn shifted(mut self, base: usize) -> Self {
        let offset = match &mut self {
            Self::Truncated { offset, .. }
            | Self::Invalid { offset, .. }
            | Self::UnsupportedMessage { offset, .. }
            | Self::TrailingBytes { offset, .. } => offset,
        };
        *offset = offset.saturating_add(base);
        self
    }
}

impl fmt::Display for PgOutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated {
                offset,
                needed,
                remaining,
            } => write!(
                f,
                "incomplete pgoutput field at byte {offset}: need {needed} bytes, have {remaining}"
            ),
            Self::Invalid { offset, reason } => {
                write!(f, "invalid pgoutput field at byte {offset}: {reason}")
            }
            Self::UnsupportedMessage { offset, tag } => write!(
                f,
                "unsupported pgoutput message tag 0x{tag:02x} at byte {offset}"
            ),
            Self::TrailingBytes { offset, remaining } => write!(
                f,
                "{remaining} trailing pgoutput bytes after message ending at byte {offset}"
            ),
        }
    }
}

impl std::error::Error for PgOutputError {}

/// A published column's value, borrowing its wire payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgTupleValue<'a> {
    /// SQL NULL, not an empty byte string.
    Null,
    /// The old TOAST value must be retained; no replacement bytes were sent.
    UnchangedToast,
    /// PostgreSQL text-format bytes in the session's encoding.
    Text(&'a [u8]),
    /// PostgreSQL binary-format bytes, interpreted using the column type OID.
    Binary(&'a [u8]),
}

/// Published column values in the corresponding Relation message's order.
pub type PgTuple<'a> = Vec<PgTupleValue<'a>>;

/// An old key or full row supplied by an UPDATE or DELETE.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgOldTuple<'a> {
    /// Old key values selected by the relation's replica identity.
    Key(PgTuple<'a>),
    /// Old row values for a relation with FULL replica identity.
    Full(PgTuple<'a>),
}

/// Replica identity advertised by a Relation message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgReplicaIdentity {
    /// Use the relation's primary key.
    Default,
    /// No old-row identity is published.
    Nothing,
    /// Publish the full old row.
    Full,
    /// Use a selected replica identity index.
    Index,
}

/// One published column in a relation description.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PgRelationColumn<'a> {
    /// Whether this column participates in the replica identity key.
    pub key: bool,
    /// Column name in UTF-8.
    pub name: &'a str,
    /// PostgreSQL type OID.
    pub type_oid: u32,
    /// PostgreSQL type modifier, including negative sentinel values.
    pub type_modifier: i32,
}

/// Relation metadata, replaced when the publisher announces a schema change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PgRelation<'a> {
    /// Publisher-local relation OID used by subsequent changes.
    pub id: u32,
    /// Namespace; an empty value denotes `pg_catalog` on the wire.
    pub namespace: &'a str,
    /// Relation name.
    pub name: &'a str,
    /// Old-row identity policy.
    pub replica_identity: PgReplicaIdentity,
    /// Columns included in this publication, in tuple order.
    pub columns: Vec<PgRelationColumn<'a>>,
}

/// A decoded version-1 message. Timestamps retain PostgreSQL's signed
/// microseconds since 2000-01-01; they are not Unix timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgOutputMessage<'a> {
    /// Start of a committed transaction's change sequence.
    Begin {
        /// Final LSN advertised for this transaction.
        final_lsn: PgLsn,
        /// Commit timestamp in PostgreSQL microseconds.
        commit_time_micros: i64,
        /// Publisher transaction ID.
        xid: u32,
    },
    /// End of the transaction. Acknowledgment remains the consumer's decision.
    Commit {
        /// Commit record LSN.
        commit_lsn: PgLsn,
        /// End of the transaction's WAL record.
        end_lsn: PgLsn,
        /// Commit timestamp in PostgreSQL microseconds.
        commit_time_micros: i64,
    },
    /// Origin information for a transaction replicated from another node.
    Origin {
        /// Commit LSN at the origin.
        origin_lsn: PgLsn,
        /// Origin name.
        name: &'a str,
    },
    /// Published relation metadata.
    Relation(PgRelation<'a>),
    /// Name of a non-built-in PostgreSQL type.
    Type {
        /// Publisher-local type OID.
        id: u32,
        /// Type namespace.
        namespace: &'a str,
        /// Type name.
        name: &'a str,
    },
    /// A new row.
    Insert {
        /// OID from the relation description.
        relation_id: u32,
        /// New published column values.
        new_tuple: PgTuple<'a>,
    },
    /// Changed row values, optionally accompanied by the old key or full row.
    Update {
        /// OID from the relation description.
        relation_id: u32,
        /// Previous identity, when present on the wire.
        old_tuple: Option<PgOldTuple<'a>>,
        /// New published column values.
        new_tuple: PgTuple<'a>,
    },
    /// Deletion identified by an old key or full row.
    Delete {
        /// OID from the relation description.
        relation_id: u32,
        /// The row identity supplied by the publisher.
        old_tuple: PgOldTuple<'a>,
    },
    /// Truncation of one or more relations.
    Truncate {
        /// Publisher-local relation OIDs.
        relation_ids: Vec<u32>,
        /// Whether CASCADE was requested.
        cascade: bool,
        /// Whether RESTART IDENTITY was requested.
        restart_identity: bool,
    },
    /// An application message emitted through `pg_logical_emit_message`.
    Message {
        /// Whether the application message is transactional.
        transactional: bool,
        /// LSN associated with the application message.
        lsn: PgLsn,
        /// Application prefix in UTF-8.
        prefix: &'a str,
        /// Opaque application payload; no UTF-8 assumption is made.
        content: &'a [u8],
    },
}

/// Negotiated `pgoutput` wire version.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgOutputProtocolVersion {
    /// Committed transactions only; preserves the stateless decoder contract.
    #[default]
    V1,
    /// Supports streamed in-progress transactions (PostgreSQL 14 or later).
    V2,
    /// Supports two-phase transaction decoding (PostgreSQL 15 or later).
    V3,
    /// Supports parallel streaming metadata (PostgreSQL 16 or later).
    V4,
}

/// WAL coordinates and transaction identity carried by a pgoutput prepare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgPrepare<'a> {
    /// Position of the PREPARE record.
    pub prepare_lsn: PgLsn,
    /// End of the prepare record.
    pub end_lsn: PgLsn,
    /// Prepare timestamp in microseconds since the PostgreSQL epoch.
    pub prepare_time_micros: i64,
    /// Publisher transaction ID.
    pub xid: u32,
    /// Global transaction identifier borrowed from the WAL payload.
    pub gid: &'a str,
}

/// A decoded message with transaction ownership and commit state preserved.
///
/// Changes in a stream segment may belong to a subtransaction. `stream_xid`
/// identifies the enclosing top-level transaction; `xid` is the actual wire
/// transaction ID and must be retained to handle subtransaction aborts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgOutputEvent<'a> {
    /// An ordinary message, possibly inside an in-progress stream segment.
    Message {
        /// Top-level transaction of the current segment, if one is active.
        stream_xid: Option<u32>,
        /// Optional wire transaction ID, including subtransaction IDs.
        xid: Option<u32>,
        /// The existing borrowing representation of the message payload.
        message: PgOutputMessage<'a>,
    },
    /// Opens a sequence of changes that will end with Prepare.
    BeginPrepare(PgPrepare<'a>),
    /// The transaction was prepared and still awaits its final outcome.
    Prepare(PgPrepare<'a>),
    /// A previously streamed transaction has reached the prepared state.
    StreamPrepare(PgPrepare<'a>),
    /// The publisher committed the named prepared transaction.
    CommitPrepared {
        /// Position of the COMMIT PREPARED record.
        commit_lsn: PgLsn,
        /// End of the commit record.
        end_lsn: PgLsn,
        /// Commit timestamp in microseconds since the PostgreSQL epoch.
        commit_time_micros: i64,
        /// Publisher transaction ID.
        xid: u32,
        /// Global transaction identifier.
        gid: &'a str,
    },
    /// The publisher rolled back the named prepared transaction.
    RollbackPrepared {
        /// End of the original prepare record.
        prepare_end_lsn: PgLsn,
        /// End of the rollback record.
        rollback_end_lsn: PgLsn,
        /// Timestamp of the original prepare.
        prepare_time_micros: i64,
        /// Rollback timestamp in microseconds since the PostgreSQL epoch.
        rollback_time_micros: i64,
        /// Publisher transaction ID.
        xid: u32,
        /// Global transaction identifier.
        gid: &'a str,
    },
    /// Start or continuation of one transaction's streamed segment.
    StreamStart {
        /// Top-level transaction ID.
        xid: u32,
        /// Whether this is the first segment sent for this transaction.
        first_segment: bool,
    },
    /// End of a segment, not a transaction commit.
    StreamStop {
        /// Top-level transaction ID retained from Stream Start.
        xid: u32,
    },
    /// Commit of a previously streamed transaction.
    StreamCommit {
        /// Top-level transaction ID whose provisional changes may be applied.
        xid: u32,
        /// Commit record LSN.
        commit_lsn: PgLsn,
        /// End of the transaction's WAL record.
        end_lsn: PgLsn,
        /// Commit timestamp in PostgreSQL microseconds.
        commit_time_micros: i64,
    },
    /// Abort of previously streamed changes; no commit LSN is implied.
    StreamAbort {
        /// Top-level transaction ID.
        xid: u32,
        /// Aborted subtransaction, equal to `xid` for a top-level abort.
        subxid: u32,
    },
    /// Abort metadata sent when `streaming = parallel` is negotiated.
    ///
    /// These coordinates do not themselves establish application durability.
    /// The consumer must discard the aborted changes before acknowledging WAL.
    StreamAbortParallel {
        /// Top-level transaction ID.
        xid: u32,
        /// Aborted subtransaction, equal to `xid` for a top-level abort.
        subxid: u32,
        /// Position of the transaction or subtransaction's abort record.
        abort_lsn: PgLsn,
        /// Abort timestamp in microseconds since the PostgreSQL epoch.
        abort_time_micros: i64,
    },
}

/// Stateful borrowing decoder for one ordered pgoutput connection.
///
/// Retain one decoder across all WAL envelopes; do not recreate it per event.
/// It stores only the active segment's top-level XID, never row data or an
/// unbounded transaction map. Interleaved segments from different transactions
/// are supported. Tracking which transactions/subtransactions have been seen,
/// assembling their changes, and deciding what is durable remain the caller's
/// responsibility. A decoder cannot be attached in the middle of a segment.
///
/// Malformed, truncated, or extra bytes leave the decoder unchanged. This
/// permits retry after extending an incomplete input, but is not permission
/// to skip a malformed event and continue a replication stream.
#[derive(Debug, Default, Clone)]
pub struct PgOutputDecoder {
    version: PgOutputProtocolVersion,
    streaming: bool,
    parallel_streaming: bool,
    stream_xid: Option<u32>,
}

impl PgOutputDecoder {
    /// Create a decoder for ordinary streaming with the negotiated version.
    ///
    /// Version 1 disables streaming. Versions 2 through 4 assume `streaming = on`;
    /// version 4 alone does not select the extended parallel abort format. Use
    /// [`Self::new_parallel`] for `streaming = parallel`, or obtain the matching
    /// decoder from [`super::replication::PgReplicationConfig::pgoutput_decoder`].
    #[must_use]
    pub const fn new(version: PgOutputProtocolVersion) -> Self {
        Self::with_streaming(version, !matches!(version, PgOutputProtocolVersion::V1))
    }

    /// Create a version-4 decoder for negotiated `streaming = parallel`.
    ///
    /// The publisher must be PostgreSQL 16 or later. Parallel streaming adds
    /// abort coordinates; the caller still owns transaction assembly and apply.
    #[must_use]
    pub const fn new_parallel() -> Self {
        Self {
            version: PgOutputProtocolVersion::V4,
            streaming: true,
            parallel_streaming: true,
            stream_xid: None,
        }
    }

    pub(super) const fn with_streaming(version: PgOutputProtocolVersion, streaming: bool) -> Self {
        Self {
            version,
            streaming,
            parallel_streaming: false,
            stream_xid: None,
        }
    }

    /// The protocol version accepted by this decoder.
    #[must_use]
    pub const fn protocol_version(&self) -> PgOutputProtocolVersion {
        self.version
    }

    /// Whether aborts include the coordinates negotiated by parallel streaming.
    #[must_use]
    pub const fn is_parallel_streaming(&self) -> bool {
        self.parallel_streaming
    }

    /// Top-level XID of the segment currently being decoded, if any.
    #[must_use]
    pub const fn active_stream_xid(&self) -> Option<u32> {
        self.stream_xid
    }

    /// Decode exactly one message, committing segment state only on success.
    pub fn decode<'a>(&mut self, data: &'a [u8]) -> Result<PgOutputEvent<'a>, PgOutputError> {
        let (event, consumed, stream_xid) = self.parse(data)?;
        if consumed != data.len() {
            return Err(PgOutputError::TrailingBytes {
                offset: consumed,
                remaining: data.len() - consumed,
            });
        }
        self.stream_xid = stream_xid;
        Ok(event)
    }

    /// Decode the first message in a buffer and commit its segment state.
    ///
    /// The caller must retain the unconsumed suffix and feed messages in order.
    pub fn decode_prefix<'a>(
        &mut self,
        data: &'a [u8],
    ) -> Result<(PgOutputEvent<'a>, usize), PgOutputError> {
        let (event, consumed, stream_xid) = self.parse(data)?;
        self.stream_xid = stream_xid;
        Ok((event, consumed))
    }

    fn parse<'a>(
        &self,
        data: &'a [u8],
    ) -> Result<(PgOutputEvent<'a>, usize, Option<u32>), PgOutputError> {
        let mut input = Input { data, offset: 0 };
        let tag = input.byte()?;
        let mut next_stream_xid = self.stream_xid;
        let boundary_error = |reason| PgOutputError::Invalid { offset: 0, reason };
        let event = match tag {
            b'b' | b'P' | b'p' | b'K' | b'r' => {
                if !matches!(
                    self.version,
                    PgOutputProtocolVersion::V3 | PgOutputProtocolVersion::V4
                ) {
                    return Err(PgOutputError::UnsupportedMessage { offset: 0, tag });
                }
                if tag == b'p' && !self.streaming {
                    return Err(PgOutputError::UnsupportedMessage { offset: 0, tag });
                }
                if self.stream_xid.is_some() {
                    return Err(boundary_error("prepared transaction boundary inside a stream segment"));
                }
                // Begin Prepare is the only two-phase message without a flag byte.
                if tag != b'b' {
                    input.flags(0)?;
                }
                match tag {
                    b'K' => PgOutputEvent::CommitPrepared {
                        commit_lsn: input.lsn()?,
                        end_lsn: input.lsn()?,
                        commit_time_micros: input.i64()?,
                        xid: input.u32()?,
                        gid: input.string()?,
                    },
                    b'r' => PgOutputEvent::RollbackPrepared {
                        prepare_end_lsn: input.lsn()?,
                        rollback_end_lsn: input.lsn()?,
                        prepare_time_micros: input.i64()?,
                        rollback_time_micros: input.i64()?,
                        xid: input.u32()?,
                        gid: input.string()?,
                    },
                    _ => {
                        let prepare = PgPrepare {
                            prepare_lsn: input.lsn()?,
                            end_lsn: input.lsn()?,
                            prepare_time_micros: input.i64()?,
                            xid: input.u32()?,
                            gid: input.string()?,
                        };
                        match tag {
                            b'b' => PgOutputEvent::BeginPrepare(prepare),
                            b'P' => PgOutputEvent::Prepare(prepare),
                            _ => PgOutputEvent::StreamPrepare(prepare),
                        }
                    }
                }
            }
            b'S' | b'E' | b'c' | b'A' if !self.streaming => {
                return Err(PgOutputError::UnsupportedMessage { offset: 0, tag });
            }
            b'S' => {
                if self.stream_xid.is_some() {
                    return Err(boundary_error("nested stream segment"));
                }
                let xid = input.u32()?;
                let first_segment = input.flags(1)? != 0;
                next_stream_xid = Some(xid);
                PgOutputEvent::StreamStart { xid, first_segment }
            }
            b'E' => {
                let xid = self
                    .stream_xid
                    .ok_or_else(|| boundary_error("Stream Stop without an active segment"))?;
                next_stream_xid = None;
                PgOutputEvent::StreamStop { xid }
            }
            b'c' => {
                if self.stream_xid.is_some() {
                    return Err(boundary_error("Stream Commit before Stream Stop"));
                }
                let xid = input.u32()?;
                input.flags(0)?;
                PgOutputEvent::StreamCommit {
                    xid,
                    commit_lsn: input.lsn()?,
                    end_lsn: input.lsn()?,
                    commit_time_micros: input.i64()?,
                }
            }
            b'A' => {
                if self.stream_xid.is_some() {
                    return Err(boundary_error("Stream Abort before Stream Stop"));
                }
                let xid = input.u32()?;
                let subxid = input.u32()?;
                if self.parallel_streaming {
                    PgOutputEvent::StreamAbortParallel {
                        xid,
                        subxid,
                        abort_lsn: input.lsn()?,
                        abort_time_micros: input.i64()?,
                    }
                } else {
                    PgOutputEvent::StreamAbort { xid, subxid }
                }
            }
            _ => {
                if self.stream_xid.is_some() && matches!(tag, b'B' | b'C') {
                    return Err(boundary_error(
                        "ordinary transaction boundary inside a stream segment",
                    ));
                }
                let xid = if self.stream_xid.is_some()
                    && matches!(tag, b'R' | b'Y' | b'I' | b'U' | b'D' | b'T' | b'M')
                {
                    Some(input.u32()?)
                } else {
                    None
                };
                PgOutputEvent::Message {
                    stream_xid: self.stream_xid,
                    xid,
                    message: decode_message(tag, &mut input)?,
                }
            }
        };
        Ok((event, input.offset, next_stream_xid))
    }
}

/// Decode exactly one `pgoutput` version-1 message.
///
/// Extra bytes are rejected. Use [`decode_pgoutput_prefix`] or
/// [`PgOutputMessages`] when an application buffer contains several messages.
pub fn decode_pgoutput(data: &[u8]) -> Result<PgOutputMessage<'_>, PgOutputError> {
    let (message, consumed) = decode_pgoutput_prefix(data)?;
    if consumed != data.len() {
        return Err(PgOutputError::TrailingBytes {
            offset: consumed,
            remaining: data.len() - consumed,
        });
    }
    Ok(message)
}

/// Decode the first message and return its byte length.
///
/// An incomplete message returns an error without a partial value. The input
/// is never changed, so a caller can retain and extend its buffer if needed.
pub fn decode_pgoutput_prefix(data: &[u8]) -> Result<(PgOutputMessage<'_>, usize), PgOutputError> {
    let mut input = Input { data, offset: 0 };
    let tag = input.byte()?;
    let message = decode_message(tag, &mut input)?;
    Ok((message, input.offset))
}

fn decode_message<'a>(
    tag: u8,
    input: &mut Input<'a>,
) -> Result<PgOutputMessage<'a>, PgOutputError> {
    let message = match tag {
        b'B' => PgOutputMessage::Begin {
            final_lsn: input.lsn()?,
            commit_time_micros: input.i64()?,
            xid: input.u32()?,
        },
        b'C' => {
            input.flags(0)?;
            PgOutputMessage::Commit {
                commit_lsn: input.lsn()?,
                end_lsn: input.lsn()?,
                commit_time_micros: input.i64()?,
            }
        }
        b'O' => PgOutputMessage::Origin {
            origin_lsn: input.lsn()?,
            name: input.string()?,
        },
        b'R' => PgOutputMessage::Relation(input.relation()?),
        b'Y' => PgOutputMessage::Type {
            id: input.u32()?,
            namespace: input.string()?,
            name: input.string()?,
        },
        b'I' => {
            let relation_id = input.u32()?;
            input.expect(b'N')?;
            PgOutputMessage::Insert {
                relation_id,
                new_tuple: input.tuple()?,
            }
        }
        b'U' => {
            let relation_id = input.u32()?;
            let tuple_tag = input.byte()?;
            let old_tuple = if tuple_tag == b'N' {
                None
            } else {
                let old = input.old_tuple(tuple_tag)?;
                input.expect(b'N')?;
                Some(old)
            };
            PgOutputMessage::Update {
                relation_id,
                old_tuple,
                new_tuple: input.tuple()?,
            }
        }
        b'D' => {
            let relation_id = input.u32()?;
            let tuple_tag = input.byte()?;
            PgOutputMessage::Delete {
                relation_id,
                old_tuple: input.old_tuple(tuple_tag)?,
            }
        }
        b'T' => {
            let count_offset = input.offset;
            let count = usize::try_from(input.u32()?).map_err(|_| PgOutputError::Invalid {
                offset: count_offset,
                reason: "relation count exceeds address space",
            })?;
            let flags = input.flags(3)?;
            let bytes = count.checked_mul(4).ok_or(PgOutputError::Invalid {
                offset: count_offset,
                reason: "relation count overflows its wire size",
            })?;
            input.ensure(bytes)?;
            let mut relation_ids = Vec::with_capacity(count);
            for _ in 0..count {
                relation_ids.push(input.u32()?);
            }
            PgOutputMessage::Truncate {
                relation_ids,
                cascade: flags & 1 != 0,
                restart_identity: flags & 2 != 0,
            }
        }
        b'M' => {
            let transactional = input.flags(1)? != 0;
            let lsn = input.lsn()?;
            let prefix = input.string()?;
            let content = input.sized_bytes()?;
            PgOutputMessage::Message {
                transactional,
                lsn,
                prefix,
                content,
            }
        }
        tag => return Err(PgOutputError::UnsupportedMessage { offset: 0, tag }),
    };
    Ok(message)
}

/// Decode consecutive messages from one application buffer without copying
/// their payloads.
///
/// An error is yielded once, then iteration stops; malformed bytes are never
/// skipped in an attempt to resynchronize the change stream.
#[derive(Debug, Clone)]
pub struct PgOutputMessages<'a> {
    remaining: &'a [u8],
    offset: usize,
}

impl<'a> PgOutputMessages<'a> {
    /// Borrow a buffer containing zero or more complete messages.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            remaining: data,
            offset: 0,
        }
    }
}

impl<'a> Iterator for PgOutputMessages<'a> {
    type Item = Result<PgOutputMessage<'a>, PgOutputError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }
        match decode_pgoutput_prefix(self.remaining) {
            Ok((message, consumed)) => {
                self.remaining = &self.remaining[consumed..];
                self.offset += consumed;
                Some(Ok(message))
            }
            Err(error) => {
                self.remaining = &[];
                Some(Err(error.shifted(self.offset)))
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining.len()))
    }
}

impl FusedIterator for PgOutputMessages<'_> {}

struct Input<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Input<'a> {
    fn ensure(&self, needed: usize) -> Result<(), PgOutputError> {
        let remaining = self.data.len() - self.offset;
        if needed > remaining {
            return Err(PgOutputError::Truncated {
                offset: self.offset,
                needed,
                remaining,
            });
        }
        Ok(())
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], PgOutputError> {
        self.ensure(length)?;
        let data = &self.data[self.offset..self.offset + length];
        self.offset += length;
        Ok(data)
    }

    fn byte(&mut self) -> Result<u8, PgOutputError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, PgOutputError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32, PgOutputError> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i32(&mut self) -> Result<i32, PgOutputError> {
        let bytes = self.take(4)?;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn i64(&mut self) -> Result<i64, PgOutputError> {
        let bytes = self.take(8)?;
        Ok(i64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn lsn(&mut self) -> Result<PgLsn, PgOutputError> {
        let bytes = self.take(8)?;
        Ok(PgLsn::new(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])))
    }

    fn string(&mut self) -> Result<&'a str, PgOutputError> {
        let offset = self.offset;
        let remaining = &self.data[offset..];
        let length =
            remaining
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(PgOutputError::Truncated {
                    offset,
                    needed: remaining.len().saturating_add(1),
                    remaining: remaining.len(),
                })?;
        let bytes = self.take(length + 1)?;
        std::str::from_utf8(&bytes[..length]).map_err(|_| PgOutputError::Invalid {
            offset,
            reason: "name or prefix is not UTF-8",
        })
    }

    fn expect(&mut self, expected: u8) -> Result<(), PgOutputError> {
        let offset = self.offset;
        if self.byte()? != expected {
            return Err(PgOutputError::Invalid {
                offset,
                reason: "expected a new-tuple marker",
            });
        }
        Ok(())
    }

    fn flags(&mut self, allowed: u8) -> Result<u8, PgOutputError> {
        let offset = self.offset;
        let flags = self.byte()?;
        if flags & !allowed != 0 {
            return Err(PgOutputError::Invalid {
                offset,
                reason: "unknown flag bits",
            });
        }
        Ok(flags)
    }

    fn sized_bytes(&mut self) -> Result<&'a [u8], PgOutputError> {
        let offset = self.offset;
        let length = self.i32()?;
        let length = usize::try_from(length).map_err(|_| PgOutputError::Invalid {
            offset,
            reason: "negative or unrepresentable payload length",
        })?;
        self.take(length)
    }

    fn tuple(&mut self) -> Result<PgTuple<'a>, PgOutputError> {
        let count = usize::from(self.u16()?);
        // Every value needs at least its one-byte tag. A malicious count must
        // not reserve memory when even those tags cannot fit in the payload.
        self.ensure(count)?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let offset = self.offset;
            values.push(match self.byte()? {
                b'n' => PgTupleValue::Null,
                b'u' => PgTupleValue::UnchangedToast,
                b't' => PgTupleValue::Text(self.sized_bytes()?),
                b'b' => PgTupleValue::Binary(self.sized_bytes()?),
                _ => {
                    return Err(PgOutputError::Invalid {
                        offset,
                        reason: "unknown tuple value tag",
                    });
                }
            });
        }
        Ok(values)
    }

    fn old_tuple(&mut self, tag: u8) -> Result<PgOldTuple<'a>, PgOutputError> {
        match tag {
            b'K' => Ok(PgOldTuple::Key(self.tuple()?)),
            b'O' => Ok(PgOldTuple::Full(self.tuple()?)),
            _ => Err(PgOutputError::Invalid {
                offset: self.offset - 1,
                reason: "expected an old-key or old-row tuple marker",
            }),
        }
    }

    fn relation(&mut self) -> Result<PgRelation<'a>, PgOutputError> {
        let id = self.u32()?;
        let namespace = self.string()?;
        let name = self.string()?;
        let offset = self.offset;
        let replica_identity = match self.byte()? {
            b'd' => PgReplicaIdentity::Default,
            b'n' => PgReplicaIdentity::Nothing,
            b'f' => PgReplicaIdentity::Full,
            b'i' => PgReplicaIdentity::Index,
            _ => {
                return Err(PgOutputError::Invalid {
                    offset,
                    reason: "unknown replica identity",
                });
            }
        };
        let count = usize::from(self.u16()?);
        // Minimum column representation: flags, NUL, type OID and modifier.
        self.ensure(count * 10)?;
        let mut columns = Vec::with_capacity(count);
        for _ in 0..count {
            columns.push(PgRelationColumn {
                key: self.flags(1)? != 0,
                name: self.string()?,
                type_oid: self.u32()?,
                type_modifier: self.i32()?,
            });
        }
        Ok(PgRelation {
            id,
            namespace,
            name,
            replica_identity,
            columns,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent wire fixtures follow the published v1 format; no production
    // encoder generates the bytes that the decoder is expected to accept.
    const BEGIN: &[u8] = &[
        b'B', 0x80, 0, 0, 0, 0, 0, 0, 1, // unsigned LSN above i64::MAX
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // timestamp -1
        0, 0, 0, 42,
    ];
    const COMMIT: &[u8] = &[
        b'C', 0, 0, 0, 0, 0, 0, 0, 0, 10, // commit LSN
        0, 0, 0, 0, 0, 0, 0, 11, // transaction end LSN
        0, 0, 0, 0, 0, 0, 0, 12, // timestamp
    ];
    const RELATION: &[u8] = b"R\0\0\0\x2apublic\0widgets\0f\0\x02\x01id\0\0\0\0\x17\xff\xff\xff\xff\0payload\0\0\0\0\x19\0\0\0\x64";
    const TYPE: &[u8] = b"Y\0\0\xc3\x50custom\0widget_type\0";
    const ORIGIN: &[u8] = b"O\0\0\0\0\0\0\0\x0anode-a\0";
    const INSERT: &[u8] = &[
        b'I', 0, 0, 0, 42, b'N', 0, 5, b'n', b'u', b't', 0, 0, 0, 0, b't', 0, 0, 0, 2, 0xff, 0,
        b'b', 0, 0, 0, 3, 0, 1, 0xff,
    ];
    const UPDATE: &[u8] = b"U\0\0\0\x2aK\0\x01t\0\0\0\x03oldN\0\x01t\0\0\0\x03new";
    const DELETE: &[u8] = b"D\0\0\0\x2aO\0\x01n";
    const TRUNCATE: &[u8] = b"T\0\0\0\x02\x03\0\0\0\x2a\xff\xff\xff\xff";
    const MESSAGE: &[u8] = b"M\x01\0\0\0\0\0\0\0\x0atopic\0\0\0\0\x03\xff\0\x01";

    #[test]
    fn pgoutput_transaction_boundaries_preserve_lsn_and_signed_timestamp() {
        assert_eq!(
            decode_pgoutput(BEGIN).unwrap(),
            PgOutputMessage::Begin {
                final_lsn: PgLsn::new(0x8000_0000_0000_0001),
                commit_time_micros: -1,
                xid: 42,
            },
        );
        assert_eq!(
            decode_pgoutput(COMMIT).unwrap(),
            PgOutputMessage::Commit {
                commit_lsn: PgLsn::new(10),
                end_lsn: PgLsn::new(11),
                commit_time_micros: 12,
            },
        );
    }

    #[test]
    fn pgoutput_relation_type_and_origin_decode_publisher_metadata() {
        let PgOutputMessage::Relation(relation) = decode_pgoutput(RELATION).unwrap() else {
            panic!("expected a relation");
        };
        assert_eq!(relation.id, 42);
        assert_eq!(relation.namespace, "public");
        assert_eq!(relation.name, "widgets");
        assert_eq!(relation.replica_identity, PgReplicaIdentity::Full);
        assert_eq!(
            relation.columns,
            vec![
                PgRelationColumn {
                    key: true,
                    name: "id",
                    type_oid: 23,
                    type_modifier: -1
                },
                PgRelationColumn {
                    key: false,
                    name: "payload",
                    type_oid: 25,
                    type_modifier: 100
                },
            ]
        );
        assert_eq!(relation.namespace.as_ptr(), RELATION[5..].as_ptr());
        assert_eq!(
            decode_pgoutput(TYPE).unwrap(),
            PgOutputMessage::Type {
                id: 50_000,
                namespace: "custom",
                name: "widget_type"
            },
        );
        assert_eq!(
            decode_pgoutput(ORIGIN).unwrap(),
            PgOutputMessage::Origin {
                origin_lsn: PgLsn::new(10),
                name: "node-a"
            },
        );
    }

    #[test]
    fn pgoutput_tuple_values_distinguish_null_toast_empty_text_and_binary_without_copies() {
        let PgOutputMessage::Insert {
            relation_id,
            new_tuple,
        } = decode_pgoutput(INSERT).unwrap()
        else {
            panic!("expected an insert");
        };
        assert_eq!(relation_id, 42);
        assert_eq!(
            new_tuple,
            vec![
                PgTupleValue::Null,
                PgTupleValue::UnchangedToast,
                PgTupleValue::Text(b""),
                PgTupleValue::Text(&[0xff, 0]),
                PgTupleValue::Binary(&[0, 1, 0xff]),
            ]
        );
        let PgTupleValue::Text(text) = new_tuple[3] else {
            panic!("expected raw text bytes")
        };
        let PgTupleValue::Binary(binary) = new_tuple[4] else {
            panic!("expected binary bytes")
        };
        assert_eq!(text.as_ptr(), INSERT[20..].as_ptr());
        assert_eq!(binary.as_ptr(), INSERT[27..].as_ptr());
    }

    #[test]
    fn pgoutput_update_and_delete_preserve_old_key_or_full_row() {
        assert_eq!(
            decode_pgoutput(UPDATE).unwrap(),
            PgOutputMessage::Update {
                relation_id: 42,
                old_tuple: Some(PgOldTuple::Key(vec![PgTupleValue::Text(b"old")])),
                new_tuple: vec![PgTupleValue::Text(b"new")],
            },
        );
        assert_eq!(
            decode_pgoutput(b"U\0\0\0\x2aN\0\x01u").unwrap(),
            PgOutputMessage::Update {
                relation_id: 42,
                old_tuple: None,
                new_tuple: vec![PgTupleValue::UnchangedToast],
            },
        );
        assert_eq!(
            decode_pgoutput(b"U\0\0\0\x2aO\0\x01nN\0\x01t\0\0\0\0").unwrap(),
            PgOutputMessage::Update {
                relation_id: 42,
                old_tuple: Some(PgOldTuple::Full(vec![PgTupleValue::Null])),
                new_tuple: vec![PgTupleValue::Text(b"")],
            },
        );
        assert_eq!(
            decode_pgoutput(DELETE).unwrap(),
            PgOutputMessage::Delete {
                relation_id: 42,
                old_tuple: PgOldTuple::Full(vec![PgTupleValue::Null]),
            },
        );
        assert_eq!(
            decode_pgoutput(b"D\0\0\0\x2aK\0\x01b\0\0\0\x01\x07").unwrap(),
            PgOutputMessage::Delete {
                relation_id: 42,
                old_tuple: PgOldTuple::Key(vec![PgTupleValue::Binary(&[7])]),
            },
        );
    }

    #[test]
    fn pgoutput_truncate_and_application_messages_preserve_flags_and_bytes() {
        assert_eq!(
            decode_pgoutput(TRUNCATE).unwrap(),
            PgOutputMessage::Truncate {
                relation_ids: vec![42, u32::MAX],
                cascade: true,
                restart_identity: true,
            },
        );
        assert_eq!(
            decode_pgoutput(MESSAGE).unwrap(),
            PgOutputMessage::Message {
                transactional: true,
                lsn: PgLsn::new(10),
                prefix: "topic",
                content: &[0xff, 0, 1],
            },
        );
        let mut message = MESSAGE.to_vec();
        message[1] = 0;
        assert!(matches!(
            decode_pgoutput(&message),
            Ok(PgOutputMessage::Message {
                transactional: false,
                ..
            })
        ));
    }

    #[test]
    fn pgoutput_rejects_every_truncated_prefix_of_all_supported_message_families() {
        for wire in [
            BEGIN, COMMIT, RELATION, TYPE, ORIGIN, INSERT, UPDATE, DELETE, TRUNCATE, MESSAGE,
        ] {
            assert!(decode_pgoutput(wire).is_ok(), "fixture tag {}", wire[0]);
            for length in 0..wire.len() {
                assert!(
                    decode_pgoutput(&wire[..length]).is_err(),
                    "accepted incomplete tag {} at {length}/{}",
                    wire[0],
                    wire.len(),
                );
            }
        }
    }

    #[test]
    fn pgoutput_rejects_untrusted_counts_and_lengths_before_allocating_payloads() {
        for wire in [
            b"I\0\0\0\x01N\xff\xff".as_slice(),
            b"R\0\0\0\x01\0\0d\xff\xff".as_slice(),
            b"T\xff\xff\xff\xff\0".as_slice(),
            b"I\0\0\0\x01N\0\x01t\xff\xff\xff\xff".as_slice(),
            b"I\0\0\0\x01N\0\x01b\x7f\xff\xff\xff".as_slice(),
            b"M\0\0\0\0\0\0\0\0\x01\0\xff\xff\xff\xff".as_slice(),
        ] {
            assert!(decode_pgoutput(wire).is_err());
        }
    }

    #[test]
    fn pgoutput_rejects_reserved_flags_and_newer_protocol_tags() {
        for (wire, offset, flags) in [
            (COMMIT, 1, 1),
            (TRUNCATE, 5, 4),
            (MESSAGE, 1, 2),
            (RELATION, 23, 2),
        ] {
            let mut invalid = wire.to_vec();
            invalid[offset] = flags;
            assert!(matches!(
                decode_pgoutput(&invalid),
                Err(PgOutputError::Invalid { .. })
            ));
        }
        for tag in [
            b'S', b'E', b'c', b'A', b'b', b'P', b'K', b'r', b'p', b'?', 0,
        ] {
            assert_eq!(
                decode_pgoutput(&[tag]),
                Err(PgOutputError::UnsupportedMessage { offset: 0, tag }),
            );
        }
    }

    #[test]
    fn pgoutput_rejects_bad_names_tuple_markers_and_conflicting_old_rows() {
        for wire in [
            b"Y\0\0\0\x01\xff\0name\0".as_slice(),
            b"Y\0\0\0\x01public\0unterminated".as_slice(),
            b"R\0\0\0\x01public\0name\0z\0\0".as_slice(),
            b"I\0\0\0\x01O\0\0".as_slice(),
            b"D\0\0\0\x01N\0\0".as_slice(),
            b"I\0\0\0\x01N\0\x01x".as_slice(),
            b"U\0\0\0\x01K\0\0O\0\0N\0\0".as_slice(),
        ] {
            assert!(decode_pgoutput(wire).is_err());
        }
        let error = decode_pgoutput(b"Y\0\0\0\x01private-name\0unterminated-secret").unwrap_err();
        assert!(!error.to_string().contains("secret"));
        assert!(!error.to_string().contains("private"));
    }

    #[test]
    fn pgoutput_strict_prefix_and_batch_decoding_have_explicit_boundaries() {
        let mut batch = BEGIN.to_vec();
        batch.extend_from_slice(COMMIT);
        assert_eq!(
            decode_pgoutput(&batch),
            Err(PgOutputError::TrailingBytes {
                offset: BEGIN.len(),
                remaining: COMMIT.len()
            }),
        );
        let (first, consumed) = decode_pgoutput_prefix(&batch).unwrap();
        assert_eq!(first, decode_pgoutput(BEGIN).unwrap());
        assert_eq!(consumed, BEGIN.len());
        let messages = PgOutputMessages::new(&batch)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            messages,
            vec![
                decode_pgoutput(BEGIN).unwrap(),
                decode_pgoutput(COMMIT).unwrap()
            ]
        );

        batch.insert(BEGIN.len(), b'?');
        let mut messages = PgOutputMessages::new(&batch);
        assert!(messages.next().unwrap().is_ok());
        assert_eq!(
            messages.next(),
            Some(Err(PgOutputError::UnsupportedMessage {
                offset: BEGIN.len(),
                tag: b'?',
            }))
        );
        assert!(
            messages.next().is_none(),
            "do not skip a bad record and expose a later commit"
        );
        assert!(messages.next().is_none());
        assert!(PgOutputMessages::new(&[]).next().is_none());
    }

    #[test]
    fn pgoutput_v2_all_streamed_payload_families_preserve_subtransaction_xids() {
        let mut decoder = PgOutputDecoder::new(PgOutputProtocolVersion::V2);
        assert_eq!(
            decoder.decode(b"S\0\0\0\x2a\x01").unwrap(),
            PgOutputEvent::StreamStart {
                xid: 42,
                first_segment: true
            }
        );
        for wire in [RELATION, TYPE, INSERT, UPDATE, DELETE, TRUNCATE, MESSAGE] {
            // The v2 form inserts the subtransaction XID immediately after
            // the tag. The payload is the same independent v1 fixture.
            let mut streamed = vec![wire[0], 0, 0, 0, 43];
            streamed.extend_from_slice(&wire[1..]);
            assert_eq!(
                decoder.decode(&streamed).unwrap(),
                PgOutputEvent::Message {
                    stream_xid: Some(42),
                    xid: Some(43),
                    message: decode_pgoutput(wire).unwrap(),
                }
            );
            assert_eq!(decoder.active_stream_xid(), Some(42));
        }
        // Origin is the one in-segment metadata family with no XID prefix.
        assert_eq!(
            decoder.decode(ORIGIN).unwrap(),
            PgOutputEvent::Message {
                stream_xid: Some(42),
                xid: None,
                message: decode_pgoutput(ORIGIN).unwrap(),
            }
        );
        assert_eq!(
            decoder.decode(b"E").unwrap(),
            PgOutputEvent::StreamStop { xid: 42 }
        );
        assert_eq!(decoder.active_stream_xid(), None);
        assert_eq!(
            decoder.decode(INSERT).unwrap(),
            PgOutputEvent::Message {
                stream_xid: None,
                xid: None,
                message: decode_pgoutput(INSERT).unwrap(),
            }
        );
    }

    #[test]
    fn pgoutput_v2_stream_boundaries_are_atomic_on_every_truncated_or_extra_byte_input() {
        let start = b"S\0\0\0\x2a\x01".as_slice();
        let commit =
            b"c\0\0\0\x2a\0\0\0\0\0\0\0\0\x10\0\0\0\0\0\0\0\x20\xff\xff\xff\xff\xff\xff\xff\xff"
                .as_slice();
        let abort = b"A\0\0\0\x2a\0\0\0\x2b".as_slice();
        for wire in [start, commit, abort] {
            let mut decoder = PgOutputDecoder::new(PgOutputProtocolVersion::V2);
            for length in 0..wire.len() {
                assert!(
                    decoder.decode(&wire[..length]).is_err(),
                    "tag {} prefix {length}",
                    wire[0]
                );
                assert_eq!(decoder.active_stream_xid(), None);
            }
            let mut trailing = wire.to_vec();
            trailing.push(0);
            assert!(matches!(
                decoder.decode(&trailing),
                Err(PgOutputError::TrailingBytes { .. })
            ));
            assert_eq!(decoder.active_stream_xid(), None);
            assert!(decoder.decode(wire).is_ok());
        }
        let mut decoder = PgOutputDecoder::new(PgOutputProtocolVersion::V2);
        decoder.decode(start).unwrap();
        let mut insert = vec![b'I', 0, 0, 0, 43];
        insert.extend_from_slice(&INSERT[1..]);
        for length in 0..insert.len() {
            assert!(decoder.decode(&insert[..length]).is_err());
            assert_eq!(decoder.active_stream_xid(), Some(42));
        }
        for bad in [
            b"".as_slice(),
            b"E\0".as_slice(),
            start,
            commit,
            abort,
            BEGIN,
            COMMIT,
        ] {
            assert!(decoder.decode(bad).is_err());
            assert_eq!(decoder.active_stream_xid(), Some(42));
        }
        decoder.decode(&insert).unwrap();
        decoder.decode(b"E").unwrap();
        assert_eq!(
            decoder.decode(abort).unwrap(),
            PgOutputEvent::StreamAbort {
                xid: 42,
                subxid: 43
            }
        );
        assert_eq!(
            decoder.decode(commit).unwrap(),
            PgOutputEvent::StreamCommit {
                xid: 42,
                commit_lsn: PgLsn::new(16),
                end_lsn: PgLsn::new(32),
                commit_time_micros: -1,
            }
        );
    }

    #[test]
    fn pgoutput_v2_prefix_decode_retains_state_between_concatenated_segments() {
        let bytes = b"S\0\0\0\x2a\x01ES\0\0\0\x2b\x01ES\0\0\0\x2a\0E";
        let mut decoder = PgOutputDecoder::new(PgOutputProtocolVersion::V2);
        let mut remaining = bytes.as_slice();
        for (xid, first_segment) in [(42, true), (43, true), (42, false)] {
            let (event, consumed) = decoder.decode_prefix(remaining).unwrap();
            assert_eq!(event, PgOutputEvent::StreamStart { xid, first_segment });
            assert_eq!(consumed, 6);
            remaining = &remaining[consumed..];
            let (event, consumed) = decoder.decode_prefix(remaining).unwrap();
            assert_eq!(event, PgOutputEvent::StreamStop { xid });
            assert_eq!(consumed, 1);
            remaining = &remaining[consumed..];
        }
        assert!(remaining.is_empty());
        assert_eq!(decoder.active_stream_xid(), None);
    }

    #[test]
    fn pgoutput_v2_is_opt_in_and_rejects_unnegotiated_flags_and_protocol_extensions() {
        let mut decoder = PgOutputDecoder::default();
        assert_eq!(decoder.protocol_version(), PgOutputProtocolVersion::V1);
        assert_eq!(
            decoder.decode(BEGIN).unwrap(),
            PgOutputEvent::Message {
                stream_xid: None,
                xid: None,
                message: decode_pgoutput(BEGIN).unwrap(),
            }
        );
        assert_eq!(
            decoder.decode(b"S\0\0\0\x2a\x01"),
            Err(PgOutputError::UnsupportedMessage {
                offset: 0,
                tag: b'S'
            })
        );

        let mut decoder = PgOutputDecoder::new(PgOutputProtocolVersion::V2);
        for wire in [
            b"S\0\0\0\x2a\x02".as_slice(),
            b"c\0\0\0\x2a\x01".as_slice(),
            b"E",
        ] {
            assert!(matches!(
                decoder.decode(wire),
                Err(PgOutputError::Invalid { .. })
            ));
            assert_eq!(decoder.active_stream_xid(), None);
        }
        for tag in [b'b', b'P', b'K', b'r', b'p'] {
            assert_eq!(
                decoder.decode(&[tag]),
                Err(PgOutputError::UnsupportedMessage { offset: 0, tag })
            );
        }
        // The additional abort LSN/timestamp belong to v4 parallel streaming.
        let parallel_abort = b"A\0\0\0\x2a\0\0\0\x2a\0\0\0\0\0\0\0\x10\0\0\0\0\0\0\0\x20";
        assert!(matches!(
            decoder.decode(parallel_abort),
            Err(PgOutputError::TrailingBytes {
                offset: 9,
                remaining: 16
            })
        ));
    }

    #[test]
    fn pgoutput_v4_parallel_abort_preserves_coordinates_and_segment_state() {
        let wire = b"A\0\0\0\x2a\0\0\0\x2b\x80\0\0\0\0\0\0\x10\xff\xff\xff\xff\xff\xff\xff\xfe";
        let expected = PgOutputEvent::StreamAbortParallel {
            xid: 42,
            subxid: 43,
            abort_lsn: PgLsn::new(0x8000_0000_0000_0010),
            abort_time_micros: -2,
        };
        let mut decoder = PgOutputDecoder::new_parallel();
        assert_eq!(decoder.protocol_version(), PgOutputProtocolVersion::V4);
        assert!(decoder.is_parallel_streaming());
        for end in 0..wire.len() {
            assert!(matches!(
                decoder.decode(&wire[..end]),
                Err(PgOutputError::Truncated { .. })
            ));
            assert_eq!(decoder.active_stream_xid(), None);
        }
        assert_eq!(decoder.decode(wire).unwrap(), expected);

        let start = b"S\0\0\0\x2a\x01";
        let mut batch = wire.to_vec();
        batch.extend_from_slice(start);
        assert_eq!(
            decoder.decode(&batch),
            Err(PgOutputError::TrailingBytes {
                offset: wire.len(),
                remaining: start.len(),
            })
        );
        assert_eq!(decoder.active_stream_xid(), None);
        let (event, consumed) = decoder.decode_prefix(&batch).unwrap();
        assert_eq!(event, expected);
        assert_eq!(consumed, wire.len());
        assert_eq!(
            decoder.decode(&batch[consumed..]).unwrap(),
            PgOutputEvent::StreamStart {
                xid: 42,
                first_segment: true,
            }
        );
        assert!(matches!(
            decoder.decode(wire),
            Err(PgOutputError::Invalid { .. })
        ));
        assert_eq!(decoder.active_stream_xid(), Some(42));
        assert_eq!(
            decoder.decode(b"E").unwrap(),
            PgOutputEvent::StreamStop { xid: 42 }
        );

        // A top-level abort carries the same metadata, with equal XIDs.
        let mut top_level = wire.to_vec();
        top_level[5..9].copy_from_slice(&42u32.to_be_bytes());
        assert_eq!(
            decoder.decode(&top_level).unwrap(),
            PgOutputEvent::StreamAbortParallel {
                xid: 42,
                subxid: 42,
                abort_lsn: PgLsn::new(0x8000_0000_0000_0010),
                abort_time_micros: -2,
            }
        );
        assert_eq!(decoder.active_stream_xid(), None);
    }

    #[test]
    fn pgoutput_v4_abort_format_depends_on_streaming_mode_not_only_version() {
        let ordinary = b"A\0\0\0\x2a\0\0\0\x2b";
        let parallel = b"A\0\0\0\x2a\0\0\0\x2b\0\0\0\0\0\0\0\x10\0\0\0\0\0\0\0\x20";
        for version in [
            PgOutputProtocolVersion::V2,
            PgOutputProtocolVersion::V3,
            PgOutputProtocolVersion::V4,
        ] {
            let mut decoder = PgOutputDecoder::new(version);
            assert!(!decoder.is_parallel_streaming());
            assert_eq!(
                decoder.decode(ordinary).unwrap(),
                PgOutputEvent::StreamAbort {
                    xid: 42,
                    subxid: 43,
                }
            );
            assert_eq!(
                decoder.decode(parallel),
                Err(PgOutputError::TrailingBytes {
                    offset: ordinary.len(),
                    remaining: 16,
                })
            );
        }
        let mut decoder = PgOutputDecoder::new_parallel();
        assert!(matches!(
            decoder.decode(ordinary),
            Err(PgOutputError::Truncated { offset: 9, .. })
        ));
        assert_eq!(
            decoder.decode(parallel).unwrap(),
            PgOutputEvent::StreamAbortParallel {
                xid: 42,
                subxid: 43,
                abort_lsn: PgLsn::new(16),
                abort_time_micros: 32,
            }
        );
    }

    #[test]
    fn pgoutput_v3_preserves_each_prepared_transaction_boundary() {
        // Independently assembled PostgreSQL wire fields, including negative
        // timestamps, a high-bit LSN and a GID distinct from the numeric XID.
        let common = b"\x80\0\0\0\0\0\0\x10\x80\0\0\0\0\0\0\x18\xff\xff\xff\xff\xff\xff\xff\xfe";
        let identity = b"\0\0\0\x2aorders-7\0";
        let prepare = PgPrepare {
            prepare_lsn: PgLsn::new(0x8000_0000_0000_0010),
            end_lsn: PgLsn::new(0x8000_0000_0000_0018),
            prepare_time_micros: -2,
            xid: 42,
            gid: "orders-7",
        };
        let mut decoder = PgOutputDecoder::new(PgOutputProtocolVersion::V3);
        for (tag, expected) in [
            (b'b', PgOutputEvent::BeginPrepare(prepare)),
            (b'P', PgOutputEvent::Prepare(prepare)),
            (b'p', PgOutputEvent::StreamPrepare(prepare)),
            (b'K', PgOutputEvent::CommitPrepared {
                commit_lsn: prepare.prepare_lsn,
                end_lsn: prepare.end_lsn,
                commit_time_micros: -2,
                xid: 42,
                gid: "orders-7",
            }),
            (b'r', PgOutputEvent::RollbackPrepared {
                prepare_end_lsn: prepare.prepare_lsn,
                rollback_end_lsn: prepare.end_lsn,
                prepare_time_micros: -2,
                rollback_time_micros: 9,
                xid: 42,
                gid: "orders-7",
            }),
        ] {
            let mut frame = vec![tag];
            if tag != b'b' {
                frame.push(0);
            }
            frame.extend_from_slice(common);
            if tag == b'r' {
                frame.extend_from_slice(&9i64.to_be_bytes());
            }
            frame.extend_from_slice(identity);
            assert_eq!(decoder.decode(&frame).unwrap(), expected);
            assert_eq!(
                PgOutputDecoder::new(PgOutputProtocolVersion::V4)
                    .decode(&frame)
                    .unwrap(),
                expected
            );
            assert_eq!(
                PgOutputDecoder::new_parallel().decode(&frame).unwrap(),
                expected
            );
            for end in 0..frame.len() {
                assert!(decoder.decode(&frame[..end]).is_err());
            }
            for version in [PgOutputProtocolVersion::V1, PgOutputProtocolVersion::V2] {
                assert!(matches!(PgOutputDecoder::new(version).decode(&frame),
                    Err(PgOutputError::UnsupportedMessage { .. })));
            }
            decoder.decode(b"S\0\0\0\x2a\x01").unwrap();
            assert!(matches!(decoder.decode(&frame), Err(PgOutputError::Invalid { .. })));
            assert_eq!(decoder.active_stream_xid(), Some(42));
            decoder.decode(b"E").unwrap();
            let size = frame.len();
            frame.push(b'E');
            assert!(matches!(decoder.decode(&frame), Err(PgOutputError::TrailingBytes { .. })));
            assert_eq!(decoder.decode_prefix(&frame).unwrap(), (expected, size));
            if tag != b'b' {
                frame[1] = 1;
                assert!(matches!(decoder.decode_prefix(&frame), Err(PgOutputError::Invalid { .. })));
            }
        }
    }
}
