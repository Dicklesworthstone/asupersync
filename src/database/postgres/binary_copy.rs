//! Bounded PostgreSQL binary COPY rows over the owned COPY transports.
//!
//! The file header, tuple fields, and trailer follow PostgreSQL's
//! <https://www.postgresql.org/docs/current/sql-copy.html#SQL-COPY-NOTES>.
//! COPY response metadata supplies column formats, but neither it nor the
//! binary file supplies column type OIDs. Typed conversion therefore requires
//! caller-declared OIDs matching the SQL command's column order.

use super::{
    Cx, Format, FromSql, IsNull, Outcome, PgCopyIn, PgCopyInComplete, PgCopyInResponse, PgCopyOut,
    PgCopyOutComplete, PgCopyOutResponse, PgCopyOutState, PgError, ToSql, oid,
};
use std::ops::Range;
use std::sync::Arc;

const SIGNATURE: &[u8; 11] = b"PGCOPY\n\xff\r\n\0";
const HEADER: &[u8; 19] = b"PGCOPY\n\xff\r\n\0\0\0\0\0\0\0\0\0";
const TRAILER: [u8; 2] = (-1_i16).to_be_bytes();

/// Bounds for binary COPY framing, independent of the raw COPY message cap.
///
/// A row's size includes its two-byte field count, every four-byte field
/// length, and its field bytes. Incoming lengths are checked before reserving
/// field storage. The decoder retains one row plus one raw `CopyData` payload
/// (bounded by [`super::PgConnection::copy_out_with_buffer_limit`]) and column
/// metadata. Rows retained by the caller are outside these bounds.
///
/// Outgoing raw rows are checked before allocation. Typed rows are checked
/// after each [`ToSql`] callback; that user-supplied callback can allocate its
/// own encoding buffer before returning, so this is an accepted wire-row
/// bound, not an allocator limit for arbitrary codecs. No complete export or
/// import is collected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgBinaryCopyConfig {
    max_row_bytes: usize,
    max_header_extension_bytes: usize,
}

impl PgBinaryCopyConfig {
    /// Set the maximum complete row size and header extension size.
    ///
    /// A row needs at least its two-byte field count. Header extensions can be
    /// forbidden with a zero limit; accepted extensions are skipped without
    /// allocating their advertised length.
    pub fn new(max_row_bytes: usize, max_header_extension_bytes: usize) -> Result<Self, PgError> {
        if max_row_bytes < 2 || max_row_bytes > i32::MAX as usize - 4 {
            return Err(protocol("invalid binary COPY row byte limit"));
        }
        if max_header_extension_bytes > i32::MAX as usize {
            return Err(protocol("invalid binary COPY header extension limit"));
        }
        Ok(Self {
            max_row_bytes,
            max_header_extension_bytes,
        })
    }

    /// Maximum bytes in one binary COPY tuple, including its framing.
    #[must_use]
    pub const fn max_row_bytes(self) -> usize {
        self.max_row_bytes
    }

    /// Maximum extension bytes skipped after the fixed binary COPY header.
    #[must_use]
    pub const fn max_header_extension_bytes(self) -> usize {
        self.max_header_extension_bytes
    }
}

impl Default for PgBinaryCopyConfig {
    fn default() -> Self {
        Self {
            max_row_bytes: 1024 * 1024,
            max_header_extension_bytes: 64 * 1024,
        }
    }
}

/// One owned binary COPY row, preserving NULL and empty values separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgBinaryCopyRow {
    bytes: Vec<u8>,
    fields: Vec<Option<Range<usize>>>,
    column_oids: Arc<[u32]>,
}

impl PgBinaryCopyRow {
    /// Number of fields in this row.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether this is a zero-column row.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    /// Caller-declared column OIDs, or an empty slice for raw-only decoding.
    #[must_use]
    pub fn column_oids(&self) -> &[u32] {
        &self.column_oids
    }

    /// Borrow the binary representation of a field. `None` is SQL NULL;
    /// `Some(&[])` is an empty, non-NULL value.
    pub fn get_raw(&self, index: usize) -> Result<Option<&[u8]>, PgError> {
        let field = self
            .fields
            .get(index)
            .ok_or_else(|| PgError::ColumnNotFound(format!("index {index}")))?;
        Ok(field.as_ref().map(|range| &self.bytes[range.clone()]))
    }

    /// Decode a field using its explicitly supplied PostgreSQL type OID.
    ///
    /// This checks [`FromSql::accepts`] before decoding. The COPY protocol
    /// cannot verify that the supplied OIDs match the selected columns; the
    /// caller must supply that schema. Raw-only streams cannot use this method.
    pub fn get_typed<T: FromSql>(&self, index: usize) -> Result<T, PgError> {
        let raw = self.get_raw(index)?;
        let type_oid = *self
            .column_oids
            .get(index)
            .ok_or_else(|| protocol("binary COPY typed reads require column type OIDs"))?;
        if !T::accepts(type_oid) {
            return Err(PgError::TypeConversion {
                column: format!("index {index}"),
                expected: std::any::type_name::<T>(),
                actual_oid: type_oid,
            });
        }
        match raw {
            Some(bytes) => T::from_sql(bytes, type_oid, Format::Binary),
            None => T::from_sql_null(),
        }
    }
}

/// Consumer-paced binary COPY export over an exclusively borrowed connection.
///
/// Rows can span any number of `CopyData` frames, and a frame can contain
/// multiple rows. `next_row` does not read the following frame when a row is
/// already available. It reports EOF only after the binary trailer and the
/// underlying `CopyDone`, `CommandComplete`, and `ReadyForQuery` exchange.
///
/// Dropping a `next_row` future preserves its partial row and frame state for
/// retry. Explicit cancellation, invalid framing, and dropping an unfinished
/// stream retain the raw COPY transport's fail-closed ownership semantics.
///
/// ```ignore
/// use asupersync::database::postgres::{PgBinaryCopyConfig, oid};
///
/// let raw = connection
///     .copy_out(&cx, "COPY events (id, name) TO STDOUT (FORMAT BINARY)")
///     .await.into_result()?;
/// let mut rows = raw.into_binary(&[oid::INT8, oid::TEXT], PgBinaryCopyConfig::default())?;
/// while let Some(row) = rows.next_row(&cx).await.into_result()? {
///     let id: i64 = row.get_typed(0)?;
///     let name: Option<String> = row.get_typed(1)?;
///     consume_event(id, name);
/// }
/// let completion = rows.finish(&cx).await.into_result()?;
/// ```
#[derive(Debug)]
#[must_use = "read or finish the binary COPY stream to synchronize its connection"]
pub struct PgBinaryCopyOut<'a> {
    inner: PgCopyOut<'a>,
    decoder: Decoder,
    chunk: Vec<u8>,
    chunk_offset: usize,
    completed: bool,
    failed: bool,
}

impl<'a> PgCopyOut<'a> {
    /// Decode this newly opened `COPY ... TO STDOUT (FORMAT BINARY)` stream.
    ///
    /// Supply each column's type OID in SQL order to enable typed reads, or an
    /// empty slice for raw fields only. OIDs must be nonzero when supplied.
    /// Call this before reading any chunks. An incompatible response or
    /// invalid configuration drops the still-owned raw stream and closes its
    /// unsynchronized connection.
    pub fn into_binary(
        self,
        column_oids: &[u32],
        config: PgBinaryCopyConfig,
    ) -> Result<PgBinaryCopyOut<'a>, PgError> {
        validate_metadata(
            self.response.overall_format,
            &self.response.column_formats,
            column_oids,
            config,
        )?;
        if self.chunks_received != 0 || self.state != PgCopyOutState::Data {
            return Err(protocol("binary COPY conversion requires an unread export"));
        }
        let decoder = Decoder::new(self.response.column_formats.len(), column_oids, config);
        Ok(PgBinaryCopyOut {
            inner: self,
            decoder,
            chunk: Vec::new(),
            chunk_offset: 0,
            completed: false,
            failed: false,
        })
    }
}

impl PgBinaryCopyOut<'_> {
    /// Format metadata announced by the server.
    #[must_use]
    pub const fn response(&self) -> &PgCopyOutResponse {
        self.inner.response()
    }

    /// Rows decoded so far, including rows drained by `finish`.
    #[must_use]
    pub const fn rows_received(&self) -> u64 {
        self.decoder.rows
    }

    /// Completion metadata after both binary and wire protocol completion.
    #[must_use]
    pub fn completion(&self) -> Option<PgCopyOutComplete> {
        if self.completed {
            self.inner.completion()
        } else {
            None
        }
    }

    /// Receive one complete row, retaining bounded partial state across waits.
    pub async fn next_row(&mut self, cx: &Cx) -> Outcome<Option<PgBinaryCopyRow>, PgError> {
        if self.completed {
            return Outcome::Ok(None);
        }
        if self.failed {
            return Outcome::Err(protocol("binary COPY OUT stream has failed"));
        }
        loop {
            if cx.checkpoint().is_err() {
                self.failed = true;
                self.inner.state = PgCopyOutState::Failed;
                return self.inner.connection.cancel_in_flight(cx).await;
            }
            let mut remaining = &self.chunk[self.chunk_offset..];
            let before = remaining.len();
            let decoded = self.decoder.decode(&mut remaining);
            self.chunk_offset += before - remaining.len();
            match decoded {
                Ok(Some(row)) => return Outcome::Ok(Some(row)),
                Ok(None) => {}
                Err(error) => return self.fail(error),
            }
            // The decoder consumed this frame. Release it before the raw
            // transport allocates the next one, including across a wait.
            self.chunk = Vec::new();
            self.chunk_offset = 0;
            match self.inner.next_chunk(cx).await {
                Outcome::Ok(Some(chunk)) => {
                    self.chunk = chunk;
                    self.chunk_offset = 0;
                }
                Outcome::Ok(None) => {
                    if let Err(error) = self.decoder.finish() {
                        return self.fail(error);
                    }
                    let Some(completion) = self.inner.completion() else {
                        return self.fail(protocol("binary COPY completed without a command tag"));
                    };
                    if completion.affected_rows() != self.decoder.rows {
                        return self.fail(protocol(
                            "binary COPY row count disagrees with command tag",
                        ));
                    }
                    self.completed = true;
                    return Outcome::Ok(None);
                }
                Outcome::Err(error) => {
                    self.failed = true;
                    return Outcome::Err(error);
                }
                Outcome::Cancelled(reason) => {
                    self.failed = true;
                    return Outcome::Cancelled(reason);
                }
                Outcome::Panicked(payload) => {
                    self.failed = true;
                    return Outcome::Panicked(payload);
                }
            }
        }
    }

    /// Drain and validate remaining rows before releasing the connection.
    pub async fn finish(mut self, cx: &Cx) -> Outcome<PgCopyOutComplete, PgError> {
        loop {
            match self.next_row(cx).await {
                Outcome::Ok(Some(_)) => {}
                Outcome::Ok(None) => {
                    return match self.completion() {
                        Some(completion) => Outcome::Ok(completion),
                        None => self.fail(protocol("binary COPY has no completion metadata")),
                    };
                }
                Outcome::Err(error) => return Outcome::Err(error),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
    }

    fn fail<T>(&mut self, error: PgError) -> Outcome<T, PgError> {
        self.failed = true;
        self.inner.fail(error)
    }
}

/// Binary COPY ingestion with one row encoded and sent at a time.
///
/// `finish` emits the binary trailer before the ordinary COPY IN completion
/// exchange, including for empty imports. `fail` uses the existing CopyFail
/// and drain path. Dropping an unfinished stream closes the connection.
///
/// Abandoning a polled write future also closes the connection: a partially
/// transmitted frame cannot safely be resent as a complete row. Local row
/// validation errors occur before sending bytes and leave the writer usable.
///
/// ```ignore
/// use asupersync::database::postgres::{PgBinaryCopyConfig, oid};
///
/// let raw = connection
///     .copy_in(&cx, "COPY events (id, name) FROM STDIN (FORMAT BINARY)")
///     .await.into_result()?;
/// let mut rows = raw.into_binary(&[oid::INT8, oid::TEXT], PgBinaryCopyConfig::default())?;
/// rows.write_row(&cx, &[&42_i64, &"ready"]).await.into_result()?;
/// let completion = rows.finish(&cx).await.into_result()?;
/// assert_eq!(completion.affected_rows(), 1);
/// ```
#[derive(Debug)]
#[must_use = "finish or fail the binary COPY stream to synchronize its connection"]
pub struct PgBinaryCopyIn<'a> {
    inner: Option<PgCopyIn<'a>>,
    response: PgCopyInResponse,
    column_oids: Arc<[u32]>,
    config: PgBinaryCopyConfig,
    header_sent: bool,
    rows_sent: u64,
}

impl<'a> PgCopyIn<'a> {
    /// Encode this newly opened `COPY ... FROM STDIN (FORMAT BINARY)` stream.
    ///
    /// Supply the destination column OIDs to enable [`PgBinaryCopyIn::write_row`],
    /// or an empty slice to use pre-encoded raw fields. COPY does not return
    /// type OIDs, so the caller must supply the actual destination schema.
    /// Call this before sending any chunks. Failed conversion drops the raw
    /// stream and closes the unsynchronized connection.
    pub fn into_binary(
        self,
        column_oids: &[u32],
        config: PgBinaryCopyConfig,
    ) -> Result<PgBinaryCopyIn<'a>, PgError> {
        validate_metadata(
            self.response.overall_format,
            &self.response.column_formats,
            column_oids,
            config,
        )?;
        if self.chunks_sent != 0 || self.finished {
            return Err(protocol("binary COPY conversion requires an unwritten import"));
        }
        Ok(PgBinaryCopyIn {
            response: self.response.clone(),
            inner: Some(self),
            column_oids: Arc::from(column_oids),
            config,
            header_sent: false,
            rows_sent: 0,
        })
    }
}

impl PgBinaryCopyIn<'_> {
    /// Format metadata announced by the server.
    #[must_use]
    pub const fn response(&self) -> &PgCopyInResponse {
        &self.response
    }

    /// Rows fully transmitted so far. The server reports accepted rows only
    /// after `finish`, and triggers may make that number differ.
    #[must_use]
    pub const fn rows_sent(&self) -> u64 {
        self.rows_sent
    }

    /// Encode and send one row using existing PostgreSQL binary codecs.
    ///
    /// Non-NULL values must use binary format and report a nonzero OID equal
    /// to the declared destination OID. Scalar `text` is also accepted for
    /// `varchar`, `bpchar`, and `name`, which share its binary representation.
    /// Other types, including domains and custom types, require exact OIDs or
    /// explicitly encoded fields through [`Self::write_raw_row`]. PostgreSQL
    /// cannot infer or implicitly cast each binary COPY value.
    pub async fn write_row(&mut self, cx: &Cx, values: &[&dyn ToSql]) -> Outcome<(), PgError> {
        if self.inner.is_none() {
            return Outcome::Err(protocol("binary COPY IN stream is no longer writable"));
        }
        if cx.checkpoint().is_err() {
            return self.cancel_before_row(cx).await;
        }
        let row = match encode_typed_row(
            values,
            self.response.column_formats.len(),
            &self.column_oids,
            self.config,
        ) {
            Ok(row) => row,
            Err(error) => return Outcome::Err(error),
        };
        self.send_row(cx, &row).await
    }

    /// Send one row of already encoded binary fields, checking all lengths
    /// before allocating. `None` is NULL; `Some(&[])` is an empty field.
    pub async fn write_raw_row(
        &mut self,
        cx: &Cx,
        fields: &[Option<&[u8]>],
    ) -> Outcome<(), PgError> {
        if self.inner.is_none() {
            return Outcome::Err(protocol("binary COPY IN stream is no longer writable"));
        }
        if cx.checkpoint().is_err() {
            return self.cancel_before_row(cx).await;
        }
        let row = match encode_raw_row(fields, self.response.column_formats.len(), self.config) {
            Ok(row) => row,
            Err(error) => return Outcome::Err(error),
        };
        self.send_row(cx, &row).await
    }

    async fn cancel_before_row(&mut self, cx: &Cx) -> Outcome<(), PgError> {
        let Some(mut inner) = self.inner.take() else {
            return Outcome::Err(protocol("binary COPY IN stream is no longer writable"));
        };
        inner
            .abort_after_cancel(cx, "binary COPY FROM cancelled before encoding a row")
            .await
    }

    async fn send_row(&mut self, cx: &Cx, row: &[u8]) -> Outcome<(), PgError> {
        let Some(mut inner) = self.inner.take() else {
            return Outcome::Err(protocol("binary COPY IN stream is no longer writable"));
        };
        // Keep ownership inside the awaited future: abandoning a partial
        // frame drops PgCopyIn and closes the unsynchronized socket.
        if !self.header_sent {
            match inner.send_chunk(cx, HEADER).await {
                Outcome::Ok(()) => self.header_sent = true,
                Outcome::Err(error) => return Outcome::Err(error),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
        match inner.send_chunk(cx, row).await {
            Outcome::Ok(()) => {
                self.rows_sent = self.rows_sent.saturating_add(1);
                self.inner = Some(inner);
                Outcome::Ok(())
            }
            Outcome::Err(error) => Outcome::Err(error),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// Send the binary file trailer, then CopyDone, and await ReadyForQuery.
    pub async fn finish(mut self, cx: &Cx) -> Outcome<PgCopyInComplete, PgError> {
        let Some(mut inner) = self.inner.take() else {
            return Outcome::Err(protocol("binary COPY IN stream is no longer writable"));
        };
        if !self.header_sent {
            match inner.send_chunk(cx, HEADER).await {
                Outcome::Ok(()) => {}
                Outcome::Err(error) => return Outcome::Err(error),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
        match inner.send_chunk(cx, &TRAILER).await {
            Outcome::Ok(()) => inner.finish(cx).await,
            Outcome::Err(error) => Outcome::Err(error),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// Abort the import through CopyFail and drain the server's response.
    pub async fn fail(mut self, cx: &Cx, message: &str) -> Outcome<(), PgError> {
        match self.inner.take() {
            Some(inner) => inner.fail(cx, message).await,
            None => Outcome::Err(protocol("binary COPY IN stream is no longer writable")),
        }
    }
}

fn protocol(message: &str) -> PgError {
    PgError::Protocol(message.to_string())
}

fn validate_metadata(
    overall_format: Format,
    column_formats: &[Format],
    column_oids: &[u32],
    config: PgBinaryCopyConfig,
) -> Result<(), PgError> {
    if overall_format != Format::Binary || column_formats.iter().any(|f| *f != Format::Binary) {
        return Err(protocol("binary COPY requires FORMAT BINARY for every column"));
    }
    if column_formats.len() > i16::MAX as usize
        || 2 + 4 * column_formats.len() > config.max_row_bytes
    {
        return Err(protocol("binary COPY column framing exceeds row limit"));
    }
    if !column_oids.is_empty()
        && (column_oids.len() != column_formats.len() || column_oids.contains(&0))
    {
        return Err(protocol("binary COPY requires one nonzero type OID per column"));
    }
    Ok(())
}

fn encode_raw_row(
    fields: &[Option<&[u8]>],
    column_count: usize,
    config: PgBinaryCopyConfig,
) -> Result<Vec<u8>, PgError> {
    if fields.len() != column_count {
        return Err(protocol("binary COPY row has the wrong column count"));
    }
    let count = i16::try_from(column_count)
        .map_err(|_| protocol("binary COPY column count exceeds i16::MAX"))?;
    let mut size = 2 + 4 * column_count;
    for field in fields.iter().flatten() {
        size = size
            .checked_add(field.len())
            .ok_or_else(|| protocol("binary COPY row byte length overflows"))?;
    }
    if size > config.max_row_bytes {
        return Err(protocol("binary COPY row exceeds its byte limit"));
    }
    let mut row = Vec::with_capacity(size);
    row.extend_from_slice(&count.to_be_bytes());
    for field in fields {
        match field {
            Some(bytes) => {
                let len = i32::try_from(bytes.len())
                    .map_err(|_| protocol("binary COPY field exceeds i32::MAX"))?;
                row.extend_from_slice(&len.to_be_bytes());
                row.extend_from_slice(bytes);
            }
            None => row.extend_from_slice(&(-1_i32).to_be_bytes()),
        }
    }
    Ok(row)
}

fn encode_typed_row(
    values: &[&dyn ToSql],
    column_count: usize,
    column_oids: &[u32],
    config: PgBinaryCopyConfig,
) -> Result<Vec<u8>, PgError> {
    if values.len() != column_count || column_oids.len() != column_count {
        return Err(protocol("binary COPY typed writes require one value and OID per column"));
    }
    let count = i16::try_from(column_count)
        .map_err(|_| protocol("binary COPY column count exceeds i16::MAX"))?;
    let framing = 2 + 4 * column_count;
    if framing > config.max_row_bytes {
        return Err(protocol("binary COPY column framing exceeds row limit"));
    }
    let mut row = Vec::with_capacity(framing);
    let mut field = Vec::new();
    let mut payload_bytes = 0usize;
    row.extend_from_slice(&count.to_be_bytes());
    for (value, &expected_oid) in values.iter().zip(column_oids) {
        field.clear();
        if value.to_sql(&mut field)? == IsNull::Yes {
            if !field.is_empty() {
                return Err(protocol("binary COPY NULL codec wrote unexpected bytes"));
            }
            row.reserve_exact(4);
            row.extend_from_slice(&(-1_i32).to_be_bytes());
            continue;
        }
        let sent_oid = value.type_oid();
        // The binary form of these types is their text, and a string calls its format text.
        let text_family = sent_oid == oid::TEXT
            && matches!(expected_oid, oid::TEXT | oid::VARCHAR | oid::BPCHAR | oid::NAME);
        if (value.format() != Format::Binary && !text_family)
            || sent_oid == 0
            || (sent_oid != expected_oid && !text_family)
        {
            return Err(protocol("binary COPY value format or OID does not match its column"));
        }
        payload_bytes = payload_bytes
            .checked_add(field.len())
            .ok_or_else(|| protocol("binary COPY row byte length overflows"))?;
        if payload_bytes > config.max_row_bytes - framing {
            return Err(protocol("binary COPY row exceeds its byte limit"));
        }
        let length = i32::try_from(field.len())
            .map_err(|_| protocol("binary COPY field exceeds i32::MAX"))?;
        row.reserve_exact(4 + field.len());
        row.extend_from_slice(&length.to_be_bytes());
        row.extend_from_slice(&field);
    }
    Ok(row)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodePhase {
    Header,
    Extension,
    RowCount,
    FieldLength,
    FieldData,
    Trailer,
}

#[derive(Debug)]
struct Decoder {
    column_count: usize,
    column_oids: Arc<[u32]>,
    config: PgBinaryCopyConfig,
    phase: DecodePhase,
    fixed: [u8; 19],
    fixed_len: usize,
    remaining: usize,
    field_start: usize,
    row_wire_bytes: usize,
    bytes: Vec<u8>,
    fields: Vec<Option<Range<usize>>>,
    rows: u64,
}

impl Decoder {
    fn new(column_count: usize, column_oids: &[u32], config: PgBinaryCopyConfig) -> Self {
        Self {
            column_count,
            column_oids: Arc::from(column_oids),
            config,
            phase: DecodePhase::Header,
            fixed: [0; 19],
            fixed_len: 0,
            remaining: 0,
            field_start: 0,
            row_wire_bytes: 0,
            bytes: Vec::new(),
            fields: Vec::new(),
            rows: 0,
        }
    }

    fn fixed_word(&mut self, input: &mut &[u8], length: usize) -> bool {
        let count = (length - self.fixed_len).min(input.len());
        self.fixed[self.fixed_len..self.fixed_len + count].copy_from_slice(&input[..count]);
        self.fixed_len += count;
        *input = &input[count..];
        if self.fixed_len == length {
            self.fixed_len = 0;
            true
        } else {
            false
        }
    }

    fn decode(&mut self, input: &mut &[u8]) -> Result<Option<PgBinaryCopyRow>, PgError> {
        loop {
            match self.phase {
                DecodePhase::Header => {
                    if !self.fixed_word(input, HEADER.len()) {
                        return Ok(None);
                    }
                    if &self.fixed[..11] != SIGNATURE {
                        return Err(protocol("invalid binary COPY file signature"));
                    }
                    let flags = u32::from_be_bytes([
                        self.fixed[11], self.fixed[12], self.fixed[13], self.fixed[14],
                    ]);
                    if flags & 0xffff_0000 != 0 {
                        return Err(protocol("unsupported binary COPY critical header flags"));
                    }
                    let extension = i32::from_be_bytes([
                        self.fixed[15], self.fixed[16], self.fixed[17], self.fixed[18],
                    ]);
                    let extension = usize::try_from(extension)
                        .map_err(|_| protocol("negative binary COPY header extension length"))?;
                    if extension > self.config.max_header_extension_bytes {
                        return Err(protocol("binary COPY header extension exceeds its byte limit"));
                    }
                    self.remaining = extension;
                    self.phase = DecodePhase::Extension;
                }
                DecodePhase::Extension => {
                    let count = self.remaining.min(input.len());
                    *input = &input[count..];
                    self.remaining -= count;
                    if self.remaining != 0 {
                        return Ok(None);
                    }
                    self.phase = DecodePhase::RowCount;
                }
                DecodePhase::RowCount => {
                    if !self.fixed_word(input, 2) {
                        return Ok(None);
                    }
                    let count = i16::from_be_bytes([self.fixed[0], self.fixed[1]]);
                    if count == -1 {
                        self.phase = DecodePhase::Trailer;
                        continue;
                    }
                    if usize::try_from(count).ok() != Some(self.column_count) {
                        return Err(protocol("binary COPY row has the wrong column count"));
                    }
                    self.row_wire_bytes = 2 + 4 * self.column_count;
                    self.fields = Vec::with_capacity(self.column_count);
                    if self.column_count == 0 {
                        return Ok(Some(self.take_row()));
                    }
                    self.phase = DecodePhase::FieldLength;
                }
                DecodePhase::FieldLength => {
                    if !self.fixed_word(input, 4) {
                        return Ok(None);
                    }
                    let length = i32::from_be_bytes([
                        self.fixed[0], self.fixed[1], self.fixed[2], self.fixed[3],
                    ]);
                    if length == -1 {
                        self.fields.push(None);
                        if self.fields.len() == self.column_count {
                            return Ok(Some(self.take_row()));
                        }
                        continue;
                    }
                    let length = usize::try_from(length)
                        .map_err(|_| protocol("invalid negative binary COPY field length"))?;
                    if length > self.config.max_row_bytes - self.row_wire_bytes {
                        return Err(protocol("binary COPY row exceeds its byte limit"));
                    }
                    self.row_wire_bytes += length;
                    self.bytes.try_reserve_exact(length).map_err(|_| {
                        protocol("unable to reserve bounded binary COPY field storage")
                    })?;
                    self.field_start = self.bytes.len();
                    self.remaining = length;
                    self.phase = DecodePhase::FieldData;
                }
                DecodePhase::FieldData => {
                    let count = self.remaining.min(input.len());
                    self.bytes.extend_from_slice(&input[..count]);
                    *input = &input[count..];
                    self.remaining -= count;
                    if self.remaining != 0 {
                        return Ok(None);
                    }
                    self.fields.push(Some(self.field_start..self.bytes.len()));
                    if self.fields.len() == self.column_count {
                        return Ok(Some(self.take_row()));
                    }
                    self.phase = DecodePhase::FieldLength;
                }
                DecodePhase::Trailer => {
                    if !input.is_empty() {
                        return Err(protocol("unexpected bytes after binary COPY trailer"));
                    }
                    return Ok(None);
                }
            }
        }
    }

    fn take_row(&mut self) -> PgBinaryCopyRow {
        self.rows = self.rows.saturating_add(1);
        self.phase = DecodePhase::RowCount;
        PgBinaryCopyRow {
            bytes: std::mem::take(&mut self.bytes),
            fields: std::mem::take(&mut self.fields),
            column_oids: Arc::clone(&self.column_oids),
        }
    }

    fn finish(&self) -> Result<(), PgError> {
        if self.phase == DecodePhase::Trailer {
            Ok(())
        } else {
            Err(protocol("binary COPY ended before its complete trailer"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_parts(
        parts: &[&[u8]],
        column_count: usize,
        oids: &[u32],
        config: PgBinaryCopyConfig,
    ) -> Result<Vec<PgBinaryCopyRow>, PgError> {
        let mut decoder = Decoder::new(column_count, oids, config);
        let mut rows = Vec::new();
        for part in parts {
            let mut input = *part;
            while let Some(row) = decoder.decode(&mut input)? {
                rows.push(row);
            }
            assert!(input.is_empty());
        }
        decoder.finish()?;
        Ok(rows)
    }

    fn three_field_file() -> Vec<u8> {
        let mut wire = HEADER.to_vec();
        // Three fields: binary int4 7, empty text, NULL text. The final -1
        // int16 is the file trailer, distinct from a field's -1 int32.
        wire.extend_from_slice(&[
            0, 3, 0, 0, 0, 4, 0, 0, 0, 7, 0, 0, 0, 0, 255, 255, 255, 255, 255, 255,
        ]);
        wire
    }

    #[test]
    fn binary_copy_decodes_every_split_and_distinguishes_null_from_empty() {
        let wire = three_field_file();
        let oids = [oid::INT4, oid::TEXT, oid::TEXT];
        for split in 0..=wire.len() {
            let rows = decode_parts(
                &[&wire[..split], &wire[split..]],
                3,
                &oids,
                PgBinaryCopyConfig::default(),
            )
            .unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].len(), 3);
            assert_eq!(rows[0].get_typed::<i32>(0).unwrap(), 7);
            assert_eq!(rows[0].get_typed::<String>(1).unwrap(), "");
            assert_eq!(rows[0].get_typed::<Option<String>>(2).unwrap(), None);
            assert_eq!(rows[0].get_raw(1).unwrap(), Some(b"".as_slice()));
            assert_eq!(rows[0].get_raw(2).unwrap(), None);
            assert!(rows[0].get_raw(3).is_err());
            assert!(rows[0].get_typed::<bool>(0).is_err());
        }
        let parts: Vec<&[u8]> = wire.chunks(1).collect();
        assert_eq!(
            decode_parts(&parts, 3, &oids, PgBinaryCopyConfig::default())
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn binary_copy_skips_bounded_extensions_and_ignores_compatible_flags() {
        let mut wire = HEADER.to_vec();
        wire[11..15].copy_from_slice(&0x1234_u32.to_be_bytes());
        wire[15..19].copy_from_slice(&4_i32.to_be_bytes());
        wire.extend_from_slice(&[9, 8, 7, 6, 0, 0, 0, 0, 255, 255]);
        let parts: Vec<&[u8]> = wire.chunks(1).collect();
        let rows = decode_parts(&parts, 0, &[], PgBinaryCopyConfig::new(2, 4).unwrap()).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(PgBinaryCopyRow::is_empty));
        let empty = [HEADER.as_slice(), &TRAILER].concat();
        assert!(
            decode_parts(&[&empty], 1, &[], PgBinaryCopyConfig::default())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn binary_copy_rejects_critical_flags_and_invalid_headers_without_row_allocation() {
        let mut invalid_headers = Vec::new();
        let mut signature = *HEADER;
        signature[0] = b'x';
        invalid_headers.push(signature);
        for flags in [1_u32 << 16, 1_u32 << 31] {
            let mut header = *HEADER;
            header[11..15].copy_from_slice(&flags.to_be_bytes());
            invalid_headers.push(header);
        }
        for length in [-1_i32, 5, i32::MAX] {
            let mut header = *HEADER;
            header[15..19].copy_from_slice(&length.to_be_bytes());
            invalid_headers.push(header);
        }
        for header in invalid_headers {
            let mut decoder = Decoder::new(1, &[], PgBinaryCopyConfig::new(16, 4).unwrap());
            assert!(decoder.decode(&mut header.as_slice()).is_err());
            assert_eq!(decoder.bytes.capacity(), 0);
            assert_eq!(decoder.fields.capacity(), 0);
        }
    }

    #[test]
    fn binary_copy_rejects_advertised_lengths_before_reserving_field_storage() {
        for length in [-2_i32, i32::MAX, 11] {
            let mut wire = HEADER.to_vec();
            wire.extend_from_slice(&1_i16.to_be_bytes());
            wire.extend_from_slice(&length.to_be_bytes());
            let mut decoder = Decoder::new(1, &[], PgBinaryCopyConfig::new(16, 0).unwrap());
            assert!(decoder.decode(&mut wire.as_slice()).is_err());
            assert_eq!(decoder.bytes.capacity(), 0);
        }
        // Each four-byte field fits alone, but the complete two-column row
        // would be eighteen bytes and exceed the sixteen-byte cap.
        let mut wire = HEADER.to_vec();
        wire.extend_from_slice(&[0, 2, 0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0, 4]);
        let mut decoder = Decoder::new(2, &[], PgBinaryCopyConfig::new(16, 0).unwrap());
        assert!(decoder.decode(&mut wire.as_slice()).is_err());
        assert_eq!(decoder.bytes, [1, 2, 3, 4]);
        assert_eq!(decoder.bytes.capacity(), 4);
    }

    #[test]
    fn binary_copy_requires_exact_columns_complete_trailer_and_no_trailing_bytes() {
        let wire = three_field_file();
        for end in 0..wire.len() {
            assert!(
                decode_parts(&[&wire[..end]], 3, &[], PgBinaryCopyConfig::default()).is_err(),
                "truncation at {end} must not become successful EOF"
            );
        }
        assert!(decode_parts(&[&wire], 2, &[], PgBinaryCopyConfig::default()).is_err());
        for suffix in [&[0_u8][..], &[0, 3][..], &TRAILER[..]] {
            let invalid = [wire.as_slice(), suffix].concat();
            assert!(decode_parts(&[&invalid], 3, &[], PgBinaryCopyConfig::default()).is_err());
        }
        let raw = decode_parts(&[&wire], 3, &[], PgBinaryCopyConfig::default()).unwrap();
        assert!(raw[0].get_typed::<i32>(0).is_err());
    }

    struct Codec {
        oid: u32,
        format: Format,
        bytes: &'static [u8],
        null: bool,
    }

    impl ToSql for Codec {
        fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
            buf.extend_from_slice(self.bytes);
            Ok(if self.null { IsNull::Yes } else { IsNull::No })
        }

        fn type_oid(&self) -> u32 {
            self.oid
        }

        fn format(&self) -> Format {
            self.format
        }
    }

    #[test]
    fn binary_copy_typed_encoder_checks_format_oid_null_contract_and_row_limit() {
        let config = PgBinaryCopyConfig::new(10, 0).unwrap();
        let expected = [0, 1, 0, 0, 0, 4, 0, 0, 0, 7];
        assert_eq!(encode_typed_row(&[&7_i32], 1, &[oid::INT4], config).unwrap(), expected);
        assert!(encode_typed_row(&[&7_i32], 1, &[oid::FLOAT4], config).is_err());
        assert!(encode_typed_row(&[&7_i64], 1, &[oid::INT8], config).is_err());
        assert!(encode_typed_row(&[&7_i32], 1, &[], config).is_err());
        for codec in [
            Codec { oid: oid::INT4, format: Format::Text, bytes: b"7", null: false },
            Codec { oid: 0, format: Format::Binary, bytes: b"1234", null: false },
            Codec { oid: oid::INT4, format: Format::Binary, bytes: b"7", null: true },
        ] {
            assert!(encode_typed_row(&[&codec], 1, &[oid::INT4], config).is_err());
        }
        let null = Codec { oid: 0, format: Format::Text, bytes: b"", null: true };
        assert_eq!(
            encode_typed_row(&[&null], 1, &[oid::INT4], config).unwrap(),
            [0, 1, 255, 255, 255, 255]
        );
        assert!(encode_typed_row(&[&"x"], 1, &[oid::VARCHAR], config).is_ok());
        assert!(encode_typed_row(&[&"x"], 1, &[42_000], config).is_err());
    }

    #[test]
    fn binary_copy_raw_encoder_preserves_lengths_and_rejects_oversize_rows() {
        let config = PgBinaryCopyConfig::new(10, 0).unwrap();
        assert_eq!(
            encode_raw_row(&[None, Some(b"")], 2, config).unwrap(),
            [0, 2, 255, 255, 255, 255, 0, 0, 0, 0]
        );
        assert!(encode_raw_row(&[Some(b"12345")], 1, config).is_err());
        assert!(encode_raw_row(&[None], 2, config).is_err());
        assert_eq!(encode_raw_row(&[], 0, config).unwrap(), [0, 0]);
    }

    #[test]
    fn binary_copy_conversion_validates_response_schema_and_minimum_row_size() {
        let config = PgBinaryCopyConfig::new(10, 0).unwrap();
        assert!(validate_metadata(Format::Text, &[Format::Text], &[], config).is_err());
        assert!(validate_metadata(Format::Binary, &[Format::Text], &[], config).is_err());
        assert!(validate_metadata(Format::Binary, &[Format::Binary], &[0], config).is_err());
        assert!(validate_metadata(Format::Binary, &[Format::Binary], &[1, 2], config).is_err());
        assert!(validate_metadata(Format::Binary, &[Format::Binary; 3], &[], config).is_err());
        assert!(validate_metadata(Format::Binary, &[Format::Binary; 2], &[], config).is_ok());
        assert!(PgBinaryCopyConfig::new(1, 0).is_err());
    }
}
