//! Incremental prepared-statement BLOB/TEXT bindings (asupersync-uwh3w7).

use super::{
    Cx, MySqlConnection, MySqlError, MySqlExecResult, MySqlRow, MySqlStatement, Outcome,
    PacketBuffer, ToSql, command, fmt, io_cancel_reason, mysql_type, outcome_from_error,
};

// Bound each temporary command buffer independently of the parameter's total
// size. The server's max_allowed_packet still limits the accumulated value.
const LONG_DATA_CHUNK_BYTES: usize = 64 * 1024;

/// One binding for [`MySqlConnection::long_data`].
///
/// Ordinary values are encoded once when the upload is created. `Binary` and
/// `Text` start as empty, non-NULL values; subsequent [`MySqlLongData::send`]
/// calls append bytes to them on the server. Use `Value(&None::<T>)` for SQL
/// NULL. Text bytes use the connection's character set, just like ordinary
/// string bindings.
#[non_exhaustive]
pub enum MySqlLongDataParam<'a> {
    /// An ordinary prepared binding, including SQL NULL and unsigned values.
    Value(&'a dyn ToSql),
    /// A binary value supplied incrementally as `MYSQL_TYPE_BLOB`.
    Binary,
    /// A text value supplied incrementally as `MYSQL_TYPE_VAR_STRING`.
    Text,
}

impl fmt::Debug for MySqlLongDataParam<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Value(_) => "Value(..)",
            Self::Binary => "Binary",
            Self::Text => "Text",
        })
    }
}

struct EncodedBinding {
    bytes: Vec<u8>,
    type_code: u8,
    unsigned: bool,
    null: bool,
    streamed: bool,
}

impl EncodedBinding {
    fn new(param: &MySqlLongDataParam<'_>) -> Result<Self, MySqlError> {
        match param {
            MySqlLongDataParam::Value(value) => {
                let null = value.is_null();
                Ok(Self {
                    bytes: if null { Vec::new() } else { value.to_sql()? },
                    type_code: value.mysql_type_code(),
                    unsigned: value.is_unsigned(),
                    null,
                    streamed: false,
                })
            }
            MySqlLongDataParam::Binary | MySqlLongDataParam::Text => Ok(Self {
                // Without a SEND_LONG_DATA command this is an ordinary empty
                // length-encoded value. A sent value has no inline bytes.
                bytes: vec![0],
                type_code: if matches!(param, MySqlLongDataParam::Binary) {
                    mysql_type::MYSQL_TYPE_BLOB
                } else {
                    mysql_type::MYSQL_TYPE_VAR_STRING
                },
                unsigned: false,
                null: false,
                streamed: true,
            }),
        }
    }
}

impl ToSql for EncodedBinding {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.bytes.clone())
    }

    fn mysql_type_code(&self) -> u8 {
        self.type_code
    }

    fn is_null(&self) -> bool {
        self.null
    }

    fn is_unsigned(&self) -> bool {
        self.unsigned
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UploadState {
    Clean,
    Uploaded,
    InFlight,
    Finished,
    Failed,
}

/// Exclusive ownership of incremental MySQL prepared bindings.
///
/// Supply chunks with [`Self::send`], then consume the upload with
/// [`Self::execute`], [`Self::execute_result`], or [`Self::query`]. The driver
/// uses bounded packet buffers for chunks of at most 64 KiB, plus the ordinary
/// bindings supplied at creation. MySQL's `max_allowed_packet` still limits the
/// total value accumulated for each parameter; streaming does not bypass it.
///
/// SEND_LONG_DATA has no server acknowledgment. Its server errors arrive at
/// execution. [`Self::abort`] explicitly discards uploaded values and restores
/// connection reuse only after a terminal RESET acknowledgment. Dropping an
/// upload after any write, abandoning a pending operation, or failing an
/// execute/query closes the connection. Dropping an untouched upload leaves
/// the connection reusable. The prepared statement runs only at execute/query.
#[must_use = "execute, query, or abort the upload before releasing its connection"]
pub struct MySqlLongData<'a> {
    connection: &'a mut MySqlConnection,
    statement: MySqlStatement,
    bindings: Vec<EncodedBinding>,
    state: UploadState,
}

impl fmt::Debug for MySqlLongData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MySqlLongData")
            .field("statement_id", &self.statement.statement_id)
            .field("parameters", &self.bindings.len())
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl MySqlConnection {
    /// Bind a prepared statement for incremental BLOB/TEXT uploads.
    ///
    /// The binding count must match the statement. Ordinary bindings are
    /// snapshotted before upload I/O, including their type, unsigned flag, and
    /// NULL status. The handle is checked against the physical connection and
    /// pooled-checkout epoch. Existing transaction cleanup and statement
    /// timeout propagation run before the upload is returned.
    ///
    /// ```ignore
    /// let statement = conn.prepare(cx, "INSERT INTO objects(id, data) VALUES (?, ?)").await?;
    /// let mut upload = conn.long_data(cx, &statement, &[
    ///     MySqlLongDataParam::Value(&id),
    ///     MySqlLongDataParam::Binary,
    /// ]).await?;
    /// while let Some(chunk) = source.next_chunk().await? {
    ///     upload.send(cx, 1, &chunk).await?;
    /// }
    /// let result = upload.execute_result(cx).await?;
    /// ```
    pub async fn long_data<'a>(
        &'a mut self,
        cx: &Cx,
        statement: &MySqlStatement,
        params: &[MySqlLongDataParam<'_>],
    ) -> Outcome<MySqlLongData<'a>, MySqlError> {
        self.long_data_with_transaction_state(cx, statement, params, None)
            .await
    }

    pub(super) async fn long_data_with_transaction_state<'a>(
        &'a mut self,
        cx: &Cx,
        statement: &MySqlStatement,
        params: &[MySqlLongDataParam<'_>],
        transaction_finished: Option<&mut bool>,
    ) -> Outcome<MySqlLongData<'a>, MySqlError> {
        match self.long_data_bindings(cx, statement, params).await {
            Outcome::Ok(bindings) => Outcome::Ok(MySqlLongData {
                connection: self,
                statement: statement.clone(),
                bindings,
                state: UploadState::Clean,
            }),
            Outcome::Err(error) => {
                if let Some(finished) = transaction_finished {
                    self.reconcile_transaction_server_error(cx, finished, &error)
                        .await;
                }
                Outcome::Err(error)
            }
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    async fn long_data_bindings(
        &mut self,
        cx: &Cx,
        statement: &MySqlStatement,
        params: &[MySqlLongDataParam<'_>],
    ) -> Outcome<Vec<EncodedBinding>, MySqlError> {
        if let Some(reason) = io_cancel_reason(Some(cx)) {
            return Outcome::Cancelled(reason);
        }
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        if let Err(error) = self.validate_prepared_statement_owner(statement) {
            return Outcome::Err(error);
        }
        if params.len() != usize::from(statement.param_count) {
            return Outcome::Err(MySqlError::InvalidParameter(format!(
                "Expected {} parameters, got {}",
                statement.param_count,
                params.len()
            )));
        }
        let bindings = match params
            .iter()
            .map(EncodedBinding::new)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(bindings) => bindings,
            Err(error) => return outcome_from_error(error),
        };
        if let Err(error) = self.drain_abandoned_transaction(cx).await {
            return outcome_from_error(error);
        }
        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        Outcome::Ok(bindings)
    }
}

impl MySqlLongData<'_> {
    /// Append bytes to a zero-based `Binary` or `Text` parameter.
    ///
    /// Large slices are split into commands carrying at most 64 KiB of data.
    /// Repeated calls append, and different parameters may be interleaved.
    /// An empty slice still sends one command. Success means the commands were
    /// written and flushed; server acceptance is checked by execute/query.
    pub async fn send(
        &mut self,
        cx: &Cx,
        parameter: usize,
        bytes: &[u8],
    ) -> Outcome<(), MySqlError> {
        if let Err(error) = self.check_ready() {
            return Outcome::Err(error);
        }
        if let Some(reason) = io_cancel_reason(Some(cx)) {
            if self.state == UploadState::Uploaded {
                self.fail();
            }
            return Outcome::Cancelled(reason);
        }
        if !self
            .bindings
            .get(parameter)
            .is_some_and(|binding| binding.streamed)
        {
            return Outcome::Err(MySqlError::InvalidParameter(format!(
                "parameter {parameter} is not a Binary or Text upload binding"
            )));
        }
        // The validated binding count is a u16, so every valid index fits.
        let parameter_id = u16::try_from(parameter).expect("validated parameter index");
        if bytes.is_empty() {
            if let Err(error) = self.send_chunk(cx, parameter_id, bytes).await {
                return outcome_from_error(error);
            }
        } else {
            for chunk in bytes.chunks(LONG_DATA_CHUNK_BYTES) {
                if let Err(error) = self.send_chunk(cx, parameter_id, chunk).await {
                    return outcome_from_error(error);
                }
            }
        }
        self.bindings[parameter].bytes.clear();
        Outcome::Ok(())
    }

    /// Execute the statement and return its affected-row count.
    pub async fn execute(self, cx: &Cx) -> Outcome<u64, MySqlError> {
        self.execute_result(cx)
            .await
            .map(|result| result.affected_rows)
    }

    /// Execute the statement and return affected rows and the generated ID.
    ///
    /// The existing prepared execution path owns cancellation/KILL cleanup
    /// and response parsing. Any failure closes this upload's connection;
    /// uploaded bytes are never silently reused by a later statement.
    pub async fn execute_result(mut self, cx: &Cx) -> Outcome<MySqlExecResult, MySqlError> {
        if let Err(error) = self.start_execution() {
            return Outcome::Err(error);
        }
        let params: Vec<&dyn ToSql> = self.bindings.iter().map(|p| p as &dyn ToSql).collect();
        let result = self
            .connection
            .execute_prepared_result(cx, &self.statement, &params)
            .await;
        drop(params);
        self.finish_execution(&result);
        result
    }

    /// Execute a query and collect its rows using the existing result limits.
    pub async fn query(mut self, cx: &Cx) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if let Err(error) = self.start_execution() {
            return Outcome::Err(error);
        }
        let params: Vec<&dyn ToSql> = self.bindings.iter().map(|p| p as &dyn ToSql).collect();
        let result = self
            .connection
            .query_prepared(cx, &self.statement, &params)
            .await;
        drop(params);
        self.finish_execution(&result);
        result
    }

    /// Discard uploaded data without executing the statement.
    ///
    /// After any completed chunk, this sends COM_STMT_RESET and waits for its
    /// terminal OK packet before restoring connection reuse. A partially sent
    /// command cannot be reset safely and is closed instead. An untouched
    /// upload needs no command.
    pub async fn abort(mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        if let Err(error) = self.check_ready() {
            return Outcome::Err(error);
        }
        if let Some(reason) = io_cancel_reason(Some(cx)) {
            return Outcome::Cancelled(reason);
        }
        if self.state == UploadState::Clean {
            self.state = UploadState::Finished;
            return Outcome::Ok(());
        }
        self.state = UploadState::InFlight;
        let mut buffer = PacketBuffer::new();
        buffer.write_byte(command::COM_STMT_RESET);
        buffer.write_u32_le(self.statement.statement_id);
        let packet = buffer.build_packet();
        if let Err(error) = self.connection.write_all(Some(cx), &packet.bytes).await {
            return outcome_from_error(error);
        }
        self.connection.inner.sequence = packet.next_sequence;
        let (data, sequence) = match self.connection.read_packet(Some(cx)).await {
            Ok(response) => response,
            Err(error) => return outcome_from_error(error),
        };
        self.connection.inner.sequence = sequence.wrapping_add(1);
        if data.first() == Some(&0xFF) {
            return Outcome::Err(MySqlConnection::parse_error(&data));
        }
        let ok = match MySqlConnection::parse_ok_packet(&data) {
            Ok(ok) => ok,
            Err(error) => return outcome_from_error(error),
        };
        if ok.status_flags & (0x0040 | 0x0008) != 0 {
            return Outcome::Err(MySqlError::Protocol(
                "long-data reset was not terminal".to_string(),
            ));
        }
        self.connection.inner.status_flags = ok.status_flags;
        self.connection.inner.closed = false;
        self.state = UploadState::Finished;
        Outcome::Ok(())
    }

    fn check_ready(&mut self) -> Result<(), MySqlError> {
        if matches!(self.state, UploadState::Clean | UploadState::Uploaded)
            && (self.state == UploadState::Uploaded || !self.connection.inner.closed)
        {
            Ok(())
        } else {
            self.fail();
            Err(MySqlError::ConnectionClosed)
        }
    }

    async fn send_chunk(
        &mut self,
        cx: &Cx,
        parameter: u16,
        bytes: &[u8],
    ) -> Result<(), MySqlError> {
        self.state = UploadState::InFlight;
        self.connection.inner.closed = true;
        let mut buffer = PacketBuffer::new();
        buffer.write_byte(command::COM_STMT_SEND_LONG_DATA);
        buffer.write_u32_le(self.statement.statement_id);
        buffer.write_u16_le(parameter);
        buffer.write_bytes(bytes);
        let packet = buffer.build_packet();
        if let Err(error) = self.connection.write_all(Some(cx), &packet.bytes).await {
            self.fail();
            return Err(error);
        }
        // Each SEND_LONG_DATA is a separate command with no response. Keep the
        // connection poisoned even at command boundaries: only this guard may
        // use its pending bindings, including if the guard is forgotten.
        self.connection.inner.sequence = 0;
        self.state = UploadState::Uploaded;
        Ok(())
    }

    fn start_execution(&mut self) -> Result<(), MySqlError> {
        self.check_ready()?;
        self.state = UploadState::InFlight;
        // The armed guard owns every early return/drop while the ordinary
        // prepared wrapper takes over the actual exchange and KILL handling.
        self.connection.inner.closed = false;
        Ok(())
    }

    fn finish_execution<T>(&mut self, result: &Outcome<T, MySqlError>) {
        if matches!(result, Outcome::Ok(_)) {
            self.state = UploadState::Finished;
        } else {
            self.fail();
        }
    }

    fn fail(&mut self) {
        self.state = UploadState::Failed;
        self.connection.inner.closed = true;
        let _ = self.connection.inner.stream.shutdown(std::net::Shutdown::Both);
    }
}

impl Drop for MySqlLongData<'_> {
    fn drop(&mut self) {
        if !matches!(self.state, UploadState::Clean | UploadState::Finished) {
            self.fail();
        }
    }
}
