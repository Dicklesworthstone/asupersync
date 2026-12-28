//! MySQL async client with wire protocol implementation.
//!
//! This module provides a pure-Rust MySQL client implementing the wire protocol
//! with full Cx integration, multiple authentication plugins, and cancel-correct semantics.
//!
//! # Design
//!
//! MySQL uses a packet-based protocol with 4-byte headers (3 bytes length + 1 byte sequence).
//! All operations integrate with [`Cx`] for checkpointing and cancellation.
//!
//! # Example
//!
//! ```ignore
//! use asupersync::database::MySqlConnection;
//!
//! async fn example(cx: &Cx) -> Result<(), MySqlError> {
//!     let mut conn = MySqlConnection::connect(cx, "mysql://user:pass@localhost/db").await?;
//!
//!     let rows = conn.query_static_sql(cx, "SELECT id, name FROM users WHERE active = 1").await?;
//!     for row in rows {
//!         let id: i32 = row.get_i32("id")?;
//!         let name: &str = row.get_str("name")?;
//!         println!("User {id}: {name}");
//!     }
//!
//!     Ok(())
//! }
//! ```
//!
//! [`Cx`]: crate::cx::Cx

use crate::cx::{CancelWakerToken, Cx};
use crate::database::transaction::trace_database_transaction;
use crate::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::net::TcpStream;
use crate::obligation::graded::{ObligationToken, TransactionKind};
use crate::security::SecretString;
#[cfg(feature = "tls")]
use crate::tls::{Certificate, TlsConnector, TlsConnectorBuilder, TlsStream};
use crate::types::{CancelReason, Outcome};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

// ============================================================================
// Error Types
// ============================================================================

/// Error type for MySQL operations.
#[derive(Debug)]
pub enum MySqlError {
    /// I/O error during communication.
    Io(io::Error),
    /// Protocol error (malformed message).
    Protocol(String),
    /// Invalid packet for the current protocol state.
    InvalidPacket(String),
    /// Authentication failed.
    AuthenticationFailed(String),
    /// Server error response.
    Server {
        /// MySQL error code.
        code: u16,
        /// SQL state (5 characters).
        sql_state: String,
        /// Error message.
        message: String,
    },
    /// Operation was cancelled.
    Cancelled(CancelReason),
    /// Connection is closed.
    ConnectionClosed,
    /// Column not found in row.
    ColumnNotFound(String),
    /// Type conversion error.
    TypeConversion {
        /// Column name.
        column: String,
        /// Expected type.
        expected: &'static str,
        /// Actual type.
        actual: String,
    },
    /// Invalid connection URL.
    InvalidUrl(String),
    /// Invalid client-side parameter input.
    InvalidParameter(String),
    /// TLS required but not available.
    TlsRequired,
    /// Transaction already finished.
    TransactionFinished,
    /// Unsupported authentication plugin.
    UnsupportedAuthPlugin(String),
    /// br-asupersync-dvgvcu — `begin_with_isolation` issued
    /// `SET SESSION TRANSACTION ISOLATION LEVEL X` but the server-reported
    /// session value did NOT match the requested level. This signals
    /// a silent downgrade (e.g., a server-side override, a permission
    /// limit, or a replication-mode constraint stripping the
    /// requested level back to the connection default). Rollback and session
    /// restoration are attempted before this error is returned. Failed or
    /// interrupted cleanup makes the connection unusable; this error alone
    /// does not prove that physical rollback completed. The caller can retry
    /// against a different connection.
    IsolationLevelMismatch {
        /// The level the caller requested via `begin_with_isolation`.
        requested: IsolationLevel,
        /// The raw value the server reported via
        /// `SELECT @@SESSION.transaction_isolation`.
        observed: String,
    },
}

impl MySqlError {
    /// Returns the MySQL server error code, if this is a server error.
    #[must_use]
    pub fn server_code(&self) -> Option<u16> {
        match self {
            Self::Server { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// Returns the SQL state string, if this is a server error.
    #[must_use]
    pub fn sql_state(&self) -> Option<&str> {
        match self {
            Self::Server { sql_state, .. } => Some(sql_state),
            _ => None,
        }
    }

    /// Returns the error code as a string (for cross-backend parity).
    #[must_use]
    pub fn error_code(&self) -> Option<String> {
        self.server_code().map(|c| c.to_string())
    }

    /// Returns `true` if this is a serialization failure.
    ///
    /// MySQL error 1213 (ER_LOCK_DEADLOCK) maps to this category.
    #[must_use]
    pub fn is_serialization_failure(&self) -> bool {
        self.server_code() == Some(1213)
    }

    /// Returns `true` if this is a deadlock detected error.
    ///
    /// MySQL error 1205 (ER_LOCK_WAIT_TIMEOUT) and 1213 (ER_LOCK_DEADLOCK).
    #[must_use]
    pub fn is_deadlock(&self) -> bool {
        matches!(self.server_code(), Some(1205 | 1213))
    }

    /// Returns `true` if this is a unique constraint violation.
    ///
    /// MySQL error 1062 (ER_DUP_ENTRY).
    #[must_use]
    pub fn is_unique_violation(&self) -> bool {
        self.server_code() == Some(1062)
    }

    /// Returns `true` if this is any constraint violation.
    ///
    /// MySQL errors: 1062 (duplicate), 1451/1452 (foreign key).
    #[must_use]
    pub fn is_constraint_violation(&self) -> bool {
        matches!(self.server_code(), Some(1062 | 1451 | 1452))
    }

    /// Returns `true` if this is a connection-level error.
    ///
    /// Includes I/O errors, connection closed, and MySQL errors
    /// 1053 (server shutdown in progress), 2006 (server gone), and
    /// 2013 (lost connection during query).
    #[must_use]
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            Self::Io(_) | Self::ConnectionClosed | Self::TlsRequired
        ) || matches!(self.server_code(), Some(1053 | 2006 | 2013))
    }

    /// Returns detailed error information for server-side logging and debugging.
    ///
    /// This method exposes full MySQL error details including error codes, SQL states,
    /// and raw error messages that are sanitized in the public Display implementation
    /// to prevent database schema reconnaissance attacks.
    #[must_use]
    pub fn debug_details(&self) -> String {
        match self {
            Self::Server {
                code,
                sql_state,
                message,
            } => format!("MySQL error [{}] ({}): {}", code, sql_state, message),
            _ => self.to_string(), // Other error types are not sanitized
        }
    }

    /// Returns `true` if this error is transient and may succeed on retry.
    ///
    /// Transient errors: server shutdown (1053), deadlock (1213), lock wait
    /// timeout (1205), server gone (2006), lost connection (2013), idle
    /// disconnect (4031), and I/O.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        if matches!(self, Self::Io(_) | Self::ConnectionClosed) {
            return true;
        }
        matches!(
            self.server_code(),
            Some(1053 | 1205 | 1213 | 2006 | 2013 | 4031)
        )
    }

    /// Returns `true` if this error is safe to retry automatically.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        self.is_transient()
    }
}

impl fmt::Display for MySqlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "MySQL I/O error: {e}"),
            Self::Protocol(msg) => write!(f, "MySQL protocol error: {msg}"),
            Self::InvalidPacket(msg) => write!(f, "Invalid MySQL packet: {msg}"),
            Self::AuthenticationFailed(msg) => write!(f, "MySQL authentication failed: {msg}"),
            Self::Server {
                code,
                sql_state: _,
                message: _,
            } => {
                // Sanitize MySQL errors for client responses to prevent schema reconnaissance.
                // Full error details should be logged server-side via debug_details() method.
                match *code {
                    1045 => write!(f, "Authentication failed"),
                    1046 => write!(f, "No database selected"),
                    1049 => write!(f, "Database does not exist"),
                    1050 => write!(f, "Table already exists"),
                    1051 => write!(f, "Table does not exist"),
                    1054 => write!(f, "Column not found"),
                    1062 => write!(f, "Duplicate entry"),
                    1064 => write!(f, "SQL syntax error"),
                    1146 => write!(f, "Table does not exist"),
                    1364 => write!(f, "Field missing default value"),
                    1452 => write!(f, "Foreign key constraint failed"),
                    _ => write!(f, "Database operation failed"),
                }
            }
            Self::Cancelled(reason) => write!(f, "MySQL operation cancelled: {reason}"),
            Self::ConnectionClosed => write!(f, "MySQL connection is closed"),
            Self::ColumnNotFound(name) => write!(f, "Column not found: {name}"),
            Self::TypeConversion {
                column,
                expected,
                actual,
            } => write!(
                f,
                "Type conversion error for column {column}: expected {expected}, got {actual}"
            ),
            Self::InvalidUrl(msg) => write!(f, "Invalid MySQL URL: {msg}"),
            Self::InvalidParameter(msg) => write!(f, "Invalid MySQL parameter: {msg}"),
            Self::TlsRequired => write!(f, "TLS required but not available"),
            Self::TransactionFinished => write!(f, "Transaction already finished"),
            Self::UnsupportedAuthPlugin(plugin) => {
                write!(f, "Unsupported authentication plugin: {plugin}")
            }
            Self::IsolationLevelMismatch {
                requested,
                observed,
            } => write!(
                f,
                "MySQL isolation level mismatch: requested {requested}, server reported {observed:?} \
                 — silent downgrade detected, transaction rolled back (br-asupersync-dvgvcu)"
            ),
        }
    }
}

impl std::error::Error for MySqlError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for MySqlError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

// ============================================================================
// MySQL Wire Protocol Constants
// ============================================================================

/// MySQL capability flags.
#[allow(dead_code)]
mod capability {
    pub const CLIENT_LONG_PASSWORD: u32 = 1;
    pub const CLIENT_FOUND_ROWS: u32 = 2;
    pub const CLIENT_LONG_FLAG: u32 = 4;
    pub const CLIENT_CONNECT_WITH_DB: u32 = 8;
    pub const CLIENT_NO_SCHEMA: u32 = 16;
    pub const CLIENT_COMPRESS: u32 = 32;
    pub const CLIENT_ODBC: u32 = 64;
    pub const CLIENT_LOCAL_FILES: u32 = 128;
    pub const CLIENT_IGNORE_SPACE: u32 = 256;
    pub const CLIENT_PROTOCOL_41: u32 = 512;
    pub const CLIENT_INTERACTIVE: u32 = 1024;
    pub const CLIENT_SSL: u32 = 2048;
    pub const CLIENT_IGNORE_SIGPIPE: u32 = 4096;
    pub const CLIENT_TRANSACTIONS: u32 = 8192;
    pub const CLIENT_RESERVED: u32 = 16384;
    pub const CLIENT_SECURE_CONNECTION: u32 = 32768;
    pub const CLIENT_MULTI_STATEMENTS: u32 = 1 << 16;
    pub const CLIENT_MULTI_RESULTS: u32 = 1 << 17;
    pub const CLIENT_PS_MULTI_RESULTS: u32 = 1 << 18;
    pub const CLIENT_PLUGIN_AUTH: u32 = 1 << 19;
    pub const CLIENT_CONNECT_ATTRS: u32 = 1 << 20;
    pub const CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 1 << 21;
    pub const CLIENT_DEPRECATE_EOF: u32 = 1 << 24;
}

/// MySQL command codes.
#[allow(dead_code)]
mod command {
    pub const COM_QUIT: u8 = 0x01;
    pub const COM_INIT_DB: u8 = 0x02;
    pub const COM_QUERY: u8 = 0x03;
    pub const COM_FIELD_LIST: u8 = 0x04;
    pub const COM_PING: u8 = 0x0E;
    pub const COM_STMT_PREPARE: u8 = 0x16;
    pub const COM_STMT_EXECUTE: u8 = 0x17;
    pub const COM_STMT_SEND_LONG_DATA: u8 = 0x18;
    pub const COM_STMT_CLOSE: u8 = 0x19;
    pub const COM_STMT_RESET: u8 = 0x1A;
    pub const COM_STMT_FETCH: u8 = 0x1C;
    pub const COM_RESET_CONNECTION: u8 = 0x1F;
}

/// Maximum payload size for a single MySQL packet (16 MiB - 1 byte).
const MAX_PACKET_SIZE: u32 = 16 * 1024 * 1024 - 1; // 16_777_215

/// Default maximum number of rows returned from a single result set.
/// Prevents unbounded memory growth from runaway SELECTs.
const DEFAULT_MAX_RESULT_ROWS: usize = 1_000_000;
const POOL_SESSION_BASELINE_SQL: &str = "SELECT @@session.character_set_client, \
    @@session.character_set_connection, @@session.character_set_results, \
    @@session.collation_connection";
/// Default cap on the per-connection MySQL prepared-statement cache.
///
/// br-asupersync-server-stack-hardening-eeexl1.5: protocol-level prepared
/// statements are server resources scoped to a physical connection. Keeping
/// this cache bounded prevents cumulative `prepare()` calls from growing
/// server-side statement state without limit.
pub const DEFAULT_MAX_PREPARED_STATEMENTS: usize = 256;
/// Guard against corrupted or malicious servers sending enormous column counts.
const MAX_COLUMN_COUNT: u64 = 16_384;
/// Practical limit for reassembled multi-packet payloads.
const MAX_REASSEMBLED_PACKET_SIZE: usize = 64 * 1024 * 1024;
/// MySQL's binary charset/collation ID in result-set metadata.
const MYSQL_BINARY_CHARSET_ID: u16 = 63;

/// MySQL column types for result set parsing.
#[allow(dead_code, missing_docs)]
pub mod column_type {
    /// Decimal type.
    pub const MYSQL_TYPE_DECIMAL: u8 = 0;
    /// Tiny integer (TINYINT).
    pub const MYSQL_TYPE_TINY: u8 = 1;
    /// Short integer (SMALLINT).
    pub const MYSQL_TYPE_SHORT: u8 = 2;
    /// Long integer (INT).
    pub const MYSQL_TYPE_LONG: u8 = 3;
    /// Single-precision float.
    pub const MYSQL_TYPE_FLOAT: u8 = 4;
    /// Double-precision float.
    pub const MYSQL_TYPE_DOUBLE: u8 = 5;
    /// NULL type.
    pub const MYSQL_TYPE_NULL: u8 = 6;
    /// Timestamp.
    pub const MYSQL_TYPE_TIMESTAMP: u8 = 7;
    /// Long long integer (BIGINT).
    pub const MYSQL_TYPE_LONGLONG: u8 = 8;
    /// Medium integer (MEDIUMINT).
    pub const MYSQL_TYPE_INT24: u8 = 9;
    /// Date.
    pub const MYSQL_TYPE_DATE: u8 = 10;
    /// Time.
    pub const MYSQL_TYPE_TIME: u8 = 11;
    /// Datetime.
    pub const MYSQL_TYPE_DATETIME: u8 = 12;
    /// Year.
    pub const MYSQL_TYPE_YEAR: u8 = 13;
    /// Variable-length string.
    pub const MYSQL_TYPE_VARCHAR: u8 = 15;
    /// Bit field.
    pub const MYSQL_TYPE_BIT: u8 = 16;
    /// JSON document.
    pub const MYSQL_TYPE_JSON: u8 = 245;
    /// New decimal (high precision).
    pub const MYSQL_TYPE_NEWDECIMAL: u8 = 246;
    /// Enumeration.
    pub const MYSQL_TYPE_ENUM: u8 = 247;
    /// Set.
    pub const MYSQL_TYPE_SET: u8 = 248;
    /// Tiny blob.
    pub const MYSQL_TYPE_TINY_BLOB: u8 = 249;
    /// Medium blob.
    pub const MYSQL_TYPE_MEDIUM_BLOB: u8 = 250;
    /// Long blob.
    pub const MYSQL_TYPE_LONG_BLOB: u8 = 251;
    /// Standard blob.
    pub const MYSQL_TYPE_BLOB: u8 = 252;
    /// Variable-length string (alias).
    pub const MYSQL_TYPE_VAR_STRING: u8 = 253;
    /// Fixed-length string.
    pub const MYSQL_TYPE_STRING: u8 = 254;
    /// Geometry type.
    pub const MYSQL_TYPE_GEOMETRY: u8 = 255;
}

// ============================================================================
// MySQL Wire Protocol Types
// ============================================================================

/// Column description from result set.
#[derive(Debug, Clone)]
pub struct MySqlColumn {
    /// Catalog (always "def").
    pub catalog: String,
    /// Schema (database name).
    pub schema: String,
    /// Table name.
    pub table: String,
    /// Original table name.
    pub org_table: String,
    /// Column name.
    pub name: String,
    /// Original column name.
    pub org_name: String,
    /// Character set.
    pub charset: u16,
    /// Column length.
    pub length: u32,
    /// Column type.
    pub column_type: u8,
    /// Column flags.
    pub flags: u16,
    /// Decimal places.
    pub decimals: u8,
}

/// A value from a MySQL row.
#[derive(Debug, Clone, PartialEq)]
pub enum MySqlValue {
    /// NULL value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Tiny integer (8-bit).
    Tiny(i8),
    /// Short integer (16-bit).
    Short(i16),
    /// Long integer (32-bit).
    Long(i32),
    /// Long long integer (64-bit).
    LongLong(i64),
    /// Single-precision float.
    Float(f32),
    /// Double-precision float.
    Double(f64),
    /// Text value.
    Text(String),
    /// Binary data.
    Bytes(Vec<u8>),
}

impl MySqlValue {
    /// Returns true if this is NULL.
    #[must_use]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Try to get as bool.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            Self::Tiny(v) => Some(*v != 0),
            _ => None,
        }
    }

    /// Try to get as i32.
    ///
    /// A `LongLong` (BIGINT) value is accepted when it fits: the binary
    /// protocol types integer literals such as `SELECT 1 AS v` as BIGINT, so a
    /// caller asking for `i32` would otherwise fail on the most ordinary query
    /// (found by the real-server suite). Out-of-range values still return
    /// `None`; nothing is truncated silently.
    #[must_use]
    pub fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Long(v) => Some(*v),
            Self::LongLong(v) => i32::try_from(*v).ok(),
            Self::Short(v) => Some(i32::from(*v)),
            Self::Tiny(v) => Some(i32::from(*v)),
            _ => None,
        }
    }

    /// Try to get as i64.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::LongLong(v) => Some(*v),
            Self::Long(v) => Some(i64::from(*v)),
            Self::Short(v) => Some(i64::from(*v)),
            Self::Tiny(v) => Some(i64::from(*v)),
            _ => None,
        }
    }

    /// Try to get as f64.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Double(v) => Some(*v),
            Self::Float(v) => Some(f64::from(*v)),
            _ => None,
        }
    }

    /// Try to get as string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Text(v) => Some(v),
            _ => None,
        }
    }

    /// Try to get as bytes.
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(v) => Some(v),
            _ => None,
        }
    }
}

impl fmt::Display for MySqlValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "NULL"),
            Self::Bool(v) => write!(f, "{v}"),
            Self::Tiny(v) => write!(f, "{v}"),
            Self::Short(v) => write!(f, "{v}"),
            Self::Long(v) => write!(f, "{v}"),
            Self::LongLong(v) => write!(f, "{v}"),
            Self::Float(v) => write!(f, "{v}"),
            Self::Double(v) => write!(f, "{v}"),
            Self::Text(v) => write!(f, "{v}"),
            Self::Bytes(v) => write!(f, "<bytes {} len>", v.len()),
        }
    }
}

/// A row from a MySQL query result.
#[derive(Debug, Clone)]
pub struct MySqlRow {
    /// Column metadata.
    columns: Arc<Vec<MySqlColumn>>,
    /// Column name to index mapping.
    column_indices: Arc<BTreeMap<String, usize>>,
    /// Row values.
    values: Vec<MySqlValue>,
}

impl MySqlRow {
    /// Get a value by column name.
    pub fn get(&self, column: &str) -> Result<&MySqlValue, MySqlError> {
        let idx = self
            .column_indices
            .get(column)
            .ok_or_else(|| MySqlError::ColumnNotFound(column.to_string()))?;
        self.values
            .get(*idx)
            .ok_or_else(|| MySqlError::ColumnNotFound(column.to_string()))
    }

    /// Get a value by column index.
    pub fn get_idx(&self, idx: usize) -> Result<&MySqlValue, MySqlError> {
        self.values
            .get(idx)
            .ok_or_else(|| MySqlError::ColumnNotFound(format!("index {idx}")))
    }

    /// Get an i32 value by column name.
    pub fn get_i32(&self, column: &str) -> Result<i32, MySqlError> {
        let val = self.get(column)?;
        val.as_i32().ok_or_else(|| MySqlError::TypeConversion {
            column: column.to_string(),
            expected: "i32",
            actual: format!("{val:?}"),
        })
    }

    /// Get an i64 value by column name.
    pub fn get_i64(&self, column: &str) -> Result<i64, MySqlError> {
        let val = self.get(column)?;
        val.as_i64().ok_or_else(|| MySqlError::TypeConversion {
            column: column.to_string(),
            expected: "i64",
            actual: format!("{val:?}"),
        })
    }

    /// Get a string value by column name.
    pub fn get_str(&self, column: &str) -> Result<&str, MySqlError> {
        let val = self.get(column)?;
        val.as_str().ok_or_else(|| MySqlError::TypeConversion {
            column: column.to_string(),
            expected: "string",
            actual: format!("{val:?}"),
        })
    }

    /// Get a bool value by column name.
    pub fn get_bool(&self, column: &str) -> Result<bool, MySqlError> {
        let val = self.get(column)?;
        val.as_bool().ok_or_else(|| MySqlError::TypeConversion {
            column: column.to_string(),
            expected: "bool",
            actual: format!("{val:?}"),
        })
    }

    /// Returns the number of columns.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns true if the row has no columns.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Returns column metadata.
    #[must_use]
    pub fn columns(&self) -> &[MySqlColumn] {
        &self.columns
    }
}

// ============================================================================
// Streaming Query API (DEFECT FIX)
// ============================================================================

/// Streaming query result iterator for bounded-memory row processing.
///
/// Rows are read one at a time while column metadata is shared across results.
/// Use [`Self::finish`] to discard unread rows within a deadline and restore
/// connection reuse, or [`Self::abort`] to await cancellation and transport
/// cleanup. Dropping an unfinished stream poisons the connection and retains
/// its connection-drop cleanup responsibility.
///
/// # Example Usage
/// ```ignore
/// let mut stream = conn.query_stream(cx, "SELECT * FROM large_table").await?;
/// while let Some(row) = stream.next(cx).await? {
///     // Process one row at a time - bounded memory usage
///     process_row(&row)?;
/// }
/// ```
#[must_use]
pub struct MySqlRowStream<'a> {
    connection: &'a mut MySqlConnection,
    transaction_finished: Option<&'a mut bool>,
    columns: Option<Arc<Vec<MySqlColumn>>>,
    column_indices: Option<Arc<BTreeMap<String, usize>>>,
    finished: bool,
    pending_row_count: u64,
    deprecate_eof: bool,
    binary_protocol: bool,
    read_in_progress: bool,
}

struct MySqlStreamHeader {
    columns: Option<Arc<Vec<MySqlColumn>>>,
    column_indices: Option<Arc<BTreeMap<String, usize>>>,
    finished: bool,
    deprecate_eof: bool,
}

impl MySqlRowStream<'_> {
    /// Get the next row from the stream.
    ///
    /// Returns `Ok(Some(row))` for the next row, `Ok(None)` when the stream
    /// is complete, or `Err(...)` on protocol errors.
    ///
    /// Abandoning a polled read or receiving a malformed packet terminates
    /// the stream and leaves its connection closed to reuse. Only a consumed
    /// row terminator or an in-sequence server error completes the exchange
    /// cleanly. This applies to both text and prepared binary results.
    pub async fn next(&mut self, cx: &Cx) -> Outcome<Option<MySqlRow>, MySqlError> {
        if self.read_in_progress {
            // read_packet owns its partial packet buffer inside the future.
            // A dropped next() cannot resume from that lost framing state.
            self.finished = true;
            self.connection.inner.closed = true;
            return Outcome::Err(MySqlError::Protocol(
                "a row-stream read was abandoned; the connection is closed".to_string(),
            ));
        }
        if self.finished {
            return Outcome::Ok(None);
        }
        self.read_in_progress = true;
        let result = self.next_inner(cx).await;
        if matches!(result, Outcome::Cancelled(_)) {
            self.connection.wire_cancel_in_drain(cx).await;
            self.finished = true;
            self.connection
                .inner
                .query_in_flight
                .store(false, std::sync::atomic::Ordering::Release);
        } else if matches!(result, Outcome::Ok(None))
            || (matches!(result, Outcome::Err(MySqlError::Server { .. })) && self.finished)
        {
            self.finished = true;
            self.connection.inner.closed = false;
            self.connection
                .inner
                .query_in_flight
                .store(false, std::sync::atomic::Ordering::Release);
        } else if matches!(result, Outcome::Err(_) | Outcome::Panicked(_)) {
            // A malformed or partial row is terminal for this stream.
            // Keep the poison and KILL ownership: a later next() must not
            // consume a stray terminator and make this connection reusable.
            self.finished = true;
            self.connection.inner.closed = true;
        }
        if let (Some(finished), Outcome::Err(error)) =
            (self.transaction_finished.as_deref_mut(), &result)
        {
            // An ERR packet carries no transaction flags. Reconcile before
            // releasing this transaction's borrow, including after rows have
            // already been delivered. Dirty sockets are never probed.
            self.connection
                .reconcile_transaction_server_error(cx, finished, error)
                .await;
        }
        self.read_in_progress = false;
        result
    }

    async fn next_inner(&mut self, cx: &Cx) -> Outcome<Option<MySqlRow>, MySqlError> {
        if self.finished {
            return Outcome::Ok(None);
        }

        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        let (data, seq) = match self.connection.read_packet(Some(cx)).await {
            Ok((d, s)) => (d, s),
            Err(e) => return outcome_from_error(e),
        };

        self.connection.inner.sequence = seq.wrapping_add(1);

        if data.is_empty() {
            return Outcome::Err(MySqlError::InvalidPacket("Empty row packet".to_string()));
        }

        match data[0] {
            0xFF => {
                // ERR packet
                let error = MySqlConnection::parse_error(&data);
                if matches!(error, MySqlError::Server { .. }) {
                    // Only an ERR in the expected response sequence is a
                    // clean terminal packet. An unsolicited disconnect
                    // returned by read_packet must retain the poison.
                    self.finished = true;
                }
                Outcome::Err(error)
            }
            _ => {
                if let (Some(cols), Some(indices)) = (&self.columns, &self.column_indices) {
                    // Try to parse as data row or terminator
                    let parsed = if self.binary_protocol {
                        MySqlConnection::parse_binary_row_or_terminator(
                            &data,
                            cols,
                            self.deprecate_eof,
                        )
                    } else {
                        MySqlConnection::parse_data_row_or_terminator(
                            &data,
                            cols,
                            self.deprecate_eof,
                        )
                    };
                    match parsed {
                        Ok(Some(values)) => {
                            self.pending_row_count += 1;
                            Outcome::Ok(Some(MySqlRow {
                                columns: cols.clone(),
                                column_indices: indices.clone(),
                                values,
                            }))
                        }
                        Ok(None) => {
                            // This is a terminator (EOF/OK) - stream complete
                            self.connection.inner.status_flags =
                                match MySqlConnection::parse_result_set_terminator_status_flags(
                                    &data,
                                ) {
                                    Ok(flags) => flags,
                                    Err(error) => return Outcome::Err(error),
                                };
                            self.finished = true;
                            Outcome::Ok(None)
                        }
                        Err(e) => Outcome::Err(e),
                    }
                } else {
                    Outcome::Err(MySqlError::Protocol(
                        "Streaming query received row data without column metadata".to_string(),
                    ))
                }
            }
        }
    }

    /// Discard unread rows within `max_wait` and release this connection borrow.
    ///
    /// A consumed terminator restores connection reuse. A synchronized server
    /// error is returned while preserving reuse; malformed input, abandonment,
    /// cancellation, and an elapsed deadline retire the connection through the
    /// existing bounded KILL/close cleanup. Cleanup can extend total latency
    /// beyond `max_wait`, and neither draining nor cancellation implies rollback.
    ///
    /// Both text and prepared binary streams use this path. Rows are discarded
    /// one at a time, and a continuously ready peer cannot avoid deadline checks
    /// or cooperative yields. A stream poisoned by an earlier `next` call is
    /// cleaned up and returns `ConnectionClosed`; a clean completion is a no-op.
    ///
    /// Dropping a polled `finish` future leaves the connection poisoned and
    /// retains its connection-drop cleanup responsibility.
    pub async fn finish(
        mut self,
        cx: &Cx,
        max_wait: std::time::Duration,
    ) -> Outcome<(), MySqlError> {
        use std::future::Future;

        if self.finished {
            if self.connection.inner.closed {
                self.abort_inner(cx).await;
                return Outcome::Err(MySqlError::ConnectionClosed);
            }
            return Outcome::Ok(());
        }

        let deadline = cx.now() + max_wait;
        let drained = {
            let drain = async {
                let mut rows_since_yield = 0;
                loop {
                    // Check between immediately ready rows as well as while
                    // parked: the outer timer is only polled after a yield.
                    if cx.now() > deadline {
                        return None;
                    }
                    match self.next(cx).await {
                        Outcome::Ok(Some(_)) => {
                            rows_since_yield += 1;
                            if rows_since_yield == 32 {
                                rows_since_yield = 0;
                                crate::runtime::yield_now().await;
                            }
                        }
                        Outcome::Ok(None) => return Some(Outcome::Ok(())),
                        Outcome::Err(error) => return Some(Outcome::Err(error)),
                        Outcome::Cancelled(reason) => return Some(Outcome::Cancelled(reason)),
                        Outcome::Panicked(payload) => return Some(Outcome::Panicked(payload)),
                    }
                }
            };
            let mut timed = std::pin::pin!(crate::time::timeout_at(deadline, drain));
            std::future::poll_fn(|task_cx| {
                // The explicit caller owns the deadline and its timer driver.
                // Install that context only for this poll, never across await.
                let _current = Cx::set_current(Some(cx.clone()));
                timed.as_mut().poll(task_cx)
            })
            .await
        };

        match drained {
            Ok(Some(result)) => {
                if self.connection.inner.closed {
                    self.abort_inner(cx).await;
                }
                result
            }
            Ok(None) | Err(_) => {
                self.abort_inner(cx).await;
                Outcome::Err(MySqlError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "row-stream drain deadline elapsed",
                )))
            }
        }
    }

    /// Stop this stream and await bounded KILL/transport cleanup.
    ///
    /// An unfinished, abandoned, or malformed response always retires the
    /// connection, even when `next` has already reported its terminal error.
    /// A cleanly completed response is left reusable. If KILL fails, transport
    /// closure is the fallback; this operation does not promise rollback.
    ///
    /// Dropping this future before cleanup completes retains the connection's
    /// existing drop-time cleanup responsibility.
    pub async fn abort(mut self, cx: &Cx) {
        self.abort_inner(cx).await;
    }

    async fn abort_inner(&mut self, cx: &Cx) {
        if self.finished && !self.read_in_progress && !self.connection.inner.closed {
            return;
        }

        // Preserve the fence and in-flight ownership across the cleanup await,
        // including when a previous protocol failure already set finished.
        self.read_in_progress = true;
        self.connection.inner.closed = true;
        if self
            .connection
            .inner
            .query_in_flight
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.connection.wire_cancel_in_drain(cx).await;
        } else {
            let _ = self
                .connection
                .inner
                .stream
                .shutdown(std::net::Shutdown::Both);
        }
        self.connection
            .inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        self.finished = true;
        self.read_in_progress = false;
    }

    /// Get the number of rows processed so far by this stream.
    pub fn row_count(&self) -> u64 {
        self.pending_row_count
    }
}

impl Drop for MySqlRowStream<'_> {
    fn drop(&mut self) {
        // An unfinished stream retains its poison and in-flight ownership.
        // The connection cannot be reused, and its Drop can still stop the
        // server query. Only a consumed terminal packet restores reuse.
        if !self.finished || self.read_in_progress {
            self.connection.inner.closed = true;
        }
    }
}

/// A read-only server cursor that requests at most `fetch_rows` rows at a time.
///
/// Created by [`MySqlConnection::query_cursor_prepared`] or
/// [`MySqlConnection::query_cursor_params`]. No fetch is sent until `next()` is
/// polled, and only one decoded row is retained by the cursor. The ordinary
/// packet and column limits still apply; rows retained by the caller are outside
/// this bound. MySQL may materialize the complete result in a server-side
/// temporary table, so this is a client/network bound, not a server-memory bound.
///
/// Exhaust the cursor or await [`Self::close`] before reusing the connection.
/// Dropping an unfinished cursor, abandoning a polled `next()`/`close()` future,
/// cancellation, and malformed or failed fetches make the connection unusable.
/// No unread batch is ever mistaken for the response to a subsequent command.
#[must_use]
#[derive(Debug)]
pub struct MySqlCursor<'a> {
    connection: &'a mut MySqlConnection,
    statement_id: u32,
    columns: Arc<Vec<MySqlColumn>>,
    column_indices: Arc<BTreeMap<String, usize>>,
    fetch_rows: u32,
    row_count: u64,
    deprecate_eof: bool,
    state: MySqlCursorState,
    io_in_progress: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MySqlCursorState {
    Ready,
    Fetching { received: u32 },
    Complete,
    Failed,
}

impl MySqlCursor<'_> {
    const CURSOR_EXISTS: u16 = 0x0040;
    const LAST_ROW_SENT: u16 = 0x0080;
    const MORE_RESULTS: u16 = 0x0008;

    /// Maximum rows requested by one COM_STMT_FETCH command.
    #[must_use]
    pub const fn fetch_rows(&self) -> u32 {
        self.fetch_rows
    }

    /// Rows delivered to the caller, excluding rows discarded by `close()`.
    #[must_use]
    pub const fn row_count(&self) -> u64 {
        self.row_count
    }

    /// Metadata from this execution, which may differ from prepare metadata.
    #[must_use]
    pub fn columns(&self) -> &[MySqlColumn] {
        &self.columns
    }

    /// Fetch the next row on demand. An empty final batch is successful EOF.
    ///
    /// A batch terminator with CURSOR_EXISTS permits a later fetch; only
    /// LAST_ROW_SENT terminates the cursor. An empty non-final batch, excess
    /// rows, additional result sets, or missing cursor status fails closed.
    pub async fn next(&mut self, cx: &Cx) -> Outcome<Option<MySqlRow>, MySqlError> {
        if self.state == MySqlCursorState::Complete {
            return Outcome::Ok(None);
        }
        if let Err(error) = self.begin_operation() {
            return Outcome::Err(error);
        }
        let result = self.next_inner(cx).await;
        self.finish_operation(cx, result).await
    }

    /// Discard only the remainder of the already requested batch, then close
    /// the server cursor with an acknowledged COM_STMT_RESET.
    ///
    /// This never fetches an additional batch. The prepared statement remains
    /// valid and cached. Cancellation or abandoning this future poisons the
    /// connection; use a live cleanup context if the request was cancelled.
    pub async fn close(&mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        if self.state == MySqlCursorState::Complete {
            return Outcome::Ok(());
        }
        if let Err(error) = self.begin_operation() {
            return Outcome::Err(error);
        }
        let result = self.close_inner(cx).await;
        self.finish_operation(cx, result).await
    }

    fn begin_operation(&mut self) -> Result<(), MySqlError> {
        if self.state == MySqlCursorState::Failed {
            return Err(MySqlError::ConnectionClosed);
        }
        if self.io_in_progress {
            self.fail();
            return Err(MySqlError::Protocol(
                "a cursor operation was abandoned; the connection is closed".to_string(),
            ));
        }
        self.io_in_progress = true;
        Ok(())
    }

    async fn finish_operation<T>(
        &mut self,
        cx: &Cx,
        result: Result<T, MySqlError>,
    ) -> Outcome<T, MySqlError> {
        if matches!(&result, Err(MySqlError::Cancelled(_))) {
            // Poison before awaiting cleanup: dropping its future must leave
            // the cursor failed and retain KILL-on-drop ownership until the
            // bounded drain finishes. Keep the socket alive for that exchange.
            self.state = MySqlCursorState::Failed;
            self.connection.inner.closed = true;
            self.connection.wire_cancel_in_drain(cx).await;
            self.connection
                .inner
                .query_in_flight
                .store(false, std::sync::atomic::Ordering::Release);
        }
        if result.is_err() {
            self.fail();
        }
        self.io_in_progress = false;
        match result {
            Ok(value) => Outcome::Ok(value),
            Err(error) => outcome_from_error(error),
        }
    }

    fn fail(&mut self) {
        self.state = MySqlCursorState::Failed;
        self.connection.inner.closed = true;
        let _ = self
            .connection
            .inner
            .stream
            .shutdown(std::net::Shutdown::Both);
    }

    fn complete(&mut self) {
        self.state = MySqlCursorState::Complete;
        self.connection.inner.closed = false;
        self.connection
            .inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
    }

    async fn next_inner(&mut self, cx: &Cx) -> Result<Option<MySqlRow>, MySqlError> {
        loop {
            if self.state == MySqlCursorState::Complete {
                return Ok(None);
            }
            if let Some(reason) = io_cancel_reason(Some(cx)) {
                return Err(MySqlError::Cancelled(reason));
            }
            if self.state == MySqlCursorState::Ready {
                let mut buffer = PacketBuffer::new();
                buffer.write_byte(command::COM_STMT_FETCH);
                buffer.write_u32_le(self.statement_id);
                buffer.write_u32_le(self.fetch_rows);
                self.send_command(cx, &buffer.build_packet()).await?;
                self.state = MySqlCursorState::Fetching { received: 0 };
            }
            if let Some(row) = self.read_batch_packet(cx).await? {
                self.row_count = self
                    .row_count
                    .checked_add(1)
                    .ok_or_else(|| MySqlError::Protocol("cursor row count overflow".to_string()))?;
                return Ok(Some(row));
            }
        }
    }

    async fn send_command(&mut self, cx: &Cx, packet: &EncodedPacket) -> Result<(), MySqlError> {
        self.connection.write_all(Some(cx), &packet.bytes).await?;
        self.connection.inner.sequence = packet.next_sequence;
        Ok(())
    }

    async fn read_batch_packet(&mut self, cx: &Cx) -> Result<Option<MySqlRow>, MySqlError> {
        let MySqlCursorState::Fetching { received } = self.state else {
            return Err(MySqlError::Protocol(
                "no cursor fetch is active".to_string(),
            ));
        };
        let (data, sequence) = self.connection.read_packet(Some(cx)).await?;
        self.connection.inner.sequence = sequence.wrapping_add(1);
        match data.first() {
            Some(0xFF) => Err(MySqlConnection::parse_error(&data)),
            Some(0xFE) => {
                let status = Self::terminator_status(&data, self.deprecate_eof)?;
                if status & Self::MORE_RESULTS != 0 {
                    return Err(MySqlError::Protocol(
                        "additional result sets are not supported by a cursor".to_string(),
                    ));
                }
                self.connection.inner.status_flags = status;
                if status & Self::LAST_ROW_SENT != 0 {
                    self.complete();
                } else if status & Self::CURSOR_EXISTS != 0 && received != 0 {
                    self.state = MySqlCursorState::Ready;
                } else {
                    return Err(MySqlError::Protocol(
                        "cursor fetch ended without progress or terminal status".to_string(),
                    ));
                }
                Ok(None)
            }
            _ => {
                if received >= self.fetch_rows {
                    return Err(MySqlError::Protocol(
                        "server exceeded the requested cursor row limit".to_string(),
                    ));
                }
                let values = MySqlConnection::parse_binary_row(&data, &self.columns)?;
                self.state = MySqlCursorState::Fetching {
                    received: received + 1,
                };
                Ok(Some(MySqlRow {
                    columns: Arc::clone(&self.columns),
                    column_indices: Arc::clone(&self.column_indices),
                    values,
                }))
            }
        }
    }

    fn terminator_status(data: &[u8], deprecate_eof: bool) -> Result<u16, MySqlError> {
        // Short 0xFE OK packets are NOT legacy EOF packets: the status fields
        // have different offsets. Classify with the negotiated capability.
        if deprecate_eof {
            if !MySqlConnection::is_deprecate_eof_ok_packet(data) {
                return Err(MySqlError::Protocol(
                    "invalid cursor OK terminator".to_string(),
                ));
            }
            MySqlConnection::parse_ok_packet_like_status_flags(data)
        } else {
            if data.len() != 5 {
                return Err(MySqlError::Protocol(
                    "invalid cursor EOF terminator".to_string(),
                ));
            }
            MySqlConnection::parse_eof_packet_status_flags(data)
        }
    }

    async fn close_inner(&mut self, cx: &Cx) -> Result<(), MySqlError> {
        if let Some(reason) = io_cancel_reason(Some(cx)) {
            return Err(MySqlError::Cancelled(reason));
        }
        while matches!(self.state, MySqlCursorState::Fetching { .. }) {
            let _ = self.read_batch_packet(cx).await?;
        }
        if self.state == MySqlCursorState::Complete {
            return Ok(());
        }
        let mut buffer = PacketBuffer::new();
        buffer.write_byte(command::COM_STMT_RESET);
        buffer.write_u32_le(self.statement_id);
        self.send_command(cx, &buffer.build_packet()).await?;
        let (data, sequence) = self.connection.read_packet(Some(cx)).await?;
        self.connection.inner.sequence = sequence.wrapping_add(1);
        if data.first() == Some(&0xFF) {
            return Err(MySqlConnection::parse_error(&data));
        }
        let ok = MySqlConnection::parse_ok_packet(&data)?;
        if ok.status_flags & (Self::CURSOR_EXISTS | Self::MORE_RESULTS) != 0 {
            return Err(MySqlError::Protocol(
                "cursor reset was not terminal".to_string(),
            ));
        }
        self.connection.inner.status_flags = ok.status_flags;
        self.complete();
        Ok(())
    }
}

impl Drop for MySqlCursor<'_> {
    fn drop(&mut self) {
        if self.state != MySqlCursorState::Complete {
            self.fail();
        }
    }
}

impl MySqlConnection {
    /// Open a read-only prepared cursor with a nonzero per-fetch row limit.
    ///
    /// Unlike `query_stream_prepared`, this requests a server cursor with
    /// COM_STMT_EXECUTE and sends COM_STMT_FETCH only as the consumer needs rows.
    /// The statement, binding, pool reset, transaction cleanup and deadline
    /// checks are shared with the existing prepared-query path. The server must
    /// explicitly confirm CURSOR_EXISTS; queries that bypass MySQL's cursor
    /// machinery are refused instead of falling back to an unbounded result.
    ///
    /// Packet/column limits remain enforced. The limit applies to requested
    /// network batches; MySQL itself may materialize the whole result. Exhaust
    /// the cursor or await `close()` to recover the connection for further work.
    pub async fn query_cursor_prepared<'a>(
        &'a mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
        fetch_rows: u32,
    ) -> Outcome<MySqlCursor<'a>, MySqlError> {
        self.query_cursor_prepared_with_transaction_state(cx, stmt, params, fetch_rows, None)
            .await
    }

    async fn query_cursor_prepared_with_transaction_state<'a>(
        &'a mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
        fetch_rows: u32,
        transaction_finished: Option<&mut bool>,
    ) -> Outcome<MySqlCursor<'a>, MySqlError> {
        if fetch_rows == 0 {
            return Outcome::Err(MySqlError::InvalidParameter(
                "cursor fetch_rows must be nonzero".to_string(),
            ));
        }
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let result = self.query_cursor_start(cx, stmt, params).await;
        match result {
            Outcome::Ok(header) => {
                let (Some(columns), Some(column_indices)) = (header.columns, header.column_indices)
                else {
                    return Outcome::Err(MySqlError::Protocol(
                        "cursor metadata is missing".to_string(),
                    ));
                };
                Outcome::Ok(MySqlCursor {
                    connection: self,
                    statement_id: stmt.statement_id,
                    columns,
                    column_indices,
                    fetch_rows,
                    row_count: 0,
                    deprecate_eof: header.deprecate_eof,
                    state: MySqlCursorState::Ready,
                    io_in_progress: false,
                })
            }
            Outcome::Cancelled(reason) => {
                if self.inner.closed {
                    self.wire_cancel_in_drain(cx).await;
                }
                self.inner
                    .query_in_flight
                    .store(false, std::sync::atomic::Ordering::Release);
                Outcome::Cancelled(reason)
            }
            Outcome::Err(error) => {
                if !self.inner.closed {
                    self.inner
                        .query_in_flight
                        .store(false, std::sync::atomic::Ordering::Release);
                } else {
                    let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                }
                if let Some(finished) = transaction_finished {
                    self.reconcile_transaction_server_error(cx, finished, &error)
                        .await;
                }
                Outcome::Err(error)
            }
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// Prepare or reuse a statement, then open its bounded read-only cursor.
    ///
    /// A zero fetch size is rejected before preparation or any other wire work.
    /// SQL and parameter values are not borrowed by the returned cursor.
    pub async fn query_cursor_params<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
        fetch_rows: u32,
    ) -> Outcome<MySqlCursor<'a>, MySqlError> {
        if fetch_rows == 0 {
            return Outcome::Err(MySqlError::InvalidParameter(
                "cursor fetch_rows must be nonzero".to_string(),
            ));
        }
        let stmt = match self.prepare(cx, sql).await {
            Outcome::Ok(stmt) => stmt,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        self.query_cursor_prepared(cx, &stmt, params, fetch_rows)
            .await
    }

    async fn query_cursor_start(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlStreamHeader, MySqlError> {
        let response = match self
            .start_prepared_query_with_flags(cx, stmt, params, 0x01)
            .await
        {
            Outcome::Ok(response) => response,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        if response.first() == Some(&0xFF) {
            let error = Self::parse_error(&response);
            if matches!(error, MySqlError::Server { .. }) {
                self.inner.closed = false;
            }
            return Outcome::Err(error);
        }
        if response.first() == Some(&0x00) {
            let ok = match Self::parse_ok_packet(&response) {
                Ok(ok) => ok,
                Err(error) => return Outcome::Err(error),
            };
            self.inner.status_flags = ok.status_flags;
            if ok.status_flags & (MySqlCursor::CURSOR_EXISTS | MySqlCursor::MORE_RESULTS) != 0 {
                return Outcome::Err(MySqlError::Protocol(
                    "unexpected cursor command status".to_string(),
                ));
            }
            self.inner.closed = false;
            if let Err(error) = self
                .forget_prepared_statements_after(cx, stmt.statement_id)
                .await
            {
                return outcome_from_error(error);
            }
            return Outcome::Err(MySqlError::InvalidParameter(
                "statement did not produce a cursor result set".to_string(),
            ));
        }
        let mut reader = PacketReader::new(&response);
        let column_count = match reader.read_lenenc_int() {
            Ok(count) if count > 0 && count <= MAX_COLUMN_COUNT && reader.remaining() == 0 => count,
            _ => {
                return Outcome::Err(MySqlError::Protocol(
                    "invalid cursor result-set column count".to_string(),
                ));
            }
        };
        let (columns, column_indices) = match self
            .read_result_set_columns_with_cursor(cx, column_count as usize, true)
            .await
        {
            Ok(metadata) => metadata,
            Err(error) => return outcome_from_error(error),
        };
        if self.inner.status_flags
            & (MySqlCursor::CURSOR_EXISTS | MySqlCursor::MORE_RESULTS | MySqlCursor::LAST_ROW_SENT)
            != MySqlCursor::CURSOR_EXISTS
        {
            return Outcome::Err(MySqlError::Protocol(
                "server did not open the requested read-only cursor".to_string(),
            ));
        }
        Outcome::Ok(MySqlStreamHeader {
            columns: Some(columns),
            column_indices: Some(column_indices),
            finished: false,
            deprecate_eof: self.inner.capabilities & capability::CLIENT_DEPRECATE_EOF != 0,
        })
    }

    /// Execute a streaming query with bounded memory usage.
    ///
    /// DEFECT FIX: This replaces the collect-all-rows pattern with streaming
    /// iteration. Memory usage is O(1) per row instead of O(result_set_size).
    ///
    /// # Security
    /// Same wire path as [`Self::query_static_sql`] - no parameterization performed.
    pub async fn query_stream<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        self.query_stream_with_transaction_state(cx, sql, None)
            .await
    }

    async fn query_stream_with_transaction_state<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        transaction_finished: Option<&'a mut bool>,
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let result = self.query_stream_start_after_setup(cx, sql).await;
        self.finish_query_stream_start(cx, result, false, transaction_finished)
            .await
    }

    /// Stream the binary rows of a prepared, parameterized query.
    ///
    /// Executes once and reads only the response's column metadata before
    /// returning. Each [`MySqlRowStream::next`] then reads one row, so a large
    /// result does not have to fit the collecting API's `max_result_rows` limit.
    /// Packet byte and column-count limits still apply. Column types come from
    /// this execution's metadata, not potentially older prepare metadata.
    ///
    /// The statement must belong to this connection and pooled-checkout epoch.
    /// Pool session reset, abandoned-transaction rollback, deadline forwarding,
    /// parameter encoding and wire cancellation match [`Self::query_prepared`].
    /// Dropping an unfinished stream, interrupting a polled `next()` future, or
    /// receiving malformed data leaves the connection closed to reuse. A fully
    /// consumed terminator or server error ends the exchange cleanly.
    pub async fn query_stream_prepared<'a>(
        &'a mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        self.query_stream_prepared_with_transaction_state(cx, stmt, params, None)
            .await
    }

    async fn query_stream_prepared_with_transaction_state<'a>(
        &'a mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
        transaction_finished: Option<&'a mut bool>,
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let result = self.query_stream_prepared_start(cx, stmt, params).await;
        self.finish_query_stream_start(cx, result, true, transaction_finished)
            .await
    }

    /// Prepare (or reuse the cached statement) and stream a parameterized query.
    ///
    /// The SQL is sent through COM_STMT_PREPARE and values through the binary
    /// COM_STMT_EXECUTE binding path; values are never interpolated into SQL.
    /// The returned stream borrows only the connection, so neither the SQL nor
    /// the parameter slice must be retained while processing its rows.
    pub async fn query_stream_params<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        let stmt = match self.prepare(cx, sql).await {
            Outcome::Ok(stmt) => stmt,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        self.query_stream_prepared(cx, &stmt, params).await
    }

    async fn query_stream_prepared_start(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlStreamHeader, MySqlError> {
        let response = match self.start_prepared_query(cx, stmt, params).await {
            Outcome::Ok(response) => response,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        if response.first() == Some(&0x00) {
            // A non-row statement still needs strict OK validation and the
            // same prepared-cache invalidation as the collecting API.
            let ok = match Self::parse_ok_packet(&response) {
                Ok(ok) => ok,
                Err(error) => return Outcome::Err(error),
            };
            self.inner.status_flags = ok.status_flags;
            self.inner.closed = false;
            if let Err(error) = self
                .forget_prepared_statements_after(cx, stmt.statement_id)
                .await
            {
                return outcome_from_error(error);
            }
        }
        self.read_stream_header(cx, &response).await
    }

    async fn finish_query_stream_start<'a>(
        &'a mut self,
        cx: &Cx,
        result: Outcome<MySqlStreamHeader, MySqlError>,
        binary_protocol: bool,
        transaction_finished: Option<&'a mut bool>,
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        match result {
            Outcome::Ok(header) => {
                if header.finished {
                    self.inner
                        .query_in_flight
                        .store(false, std::sync::atomic::Ordering::Release);
                    self.inner.closed = false;
                }
                Outcome::Ok(MySqlRowStream {
                    connection: self,
                    transaction_finished,
                    columns: header.columns,
                    column_indices: header.column_indices,
                    finished: header.finished,
                    pending_row_count: 0,
                    deprecate_eof: header.deprecate_eof,
                    binary_protocol,
                    read_in_progress: false,
                })
            }
            Outcome::Cancelled(reason) => {
                if self.inner.closed {
                    self.wire_cancel_in_drain(cx).await;
                }
                self.inner
                    .query_in_flight
                    .store(false, std::sync::atomic::Ordering::Release);
                Outcome::Cancelled(reason)
            }
            Outcome::Err(error) => {
                if !self.inner.closed {
                    self.inner.closed = false;
                    self.inner
                        .query_in_flight
                        .store(false, std::sync::atomic::Ordering::Release);
                }
                if let Some(finished) = transaction_finished {
                    self.reconcile_transaction_server_error(cx, finished, &error)
                        .await;
                }
                Outcome::Err(error)
            }
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    async fn query_stream_start(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<MySqlStreamHeader, MySqlError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }

        // Send COM_QUERY
        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_QUERY);
        buf.write_bytes(sql.as_bytes());
        let packet = buf.build_packet();

        // Mark closed during protocol exchange to prevent desync on cancellation
        self.inner.closed = true;

        match self.write_all(Some(cx), &packet.bytes).await {
            Ok(()) => {}
            Err(e) => return outcome_from_error(e),
        }
        self.inner.sequence = packet.next_sequence;

        // Read the initial response to get column info
        let (first_packet, seq) = match self.read_packet(Some(cx)).await {
            Ok(p) => p,
            Err(e) => return outcome_from_error(e),
        };
        self.inner.sequence = seq.wrapping_add(1);

        self.read_stream_header(cx, &first_packet).await
    }

    async fn read_stream_header(
        &mut self,
        cx: &Cx,
        first_packet: &[u8],
    ) -> Outcome<MySqlStreamHeader, MySqlError> {
        if first_packet.is_empty() {
            return Outcome::Err(MySqlError::InvalidPacket("Empty response".to_string()));
        }

        // Extract deprecate_eof before borrowing self for the stream
        let deprecate_eof = self.inner.capabilities & capability::CLIENT_DEPRECATE_EOF != 0;

        match first_packet[0] {
            0xFF => {
                let error = Self::parse_error(first_packet);
                if matches!(error, MySqlError::Server { .. }) {
                    // read_packet already checked the response sequence.
                    // Only a complete ERR leaves the exchange synchronized.
                    self.inner.closed = false;
                }
                Outcome::Err(error)
            }
            0x00 => {
                let ok = match Self::parse_ok_packet(first_packet) {
                    Ok(ok) => ok,
                    Err(error) => return Outcome::Err(error),
                };
                self.inner.status_flags = ok.status_flags;
                Outcome::Ok(MySqlStreamHeader {
                    columns: None,
                    column_indices: None,
                    finished: true,
                    deprecate_eof,
                })
            }
            _ => {
                // Result set header - parse column count and metadata
                let mut reader = PacketReader::new(first_packet);
                let column_count_raw = match reader.read_lenenc_int() {
                    Ok(count) => count,
                    Err(e) => return Outcome::Err(e),
                };

                if column_count_raw == 0 || reader.remaining() != 0 {
                    return Outcome::Err(MySqlError::Protocol(
                        "invalid result-set column count packet".to_string(),
                    ));
                }

                if column_count_raw > MAX_COLUMN_COUNT {
                    return Outcome::Err(MySqlError::Protocol(format!(
                        "column count {column_count_raw} exceeds maximum {MAX_COLUMN_COUNT}"
                    )));
                }

                let column_count = column_count_raw as usize;

                // Read column metadata
                let (columns, indices) = match self.read_result_set_columns(cx, column_count).await
                {
                    Ok((cols, idx)) => (cols, idx),
                    Err(e) => return outcome_from_error(e),
                };

                // Keep the connection poisoned until the row terminator.
                Outcome::Ok(MySqlStreamHeader {
                    columns: Some(columns),
                    column_indices: Some(indices),
                    finished: false,
                    deprecate_eof,
                })
            }
        }
    }
}

// ============================================================================
// Wire Protocol Encoding/Decoding
// ============================================================================

/// Buffer for building protocol messages.
struct PacketBuffer {
    buf: Vec<u8>,
    sequence: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EncodedPacket {
    bytes: Vec<u8>,
    next_sequence: u8,
}

impl PacketBuffer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
            sequence: 0,
        }
    }

    fn set_sequence(&mut self, seq: u8) {
        self.sequence = seq;
    }

    fn write_byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    fn write_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn write_u16_le(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_null_terminated(&mut self, s: &str) {
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
    }

    /// Write length-encoded integer.
    fn write_lenenc_int(&mut self, v: u64) {
        if v < 251 {
            self.buf.push(v as u8);
        } else if v < 65536 {
            self.buf.push(0xFC);
            self.buf.extend_from_slice(&(v as u16).to_le_bytes());
        } else if v < 16_777_216 {
            self.buf.push(0xFD);
            self.buf.push((v & 0xFF) as u8);
            self.buf.push(((v >> 8) & 0xFF) as u8);
            self.buf.push(((v >> 16) & 0xFF) as u8);
        } else {
            self.buf.push(0xFE);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }
    }

    /// Auth data uses a length-encoded integer only when both peers support it.
    fn write_auth_response_length(
        &mut self,
        length: usize,
        negotiated_capabilities: u32,
    ) -> Result<(), MySqlError> {
        if negotiated_capabilities & capability::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
            self.write_lenenc_int(length as u64);
        } else {
            let length = u8::try_from(length).map_err(|_| {
                MySqlError::InvalidParameter(
                    "MySQL authentication response exceeds this server's one-byte length limit"
                        .to_string(),
                )
            })?;
            self.write_byte(length);
        }
        Ok(())
    }

    /// Build one logical packet message with 4-byte headers.
    ///
    /// MySQL splits payloads at `MAX_PACKET_SIZE` boundaries and continues
    /// with incrementing sequence IDs until the last chunk is shorter than
    /// `MAX_PACKET_SIZE`. An exact-boundary payload therefore needs a
    /// zero-length terminator packet.
    fn build_packet(&self) -> EncodedPacket {
        let mut sequence = self.sequence;
        let mut offset = 0usize;
        let max_payload = MAX_PACKET_SIZE as usize;
        let payload_len = self.buf.len();
        let packet_count = if payload_len == 0 {
            1
        } else {
            // Calculate packet count with overflow protection
            (payload_len / max_payload).saturating_add(1)
        };
        // Calculate total capacity with overflow protection (payload + headers)
        let header_size = packet_count.saturating_mul(4);
        let mut result = Vec::with_capacity(payload_len.saturating_add(header_size));

        loop {
            let remaining = payload_len.saturating_sub(offset);
            let chunk_len = remaining.min(max_payload);

            result.push((chunk_len & 0xFF) as u8);
            result.push(((chunk_len >> 8) & 0xFF) as u8);
            result.push(((chunk_len >> 16) & 0xFF) as u8);
            result.push(sequence);

            if chunk_len > 0 {
                result.extend_from_slice(&self.buf[offset..offset + chunk_len]);
                offset += chunk_len;
            }

            sequence = sequence.wrapping_add(1);

            if chunk_len < max_payload {
                break;
            }

            if offset == payload_len {
                // Exact 0xFF_FFFF boundary: emit the required empty terminator.
                result.extend_from_slice(&[0, 0, 0, sequence]);
                sequence = sequence.wrapping_add(1);
                break;
            }
        }

        EncodedPacket {
            bytes: result,
            next_sequence: sequence,
        }
    }
}

/// Packet reader for parsing MySQL packets.
struct PacketReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PacketReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_byte(&mut self) -> Result<u8, MySqlError> {
        if self.pos >= self.data.len() {
            return Err(MySqlError::Protocol("unexpected end of packet".to_string()));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], MySqlError> {
        if len > self.data.len().saturating_sub(self.pos) {
            return Err(MySqlError::Protocol("unexpected end of packet".to_string()));
        }
        let data = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(data)
    }

    fn read_rest(&mut self) -> &'a [u8] {
        let data = &self.data[self.pos..];
        self.pos = self.data.len();
        data
    }

    fn read_u16_le(&mut self) -> Result<u16, MySqlError> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32_le(&mut self) -> Result<u32, MySqlError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_u64_le(&mut self) -> Result<u64, MySqlError> {
        let bytes = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    fn read_null_terminated(&mut self) -> Result<&'a str, MySqlError> {
        let start = self.pos;
        while self.pos < self.data.len() && self.data[self.pos] != 0 {
            self.pos += 1;
        }
        if self.pos >= self.data.len() {
            return Err(MySqlError::Protocol("unterminated string".to_string()));
        }
        let s = std::str::from_utf8(&self.data[start..self.pos])
            .map_err(|e| MySqlError::Protocol(format!("invalid UTF-8: {e}")))?;
        self.pos += 1; // skip null
        Ok(s)
    }

    /// Read length-encoded integer.
    fn read_lenenc_int(&mut self) -> Result<u64, MySqlError> {
        let first = self.read_byte()?;
        match first {
            0..=250 => Ok(u64::from(first)),
            0xFC => Ok(u64::from(self.read_u16_le()?)),
            0xFD => {
                let bytes = self.read_bytes(3)?;
                Ok(u64::from(bytes[0]) | (u64::from(bytes[1]) << 8) | (u64::from(bytes[2]) << 16))
            }
            0xFE => self.read_u64_le(),
            0xFB => Err(MySqlError::Protocol(
                "NULL in length-encoded int".to_string(),
            )),
            _ => Err(MySqlError::Protocol(format!(
                "invalid length-encoded int prefix: {first}"
            ))),
        }
    }

    /// Read length-encoded string.
    fn read_lenenc_str(&mut self) -> Result<&'a str, MySqlError> {
        let len = usize::try_from(self.read_lenenc_int()?)
            .map_err(|_| MySqlError::Protocol("length too large".to_string()))?;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes).map_err(|e| MySqlError::Protocol(format!("invalid UTF-8: {e}")))
    }

    /// Read length-encoded bytes.
    fn read_lenenc_bytes(&mut self) -> Result<&'a [u8], MySqlError> {
        let len = usize::try_from(self.read_lenenc_int()?)
            .map_err(|_| MySqlError::Protocol("length too large".to_string()))?;
        self.read_bytes(len)
    }
}

// ============================================================================
// Authentication
// ============================================================================

/// Compute SHA1 hash.
///
/// Production use is confined to the opt-in `mysql_native_password`
/// exchange (see `MySqlConnectOptions::insecure_legacy_mysql_native_password`).
fn sha1(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    let mut hasher = sha1::Sha1::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Compute SHA256 hash.
fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

const MIN_AUTH_NONCE_LEN: usize = 20;
const MIN_AUTH_NONCE_DISTINCT_BYTES: usize = 4;

fn validate_auth_nonce(plugin_name: &str, nonce: &[u8]) -> Result<(), MySqlError> {
    if nonce.len() < MIN_AUTH_NONCE_LEN {
        return Err(MySqlError::Protocol(format!(
            "{plugin_name} server nonce too short: {} bytes; need at least {MIN_AUTH_NONCE_LEN}",
            nonce.len()
        )));
    }

    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for &byte in nonce {
        let slot = &mut seen[byte as usize];
        if !*slot {
            *slot = true;
            distinct += 1;
        }
    }

    if distinct < MIN_AUTH_NONCE_DISTINCT_BYTES {
        return Err(MySqlError::Protocol(format!(
            "{plugin_name} server nonce has insufficient entropy: {distinct} distinct byte values"
        )));
    }

    Ok(())
}

/// br-asupersync-h75445: Volatile-zeroize byte buffer for password-derived
/// secrets that must not survive on the heap past the auth call.
///
/// Wraps either `[u8; N]` or `Vec<u8>` and overwrites every byte with 0
/// via `ptr::write_volatile` plus a `SeqCst` `compiler_fence` on Drop —
/// the same manual pattern used by `crate::security::key::AuthKey`. We
/// inline it here rather than reaching for the `zeroize` crate so the
/// MySQL auth surface stays a leaf, with no new transitive deps.
struct ZeroizingBytes<T: AsMut<[u8]>>(T);

impl<T: AsMut<[u8]>> ZeroizingBytes<T> {
    #[inline]
    fn new(inner: T) -> Self {
        Self(inner)
    }
    #[inline]
    fn as_slice(&self) -> &[u8]
    where
        T: AsRef<[u8]>,
    {
        self.0.as_ref()
    }
}

impl<T: AsMut<[u8]>> Drop for ZeroizingBytes<T> {
    #[allow(unsafe_code)] // see SAFETY note below.
    fn drop(&mut self) {
        // SAFETY: `self.0.as_mut()` is owned, fully initialised storage; volatile
        // byte writes through it are well-defined. The `compiler_fence` bars the
        // optimiser from sinking later operations above the zeroizing writes,
        // matching the pattern in `src/security/key.rs::AuthKey`.
        let slice: &mut [u8] = self.0.as_mut();
        for byte in slice.iter_mut() {
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// mysql_native_password authentication.
/// scramble = SHA1(password) XOR SHA1(nonce + SHA1(SHA1(password)))
///
/// `nonce` is the 20-byte server challenge: HandshakeV10 auth-plugin-data
/// part 1 ++ part 2 with the trailing NUL already stripped by the handshake
/// parser, or the AuthSwitchRequest payload with its trailing NUL stripped by
/// `MySqlConnection::handle_auth_switch`.
///
/// Only reachable on the wire when
/// `MySqlConnectOptions::insecure_legacy_mysql_native_password` is `true`;
/// the default client fails closed before computing this value.
///
/// br-asupersync-h75445: `double_hash = SHA1(SHA1(password))` is the
/// exact value `mysql.user.authentication_string` stores for
/// mysql_native_password accounts — i.e. password-equivalent for the
/// wire protocol. All SHA intermediates are wrapped in
/// [`ZeroizingBytes`] so they are volatile-zeroed when this function
/// returns; only the XOR'd scramble (which is what we send on the
/// wire and is meaningless without the matching nonce) is returned.
fn mysql_native_auth(password: &str, nonce: &[u8]) -> Result<Vec<u8>, MySqlError> {
    validate_auth_nonce("mysql_native_password", nonce)?;

    if password.is_empty() {
        return Ok(Vec::new());
    }

    let password_hash = ZeroizingBytes::new(sha1(password.as_bytes()));
    let double_hash = ZeroizingBytes::new(sha1(password_hash.as_slice()));

    // Calculate capacity with overflow protection (nonce + SHA1 hash size)
    let mut combined_bytes = Vec::with_capacity(nonce.len().saturating_add(20));
    combined_bytes.extend_from_slice(nonce);
    combined_bytes.extend_from_slice(double_hash.as_slice());
    let combined = ZeroizingBytes::new(combined_bytes);
    let scramble_hash = ZeroizingBytes::new(sha1(combined.as_slice()));

    Ok(password_hash
        .as_slice()
        .iter()
        .zip(scramble_hash.as_slice().iter())
        .map(|(a, b)| a ^ b)
        .collect())
}

/// caching_sha2_password authentication (fast auth).
/// scramble = SHA256(password) XOR SHA256(SHA256(SHA256(password)) + nonce)
///
/// br-asupersync-h75445: `double_hash = SHA256(SHA256(password))` is
/// password-derived secret material that must not survive on the heap
/// past this call. All SHA intermediates are volatile-zeroed via
/// [`ZeroizingBytes`].
fn caching_sha2_auth(password: &str, nonce: &[u8]) -> Result<Vec<u8>, MySqlError> {
    validate_auth_nonce("caching_sha2_password", nonce)?;

    if password.is_empty() {
        return Ok(Vec::new());
    }

    let password_hash = ZeroizingBytes::new(sha256(password.as_bytes()));
    let double_hash = ZeroizingBytes::new(sha256(password_hash.as_slice()));

    let mut combined_bytes = Vec::with_capacity(32 + nonce.len());
    combined_bytes.extend_from_slice(double_hash.as_slice());
    combined_bytes.extend_from_slice(nonce);
    let combined = ZeroizingBytes::new(combined_bytes);
    let scramble_hash = ZeroizingBytes::new(sha256(combined.as_slice()));

    Ok(password_hash
        .as_slice()
        .iter()
        .zip(scramble_hash.as_slice().iter())
        .map(|(a, b)| a ^ b)
        .collect())
}

// ============================================================================
// Connection URL Parsing
// ============================================================================

mod long_data;
mod multi_result;
pub use long_data::{MySqlLongData, MySqlLongDataParam};
pub use multi_result::{
    MySqlMultiResultConnection, MySqlMultiResultConnectionManager, MySqlMultiResultEvent,
    MySqlMultiResultLimits, MySqlMultiResultStream, MySqlMultiResultStreamConfig, MySqlResultSet,
    MySqlResultSetCompletion, MySqlResultSetMetadata,
};

/// Parsed MySQL connection URL.
#[derive(Clone)]
pub struct MySqlConnectOptions {
    /// Host name or IP address, or the path of the server's Unix-domain socket
    /// file when it is an absolute path (for example
    /// `/var/run/mysqld/mysqld.sock`; `port` is then unused). TLS is not used
    /// over a socket, so a socket host needs `ssl_mode` `Disabled`: any other
    /// mode fails with `TlsRequired` instead of skipping the TLS it asks for.
    /// `caching_sha2_password` may send the password over it, as with
    /// libmysqlclient. `sha256_password` requires TLS and is not supported over
    /// Unix-domain sockets. Unix-domain sockets are available on Unix platforms only.
    pub host: String,
    /// Port number (default 3306).
    pub port: u16,
    /// Database name.
    pub database: Option<String>,
    /// Username.
    pub user: String,
    /// Password.
    ///
    /// br-asupersync-y3he7v: stored in a [`SecretString`] so the
    /// plaintext bytes are zeroized when `MySqlConnectOptions` is
    /// dropped. The `mysql_native_password` and
    /// `caching_sha2_password` auth functions still take a `&str`
    /// view; the wrapping prevents the underlying allocation from
    /// outliving auth as plaintext.
    pub password: Option<SecretString>,
    /// Timeout for TCP connection, TLS negotiation, and authentication together.
    /// `None` uses a finite 30-second default; `Some` overrides that bound.
    pub connect_timeout: Option<std::time::Duration>,
    /// Require SSL.
    pub ssl_mode: SslMode,
    /// Opt-in for the legacy `mysql_native_password` authentication plugin.
    ///
    /// **Default `false` (fail closed).** When `false`, the client rejects
    /// `mysql_native_password` with [`MySqlError::UnsupportedAuthPlugin`]
    /// during both the initial handshake and an `AuthSwitchRequest`, before
    /// any authentication response is written to the socket.
    ///
    /// When `true`, the client answers a `mysql_native_password` challenge
    /// with the SHA-1 scramble
    /// `SHA1(password) XOR SHA1(nonce || SHA1(SHA1(password)))`.
    ///
    /// **Security:** the exchange is SHA-1 based; a captured nonce/scramble
    /// pair permits offline password guessing. Prefer migrating the server
    /// account to `caching_sha2_password`. A server-driven switch *down* from
    /// `caching_sha2_password` or `sha256_password` additionally requires
    /// [`insecure_allow_auth_switch_downgrade`](Self::insecure_allow_auth_switch_downgrade).
    pub insecure_legacy_mysql_native_password: bool,
    /// Opt-in for server-driven authentication-plugin downgrades during
    /// `AuthSwitchRequest` (either SHA-2 plugin -> `mysql_native_password`).
    ///
    /// This flag only relaxes the downgrade policy check; the switched-to
    /// plugin must still be enabled on its own (for `mysql_native_password`,
    /// via
    /// [`insecure_legacy_mysql_native_password`](Self::insecure_legacy_mysql_native_password)).
    /// Setting this flag alone never makes a SHA-1 response reachable.
    pub insecure_allow_auth_switch_downgrade: bool,
    /// br-asupersync-charset-negotiation: requested character set for
    /// the connection. If specified, the client validates that the server
    /// supports a compatible charset during handshake. Setting this to
    /// `utf8mb4` ensures 4-byte UTF-8 sequences are supported; if the
    /// server only supports `utf8mb3`, connection will fail-fast with
    /// a clear error rather than silently accepting data corruption.
    pub requested_charset: Option<String>,
}

// br-asupersync-fldb34 — manual Debug impl that redacts the password field.
// Mirrors the PgConnectOptions pattern in src/database/postgres.rs.
// The derived Debug would have printed the password verbatim in any
// `tracing::error!(?config, ...)` or `format!("{:?}", opts)` call.
impl std::fmt::Debug for MySqlConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MySqlConnectOptions")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("connect_timeout", &self.connect_timeout)
            .field("ssl_mode", &self.ssl_mode)
            .field(
                "insecure_legacy_mysql_native_password",
                &self.insecure_legacy_mysql_native_password,
            )
            .field(
                "insecure_allow_auth_switch_downgrade",
                &self.insecure_allow_auth_switch_downgrade,
            )
            .field("requested_charset", &self.requested_charset)
            .finish()
    }
}

/// SSL connection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SslMode {
    /// Never use SSL.
    #[default]
    Disabled,
    /// Use verified TLS and reject servers that do not advertise it.
    ///
    /// This mode preserves the driver's fail-closed downgrade policy: an
    /// unauthenticated greeting cannot authorize a plaintext fallback.
    Preferred,
    /// Require SSL.
    Required,
}

/// br-asupersync-rsifm3 — MySQL transaction isolation level.
///
/// Used by [`MySqlConnection::begin_with_isolation`]. MySQL/MariaDB require
/// two separate statements to start a transaction at a non-default level:
/// `SET SESSION TRANSACTION ISOLATION LEVEL X` followed by
/// `START TRANSACTION [READ ONLY|READ WRITE]` (the session level is put
/// back when the transaction ends). The pair is effectively atomic from
/// the connection's perspective even though it is two round-trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationLevel {
    /// `READ UNCOMMITTED` — dirty reads allowed.
    ReadUncommitted,
    /// `READ COMMITTED` — non-repeatable reads possible.
    ReadCommitted,
    /// `REPEATABLE READ` — MySQL/InnoDB default.
    RepeatableRead,
    /// `SERIALIZABLE` — strongest level; converts plain reads to
    /// `SELECT ... LOCK IN SHARE MODE` under InnoDB.
    Serializable,
}

impl IsolationLevel {
    /// Returns the SQL fragment for this level (no leading/trailing space).
    #[must_use]
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::ReadUncommitted => "READ UNCOMMITTED",
            Self::ReadCommitted => "READ COMMITTED",
            Self::RepeatableRead => "REPEATABLE READ",
            Self::Serializable => "SERIALIZABLE",
        }
    }

    /// br-asupersync-dvgvcu — Parse the server-reported value of
    /// `@@SESSION.transaction_isolation` (or the older
    /// `@@tx_isolation` synonym) into an `IsolationLevel`. MySQL /
    /// MariaDB report these values with hyphens (`READ-UNCOMMITTED`),
    /// while older versions and a handful of variants report the
    /// space-form (`READ UNCOMMITTED`). The match is
    /// case-insensitive and tolerates either separator.
    ///
    /// Returns `None` for unrecognised values — the caller should
    /// surface those as `MySqlError::IsolationLevelMismatch` with
    /// the raw observed string so the operator can inspect what the
    /// server actually applied.
    #[must_use]
    pub fn from_server_string(value: &str) -> Option<Self> {
        let normalised: String = value
            .trim()
            .chars()
            .map(|c| {
                if c == '-' || c == '_' {
                    ' '
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect();
        match normalised.as_str() {
            "READ UNCOMMITTED" => Some(Self::ReadUncommitted),
            "READ COMMITTED" => Some(Self::ReadCommitted),
            "REPEATABLE READ" => Some(Self::RepeatableRead),
            "SERIALIZABLE" => Some(Self::Serializable),
            _ => None,
        }
    }
}

impl std::fmt::Display for IsolationLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_sql())
    }
}

/// Percent-decode a URL component (e.g., user or password).
/// Handles `%XX` hex pairs; passes through malformed sequences unchanged.
fn percent_decode(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl MySqlConnectOptions {
    /// Parse a connection URL.
    ///
    /// Format: `mysql://user:password@host:port/database?param=value`
    ///
    /// Supported query parameters:
    /// - `ssl-mode` or `sslmode`: `disabled` (the default), `preferred`, `required`
    /// - `connect_timeout`: seconds (integer)
    /// - `charset`: connecting fails if the server uses another character set
    /// - `socket`: absolute path of the server's Unix-domain socket, used
    ///   instead of the host
    ///
    /// Other parameters are ignored. `ssl=true` and `useSSL=true` do not turn
    /// TLS on: without `ssl-mode` the connection is not encrypted.
    pub fn parse(url: &str) -> Result<Self, MySqlError> {
        let url = url
            .strip_prefix("mysql://")
            .ok_or_else(|| MySqlError::InvalidUrl("URL must start with mysql://".to_string()))?;

        // Split into auth@hostport/database?params
        let (auth_host, params) = url.split_once('?').unwrap_or((url, ""));

        // Split database
        let (auth_host, database) = auth_host
            .rsplit_once('/')
            .map(|(ah, db)| (ah, Some(percent_decode(db))))
            .unwrap_or((auth_host, None));

        // Split auth@host
        let (user, password, host_port) = if let Some((auth, host)) = auth_host.rsplit_once('@') {
            let (user, password) = auth
                .split_once(':')
                .map_or((auth, None), |(u, p)| (u, Some(p)));
            (percent_decode(user), password.map(percent_decode), host)
        } else {
            ("root".to_string(), None, auth_host)
        };

        // Split host:port (with IPv6 bracket support: [::1]:3306)
        let (host, port) = if host_port.starts_with('[') {
            // IPv6 literal: [addr]:port or [addr]
            if let Some((bracketed, rest)) = host_port.split_once(']') {
                let addr = &bracketed[1..]; // strip leading '['
                let port = if rest.is_empty() {
                    3306
                } else if let Some(port_str) = rest.strip_prefix(':') {
                    port_str
                        .parse()
                        .map_err(|_| MySqlError::InvalidUrl(format!("invalid port: {port_str}")))?
                } else {
                    return Err(MySqlError::InvalidUrl(format!(
                        "invalid host/port segment: {host_port}"
                    )));
                };
                (addr, port)
            } else {
                return Err(MySqlError::InvalidUrl(
                    "unclosed IPv6 bracket in host".to_string(),
                ));
            }
        } else if host_port.matches(':').count() > 1 {
            (host_port, 3306)
        } else {
            match host_port.rsplit_once(':') {
                Some((h, p)) => (
                    h,
                    p.parse()
                        .map_err(|_| MySqlError::InvalidUrl(format!("invalid port: {p}")))?,
                ),
                None => (host_port, 3306),
            }
        };
        // A socket path percent-encoded as the host:
        // `mysql://user@%2Fvar%2Frun%2Fmysqld%2Fmysqld.sock/db`.
        let mut host = if host.starts_with("%2F") || host.starts_with("%2f") {
            percent_decode(host)
        } else {
            host.to_string()
        };
        let mut socket = None;

        let mut connect_timeout = None;
        let mut ssl_mode = SslMode::Disabled;
        let mut requested_charset = None;

        // Parse query parameters
        if !params.is_empty() {
            for pair in params.split('&') {
                let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
                let key = percent_decode(raw_key);
                let value = percent_decode(raw_value);
                // Key spellings vary (ssl-mode, ssl_mode, sslMode): compare
                // them case-insensitively with '_' as '-', so a request for
                // TLS is never silently ignored.
                let key = key.to_ascii_lowercase().replace('_', "-");
                match key.as_str() {
                    "ssl-mode" | "sslmode" => {
                        if value.eq_ignore_ascii_case("disabled") {
                            ssl_mode = SslMode::Disabled;
                        } else if value.eq_ignore_ascii_case("preferred") {
                            ssl_mode = SslMode::Preferred;
                        } else if value.eq_ignore_ascii_case("required") {
                            ssl_mode = SslMode::Required;
                        } else {
                            return Err(MySqlError::InvalidUrl(format!(
                                "unknown ssl-mode: {value}"
                            )));
                        }
                    }
                    "connect-timeout" => {
                        let secs = value.parse::<u64>().map_err(|_| {
                            MySqlError::InvalidUrl(format!("invalid connect_timeout: {value}"))
                        })?;
                        connect_timeout = Some(std::time::Duration::from_secs(secs));
                    }
                    "charset" => {
                        // Store requested charset for validation during handshake
                        requested_charset = Some(value);
                    }
                    // `?socket=/var/run/mysqld/mysqld.sock` names the socket.
                    "socket" => socket = Some(value),
                    _ => {
                        // Unknown parameters are silently ignored for forward-compat.
                    }
                }
            }
        }

        // The socket overrides a host, as with sqlx; it must be absolute.
        match socket.filter(|socket| !socket.is_empty()) {
            Some(socket) if socket.starts_with('/') => host = socket,
            Some(_) => return Err(MySqlError::InvalidUrl("socket must be absolute".into())),
            None if host.is_empty() => return Err(MySqlError::InvalidUrl("missing host".into())),
            None => {}
        }

        Ok(Self {
            host,
            port,
            database,
            user,
            // br-asupersync-y3he7v: wrap the parsed password (whose
            // owned `String` allocation came from `percent_decode`)
            // into a `SecretString` so its bytes are zeroized on drop.
            // `from_string` reuses the existing allocation, so the
            // bytes wiped at drop are exactly the bytes that lived in
            // memory during connection setup — no second copy.
            password: password.map(SecretString::from_string),
            connect_timeout,
            ssl_mode,
            // br-asupersync-m6c35i: parse() defaults to safe-by-default;
            // operators that need legacy plugin must construct via
            // struct-update syntax with the field set explicitly.
            insecure_legacy_mysql_native_password: false,
            insecure_allow_auth_switch_downgrade: false,
            requested_charset,
        })
    }
}

// ============================================================================
// MySQL Connection
// ============================================================================

/// Initial handshake data from server.
#[derive(Debug)]
struct Handshake {
    server_version: String,
    connection_id: u32,
    auth_plugin_data: Vec<u8>,
    capabilities: u32,
    charset: u8,
    status_flags: u16,
    auth_plugin_name: String,
}

/// The OK-packet report of a statement that returns no rows.
///
/// It carries the rows the statement changed and the `AUTO_INCREMENT` key it
/// stored. Returned by
/// [`MySqlConnection::execute_prepared_result`] and
/// [`MySqlConnection::execute_trusted_sql_result`].
///
/// A statement that returns rows, such as MariaDB's `INSERT ... RETURNING`,
/// has no such report although it stored rows.
/// `execute_trusted_sql_result` reads past its rows and reports 0 for both
/// fields. `execute_prepared_result` fails with an unexpected-response
/// error after the server ran the statement, and closes the connection.
/// Run such a statement with
/// [`MySqlConnection::query_trusted_sql`] or
/// [`MySqlConnection::query_prepared`], and read the keys from its rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MySqlExecResult {
    /// Rows the statement changed (with `CLIENT_FOUND_ROWS`, rows it
    /// matched), as `execute_prepared` returns.
    pub affected_rows: u64,
    /// The `AUTO_INCREMENT` value the statement stored, as
    /// `mysql_insert_id()` reports it: the generated key (for a multi-row
    /// INSERT, the first row's), an explicitly inserted key, or 0 when the
    /// statement stored none.
    pub last_insert_id: u64,
}

struct OkPacket {
    affected_rows: u64,
    last_insert_id: u64,
    status_flags: u16,
}

/// State that one library-owned transaction command must acknowledge.
#[derive(Debug, Clone, Copy)]
enum MySqlTransactionControl {
    Idle,
    /// A plain START inherits the session's access mode. An explicit mode
    /// must be reflected in the server's read-only transaction status bit.
    Active {
        read_only: Option<bool>,
    },
}

/// The TLS connector travels with its stream so reconnecting for KILL QUERY
/// preserves the caller's trust roots, certificate pins, and client identity.
enum MySqlStream {
    Plain(TcpStream),
    /// A Unix-domain socket (a host given as the socket file's path).
    #[cfg(unix)]
    Unix(crate::net::unix::UnixStream),
    #[cfg(feature = "tls")]
    Tls {
        stream: Box<TlsStream<TcpStream>>,
        connector: TlsConnector,
    },
    #[cfg(feature = "tls")]
    Upgrading,
}

impl From<TcpStream> for MySqlStream {
    fn from(stream: TcpStream) -> Self {
        Self::Plain(stream)
    }
}

impl MySqlStream {
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.shutdown(how),
            #[cfg(unix)]
            Self::Unix(stream) => stream.shutdown(how),
            #[cfg(feature = "tls")]
            Self::Tls { stream, .. } => stream.get_ref().shutdown(how),
            #[cfg(feature = "tls")]
            Self::Upgrading => Ok(()),
        }
    }

    fn is_tls(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            matches!(self, Self::Tls { .. })
        }
        #[cfg(not(feature = "tls"))]
        {
            false
        }
    }

    /// A Unix-domain socket counts as a secure transport, as for the MySQL
    /// server and libmysqlclient's caching_sha2_password plugin: TLS is not used over it.
    fn is_unix(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(self, Self::Unix(_))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    #[cfg(feature = "tls")]
    fn connector(&self) -> Option<TlsConnector> {
        match self {
            Self::Tls { connector, .. } => Some(connector.clone()),
            Self::Plain(_) | Self::Upgrading => None,
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }
}

impl AsyncRead for MySqlStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Self::Upgrading => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "MySQL TLS upgrade incomplete",
            ))),
        }
    }
}

impl AsyncWrite for MySqlStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Self::Upgrading => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "MySQL TLS upgrade incomplete",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
            #[cfg(feature = "tls")]
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_flush(cx),
            #[cfg(feature = "tls")]
            Self::Upgrading => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "MySQL TLS upgrade incomplete",
            ))),
        }
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Self::Tls { stream, .. } => Pin::new(stream.as_mut()).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Self::Upgrading => Poll::Ready(Ok(())),
        }
    }
}

/// Inner connection state.
struct MySqlConnectionInner {
    /// Plain TCP or verified TLS stream to the server.
    stream: MySqlStream,
    /// Connection ID.
    connection_id: u32,
    /// Server capabilities.
    capabilities: u32,
    /// Character set.
    charset: u8,
    /// Server status flags.
    status_flags: u16,
    /// Sequence number for next packet.
    sequence: u8,
    /// Whether the connection is closed.
    closed: bool,
    /// Server version string.
    server_version: String,
    /// True when a transaction was dropped without explicit commit/rollback.
    /// The next command will issue an implicit ROLLBACK first.
    needs_rollback: bool,
    /// Session isolation level to restore once the transaction opened by
    /// `begin_with_isolation` ends (commit, rollback, or the implicit
    /// rollback of an abandoned transaction). `begin_with_isolation` sets
    /// the level with `SET SESSION ...` because the next-transaction form
    /// never changes `@@SESSION.transaction_isolation` on MySQL or MariaDB,
    /// which made the post-`START TRANSACTION` verification unpassable for
    /// any level other than the session default (real-server suite,
    /// 2026-09-02).
    session_isolation_restore: Option<IsolationLevel>,
    /// Maximum number of rows to return from a result set.
    max_result_rows: usize,
    /// Logical pool-borrow epoch for prepared statement handles.
    ///
    /// `connection_id` alone is not enough to scope prepared handles:
    /// a generic pool may hand the same physical connection back to a
    /// different borrower later. The epoch increments at each pool
    /// handoff so handles from a prior checkout fail closed before any
    /// wire I/O.
    prepared_statement_epoch: u64,
    /// Bounded LRU cache of server-side prepared statements.
    prepared_cache: MySqlPreparedStatementCache,
    /// br-asupersync-22i5tn: set to `true` for the duration of any
    /// public method that issues a query/exec command and clears on
    /// completion (success, error, or cancellation). When the OUTER
    /// `MySqlConnection::Drop` runs and observes this flag set, it
    /// dispatches a best-effort `KILL QUERY <connection_id>` on a
    /// separate thread to stop the server from continuing to execute
    /// the abandoned query — locks released, throughput restored.
    /// An acknowledged explicit cancellation also clears this flag,
    /// retiring Drop's cleanup without clearing the protocol poison.
    /// `AtomicBool` rather than plain `bool` because the inner
    /// MySqlConnectionInner is moved through Drop and we want a
    /// release/acquire fence between the last query method and Drop
    /// without requiring exclusive ownership of `&mut self` at the
    /// observation point.
    query_in_flight: std::sync::atomic::AtomicBool,
    /// br-asupersync-server-stack-hardening-eeexl1.1.2: per-connection
    /// statement-timeout override. The effective per-query timeout is
    /// `min(remaining Cx budget, this override)`; see
    /// [`MySqlConnection::set_statement_timeout_override`].
    statement_timeout_override: Option<std::time::Duration>,
    /// br-asupersync-server-stack-hardening-eeexl1.1.2: the
    /// `max_execution_time` (in ms) this client last applied to the server
    /// session, so unchanged timeouts cost zero extra wire traffic. `None`
    /// means the session is at its server-side default (we never set it, or
    /// we restored it with `SET SESSION max_execution_time = DEFAULT`).
    applied_max_execution_time_ms: Option<u64>,
    /// Set while a `SET SESSION max_execution_time` may or may not have
    /// reached the server (it was cancelled, dropped or failed), so the next
    /// query sends one whatever `applied_max_execution_time_ms` says. That
    /// field's `None` means the server default, so it cannot also stand for
    /// "unknown".
    max_execution_time_uncertain: bool,
    /// br-asupersync-server-stack-hardening-eeexl1.1.2: set once the server
    /// rejected `SET SESSION max_execution_time` with
    /// ER_UNKNOWN_SYSTEM_VARIABLE (1193, e.g. MariaDB). Timeout forwarding
    /// is disabled for the rest of the connection's life; client-side
    /// budget checkpoints remain the enforcement mechanism.
    max_execution_time_unsupported: bool,
    /// Whether autocommit was on once the connection was established. The
    /// pool does not hand a connection whose mode has since changed (for
    /// example by `SET autocommit = 0`) to the next borrower.
    connect_autocommit: bool,
    /// Timestamp of the last completed server exchange, used by
    /// [`MySqlConnectionManager::is_valid`] to decide when an idle connection
    /// exceeds the `COM_PING` threshold.
    last_exchange_at: crate::types::Time,
}

impl Drop for MySqlConnectionInner {
    fn drop(&mut self) {
        // `closed` also means protocol-poisoned, not necessarily socket-closed.
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        self.closed = true;
    }
}

const MYSQL_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const MYSQL_KILL_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);
const MAX_MYSQL_DROP_KILLS: usize = 8;
static ACTIVE_MYSQL_DROP_KILLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

struct MySqlDropKillPermit;

impl MySqlDropKillPermit {
    fn acquire() -> Option<Self> {
        ACTIVE_MYSQL_DROP_KILLS
            .try_update(
                std::sync::atomic::Ordering::AcqRel,
                std::sync::atomic::Ordering::Acquire,
                |active| (active < MAX_MYSQL_DROP_KILLS).then_some(active + 1),
            )
            .ok()
            .map(|_| Self)
    }
}

impl Drop for MySqlDropKillPermit {
    fn drop(&mut self) {
        ACTIVE_MYSQL_DROP_KILLS.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Number of live best-effort MySQL drop cleanup threads, for native tests.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn test_active_mysql_drop_kills() -> usize {
    ACTIVE_MYSQL_DROP_KILLS.load(std::sync::atomic::Ordering::Acquire)
}

/// An async MySQL connection.
///
/// All operations integrate with [`Cx`] for cancellation and checkpointing.
///
/// # Cancellation mid-query
///
/// MySQL's wire protocol cannot deliver an in-band cancel on the same
/// socket while a query is in flight. Cooperative cancellation attempts a
/// separate `KILL QUERY` exchange before returning, then closes the poisoned
/// transport. Dropping an in-flight connection starts a best-effort cleanup
/// thread if one of eight process-wide slots is available; otherwise it closes
/// the socket. The complete KILL wire exchange has a 500ms bound. A slot remains
/// owned through runtime teardown, including any OS name-resolution work that
/// outlives its async future. For an explicit cancellation result, call
/// [`MySqlConnection::cancel_in_flight_query`], which opens a *separate*
/// connection and issues `KILL QUERY <connection_id>`. The thread id is
/// captured from the server's HandshakeV10 packet at connect time and
/// is exposed via [`connection_id`](Self::connection_id)
/// (br-asupersync-og4pm6).
///
/// [`Cx`]: crate::cx::Cx
pub struct MySqlConnection {
    /// Inner connection state.
    inner: MySqlConnectionInner,
    /// Original options and the actual connected endpoint. Stored so that
    /// [`cancel_in_flight_query`](Self::cancel_in_flight_query) can
    /// reopen a fresh connection to the same server to issue
    /// `KILL QUERY <connection_id>`. `None` for connections built
    /// directly via test fixtures rather than `connect`/
    /// `connect_with_options`.
    options: Option<MySqlCancelTarget>,
    /// Connect-time session baseline, present only for an opt-in pool that
    /// can restore its initially selected database.
    pool_reset: Option<MySqlPoolReset>,
}

/// A server connection ID is meaningful only at the endpoint that issued it.
/// Keep that endpoint separate from the hostname used for TLS verification.
#[derive(Clone)]
struct MySqlCancelTarget {
    options: MySqlConnectOptions,
    endpoint: MySqlCancelEndpoint,
}

#[derive(Clone)]
enum MySqlCancelEndpoint {
    Tcp(std::net::SocketAddr),
    #[cfg(unix)]
    Unix(String),
}

impl MySqlCancelTarget {
    fn capture(options: MySqlConnectOptions, stream: &MySqlStream) -> Result<Self, MySqlError> {
        let endpoint = match stream {
            MySqlStream::Plain(stream) => {
                MySqlCancelEndpoint::Tcp(stream.peer_addr().map_err(MySqlError::Io)?)
            }
            #[cfg(unix)]
            MySqlStream::Unix(_) => MySqlCancelEndpoint::Unix(options.host.clone()),
            #[cfg(feature = "tls")]
            MySqlStream::Tls { stream, .. } => {
                MySqlCancelEndpoint::Tcp(stream.get_ref().peer_addr().map_err(MySqlError::Io)?)
            }
            #[cfg(feature = "tls")]
            MySqlStream::Upgrading => {
                return Err(MySqlError::Protocol(
                    "cannot capture a MySQL cancellation endpoint during TLS upgrade".to_string(),
                ));
            }
        };
        Ok(Self { options, endpoint })
    }
}

impl MySqlCancelEndpoint {
    async fn connect(&self) -> Result<MySqlStream, MySqlError> {
        match self {
            Self::Tcp(address) => TcpStream::connect(*address)
                .await
                .map(MySqlStream::Plain)
                .map_err(MySqlError::Io),
            #[cfg(unix)]
            Self::Unix(path) => MySqlConnection::connect_unix(path).await,
        }
    }
}

struct MySqlPoolReset {
    restore_sql: String,
    pending: bool,
}

impl MySqlPoolReset {
    fn from_rows(rows: &[MySqlRow], autocommit: bool) -> Result<Self, MySqlError> {
        let [row] = rows else {
            return Err(MySqlError::Protocol(
                "expected one row for the MySQL pool session baseline".to_string(),
            ));
        };
        if row.len() != 4 {
            return Err(MySqlError::Protocol(
                "expected four columns for the MySQL pool session baseline".to_string(),
            ));
        }

        // These names come from the server, not a trusted SQL template. Keep
        // the accepted alphabet smaller than SQL's quoted-string alphabet;
        // even a malicious or malformed reply cannot introduce SQL syntax.
        let name = |index: usize, nullable: bool| -> Result<String, MySqlError> {
            let value = row.get_idx(index)?;
            if nullable && matches!(value, MySqlValue::Null) {
                return Ok("NULL".to_string());
            }
            let bytes = match value {
                MySqlValue::Text(value) => value.as_bytes(),
                MySqlValue::Bytes(value) => value.as_slice(),
                _ => {
                    return Err(MySqlError::Protocol(
                        "invalid charset or collation in MySQL pool session baseline".to_string(),
                    ));
                }
            };
            if bytes.is_empty()
                || bytes.len() > 64
                || !bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                return Err(MySqlError::Protocol(
                    "invalid charset or collation in MySQL pool session baseline".to_string(),
                ));
            }
            // The validation above permits ASCII only.
            Ok(format!("'{}'", String::from_utf8_lossy(bytes)))
        };
        Ok(Self {
            restore_sql: format!(
                "SET SESSION character_set_client = {}, character_set_connection = {}, \
                 character_set_results = {}, collation_connection = {}, autocommit = {}",
                name(0, false)?,
                name(1, false)?,
                name(2, true)?,
                name(3, false)?,
                u8::from(autocommit),
            ),
            pending: false,
        })
    }
}

/// Parsed MySQL Protocol 41 handshake data exposed for fuzz oracles.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuzzHandshakeProtocol41 {
    pub server_capabilities: u32,
    pub client_capabilities: u32,
    pub negotiated_capabilities: u32,
    pub auth_plugin_name: String,
    pub auth_plugin_data_len: usize,
}

impl fmt::Debug for MySqlConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MySqlConnection")
            .field("connection_id", &self.inner.connection_id)
            .field("server_version", &self.inner.server_version)
            .field("closed", &self.inner.closed)
            .field("kill_options_present", &self.options.is_some())
            .finish()
    }
}

impl Drop for MySqlConnection {
    fn drop(&mut self) {
        // An abandoned exchange deliberately marks `closed` while its future
        // is pending. That poison flag must not veto KILL-on-drop. A bounded
        // permit prevents an outage from spawning unbounded cleanup threads;
        // exhaustion retains the synchronous socket-close fallback.
        let in_flight = self
            .inner
            .query_in_flight
            .load(std::sync::atomic::Ordering::Acquire);
        let thread_id = self.inner.connection_id;
        if !in_flight || thread_id == 0 {
            return;
        }
        let Some(options) = self.options.as_ref() else {
            return;
        };
        let Some(permit) = MySqlDropKillPermit::acquire() else {
            return;
        };
        let options = options.clone();
        #[cfg(feature = "tls")]
        let connector = self.inner.stream.connector();
        let _ = std::thread::Builder::new()
            .name(format!("asupersync-mysql-kill-{thread_id}"))
            .spawn(move || {
                let _permit = permit;
                let Ok(runtime) = crate::runtime::RuntimeBuilder::new()
                    .worker_threads(1)
                    .build()
                else {
                    return;
                };
                let join = runtime.handle().spawn(async move {
                    let Some(cx) = Cx::current() else {
                        return;
                    };
                    let _ = MySqlConnection::kill_query_bounded(
                        &cx,
                        options,
                        thread_id,
                        #[cfg(feature = "tls")]
                        connector,
                    )
                    .await;
                });
                // The task bounds the exchange, final OK included, and starts no nested cleanup.
                runtime.block_on(join);
            })
            .map(crate::runtime::spawn_blocking::reap_spawned_thread);
    }
}

#[inline]
fn outcome_from_error<T>(err: MySqlError) -> Outcome<T, MySqlError> {
    if let MySqlError::Cancelled(reason) = err {
        Outcome::Cancelled(reason)
    } else {
        Outcome::Err(err)
    }
}

/// Caller or ambient owner cancellation, respecting each context's mask.
///
/// An explicit caller may differ from the task polling the exchange. Its
/// cancellation takes precedence, but supplying it must not hide cancellation
/// of the ambient task that owns the connection's work.
fn io_cancel_reason(cx: Option<&Cx>) -> Option<CancelReason> {
    if let Some(cx) = cx {
        // A driverless caller's deadline belongs to the process clock, not
        // a virtual clock supplied by the task polling this exchange. Scope
        // this override to the checkpoint, preserving transport authority.
        let _caller = (!cx.has_timer()).then(|| Cx::set_current(Some(cx.clone())));
        if cx.checkpoint().is_err() {
            return Some(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
    }
    Cx::with_current(|c| {
        if c.checkpoint().is_err() {
            Some(
                c.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            )
        } else {
            None
        }
    })
    .flatten()
}

/// Map a stream I/O error onto `MySqlError`, downgrading `Interrupted` to
/// `Cancelled` only when a cancel is actually pending.
///
/// Underlying stream implementations can signal cancellation as
/// `ErrorKind::Interrupted`, but `outcome_from_error` keys solely off
/// `MySqlError::Cancelled`. Preserve the caller's reason when that stream-level
/// race occurs after the explicit checkpoint (br-asupersync-xwanb4).
///
/// The downgrade is gated on live cancellation, mirroring the established
/// idiom in `src/transport/router.rs`: an `Interrupted` that arrives with no
/// cancel pending stays an I/O error.
fn stream_io_error(cx: Option<&Cx>, err: io::Error) -> MySqlError {
    if err.kind() != io::ErrorKind::Interrupted {
        return MySqlError::Io(err);
    }
    match io_cancel_reason(cx) {
        Some(reason) => MySqlError::Cancelled(reason),
        None => MySqlError::Io(err),
    }
}

/// Classify a zero-byte read from the peer.
///
/// `read_exact`'s in-poll cancel guard runs at the top of each poll, but the
/// `n == 0` check happens after the poll returns, so a cancel set from another
/// thread can land in that window and be reported as `Err` instead of
/// `Cancelled` (br-asupersync-xwanb4). Per the severity lattice
/// (`Ok < Err < Cancelled < Panicked`), `Cancelled` dominates.
///
/// Gated on cancellation actually being pending: a peer that genuinely hung up
/// early with no cancel outstanding still reports `UnexpectedEof`.
fn eof_or_cancelled(cx: Option<&Cx>) -> MySqlError {
    match io_cancel_reason(cx) {
        Some(reason) => MySqlError::Cancelled(reason),
        None => MySqlError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected end of stream",
        )),
    }
}

/// Substring patterns the static-SQL heuristic rejects outright.
const INJECTION_SUBSTRING_PATTERNS: &[&str] = &[
    " or ",
    " and ",
    " union ",
    " drop ",
    " delete ",
    " insert ",
    " update ",
    " alter ",
    " create ",
    " exec ",
    " execute ",
    " load ",
    " into ",
    " outfile ",
    " dumpfile ",
    "--",
    "/*",
    "*/",
    ";",
    "'",
    "\"",
];

/// Function-call patterns the heuristic rejects, matched only at an
/// identifier boundary: plain substring matching rejected `VARCHAR(64)`
/// because it contains `char(` (found by the real-server suite, 2026-09-02).
const INJECTION_FUNCTION_PATTERNS: &[&str] = &["concat(", "char(", "ascii(", "substring("];

/// Returns the first injection pattern found in `sql_lower` (already
/// lower-cased), or `None` when the text passes the heuristic.
fn sql_injection_pattern(sql_lower: &str) -> Option<&'static str> {
    if let Some(pattern) = INJECTION_SUBSTRING_PATTERNS
        .iter()
        .find(|pattern| sql_lower.contains(**pattern))
    {
        return Some(pattern);
    }
    INJECTION_FUNCTION_PATTERNS
        .iter()
        .find(|pattern| contains_sql_token(sql_lower, pattern))
        .copied()
}

/// True when `pattern` occurs in `sql_lower` where the preceding byte is not
/// part of an identifier (`[a-z0-9_]`), so `char(` matches `CHAR(65)` and
/// `=char(` but not `varchar(` or `mychar(`.
fn contains_sql_token(sql_lower: &str, pattern: &str) -> bool {
    let bytes = sql_lower.as_bytes();
    sql_lower.match_indices(pattern).any(|(idx, _)| {
        idx == 0 || {
            let before = bytes[idx - 1];
            !(before.is_ascii_alphanumeric() || before == b'_')
        }
    })
}

/// Registers one cancellation waker for the lifetime of a socket poll loop.
///
/// The in-poll `checkpoint()` guards in `read_exact_from` / `write_all` only
/// observe cancellation when the task is polled, but a read parked on a socket
/// with no bytes arriving is never re-polled on its own — so an external
/// `cancel_with` (the deadline monitor, a region cancel, a sibling thread) went
/// unnoticed until the server finally answered. On MariaDB, whose server lacks
/// `max_execution_time`, `apply_statement_timeout` names these client-side
/// checkpoints as the *only* enforcement mechanism, so a query against a stalled
/// server ran until the OS TCP timeout. Registering the task's Waker with the
/// `Cx` makes the cancel wake the parked poll, after which the checkpoint guard
/// returns `Interrupted` (mapped to `MySqlError::Cancelled`). This mirrors the
/// twin `CancelWakerGuard` already shipped in `postgres.rs`; it captures an
/// owned `Cx` handle once so refresh and drop-time clear target the same
/// context. Normal exchanges register both their explicit caller and ambient
/// owner without replacing the ambient context or its capability restrictions.
///
/// A request context can carry a deadline without having been admitted as a
/// runtime task, so no runtime deadline monitor necessarily wakes it. Each
/// guard also arms that context's deadline in its own clock domain. Keeping
/// separate timers preserves the other owner's wake if one deadline expires
/// while its cancellation is masked.
struct CancelWakerGuard {
    cx: Option<Cx>,
    token: Option<CancelWakerToken>,
    deadline: Option<crate::time::Sleep>,
}

impl CancelWakerGuard {
    fn new(cx: Option<Cx>) -> Self {
        let deadline = cx.as_ref().and_then(Cx::budget_deadline_sleep);
        Self {
            cx,
            token: None,
            deadline,
        }
    }

    fn refresh(&mut self, task_cx: &mut Context<'_>) {
        if let Some(cx) = &self.cx {
            self.token = Some(cx.refresh_cancel_waker(self.token, task_cx.waker()));
        }
        if self
            .deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll_deadline(task_cx).is_ready())
        {
            // Checkpoints classify expiry as cancellation. A masked owner
            // may keep waiting, without repeatedly polling an elapsed timer.
            self.deadline = None;
        }
    }
}

impl Drop for CancelWakerGuard {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            if let Some(cx) = &self.cx {
                cx.clear_cancel_waker(token);
            }
        }
    }
}

/// Read a complete buffer while preserving cancellation precedence at EOF.
/// The generic stream also permits a never-waking parked-read regression.
async fn read_exact_from<R>(
    cx: Option<&Cx>,
    stream: &mut R,
    buf: &mut [u8],
) -> Result<(), MySqlError>
where
    R: AsyncRead + Unpin,
{
    let mut pos = 0;
    // br-asupersync-w9k2rp: wake a read parked on a silent socket when an
    // external cancel fires, instead of only noticing it on the next poll.
    let mut caller_cancel_wake = CancelWakerGuard::new(cx.cloned());
    let mut owner_cancel_wake = CancelWakerGuard::new(Cx::current());
    while pos < buf.len() {
        let mut read_buf = ReadBuf::new(&mut buf[pos..]);
        std::future::poll_fn(|task_cx| {
            caller_cancel_wake.refresh(task_cx);
            owner_cancel_wake.refresh(task_cx);
            if let Some(reason) = io_cancel_reason(cx) {
                return Poll::Ready(Err(MySqlError::Cancelled(reason)));
            }
            Pin::new(&mut *stream)
                .poll_read(task_cx, &mut read_buf)
                .map_err(|error| stream_io_error(cx, error))
        })
        .await?;

        let n = read_buf.filled().len();
        if n == 0 {
            return Err(eof_or_cancelled(cx));
        }
        pos += n;
    }
    Ok(())
}

/// Write and flush one packet, including queued TLS records, under both owners.
async fn write_all_to<W>(cx: Option<&Cx>, stream: &mut W, data: &[u8]) -> Result<(), MySqlError>
where
    W: AsyncWrite + Unpin,
{
    let mut pos = 0;
    let mut caller_cancel_wake = CancelWakerGuard::new(cx.cloned());
    let mut owner_cancel_wake = CancelWakerGuard::new(Cx::current());
    while pos < data.len() {
        let written = std::future::poll_fn(|task_cx| {
            caller_cancel_wake.refresh(task_cx);
            owner_cancel_wake.refresh(task_cx);
            if let Some(reason) = io_cancel_reason(cx) {
                return Poll::Ready(Err(MySqlError::Cancelled(reason)));
            }
            Pin::new(&mut *stream)
                .poll_write(task_cx, &data[pos..])
                .map_err(|error| stream_io_error(cx, error))
        })
        .await?;

        if written == 0 {
            return Err(MySqlError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "failed to write data",
            )));
        }
        pos += written;
    }
    // TLS can accept plaintext before its encrypted records reach the socket.
    std::future::poll_fn(|task_cx| {
        caller_cancel_wake.refresh(task_cx);
        owner_cancel_wake.refresh(task_cx);
        if let Some(reason) = io_cancel_reason(cx) {
            return Poll::Ready(Err(MySqlError::Cancelled(reason)));
        }
        Pin::new(&mut *stream)
            .poll_flush(task_cx)
            .map_err(|error| stream_io_error(cx, error))
    })
    .await
}

impl MySqlConnection {
    /// Connect to a MySQL database.
    ///
    /// # Cancellation
    ///
    /// This operation checks for cancellation before starting.
    pub async fn connect(cx: &Cx, url: &str) -> Outcome<Self, MySqlError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        let options = match MySqlConnectOptions::parse(url) {
            Ok(opts) => opts,
            Err(e) => return outcome_from_error(e),
        };

        Self::connect_with_options(cx, options).await
    }

    /// Connect with explicit options.
    ///
    /// TLS uses verified webpki roots when `tls-webpki-roots` is enabled and
    /// optionally adds private CA certificates from `SSL_CERT_FILE`. With the
    /// `tls` feature, `connect_with_tls_connector` accepts explicit roots,
    /// pins, or client certificates. Both TLS modes reject untrusted
    /// certificates, hostname mismatches, and stripped CLIENT_SSL.
    ///
    /// Accounts using `sha256_password` are supported over TLS. That plugin's
    /// RSA exchange without TLS is not implemented, including on Unix sockets.
    pub async fn connect_with_options(
        cx: &Cx,
        options: MySqlConnectOptions,
    ) -> Outcome<Self, MySqlError> {
        Self::connect_bounded(
            cx,
            options,
            false,
            #[cfg(feature = "tls")]
            None,
        )
        .await
    }

    /// Connect with an explicit TLS trust and client-identity configuration.
    ///
    /// `options.ssl_mode` must be `Preferred` or `Required`. The connector
    /// verifies the server against `options.host`; private roots and client
    /// certificates can be supplied through [`TlsConnectorBuilder`]. Failure
    /// never retries over plaintext. The same connector is retained for
    /// subsequent [`Self::cancel_in_flight_query`] connections.
    #[cfg(feature = "tls")]
    pub async fn connect_with_tls_connector(
        cx: &Cx,
        options: MySqlConnectOptions,
        connector: TlsConnector,
    ) -> Outcome<Self, MySqlError> {
        if options.ssl_mode == SslMode::Disabled {
            return Outcome::Err(MySqlError::InvalidParameter(
                "an explicit TLS connector requires ssl-mode=preferred or required".to_string(),
            ));
        }
        Self::connect_bounded(cx, options, false, Some(connector)).await
    }

    /// Whether this connection authenticated over TLS.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.inner.stream.is_tls()
    }

    async fn connect_bounded(
        cx: &Cx,
        options: MySqlConnectOptions,
        capture_pool_session: bool,
        #[cfg(feature = "tls")] connector: Option<TlsConnector>,
    ) -> Outcome<Self, MySqlError> {
        Self::connect_bounded_with_capabilities(
            cx,
            options,
            capture_pool_session,
            0,
            #[cfg(feature = "tls")]
            connector,
        )
        .await
    }

    async fn connect_bounded_with_capabilities(
        cx: &Cx,
        options: MySqlConnectOptions,
        capture_pool_session: bool,
        additional_capabilities: u32,
        #[cfg(feature = "tls")] connector: Option<TlsConnector>,
    ) -> Outcome<Self, MySqlError> {
        Self::connect_bounded_at_endpoint(
            cx,
            options,
            capture_pool_session,
            additional_capabilities,
            None,
            #[cfg(feature = "tls")]
            connector,
        )
        .await
    }

    async fn connect_bounded_at_endpoint(
        cx: &Cx,
        options: MySqlConnectOptions,
        capture_pool_session: bool,
        additional_capabilities: u32,
        endpoint: Option<MySqlCancelEndpoint>,
        #[cfg(feature = "tls")] connector: Option<TlsConnector>,
    ) -> Outcome<Self, MySqlError> {
        use std::future::Future;

        let mut deadline = crate::time::Sleep::after(
            cx.now(),
            options.connect_timeout.unwrap_or(MYSQL_CONNECT_TIMEOUT),
        );
        let capture_pool_session = capture_pool_session
            && options
                .database
                .as_ref()
                .is_some_and(|database| !database.is_empty());
        let mut connecting = std::pin::pin!(async {
            let mut conn = match Self::connect_inner(
                options,
                additional_capabilities,
                endpoint,
                #[cfg(feature = "tls")]
                connector,
            )
            .await
            {
                Outcome::Ok(conn) => conn,
                other => return other,
            };
            if capture_pool_session {
                match conn.capture_pool_session_baseline(cx).await {
                    Outcome::Ok(()) => {}
                    Outcome::Err(error) => return Outcome::Err(error),
                    Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                    Outcome::Panicked(payload) => return Outcome::Panicked(payload),
                }
            }
            Outcome::Ok(conn)
        });
        let mut cancel_wake = CancelWakerGuard::new(Some(cx.clone()));
        let mut owner_cancel_wake = CancelWakerGuard::new(Cx::current());
        std::future::poll_fn(|task_cx| {
            cancel_wake.refresh(task_cx);
            owner_cancel_wake.refresh(task_cx);
            // Observe the driving task before installing the explicit caller.
            // Otherwise every nested socket wait registers only the caller,
            // and cancelling the owner leaves a silent handshake parked until
            // the connection timeout even after its cancel-lane poll.
            if let Some(reason) = io_cancel_reason(Some(cx)) {
                return Poll::Ready(Outcome::Cancelled(reason));
            }
            // Scope ambient authority to this poll, never across an await.
            // TCP, TLS, and the existing packet helpers all see the caller's Cx.
            let _current = Cx::set_current(Some(cx.clone()));
            if Pin::new(&mut deadline).poll_deadline(task_cx).is_ready() {
                return Poll::Ready(Outcome::Err(MySqlError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MySQL connection, TLS negotiation, authentication, or pool baseline timed out",
                ))));
            }
            connecting.as_mut().poll(task_cx)
        })
        .await
    }

    #[cfg(unix)]
    async fn connect_unix(path: &str) -> Result<MySqlStream, MySqlError> {
        crate::net::unix::UnixStream::connect(path)
            .await
            .map(MySqlStream::Unix)
            .map_err(MySqlError::Io)
    }

    #[cfg(not(unix))]
    async fn connect_unix(_path: &str) -> Result<MySqlStream, MySqlError> {
        Err(MySqlError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix-domain sockets are not supported on this platform",
        )))
    }

    async fn connect_inner(
        options: MySqlConnectOptions,
        additional_capabilities: u32,
        endpoint: Option<MySqlCancelEndpoint>,
        #[cfg(feature = "tls")] connector: Option<TlsConnector>,
    ) -> Outcome<Self, MySqlError> {
        let cx = Cx::current().expect("connect_bounded installs its Cx during polling");
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        // The outer deadline covers TCP, TLS, and authentication together.
        // A socket host (an absolute path) carries no TLS: refuse a TLS mode.
        if options.host.starts_with('/') && options.ssl_mode != SslMode::Disabled {
            return Outcome::Err(MySqlError::TlsRequired);
        }
        let stream = if let Some(endpoint) = endpoint {
            // Cancellation must not re-resolve a hostname or try another
            // server: its connection ID belongs only to the captured peer.
            match endpoint.connect().await {
                Ok(stream) => stream,
                Err(error) => return Outcome::Err(error),
            }
        } else if options.host.starts_with('/') {
            match Self::connect_unix(&options.host).await {
                Ok(stream) => stream,
                Err(error) => return Outcome::Err(error),
            }
        } else {
            let addr = format!("{}:{}", options.host, options.port);
            match TcpStream::connect(addr).await {
                Ok(s) => MySqlStream::Plain(s.without_nagle()),
                Err(e) => return Outcome::Err(MySqlError::Io(e)),
            }
        };

        // Capture after TCP address fallback has selected the actual peer,
        // before TLS takes ownership of the socket. Preserve the original
        // hostname in the options for SNI and certificate verification.
        let cancel_target = match MySqlCancelTarget::capture(options.clone(), &stream) {
            Ok(target) => target,
            Err(error) => return Outcome::Err(error),
        };
        let mut conn = Self {
            inner: MySqlConnectionInner {
                stream,
                connection_id: 0,
                capabilities: 0,
                charset: 0,
                status_flags: 0,
                sequence: 0,
                closed: false,
                server_version: String::new(),
                needs_rollback: false,
                session_isolation_restore: None,
                max_result_rows: DEFAULT_MAX_RESULT_ROWS,
                prepared_statement_epoch: 0,
                prepared_cache: MySqlPreparedStatementCache::new(DEFAULT_MAX_PREPARED_STATEMENTS),
                query_in_flight: std::sync::atomic::AtomicBool::new(false),
                statement_timeout_override: None,
                applied_max_execution_time_ms: None,
                max_execution_time_unsupported: false,
                max_execution_time_uncertain: false,
                connect_autocommit: true,
                last_exchange_at: cx.now(),
            },
            // Stash options so cancel_in_flight_query can reopen a fresh
            // connection to issue KILL QUERY <connection_id>
            // (br-asupersync-og4pm6).
            options: Some(cancel_target),
            pool_reset: None,
        };

        // Read initial handshake — the server's HandshakeV10 packet carries
        // the per-connection thread id (connection_id) which is the value
        // KILL QUERY targets on cancellation.
        let handshake = match conn.read_handshake().await {
            Ok(h) => h,
            Err(e) => return outcome_from_error(e),
        };

        conn.inner.connection_id = handshake.connection_id;
        conn.inner.charset = handshake.charset;
        conn.inner.status_flags = handshake.status_flags;
        conn.inner.server_version = handshake.server_version.clone();

        if Self::should_fail_closed_without_tls(options.ssl_mode, handshake.capabilities) {
            return Outcome::Err(MySqlError::TlsRequired);
        }

        // A socket host never gets here with a TLS mode: it is refused above.
        #[cfg(feature = "tls")]
        if options.ssl_mode != SslMode::Disabled {
            let connector = match connector.map_or_else(Self::default_tls_connector, Ok) {
                Ok(connector) => connector,
                Err(error) => return outcome_from_error(error),
            };
            if let Err(error) = conn
                .upgrade_tls(&options, &handshake, connector, additional_capabilities)
                .await
            {
                return outcome_from_error(error);
            }
        }

        // Send handshake response
        let handshake_result = if additional_capabilities == 0 {
            conn.send_handshake_response(&options, &handshake).await
        } else {
            conn.send_handshake_response_with_capabilities(
                &options,
                &handshake,
                additional_capabilities,
            )
            .await
        };
        if let Err(e) = handshake_result {
            return outcome_from_error(e);
        }

        // Handle authentication response
        if let Err(e) = conn.handle_auth_response(&options, &handshake).await {
            return outcome_from_error(e);
        }

        conn.inner.connect_autocommit = conn.autocommit_enabled();
        Outcome::Ok(conn)
    }

    #[cfg(feature = "tls")]
    fn default_tls_connector() -> Result<TlsConnector, MySqlError> {
        let mut builder = TlsConnectorBuilder::new()
            .with_webpki_roots()
            .with_strict_ca_validation();
        if let Ok(path) = std::env::var("SSL_CERT_FILE") {
            let certificates = Certificate::from_pem_file(path).map_err(|error| {
                MySqlError::Io(io::Error::new(io::ErrorKind::InvalidInput, error))
            })?;
            builder = builder.add_root_certificates(certificates);
        }
        builder
            .build()
            .map_err(|error| MySqlError::Io(io::Error::new(io::ErrorKind::InvalidInput, error)))
    }

    #[cfg(feature = "tls")]
    async fn upgrade_tls(
        &mut self,
        options: &MySqlConnectOptions,
        handshake: &Handshake,
        connector: TlsConnector,
        additional_capabilities: u32,
    ) -> Result<(), MySqlError> {
        let mut request = PacketBuffer::new();
        request.set_sequence(self.inner.sequence);
        let mut client_caps =
            Self::client_handshake_response_capabilities(options.database.is_some())
                | additional_capabilities
                | capability::CLIENT_SSL;
        if handshake.capabilities & capability::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA == 0 {
            client_caps &= !capability::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
        }
        request.write_u32_le(client_caps);
        request.write_u32_le(16_777_215);
        request.write_byte(handshake.charset);
        request.write_bytes(&[0; 23]);
        let packet = request.build_packet();
        self.write_all(None, &packet.bytes).await?;
        self.inner.sequence = packet.next_sequence;

        let MySqlStream::Plain(tcp) =
            std::mem::replace(&mut self.inner.stream, MySqlStream::Upgrading)
        else {
            return Err(MySqlError::Protocol(
                "MySQL TLS upgrade requires a plaintext transport".to_string(),
            ));
        };
        let stream = connector
            .connect(&options.host, tcp)
            .await
            .map_err(|error| {
                MySqlError::Io(io::Error::new(io::ErrorKind::ConnectionAborted, error))
            })?;
        self.inner.stream = MySqlStream::Tls {
            stream: Box::new(stream),
            connector,
        };
        Ok(())
    }

    /// Send `KILL QUERY <connection_id>` to the server via a *separate*
    /// connection so the server stops executing the query that is
    /// currently in flight on `self`.
    ///
    /// MySQL's wire protocol cannot deliver an in-band cancel on the
    /// same socket: the server only observes the request after the
    /// query response is fully written. Dropping `self` closes the
    /// socket, but the server may complete the query (and pay the full
    /// resource cost) before noticing the FIN. The canonical mitigation
    /// is to open a fresh connection and send `KILL QUERY <id>` where
    /// `<id>` is the per-connection thread id captured from the
    /// HandshakeV10 packet (see [`Self::connection_id`]).
    ///
    /// The cleanup connection uses the original connection's actual TCP peer
    /// address (or Unix socket path), without another DNS lookup or fallback
    /// to a different endpoint. TLS still verifies the original hostname with
    /// the original connector. An unavailable peer fails the cleanup exchange.
    ///
    /// # Cx requirement
    ///
    /// `cx` is used to drive the kill connection and the KILL QUERY
    /// statement. It MUST NOT be the cancelled Cx that triggered the
    /// in-flight query's cancellation — re-using the cancelled Cx will
    /// cause the kill connection's connect to also be cancelled. The
    /// canonical pattern is to spawn a short-lived reaper region or to
    /// use [`crate::runtime::RuntimeHandle::request_cx_with_budget`] with a small
    /// budget to bound how long the kill operation can take.
    ///
    /// # Errors
    ///
    /// * `MySqlError::Protocol` — the connection was constructed via a
    ///   test harness rather than [`Self::connect_with_options`] and
    ///   therefore has no stored options to reconnect with.
    /// * `MySqlError::Cancelled` — the kill `cx` was cancelled.
    /// * Any error from connecting to the server or executing
    ///   `KILL QUERY`.
    /// * An I/O timeout if the complete connect/auth/KILL exchange exceeds
    ///   500ms (or the configured connect timeout, when smaller).
    ///
    /// Success means the server acknowledged the cancellation request; the
    /// target query may still be completing its cancellation and cleanup.
    /// Drop the original connection (`self`): its reply has not been drained,
    /// and this method does not restore its usability. Acknowledgement retires
    /// Drop's fallback KILL, while failed or abandoned cleanup leaves it armed.
    ///
    /// br-asupersync-og4pm6.
    pub async fn cancel_in_flight_query(&self, cx: &Cx) -> Result<(), MySqlError> {
        let options = self.options.clone().ok_or_else(|| {
            MySqlError::Protocol(
                "cancel_in_flight_query: connection has no stored MySqlConnectOptions \
                 (constructed outside of connect/connect_with_options — typically a \
                 test fixture); cannot reopen a fresh connection to issue KILL QUERY"
                    .to_string(),
            )
        })?;
        let thread_id = self.connection_id();

        Self::kill_query_bounded(
            cx,
            options,
            thread_id,
            #[cfg(feature = "tls")]
            self.inner.stream.connector(),
        )
        .await?;
        // Retire only the cleanup responsibility, not the protocol poison.
        // Failed or abandoned cleanup retains Drop's fallback.
        self.inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// One bounded cleanup exchange, shared by explicit, drain, and Drop paths.
    /// All socket operations see the explicit Cx only during their poll.
    async fn kill_query_bounded(
        cx: &Cx,
        target: MySqlCancelTarget,
        thread_id: u32,
        #[cfg(feature = "tls")] connector: Option<TlsConnector>,
    ) -> Result<(), MySqlError> {
        use std::future::Future;

        let MySqlCancelTarget {
            mut options,
            endpoint,
        } = target;
        if thread_id == 0 {
            return Err(MySqlError::Protocol(
                "KILL QUERY requires a server connection ID".to_string(),
            ));
        }
        let bound = options
            .connect_timeout
            .map_or(MYSQL_KILL_TIMEOUT, |bound| bound.min(MYSQL_KILL_TIMEOUT));
        options.connect_timeout = Some(bound);
        let exchange = async {
            let mut killer = match Self::connect_bounded_at_endpoint(
                cx,
                options,
                false,
                0,
                Some(endpoint),
                #[cfg(feature = "tls")]
                connector,
            )
            .await
            {
                Outcome::Ok(connection) => connection,
                Outcome::Err(error) => return Err(error),
                Outcome::Cancelled(reason) => return Err(MySqlError::Cancelled(reason)),
                Outcome::Panicked(_) => {
                    return Err(MySqlError::Protocol("KILL connection panicked".to_string()));
                }
            };
            // A dropped/timed-out killer must never start a chain of killers.
            // Raw COM_QUERY also avoids recursively entering drain handling.
            killer.options = None;
            killer.inner.closed = true;
            killer
                .raw_query_expect_ok(cx, &format!("KILL QUERY {thread_id}"), "KILL QUERY")
                .await
                .map(|_| ())
        };
        let mut exchange = std::pin::pin!(crate::time::timeout(cx.now(), bound, exchange));
        let mut cancel_wake = CancelWakerGuard::new(Some(cx.clone()));
        std::future::poll_fn(|task_cx| {
            cancel_wake.refresh(task_cx);
            if cx.checkpoint().is_err() {
                return Poll::Ready(Err(MySqlError::Cancelled(
                    cx.cancel_reason()
                        .unwrap_or_else(|| CancelReason::user("cancelled")),
                )));
            }
            let _current = Cx::set_current(Some(cx.clone()));
            exchange.as_mut().poll(task_cx).map(|result| {
                result.unwrap_or_else(|_| {
                    Err(MySqlError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "MySQL KILL QUERY exchange timed out",
                    )))
                })
            })
        })
        .await
    }

    /// Sets the per-connection statement-timeout override
    /// (br-asupersync-server-stack-hardening-eeexl1.1.2).
    ///
    /// The effective timeout forwarded to the server before each query is
    /// `min(remaining Cx budget, this override)` — meet semantics: the
    /// override can only tighten what the ambient budget allows, and vice
    /// versa. `None` (the default) leaves the ambient budget as the only
    /// source. Delivery is `SET SESSION max_execution_time` (milliseconds;
    /// MySQL ≥ 5.7.8, applies to `SELECT` statements per server semantics),
    /// applied lazily and only when the effective value changed. Servers
    /// without the variable (e.g. MariaDB) degrade gracefully: the first
    /// rejection is traced and timeout forwarding is disabled for the
    /// connection while client-side budget enforcement continues unchanged.
    pub fn set_statement_timeout_override(&mut self, timeout: Option<std::time::Duration>) {
        self.inner.statement_timeout_override = timeout;
    }

    /// Current per-connection statement-timeout override; see
    /// [`Self::set_statement_timeout_override`].
    #[must_use]
    pub fn statement_timeout_override(&self) -> Option<std::time::Duration> {
        self.inner.statement_timeout_override
    }

    /// True for transaction/session-control verbs that must never trigger
    /// statement-timeout reconciliation or drain-phase `KILL QUERY`
    /// (br-asupersync-server-stack-hardening-eeexl1.1.2). Cleanup
    /// statements (`COMMIT`, `ROLLBACK`) are drain-critical and must not be
    /// aborted by an almost-exhausted budget, and `KILL` itself must be
    /// exempt so the killer connection's own exchange can never recurse
    /// into another drain kill.
    fn is_session_control_statement(sql: &str) -> bool {
        let verb = sql
            .trim_start()
            .split(|c: char| c.is_whitespace() || c == ';')
            .next()
            .unwrap_or("");
        [
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "START",
            "SAVEPOINT",
            "RELEASE",
            "SET",
            "SHOW",
            "USE",
            "KILL",
        ]
        .iter()
        .any(|kw| verb.eq_ignore_ascii_case(kw))
    }

    /// br-asupersync-server-stack-hardening-eeexl1.1.2: reconcile the server
    /// session's `max_execution_time` with `min(remaining Cx budget,
    /// per-connection override)` before a query is sent. Zero wire traffic
    /// when the effective value is unchanged; see
    /// [`Self::set_statement_timeout_override`] for delivery semantics and
    /// the graceful-degradation path on servers without the variable.
    /// Starts a streaming query after the setup every other command performs:
    /// reconciling the session statement timeout, and rolling back a
    /// transaction that was dropped without commit or rollback. Without it a
    /// stream ran inside the abandoned transaction, or under a stale
    /// `max_execution_time` from an earlier nearly exhausted budget.
    async fn query_stream_start_after_setup(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<MySqlStreamHeader, MySqlError> {
        if let Err(error) = self.forget_prepared_statements_before(cx, sql).await {
            return outcome_from_error(error);
        }
        if !Self::is_session_control_statement(sql) {
            match self.apply_statement_timeout(cx).await {
                Outcome::Ok(()) => {}
                Outcome::Err(error) => return Outcome::Err(error),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
        if let Err(error) = self.drain_abandoned_transaction(cx).await {
            return outcome_from_error(error);
        }
        self.query_stream_start(cx, sql).await
    }

    /// The server status flags of an OK packet, or `current` if it does not
    /// parse. A statement answered with OK (START TRANSACTION, or DML under
    /// autocommit=0) changes whether a transaction is open, and the pool
    /// checks that before reusing the connection.
    #[allow(dead_code)]
    fn ok_flags(packet: &[u8], current: u16) -> u16 {
        Self::parse_ok_packet(packet).map_or(current, |ok| ok.status_flags)
    }

    async fn apply_statement_timeout(&mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        if self.inner.max_execution_time_unsupported {
            return Outcome::Ok(());
        }
        let override_timeout = self.inner.statement_timeout_override;
        let effective_ms = crate::database::wire_statement_timeout_ms(cx, override_timeout);
        if effective_ms == self.inner.applied_max_execution_time_ms
            && !self.inner.max_execution_time_uncertain
        {
            return Outcome::Ok(());
        }
        let remaining_ns = crate::database::remaining_budget(cx)
            .map_or_else(|| "none".to_string(), |d| d.as_nanos().to_string());
        let base_ms = override_timeout.map_or_else(
            || "none".to_string(),
            |d| crate::database::statement_timeout_millis(d).to_string(),
        );
        let sql = match effective_ms {
            Some(ms) => {
                cx.trace(&format!(
                    "client.budget_forwarded proto=mysql base_ms={base_ms} \
                     remaining_ns={remaining_ns} max_execution_time_ms={ms}"
                ));
                format!("SET SESSION max_execution_time = {ms}")
            }
            None => {
                cx.trace(&format!(
                    "client.budget_forwarded proto=mysql base_ms={base_ms} \
                     remaining_ns={remaining_ns} max_execution_time_ms=default"
                ));
                "SET SESSION max_execution_time = DEFAULT".to_string()
            }
        };
        // Session state is uncertain until the exchange completes cleanly. A
        // SET cancelled before it was written leaves the old limit in force,
        // so "uncertain" must not read as the server default.
        self.inner.applied_max_execution_time_ms = None;
        self.inner.max_execution_time_uncertain = true;
        match self.execute_unchecked_inner_impl(cx, &sql, None).await {
            Outcome::Ok(_) => {
                self.inner.applied_max_execution_time_ms = effective_ms;
                self.inner.max_execution_time_uncertain = false;
                Outcome::Ok(())
            }
            // ER_UNKNOWN_SYSTEM_VARIABLE (1193): the server has no
            // `max_execution_time` (MariaDB exposes `max_statement_time`
            // instead). Degrade gracefully — client-side budget checkpoints
            // remain the enforcement mechanism — and remember the rejection
            // so steady-state queries pay no repeated failed SETs.
            Outcome::Err(MySqlError::Server {
                code: 1193,
                message,
                ..
            }) => {
                self.inner.max_execution_time_unsupported = true;
                cx.trace(&format!(
                    "client.budget_forwarded proto=mysql outcome=unsupported \
                     err_code=1193 err={message}"
                ));
                Outcome::Ok(())
            }
            Outcome::Err(err) => Outcome::Err(err),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// br-asupersync-server-stack-hardening-eeexl1.1.2: deliver `KILL QUERY`
    /// inside the drain phase, returning only once delivery completed or the
    /// connection-close fallback was taken (logged distinctly either way).
    ///
    /// Runs under [`commit_section`](crate::combinator::commit_section)'s
    /// bounded per-poll cancellation masking so the killer connection's own
    /// checkpoints pass while the calling task's `Cx` is already cancelled
    /// (including budget-deadline exhaustion — mask depth suppresses both).
    /// A 500ms deadline bounds the complete exchange even when the peer never
    /// wakes a pending socket. The poll budget separately bounds masked work.
    async fn wire_cancel_in_drain(&self, cx: &Cx) {
        const MASKED_WIRE_CANCEL_POLLS: u32 = 4096;

        let thread_id = self.inner.connection_id;
        if thread_id == 0 {
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
            cx.trace(
                "client.wire_cancel proto=mysql outcome=skipped reason=no_connection_id \
                 fallback=connection_close",
            );
            return;
        }
        let Some(options) = self.options.clone() else {
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
            cx.trace(
                "client.wire_cancel proto=mysql outcome=skipped reason=no_stored_options \
                 fallback=connection_close",
            );
            return;
        };

        let kill = Self::kill_query_bounded(
            cx,
            options,
            thread_id,
            #[cfg(feature = "tls")]
            self.inner.stream.connector(),
        );
        let result = crate::combinator::commit_section(cx, MASKED_WIRE_CANCEL_POLLS, kill).await;
        // The caller may retain its poisoned connection after cancellation.
        // Deliver the promised fallback now, not only on eventual Drop.
        let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
        match result {
            Ok(()) => cx.trace(&format!(
                "client.wire_cancel proto=mysql outcome=sent thread_id={thread_id}"
            )),
            Err(err) => cx.trace(&format!(
                "client.wire_cancel proto=mysql outcome=send_failed stage=kill_exchange \
                 fallback=connection_close err={err}"
            )),
        }
    }

    /// Read the initial handshake packet.
    async fn read_handshake(&mut self) -> Result<Handshake, MySqlError> {
        let (data, seq) = self.read_packet(None).await?;
        self.inner.sequence = seq.wrapping_add(1);

        // A server refusing the connection (1040 "Too many connections",
        // 1129 "Host ... is blocked") sends an ERR packet instead of the
        // greeting. Report its code and message, not a malformed handshake.
        if data.first() == Some(&0xFF) {
            return Err(Self::parse_error(&data));
        }

        // Security: Reject malformed 0x00-length packets in authentication context
        // A valid MySQL handshake packet has minimum 36 bytes:
        // - 1 byte protocol version
        // - null-terminated server version (>=1 byte + null)
        // - 4 bytes connection ID
        // - 8 bytes auth data part 1
        // - 1 byte filler
        // - 2 bytes capabilities lower
        // - 1 byte charset
        // - 2 bytes status flags
        // - 2 bytes capabilities upper
        // - 1 byte auth data length
        // - 10 bytes reserved
        // - at least 1 byte auth data part 2
        // Minimum: 1 + 2 + 4 + 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10 + 1 = 35 bytes
        const MIN_HANDSHAKE_SIZE: usize = 35;
        if data.len() < MIN_HANDSHAKE_SIZE {
            return Err(MySqlError::InvalidPacket(format!(
                "handshake packet too short: {} bytes, minimum required: {}",
                data.len(),
                MIN_HANDSHAKE_SIZE
            )));
        }

        let mut reader = PacketReader::new(&data);

        let protocol_version = reader.read_byte()?;
        if protocol_version != 10 {
            return Err(MySqlError::Protocol(format!(
                "unsupported protocol version: {protocol_version}"
            )));
        }

        let server_version = reader.read_null_terminated()?.to_string();
        let connection_id = reader.read_u32_le()?;

        // Auth plugin data part 1 (8 bytes)
        let auth_data_1 = reader.read_bytes(8)?;

        // Filler (1 byte)
        let _ = reader.read_byte()?;

        // Capabilities (lower 2 bytes)
        let cap_lower = reader.read_u16_le()?;

        // Default charset, status flags, capabilities (upper 2 bytes)
        let charset = reader.read_byte()?;
        let status_flags = reader.read_u16_le()?;
        let cap_upper = reader.read_u16_le()?;
        let capabilities = u32::from(cap_lower) | (u32::from(cap_upper) << 16);

        // This client only implements the modern 4.1+ secure handshake.
        // Accepting a server that strips either bit would silently
        // downgrade us into a partially parsed or truncated-auth path.
        let missing_required_caps =
            (capability::CLIENT_PROTOCOL_41 | capability::CLIENT_SECURE_CONNECTION) & !capabilities;
        if missing_required_caps != 0 {
            let mut missing = Vec::new();
            if missing_required_caps & capability::CLIENT_PROTOCOL_41 != 0 {
                missing.push("CLIENT_PROTOCOL_41");
            }
            if missing_required_caps & capability::CLIENT_SECURE_CONNECTION != 0 {
                missing.push("CLIENT_SECURE_CONNECTION");
            }
            return Err(MySqlError::Protocol(format!(
                "server handshake missing required capabilities: {}",
                missing.join(", ")
            )));
        }

        // Auth plugin data length
        let auth_data_len = reader.read_byte()?;

        // Reserved (10 bytes)
        let _ = reader.read_bytes(10)?;

        // Auth plugin data part 2 (if capabilities include SECURE_CONNECTION)
        let mut auth_plugin_data = auth_data_1.to_vec();
        if capabilities & capability::CLIENT_SECURE_CONNECTION != 0 {
            let part2_len = std::cmp::max(13, auth_data_len.saturating_sub(8)) as usize;
            let auth_data_2 = reader.read_bytes(part2_len.min(reader.remaining()))?;
            // Strip only the trailing null byte (nonce may contain embedded 0x00)
            let end = if auth_data_2.last() == Some(&0) {
                auth_data_2.len() - 1
            } else {
                auth_data_2.len()
            };
            auth_plugin_data.extend_from_slice(&auth_data_2[..end]);
        }

        // Auth plugin name (if capabilities include PLUGIN_AUTH)
        let auth_plugin_name =
            if capabilities & capability::CLIENT_PLUGIN_AUTH != 0 && reader.remaining() > 0 {
                reader.read_null_terminated()?.to_string()
            } else {
                "mysql_native_password".to_string()
            };

        Ok(Handshake {
            server_version,
            connection_id,
            auth_plugin_data,
            capabilities,
            charset,
            status_flags,
            auth_plugin_name,
        })
    }

    /// Send the handshake response.
    async fn send_handshake_response(
        &mut self,
        options: &MySqlConnectOptions,
        handshake: &Handshake,
    ) -> Result<(), MySqlError> {
        self.send_handshake_response_with_capabilities(options, handshake, 0)
            .await
    }

    async fn send_handshake_response_with_capabilities(
        &mut self,
        options: &MySqlConnectOptions,
        handshake: &Handshake,
        additional_capabilities: u32,
    ) -> Result<(), MySqlError> {
        let mut buf = PacketBuffer::new();
        buf.set_sequence(self.inner.sequence);

        // Client capabilities
        let mut client_caps =
            Self::client_handshake_response_capabilities(options.database.is_some())
                | additional_capabilities;
        if self.inner.stream.is_tls() {
            client_caps |= capability::CLIENT_SSL;
        }
        // The client bit describes the actual auth-length encoding, so keep
        // it clear for servers that require the one-byte length field.
        if handshake.capabilities & capability::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA == 0 {
            client_caps &= !capability::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA;
        }

        // The encrypted response repeats CLIENT_SSL from SSLRequest. A plain
        // response never advertises it or implies that TLS was negotiated.
        // Runtime packet parsing decisions must use negotiated capabilities,
        // not the server-advertised superset.
        self.inner.capabilities =
            Self::negotiated_capabilities(handshake.capabilities, client_caps);

        // br-asupersync-charset-negotiation: validate requested charset compatibility
        if let Some(requested) = &options.requested_charset {
            Self::validate_charset_compatibility(requested, handshake.charset)?;
        }

        buf.write_u32_le(client_caps);
        buf.write_u32_le(16_777_215); // Max packet size
        buf.write_byte(handshake.charset); // Character set
        buf.write_bytes(&[0u8; 23]); // Reserved

        // Username
        buf.write_null_terminated(&options.user);

        // Auth response
        // br-asupersync-y3he7v: borrow the secret as `&str` for the
        // duration of the auth call. The wrapping `SecretString` keeps
        // the heap allocation under zeroize-on-drop ownership; this
        // borrow does not extend the secret's lifetime.
        let password = options
            .password
            .as_ref()
            .map(SecretString::as_str)
            .unwrap_or_default();

        // Keep the password out of PacketBuffer: build_packet clones its
        // payload into a second, non-zeroizing allocation.
        let mut suffix = PacketBuffer::new();
        if let Some(ref db) = options.database {
            suffix.write_null_terminated(db);
        }
        suffix.write_null_terminated(&handshake.auth_plugin_name);
        if handshake.auth_plugin_name == "sha256_password" {
            self.validate_sha256_password_auth(&handshake.auth_plugin_data)?;
            let response_length = cleartext_auth_password_length(password)?;
            buf.write_auth_response_length(response_length, self.inner.capabilities)?;
            let packet =
                cleartext_auth_packet(self.inner.sequence, &buf.buf, password, &suffix.buf)?;
            self.write_all(None, packet.as_slice()).await?;
            self.inner.sequence = self.inner.sequence.wrapping_add(1);
            return Ok(());
        }

        let auth_response = match handshake.auth_plugin_name.as_str() {
            "mysql_native_password" => {
                // SECURITY: mysql_native_password uses SHA1, so a captured
                // nonce/scramble pair permits offline password cracking. It is
                // fail-closed unless the operator explicitly opted in via
                // `insecure_legacy_mysql_native_password`. The rejection
                // happens before any authentication bytes are written.
                if !options.insecure_legacy_mysql_native_password {
                    return Err(MySqlError::UnsupportedAuthPlugin(
                        "mysql_native_password is permanently disabled due to SHA1 cryptographic \
                         weaknesses that enable offline password cracking from captured network \
                         exchanges. Use MySQL 5.7+ with caching_sha2_password (default in MySQL 8.0+) \
                         or configure your MySQL server to require secure authentication plugins."
                            .to_string(),
                    ));
                }
                mysql_native_auth(password, &handshake.auth_plugin_data)?
            }
            "caching_sha2_password" => caching_sha2_auth(password, &handshake.auth_plugin_data)?,
            plugin => {
                return Err(MySqlError::UnsupportedAuthPlugin(plugin.to_string()));
            }
        };

        buf.write_auth_response_length(auth_response.len(), self.inner.capabilities)?;
        buf.write_bytes(&auth_response);
        buf.write_bytes(&suffix.buf);

        let packet = buf.build_packet();
        self.write_all(None, &packet.bytes).await?;
        self.inner.sequence = packet.next_sequence;

        Ok(())
    }

    /// Unlike caching_sha2_password, libmysqlclient's sha256_password plugin
    /// requires TLS even on a Unix socket. Its non-TLS branch uses RSA, which
    /// this driver does not implement. Refuse before constructing cleartext.
    fn validate_sha256_password_auth(&self, nonce: &[u8]) -> Result<(), MySqlError> {
        if !self.inner.stream.is_tls() {
            return Err(MySqlError::UnsupportedAuthPlugin(
                "sha256_password".to_string(),
            ));
        }
        if nonce.len() != 20 {
            return Err(MySqlError::Protocol(
                "sha256_password challenge must contain a 20-byte nonce".to_string(),
            ));
        }
        Ok(())
    }

    #[inline]
    const fn negotiated_capabilities(server_caps: u32, client_caps: u32) -> u32 {
        server_caps & client_caps
    }

    #[inline]
    const fn client_handshake_response_capabilities(connects_with_db: bool) -> u32 {
        // SECURITY: CLIENT_MULTI_RESULTS is deliberately NOT advertised.
        //
        // Advertising it lets the server return multiple result sets for a
        // single COM_QUERY — e.g. a stored-procedure `CALL proc()`, which is
        // reachable through the public `query()` path (it passes
        // `validate_sql_security`). Both COM_QUERY read paths — the collecting
        // `read_result_set` and the `query_stream` iterator — consume exactly
        // ONE result set and its terminating OK/EOF, and nothing in this driver
        // ever inspects the `SERVER_MORE_RESULTS_EXISTS` (0x0008) status-flag
        // bit. Any additional result sets plus the trailing status OK packet
        // would therefore be left undrained in the socket. On connection reuse
        // the next command reads that stale packet and, whenever the leftover
        // packet's 8-bit sequence id happens to match the expected value,
        // accepts it as its own response => silent wrong-result corruption.
        //
        // By not advertising the capability the server rejects a
        // result-set-returning CALL with a clean error (ER_SP_BADSELECT, 1312)
        // instead of streaming extra result sets, so the connection can never
        // desync. CLIENT_PS_MULTI_RESULTS is likewise not advertised, which
        // protects the prepared-statement (COM_STMT_EXECUTE) path the same way.
        let mut client_caps = capability::CLIENT_PROTOCOL_41
            | capability::CLIENT_SECURE_CONNECTION
            | capability::CLIENT_PLUGIN_AUTH
            | capability::CLIENT_PLUGIN_AUTH_LENENC_CLIENT_DATA
            | capability::CLIENT_TRANSACTIONS;

        if connects_with_db {
            client_caps |= capability::CLIENT_CONNECT_WITH_DB;
        }

        client_caps
    }

    /// Validate that the server's charset is compatible with the requested charset.
    /// Fails fast with clear error instead of silently accepting data corruption.
    fn validate_charset_compatibility(
        requested: &str,
        server_charset_id: u8,
    ) -> Result<(), MySqlError> {
        // MySQL charset ID mappings (common ones)
        // See: https://dev.mysql.com/doc/refman/8.0/en/charset-charsets.html
        let server_charset_name = match server_charset_id {
            33 => "utf8",    // utf8mb3 (legacy, 3-byte max)
            45 => "utf8mb4", // utf8mb4 (modern, 4-byte support)
            8 => "latin1",   // latin1
            _ => "unknown",  // Other charsets
        };

        // Requested charset normalization (handle common aliases)
        let requested_lowercase = requested.to_lowercase();
        let normalized_requested = match requested_lowercase.as_str() {
            "utf8mb4" => "utf8mb4",
            "utf8" => "utf8", // Ambiguous - could mean utf8mb3 or utf8mb4
            "utf8mb3" => "utf8",
            "latin1" => "latin1",
            other => other,
        };

        // Compatibility check
        match (normalized_requested, server_charset_name) {
            // Exact matches are OK
            ("utf8mb4", "utf8mb4") | ("utf8", "utf8") | ("latin1", "latin1") => Ok(()),

            // utf8mb3 (server) cannot support utf8mb4 (requested) - DATA CORRUPTION RISK
            ("utf8mb4", "utf8") => Err(MySqlError::InvalidParameter(format!(
                "charset incompatibility: client requested '{}' but server only supports '{}' \
                 (charset ID {}). utf8mb3 cannot store 4-byte UTF-8 sequences like emojis. \
                 Use server charset='utf8mb4' or remove charset parameter to accept server default.",
                requested, server_charset_name, server_charset_id
            ))),

            // Other mismatches
            (req, srv) if req != srv => Err(MySqlError::InvalidParameter(format!(
                "charset mismatch: client requested '{}' but server uses '{}' (charset ID {})",
                requested, server_charset_name, server_charset_id
            ))),

            _ => Ok(()),
        }
    }

    #[inline]
    const fn should_fail_closed_without_tls(ssl_mode: SslMode, server_caps: u32) -> bool {
        match ssl_mode {
            SslMode::Disabled => false,
            // The initial greeting is unauthenticated: neither mode permits
            // a stripped CLIENT_SSL capability to authorize cleartext auth.
            SslMode::Required | SslMode::Preferred => {
                !cfg!(feature = "tls") || server_caps & capability::CLIENT_SSL == 0
            }
        }
    }

    /// Handle authentication response from server.
    async fn handle_auth_response(
        &mut self,
        options: &MySqlConnectOptions,
        handshake: &Handshake,
    ) -> Result<(), MySqlError> {
        let (data, seq) = self.read_packet(None).await?;
        self.inner.sequence = seq.wrapping_add(1);

        if data.is_empty() {
            return Err(MySqlError::Protocol("empty auth response".to_string()));
        }

        match data[0] {
            0x00 => {
                // OK packet - authentication successful
                let ok = Self::parse_ok_packet(&data)?;
                self.inner.status_flags = ok.status_flags;
                Ok(())
            }
            0xFF => {
                // ERR packet
                Err(Self::parse_error(&data))
            }
            0xFE => {
                // Auth switch request
                self.handle_auth_switch(&data[1..], options, handshake)
                    .await
            }
            0x01 if handshake.auth_plugin_name == "caching_sha2_password" => {
                // More data needed (caching_sha2_password)
                self.handle_caching_sha2_more_data(&data[1..], options, handshake)
                    .await
            }
            _ => Err(MySqlError::Protocol(format!(
                "unexpected auth response: {:02x}",
                data[0]
            ))),
        }
    }

    /// Handle auth switch request.
    async fn handle_auth_switch(
        &mut self,
        data: &[u8],
        options: &MySqlConnectOptions,
        handshake: &Handshake,
    ) -> Result<(), MySqlError> {
        let mut reader = PacketReader::new(data);

        let plugin_name = reader.read_null_terminated()?;
        // Strip trailing null byte from auth data — the initial handshake
        // does this (line ~1163) but this path was missing it, causing
        // the XOR scramble to include an extra 0x00 and auth to always fail.
        let auth_data_raw = reader.read_rest();
        let auth_data = if auth_data_raw.last() == Some(&0) {
            &auth_data_raw[..auth_data_raw.len() - 1]
        } else {
            auth_data_raw
        };

        // br-asupersync-y3he7v: borrow the secret as `&str` for the
        // duration of the auth call. The wrapping `SecretString` keeps
        // the heap allocation under zeroize-on-drop ownership; this
        // borrow does not extend the secret's lifetime.
        let password = options
            .password
            .as_ref()
            .map(SecretString::as_str)
            .unwrap_or_default();
        validate_auth_plugin_switch(handshake.auth_plugin_name.as_str(), plugin_name, options)?;
        if plugin_name == "sha256_password" {
            self.validate_sha256_password_auth(auth_data)?;
            if auth_data_raw.len() != 21 || auth_data_raw.last() != Some(&0) {
                return Err(MySqlError::Protocol(
                    "sha256_password auth switch requires a terminated 20-byte nonce".to_string(),
                ));
            }
            let packet = cleartext_auth_packet(self.inner.sequence, &[], password, &[])?;
            self.write_all(None, packet.as_slice()).await?;
            self.inner.sequence = self.inner.sequence.wrapping_add(1);
        } else {
            let auth_response = match plugin_name {
                "mysql_native_password" => {
                    // SECURITY: fail closed unless the operator explicitly opted
                    // in; `validate_auth_plugin_switch` above has already applied
                    // the separate downgrade policy. Rejection precedes any write.
                    if !options.insecure_legacy_mysql_native_password {
                        return Err(MySqlError::UnsupportedAuthPlugin(
                            "mysql_native_password permanently blocked due to SHA1 cryptographic weakness. \
                             SHA1 enables offline password cracking from captured network exchanges. \
                             Use caching_sha2_password instead."
                                .to_string(),
                        ));
                    }
                    mysql_native_auth(password, auth_data)?
                }
                "caching_sha2_password" => caching_sha2_auth(password, auth_data)?,
                plugin => {
                    return Err(MySqlError::UnsupportedAuthPlugin(plugin.to_string()));
                }
            };

            let mut buf = PacketBuffer::new();
            buf.set_sequence(self.inner.sequence);
            buf.write_bytes(&auth_response);
            let packet = buf.build_packet();
            self.write_all(None, &packet.bytes).await?;
            self.inner.sequence = packet.next_sequence;
        }

        // Read final response
        let (data, seq) = self.read_packet(None).await?;
        self.inner.sequence = seq.wrapping_add(1);

        match data.first() {
            Some(0x00) => {
                let ok = Self::parse_ok_packet(&data)?;
                self.inner.status_flags = ok.status_flags;
                Ok(())
            }
            Some(0xFF) => Err(Self::parse_error(&data)),
            Some(0x01) if plugin_name == "caching_sha2_password" => {
                // Need to handle more data for caching_sha2_password
                self.handle_caching_sha2_final(&data[1..], options).await
            }
            _ => Err(MySqlError::Protocol(
                "unexpected auth switch response".to_string(),
            )),
        }
    }

    /// Handle caching_sha2_password more data request.
    async fn handle_caching_sha2_more_data(
        &mut self,
        data: &[u8],
        options: &MySqlConnectOptions,
        _handshake: &Handshake,
    ) -> Result<(), MySqlError> {
        self.handle_caching_sha2_final(data, options).await
    }

    /// Handle final step of caching_sha2_password auth.
    async fn handle_caching_sha2_final(
        &mut self,
        data: &[u8],
        options: &MySqlConnectOptions,
    ) -> Result<(), MySqlError> {
        match data.first() {
            Some(0x03) => {
                // Fast auth success - wait for OK packet
                let (data, seq) = self.read_packet(None).await?;
                self.inner.sequence = seq.wrapping_add(1);
                match data.first() {
                    Some(0x00) => {
                        let ok = Self::parse_ok_packet(&data)?;
                        self.inner.status_flags = ok.status_flags;
                        Ok(())
                    }
                    Some(0xFF) => Err(Self::parse_error(&data)),
                    _ => Err(MySqlError::Protocol(
                        "unexpected response after fast auth".to_string(),
                    )),
                }
            }
            Some(0x04) => self.caching_sha2_full_auth(options).await,
            status => Err(MySqlError::Protocol(format!(
                "unexpected caching_sha2 final status: {status:?}"
            ))),
        }
    }

    /// A cache miss requires the clear password inside an established TLS
    /// tunnel. RSA exchange on plaintext TCP remains explicitly unsupported.
    async fn caching_sha2_full_auth(
        &mut self,
        options: &MySqlConnectOptions,
    ) -> Result<(), MySqlError> {
        // As in libmysqlclient, a Unix-domain socket is secure enough for the
        // clear password; plaintext TCP is not.
        if !self.inner.stream.is_tls() && !self.inner.stream.is_unix() {
            return Err(MySqlError::AuthenticationFailed(
                "caching_sha2_password full auth requires secure connection".to_string(),
            ));
        }
        let password = options
            .password
            .as_ref()
            .map(SecretString::as_str)
            .unwrap_or_default();
        let packet = cleartext_auth_packet(self.inner.sequence, &[], password, &[])?;
        self.write_all(None, packet.as_slice()).await?;
        self.inner.sequence = self.inner.sequence.wrapping_add(1);
        drop(packet);
        let (response, sequence) = self.read_packet(None).await?;
        self.inner.sequence = sequence.wrapping_add(1);
        match response.first() {
            Some(0x00) => {
                self.inner.status_flags = Self::parse_ok_packet(&response)?.status_flags;
                Ok(())
            }
            Some(0xFF) => Err(Self::parse_error(&response)),
            _ => Err(MySqlError::Protocol(
                "unexpected response after caching_sha2 full authentication".to_string(),
            )),
        }
    }

    /// SECURITY: Validate SQL for potential injection patterns.
    /// Returns Ok(()) for safe SQL, Err(MySqlError) for dangerous patterns.
    fn validate_sql_security(&self, sql: &str) -> Result<(), MySqlError> {
        // Convert to lowercase for pattern matching
        let sql_lower = sql.to_lowercase();

        // List of known safe static SQL patterns (whitelist approach)
        const SAFE_STATIC_PATTERNS: &[&str] = &[
            "start transaction",
            "commit",
            "rollback",
            "select @@",
            "show ",
            "describe ",
            "explain ",
            "kill query ",
            "set ",
        ];

        // Special case: KILL QUERY with numeric ID is safe
        if sql_lower.starts_with("kill query ") {
            let id_part = sql_lower.trim_start_matches("kill query ").trim();
            if id_part.chars().all(|c| c.is_ascii_digit()) {
                return Ok(()); // Safe: KILL QUERY with numeric thread ID
            }
        }

        // Check if it's a whitelisted static pattern
        for pattern in SAFE_STATIC_PATTERNS {
            if sql_lower.starts_with(pattern) {
                return Ok(());
            }
        }

        if let Some(pattern) = sql_injection_pattern(&sql_lower) {
            return Err(MySqlError::InvalidParameter(format!(
                "Potential SQL injection detected: query contains '{pattern}'. Use prepared statements for dynamic content.",
            )));
        }

        // Additional check: if SQL contains dynamic-looking patterns
        if sql.chars().any(|c| matches!(c, '{' | '}' | '%')) {
            return Err(MySqlError::InvalidParameter(
                "Dynamic SQL pattern detected (contains format markers). Use prepared statements."
                    .to_string(),
            ));
        }

        Ok(())
    }

    /// Execute a static SQL query (safe wrapper for system queries).
    /// Only allows whitelisted static SQL patterns. For dynamic queries,
    /// use prepared statements.
    pub async fn execute_static_sql(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        self.execute_unchecked_internal(cx, sql).await
    }

    /// Query static SQL (safe wrapper for system queries).
    /// Only allows whitelisted static SQL patterns. For dynamic queries,
    /// use prepared statements.
    pub async fn query_static_sql(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        self.query_unchecked_internal(cx, sql).await
    }

    /// Execute one SQL statement exactly as given, without the static-SQL
    /// heuristic, and return the affected rows.
    ///
    /// [`Self::execute_static_sql`] and [`Self::query_static_sql`] first run a
    /// conservative substring heuristic that refuses ordinary statements:
    /// anything containing ` into `, ` and `, ` or `, a quote, `;` or a
    /// comment, so `INSERT INTO t VALUES (1)` or a migration statement with a
    /// string literal cannot run through them. This method skips that
    /// heuristic (br-asupersync-bi2462.112) and is otherwise the same: one
    /// `COM_QUERY`, any pending rollback of a dropped transaction first, the
    /// statement timeout applied, and cancellation checked.
    ///
    /// # Security
    ///
    /// No parameterization is performed and nothing is screened. Pass only SQL
    /// your program fully controls (literals, version-controlled migrations);
    /// bind every value derived from external input through the
    /// prepared-statement APIs ([`Self::prepare`], [`Self::execute_prepared`]).
    pub async fn execute_trusted_sql(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        self.execute_sql_exchange(cx, sql)
            .await
            .map(|result| result.affected_rows)
    }

    /// [`Self::execute_trusted_sql`], returning the generated
    /// `AUTO_INCREMENT` value with the affected rows.
    pub async fn execute_trusted_sql_result(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<MySqlExecResult, MySqlError> {
        self.execute_sql_exchange(cx, sql).await
    }

    /// Run one SQL query exactly as given, without the static-SQL heuristic,
    /// and return its rows. See [`Self::execute_trusted_sql`] for what the
    /// heuristic refuses and the caller's obligation.
    pub async fn query_trusted_sql(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        self.query_sql_exchange(cx, sql).await
    }

    /// Begin a transaction - safe wrapper.
    pub async fn begin_transaction(
        &mut self,
        cx: &Cx,
    ) -> Outcome<MySqlTransaction<'_>, MySqlError> {
        self.begin(cx).await
    }

    /// Execute a KILL QUERY command with a numeric thread ID (safe).
    pub async fn kill_query(&mut self, cx: &Cx, thread_id: u32) -> Outcome<u64, MySqlError> {
        let sql = format!("KILL QUERY {}", thread_id);
        self.execute_unchecked_internal(cx, &sql).await
    }

    /// TESTING ONLY: Execute SQL bypassing injection validation.
    /// This is UNSAFE and should only be used for testing protocol security features.
    #[cfg(test)]
    pub async fn query_unchecked_test_only(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        // Skip validation for tests that specifically need to test dangerous SQL
        self.query_unchecked_inner_impl(cx, sql).await
    }

    /// Execute a query (DEPRECATED — use [`Self::query_static_sql`] for
    /// trusted-literal SQL or the prepared-statement APIs for parameterized
    /// queries).
    ///
    /// See [`Self::query_static_sql`] for the same implementation under the
    /// explicit-opt-in name (br-asupersync-0fxbp6).
    #[deprecated(
        since = "0.3.2",
        note = "use query_static_sql for trusted-literal SQL or the prepared-statement APIs for parameterized queries (br-asupersync-0fxbp6)"
    )]
    pub async fn query(&mut self, cx: &Cx, sql: &str) -> Outcome<Vec<MySqlRow>, MySqlError> {
        self.query_unchecked_internal(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) query.
    ///
    /// # Security
    ///
    /// **This function performs NO parameterization.** The `sql` string is
    /// sent directly to the server as a `COM_QUERY`. Concatenating untrusted
    /// input into `sql` is a classic SQL injection vector.
    ///
    /// Use this only for static literals (`"START TRANSACTION"`, `"COMMIT"`,
    /// `"ROLLBACK"`, schema migrations from version-controlled files, etc.)
    /// or values you fully control. For anything derived from external
    /// input, use the prepared-statement APIs (`prepare` + `execute_params`).
    ///
    /// # Cancellation
    ///
    /// This operation checks for cancellation before starting.
    /// If a previous transaction was dropped without commit/rollback,
    /// an implicit ROLLBACK is issued first.
    /// br-asupersync-6lfi5s — Execute a simple (unparameterized) query.
    ///
    /// # Security
    ///
    /// **This function performs NO parameterization.** The `sql` string is
    /// sent directly to the server as a MySQL protocol Query message. If
    /// any portion of `sql` is built from untrusted input
    /// (`format!`, `String::push_str`, concatenation, etc.) the connection
    /// is wide open to SQL injection.
    ///
    /// Use this only when:
    /// - `sql` is a static literal (e.g. `"BEGIN"`, `"COMMIT"`,
    ///   `"SHOW TABLES"`), or
    /// - `sql` was built entirely from values you control end-to-end.
    ///
    /// For any value derived from a user, request body, URL parameter,
    /// header, file content, environment variable, or other external source,
    /// use [`Self::query_prepared`] with proper parameterization instead.
    ///
    /// # Cancellation
    ///
    /// This operation checks for cancellation before starting.
    ///
    /// SECURITY: Made private to prevent SQL injection attacks. Use prepared statements
    /// for dynamic queries or specific safe wrapper methods for static literals.
    async fn query_unchecked_internal(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if self.inner.closed {
            // Preserve an abandoned exchange's in-flight flag for Drop.
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        // SECURITY: Validate SQL for potential injection patterns
        if let Err(injection_error) = self.validate_sql_security(sql) {
            return Outcome::Err(injection_error);
        }
        self.query_sql_exchange(cx, sql).await
    }

    /// The COM_QUERY exchange behind [`Self::query_static_sql`] (after its
    /// SQL heuristic) and [`Self::query_trusted_sql`] (which has none).
    async fn query_sql_exchange(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if self.inner.closed {
            // Preserve an abandoned exchange's in-flight flag for Drop.
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        if let Err(error) = self.forget_prepared_statements_before(cx, sql).await {
            return outcome_from_error(error);
        }

        // br-asupersync-22i5tn: mark query_in_flight for the duration
        // of this method, cleared at the unique exit point. The OUTER
        // MySqlConnection::Drop observes this flag to decide whether
        // to dispatch a KILL QUERY when the connection is dropped
        // mid-query. The flag stays set across .await points; if the
        // future is dropped (cancelled), the flag stays true and Drop
        // KILLs the in-flight query. Delegated to an _inner helper so
        // the flag-clear runs on every return path without rewriting
        // the existing method body.
        let was_closed_at_entry = self.inner.closed;
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let apply_outcome = if Self::is_session_control_statement(sql) {
            Outcome::Ok(())
        } else {
            self.apply_statement_timeout(cx).await
        };
        let result = match apply_outcome {
            Outcome::Ok(()) => self.query_unchecked_inner_impl(cx, sql).await,
            Outcome::Err(err) => Outcome::Err(err),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        };
        // br-asupersync-server-stack-hardening-eeexl1.1.2: cancellation
        // observed mid-exchange leaves the connection poisoned
        // (`closed == true`); deliver KILL QUERY in the drain phase and
        // resolve `Cancelled` only after the wire cancel completed (or its
        // connection-close fallback was logged).
        if matches!(result, Outcome::Cancelled(_))
            && self.inner.closed
            && !was_closed_at_entry
            && !Self::is_session_control_statement(sql)
        {
            self.wire_cancel_in_drain(cx).await;
        }
        self.inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        result
    }

    async fn query_unchecked_inner_impl(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }

        if let Err(e) = self.drain_abandoned_transaction(cx).await {
            return outcome_from_error(e);
        }

        // Send COM_QUERY
        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_QUERY);
        buf.write_bytes(sql.as_bytes());
        let packet = buf.build_packet();

        // Mark closed before the protocol exchange so that if this future is
        // dropped mid-write or mid-read (e.g. by task cancellation), the
        // connection stays closed and prevents protocol desynchronization.
        self.inner.closed = true;

        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            return outcome_from_error(e);
        }
        self.inner.sequence = packet.next_sequence;

        // Read response
        let (data, seq) = match self.read_packet(Some(cx)).await {
            Ok(p) => p,
            Err(e) => return outcome_from_error(e),
        };
        self.inner.sequence = seq.wrapping_add(1);

        if data.is_empty() {
            return Outcome::Err(MySqlError::Protocol("empty query response".to_string()));
        }

        match data[0] {
            0x00 => {
                match Self::parse_ok_packet(&data) {
                    Ok(ok) => {
                        self.inner.status_flags = ok.status_flags;
                        self.inner.closed = false;
                        Outcome::Ok(Vec::new())
                    }
                    Err(e) => {
                        // The full packet was received, so protocol sync is
                        // preserved even if the OK payload is malformed.
                        self.inner.closed = false;
                        Outcome::Err(e)
                    }
                }
            }
            0xFF => {
                // ERR packet
                let err = Self::parse_error(&data);
                if matches!(&err, MySqlError::Server { .. }) {
                    self.inner.closed = false;
                }
                Outcome::Err(err)
            }
            0xFB => Outcome::Err(MySqlError::Protocol(
                "LOAD DATA LOCAL INFILE request rejected: client local infile is disabled by default"
                    .to_string(),
            )),
            _ => {
                // Result set
                match self.read_result_set(cx, &data).await {
                    Ok(rows) => {
                        self.inner.closed = false;
                        Outcome::Ok(rows)
                    }
                    Err(MySqlError::Cancelled(r)) => Outcome::Cancelled(r),
                    Err(e) => outcome_from_error(e),
                }
            }
        }
    }

    /// Read a complete result set.
    ///
    /// Enforces `max_result_rows` to prevent unbounded memory growth.
    async fn read_result_set(
        &mut self,
        cx: &Cx,
        first_packet: &[u8],
    ) -> Result<Vec<MySqlRow>, MySqlError> {
        let mut reader = PacketReader::new(first_packet);
        let column_count_raw = reader.read_lenenc_int()?;
        if column_count_raw > MAX_COLUMN_COUNT {
            return Err(MySqlError::Protocol(format!(
                "column count {column_count_raw} exceeds maximum {MAX_COLUMN_COUNT}"
            )));
        }
        let column_count = column_count_raw as usize;
        let deprecate_eof = self.inner.capabilities & capability::CLIENT_DEPRECATE_EOF != 0;
        let max_rows = self.inner.max_result_rows;

        if column_count == 0 {
            return Ok(Vec::new());
        }

        let (columns, indices) = self.read_result_set_columns(cx, column_count).await?;

        // Read rows
        let mut rows = Vec::new();

        loop {
            if cx.checkpoint().is_err() {
                // The server is still streaming row packets. Mark the
                // connection as closed to prevent protocol desync on reuse
                // (same as the max-rows guard below).
                self.inner.closed = true;
                return Err(MySqlError::Cancelled(
                    cx.cancel_reason()
                        .unwrap_or_else(|| crate::types::CancelReason::user("cancelled")),
                ));
            }
            let (data, seq) = self.read_packet(Some(cx)).await?;
            self.inner.sequence = seq.wrapping_add(1);

            if data.is_empty() {
                continue;
            }

            match data[0] {
                0xFF => {
                    // ERR packet: it ends the result set (a KILL QUERY or a
                    // max_execution_time stop after some rows), so the
                    // connection is in step and stays usable, as on the
                    // row stream.
                    self.inner.closed = false;
                    return Err(Self::parse_error(&data));
                }
                _ => {
                    if let Some(values) =
                        Self::parse_data_row_or_terminator(&data, &columns, deprecate_eof)?
                    {
                        self.push_result_row(&mut rows, &columns, &indices, values, max_rows)?;
                    } else {
                        self.inner.status_flags =
                            Self::parse_result_set_terminator_status_flags(&data)?;
                        break;
                    }
                }
            }
        }

        Ok(rows)
    }

    /// Read a complete binary-protocol result set from COM_STMT_EXECUTE.
    ///
    /// Enforces `max_result_rows` to prevent unbounded memory growth.
    async fn read_binary_result_set(
        &mut self,
        cx: &Cx,
        first_packet: &[u8],
    ) -> Result<Vec<MySqlRow>, MySqlError> {
        let mut reader = PacketReader::new(first_packet);
        let column_count_raw = reader.read_lenenc_int()?;
        if column_count_raw > MAX_COLUMN_COUNT {
            return Err(MySqlError::Protocol(format!(
                "column count {column_count_raw} exceeds maximum {MAX_COLUMN_COUNT}"
            )));
        }
        let column_count = column_count_raw as usize;
        let deprecate_eof = self.inner.capabilities & capability::CLIENT_DEPRECATE_EOF != 0;
        let max_rows = self.inner.max_result_rows;

        if column_count == 0 {
            return Ok(Vec::new());
        }

        let (columns, indices) = self.read_result_set_columns(cx, column_count).await?;
        let mut rows = Vec::new();

        loop {
            if cx.checkpoint().is_err() {
                self.inner.closed = true;
                return Err(MySqlError::Cancelled(
                    cx.cancel_reason()
                        .unwrap_or_else(|| crate::types::CancelReason::user("cancelled")),
                ));
            }

            let (data, seq) = self.read_packet(Some(cx)).await?;
            self.inner.sequence = seq.wrapping_add(1);

            if data.is_empty() {
                continue;
            }

            match data[0] {
                0xFF => {
                    // The ERR ends the result set; the connection is in step.
                    self.inner.closed = false;
                    return Err(Self::parse_error(&data));
                }
                _ => {
                    if let Some(values) =
                        Self::parse_binary_row_or_terminator(&data, &columns, deprecate_eof)?
                    {
                        self.push_result_row(&mut rows, &columns, &indices, values, max_rows)?;
                    } else {
                        self.inner.status_flags =
                            Self::parse_result_set_terminator_status_flags(&data)?;
                        break;
                    }
                }
            }
        }

        Ok(rows)
    }

    async fn read_result_set_columns(
        &mut self,
        cx: &Cx,
        column_count: usize,
    ) -> Result<(Arc<Vec<MySqlColumn>>, Arc<BTreeMap<String, usize>>), MySqlError> {
        self.read_result_set_columns_with_cursor(cx, column_count, false)
            .await
    }

    async fn read_result_set_columns_with_cursor(
        &mut self,
        cx: &Cx,
        column_count: usize,
        cursor: bool,
    ) -> Result<(Arc<Vec<MySqlColumn>>, Arc<BTreeMap<String, usize>>), MySqlError> {
        let mut columns = Vec::with_capacity(column_count);
        let mut indices = BTreeMap::new();

        for i in 0..column_count {
            let (data, seq) = self.read_packet(Some(cx)).await?;
            self.inner.sequence = seq.wrapping_add(1);

            let column = Self::parse_column_definition(&data)?;
            indices.entry(column.name.clone()).or_insert(i);
            columns.push(column);
        }

        // In CLIENT_DEPRECATE_EOF mode, there is no metadata terminator after
        // column definitions; rows start immediately and the final terminator
        // is an OK packet. Without DEPRECATE_EOF we still expect EOF here.
        if cursor {
            // Cursor execute always terminates metadata with its status: a
            // legacy EOF or a 0xFE-header OK in CLIENT_DEPRECATE_EOF mode.
            let (data, sequence) = self.read_packet(Some(cx)).await?;
            self.inner.sequence = sequence.wrapping_add(1);
            self.inner.status_flags = MySqlCursor::terminator_status(
                &data,
                !Self::expects_metadata_eof(self.inner.capabilities),
            )?;
        } else if Self::expects_metadata_eof(self.inner.capabilities) {
            self.read_metadata_eof(cx, "columns").await?;
        }

        Ok((Arc::new(columns), Arc::new(indices)))
    }

    async fn read_metadata_eof(&mut self, cx: &Cx, label: &'static str) -> Result<(), MySqlError> {
        let (data, seq) = self.read_packet(Some(cx)).await?;
        self.inner.sequence = seq.wrapping_add(1);
        if !Self::is_eof_packet(&data) {
            return Err(MySqlError::Protocol(format!("expected EOF after {label}")));
        }
        self.inner.status_flags = Self::parse_eof_packet_status_flags(&data)?;
        Ok(())
    }

    fn parse_column_definition(data: &[u8]) -> Result<MySqlColumn, MySqlError> {
        let mut reader = PacketReader::new(data);

        let catalog = reader.read_lenenc_str()?.to_string();
        let schema = reader.read_lenenc_str()?.to_string();
        let table = reader.read_lenenc_str()?.to_string();
        let org_table = reader.read_lenenc_str()?.to_string();
        let name = reader.read_lenenc_str()?.to_string();
        let org_name = reader.read_lenenc_str()?.to_string();

        // Fixed fields (0x0C length indicator)
        let _ = reader.read_lenenc_int()?;
        let charset = reader.read_u16_le()?;
        let length = reader.read_u32_le()?;
        let column_type = reader.read_byte()?;
        let flags = reader.read_u16_le()?;
        let decimals = reader.read_byte()?;

        Ok(MySqlColumn {
            catalog,
            schema,
            table,
            org_table,
            name,
            org_name,
            charset,
            length,
            column_type,
            flags,
            decimals,
        })
    }

    fn push_result_row(
        &mut self,
        rows: &mut Vec<MySqlRow>,
        columns: &Arc<Vec<MySqlColumn>>,
        indices: &Arc<BTreeMap<String, usize>>,
        values: Vec<MySqlValue>,
        max_rows: usize,
    ) -> Result<(), MySqlError> {
        if rows.len() >= max_rows {
            // The server is still sending row packets that we cannot drain
            // synchronously. Mark the connection as closed to prevent
            // protocol desync on reuse.
            self.inner.closed = true;
            return Err(MySqlError::Protocol(format!(
                "result set exceeds maximum row limit ({max_rows})"
            )));
        }

        rows.push(MySqlRow {
            columns: Arc::clone(columns),
            column_indices: Arc::clone(indices),
            values,
        });
        Ok(())
    }

    /// Parse a text protocol row.
    fn parse_text_row(data: &[u8], columns: &[MySqlColumn]) -> Result<Vec<MySqlValue>, MySqlError> {
        let mut reader = PacketReader::new(data);
        let mut values = Vec::with_capacity(columns.len());

        for col in columns {
            // Check for NULL (0xFB)
            if reader.remaining() > 0 && data[reader.pos] == 0xFB {
                reader.pos += 1;
                values.push(MySqlValue::Null);
                continue;
            }

            let raw = reader.read_lenenc_bytes()?;
            let value = Self::parse_text_value(raw, col)?;
            values.push(value);
        }

        if reader.remaining() != 0 {
            return Err(MySqlError::Protocol(format!(
                "row packet has {} trailing bytes",
                reader.remaining()
            )));
        }

        Ok(values)
    }

    fn parse_binary_row_or_terminator(
        data: &[u8],
        columns: &[MySqlColumn],
        deprecate_eof: bool,
    ) -> Result<Option<Vec<MySqlValue>>, MySqlError> {
        if Self::is_eof_packet(data) {
            return Ok(None);
        }

        if data.first() == Some(&0x00) {
            return Self::parse_binary_row(data, columns).map(Some);
        }

        if deprecate_eof && data.first() == Some(&0xFE) && Self::is_deprecate_eof_ok_packet(data) {
            return Ok(None);
        }

        Err(MySqlError::Protocol(
            "unexpected binary result-set row packet".to_string(),
        ))
    }

    fn parse_binary_row(
        data: &[u8],
        columns: &[MySqlColumn],
    ) -> Result<Vec<MySqlValue>, MySqlError> {
        let mut reader = PacketReader::new(data);
        let header = reader.read_byte()?;
        if header != 0x00 {
            return Err(MySqlError::Protocol(
                "binary row must start with 0x00".to_string(),
            ));
        }

        // Calculate NULL bitmap length with overflow protection
        let null_bitmap_len = columns.len().saturating_add(7).saturating_add(2) / 8;
        let null_bitmap = reader.read_bytes(null_bitmap_len)?;
        if (null_bitmap[0] & 0b0000_0011) != 0 {
            return Err(MySqlError::Protocol(
                "binary row reserved NULL-bitmap bits must be zero".to_string(),
            ));
        }
        let mut values = Vec::with_capacity(columns.len());

        for (idx, col) in columns.iter().enumerate() {
            let bit_idx = idx + 2;
            if (null_bitmap[bit_idx / 8] & (1 << (bit_idx % 8))) != 0 {
                values.push(MySqlValue::Null);
                continue;
            }

            values.push(Self::parse_binary_value(&mut reader, col)?);
        }

        if reader.remaining() != 0 {
            return Err(MySqlError::Protocol(format!(
                "binary row packet has {} trailing bytes",
                reader.remaining()
            )));
        }

        Ok(values)
    }

    /// Column-definition flag marking an UNSIGNED numeric column.
    const COLUMN_FLAG_UNSIGNED: u16 = 0x0020;

    /// The value of an UNSIGNED integer column.
    ///
    /// A value that fits the column's signed variant keeps it. A larger one
    /// moves to the next wider variant, and one above `i64::MAX` is returned
    /// as decimal text, so no unsigned value is reinterpreted as negative.
    fn unsigned_int_value(value: u64, column_type: u8) -> MySqlValue {
        let width = match column_type {
            column_type::MYSQL_TYPE_TINY => 1,
            column_type::MYSQL_TYPE_SHORT | column_type::MYSQL_TYPE_YEAR => 2,
            column_type::MYSQL_TYPE_LONG | column_type::MYSQL_TYPE_INT24 => 4,
            _ => 8,
        };
        if width <= 1
            && let Ok(value) = i8::try_from(value)
        {
            return MySqlValue::Tiny(value);
        }
        if width <= 2
            && let Ok(value) = i16::try_from(value)
        {
            return MySqlValue::Short(value);
        }
        if width <= 4
            && let Ok(value) = i32::try_from(value)
        {
            return MySqlValue::Long(value);
        }
        i64::try_from(value).map_or_else(
            |_| MySqlValue::Text(value.to_string()),
            MySqlValue::LongLong,
        )
    }

    fn is_unsigned_int_column(col: &MySqlColumn) -> bool {
        col.flags & Self::COLUMN_FLAG_UNSIGNED != 0
            && matches!(
                col.column_type,
                column_type::MYSQL_TYPE_TINY
                    | column_type::MYSQL_TYPE_SHORT
                    | column_type::MYSQL_TYPE_YEAR
                    | column_type::MYSQL_TYPE_LONG
                    | column_type::MYSQL_TYPE_INT24
                    | column_type::MYSQL_TYPE_LONGLONG
            )
    }

    fn parse_binary_value(
        reader: &mut PacketReader<'_>,
        col: &MySqlColumn,
    ) -> Result<MySqlValue, MySqlError> {
        if Self::is_unsigned_int_column(col) {
            let value = match col.column_type {
                column_type::MYSQL_TYPE_TINY => u64::from(reader.read_byte()?),
                column_type::MYSQL_TYPE_SHORT | column_type::MYSQL_TYPE_YEAR => {
                    u64::from(reader.read_u16_le()?)
                }
                column_type::MYSQL_TYPE_LONG | column_type::MYSQL_TYPE_INT24 => {
                    u64::from(reader.read_u32_le()?)
                }
                _ => reader.read_u64_le()?,
            };
            return Ok(Self::unsigned_int_value(value, col.column_type));
        }
        Ok(match col.column_type {
            column_type::MYSQL_TYPE_TINY => {
                MySqlValue::Tiny(i8::from_le_bytes([reader.read_byte()?]))
            }
            column_type::MYSQL_TYPE_SHORT | column_type::MYSQL_TYPE_YEAR => {
                MySqlValue::Short(i16::from_le_bytes(reader.read_u16_le()?.to_le_bytes()))
            }
            column_type::MYSQL_TYPE_LONG | column_type::MYSQL_TYPE_INT24 => {
                MySqlValue::Long(i32::from_le_bytes(reader.read_u32_le()?.to_le_bytes()))
            }
            column_type::MYSQL_TYPE_LONGLONG => {
                MySqlValue::LongLong(i64::from_le_bytes(reader.read_u64_le()?.to_le_bytes()))
            }
            column_type::MYSQL_TYPE_FLOAT => {
                MySqlValue::Float(f32::from_bits(reader.read_u32_le()?))
            }
            column_type::MYSQL_TYPE_DOUBLE => {
                MySqlValue::Double(f64::from_bits(reader.read_u64_le()?))
            }
            column_type::MYSQL_TYPE_DATE
            | column_type::MYSQL_TYPE_DATETIME
            | column_type::MYSQL_TYPE_TIMESTAMP => {
                Self::parse_binary_datetime_value(reader, col.column_type)?
            }
            column_type::MYSQL_TYPE_TIME => Self::parse_binary_time_value(reader)?,
            column_type::MYSQL_TYPE_NULL => MySqlValue::Null,
            column_type::MYSQL_TYPE_VARCHAR
            | column_type::MYSQL_TYPE_VAR_STRING
            | column_type::MYSQL_TYPE_STRING
            | column_type::MYSQL_TYPE_TINY_BLOB
            | column_type::MYSQL_TYPE_MEDIUM_BLOB
            | column_type::MYSQL_TYPE_LONG_BLOB
            | column_type::MYSQL_TYPE_BLOB => Self::parse_binary_string_value(reader, col)?,
            column_type::MYSQL_TYPE_GEOMETRY | column_type::MYSQL_TYPE_BIT => {
                MySqlValue::Bytes(reader.read_lenenc_bytes()?.to_vec())
            }
            _ => {
                let raw = reader.read_lenenc_bytes()?;
                match std::str::from_utf8(raw) {
                    Ok(s) => MySqlValue::Text(s.to_string()),
                    Err(_) => MySqlValue::Bytes(raw.to_vec()),
                }
            }
        })
    }

    fn parse_binary_string_value(
        reader: &mut PacketReader<'_>,
        col: &MySqlColumn,
    ) -> Result<MySqlValue, MySqlError> {
        let raw = reader.read_lenenc_bytes()?;
        Self::parse_string_or_bytes_value(raw, col)
    }

    fn parse_binary_datetime_value(
        reader: &mut PacketReader<'_>,
        column_type: u8,
    ) -> Result<MySqlValue, MySqlError> {
        let len = usize::from(reader.read_byte()?);
        let data = reader.read_bytes(len)?;
        let mut value_reader = PacketReader::new(data);

        if len == 0 {
            return Ok(if column_type == column_type::MYSQL_TYPE_DATE {
                MySqlValue::Text("0000-00-00".to_string())
            } else {
                MySqlValue::Text("0000-00-00 00:00:00".to_string())
            });
        }

        if len != 4 && len != 7 && len != 11 {
            return Err(MySqlError::Protocol(format!(
                "invalid binary datetime length {len}"
            )));
        }

        let year = value_reader.read_u16_le()?;
        let month = value_reader.read_byte()?;
        let day = value_reader.read_byte()?;
        if column_type == column_type::MYSQL_TYPE_DATE {
            return Ok(MySqlValue::Text(format!("{year:04}-{month:02}-{day:02}")));
        }
        if len == 4 {
            // A DATETIME or TIMESTAMP at midnight is sent without its time.
            return Ok(MySqlValue::Text(format!(
                "{year:04}-{month:02}-{day:02} 00:00:00"
            )));
        }

        let hour = value_reader.read_byte()?;
        let minute = value_reader.read_byte()?;
        let second = value_reader.read_byte()?;
        if len == 7 {
            return Ok(MySqlValue::Text(format!(
                "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}"
            )));
        }

        let micros = value_reader.read_u32_le()?;
        Ok(MySqlValue::Text(format!(
            "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{micros:06}"
        )))
    }

    fn parse_binary_time_value(reader: &mut PacketReader<'_>) -> Result<MySqlValue, MySqlError> {
        let len = usize::from(reader.read_byte()?);
        let data = reader.read_bytes(len)?;
        let mut value_reader = PacketReader::new(data);

        if len == 0 {
            return Ok(MySqlValue::Text("00:00:00".to_string()));
        }

        if len != 8 && len != 12 {
            return Err(MySqlError::Protocol(format!(
                "invalid binary time length {len}"
            )));
        }

        let negative = value_reader.read_byte()? != 0;
        let days = value_reader.read_u32_le()?;
        let hour = value_reader.read_byte()?;
        let minute = value_reader.read_byte()?;
        let second = value_reader.read_byte()?;
        let sign = if negative { "-" } else { "" };
        if len == 8 {
            return Ok(MySqlValue::Text(format!(
                "{sign}{days} {hour:02}:{minute:02}:{second:02}"
            )));
        }

        let micros = value_reader.read_u32_le()?;
        Ok(MySqlValue::Text(format!(
            "{sign}{days} {hour:02}:{minute:02}:{second:02}.{micros:06}"
        )))
    }

    #[inline]
    fn is_eof_packet(data: &[u8]) -> bool {
        data.first() == Some(&0xFE) && data.len() < 9
    }

    fn parse_ok_packet(data: &[u8]) -> Result<OkPacket, MySqlError> {
        if data.first() != Some(&0x00) {
            return Err(MySqlError::Protocol("not an OK packet".to_string()));
        }

        let mut reader = PacketReader::new(&data[1..]);
        let affected_rows = reader.read_lenenc_int()?;
        let last_insert_id = reader.read_lenenc_int()?;
        let status_flags = reader.read_u16_le()?;
        let _warning_count = reader.read_u16_le()?;

        Ok(OkPacket {
            affected_rows,
            last_insert_id,
            status_flags,
        })
    }

    /// Fixed session-control commands must finish without a transaction,
    /// an additional result, or a data-modification acknowledgement.
    fn validate_idle_session_ok(ok: &OkPacket, what: &str) -> Result<(), MySqlError> {
        Self::validate_transaction_control_ok(ok, what, MySqlTransactionControl::Idle)
    }

    fn validate_transaction_control_ok(
        ok: &OkPacket,
        what: &str,
        control: MySqlTransactionControl,
    ) -> Result<(), MySqlError> {
        const IN_TRANS: u16 = 0x0001;
        const MORE_RESULTS: u16 = 0x0008;
        const IN_TRANS_READONLY: u16 = 0x2000;
        let valid_state = match control {
            MySqlTransactionControl::Idle => ok.status_flags & (IN_TRANS | IN_TRANS_READONLY) == 0,
            MySqlTransactionControl::Active { read_only } => {
                ok.status_flags & IN_TRANS != 0
                    && read_only.is_none_or(|expected| {
                        (ok.status_flags & IN_TRANS_READONLY != 0) == expected
                    })
            }
        };
        if ok.affected_rows != 0
            || ok.last_insert_id != 0
            || ok.status_flags & MORE_RESULTS != 0
            || !valid_state
        {
            return Err(MySqlError::Protocol(format!(
                "invalid OK response to {what}"
            )));
        }
        Ok(())
    }

    fn parse_eof_packet_status_flags(data: &[u8]) -> Result<u16, MySqlError> {
        if !Self::is_eof_packet(data) {
            return Err(MySqlError::Protocol("not an EOF packet".to_string()));
        }

        let mut reader = PacketReader::new(&data[1..]);
        let _warning_count = reader.read_u16_le()?;
        reader.read_u16_le()
    }

    fn parse_result_set_terminator_status_flags(data: &[u8]) -> Result<u16, MySqlError> {
        if Self::is_eof_packet(data) {
            return Self::parse_eof_packet_status_flags(data);
        }

        match data.first() {
            Some(0x00 | 0xFE) => Self::parse_ok_packet_like_status_flags(data),
            _ => Err(MySqlError::Protocol(
                "not a result-set terminator packet".to_string(),
            )),
        }
    }

    fn parse_ok_packet_like_status_flags(data: &[u8]) -> Result<u16, MySqlError> {
        match data.first() {
            Some(0x00 | 0xFE) => {}
            _ => return Err(MySqlError::Protocol("not an OK-like packet".to_string())),
        }

        let mut reader = PacketReader::new(&data[1..]);
        let _affected_rows = reader.read_lenenc_int()?;
        let _last_insert_id = reader.read_lenenc_int()?;
        reader.read_u16_le()
    }

    #[inline]
    const fn expects_metadata_eof(capabilities: u32) -> bool {
        capabilities & capability::CLIENT_DEPRECATE_EOF == 0
    }

    #[inline]
    fn is_result_set_ok_packet(data: &[u8]) -> bool {
        if data.first() != Some(&0x00) {
            return false;
        }

        let mut reader = PacketReader::new(&data[1..]);
        reader.read_lenenc_int().is_ok()
            && reader.read_lenenc_int().is_ok()
            && reader.read_u16_le().is_ok()
            && reader.read_u16_le().is_ok()
    }

    /// Recognises a 0xFE-header OK packet used as a result-set terminator
    /// in CLIENT_DEPRECATE_EOF mode.  Same structure as a regular OK
    /// packet but with the legacy EOF header byte.
    #[inline]
    fn is_deprecate_eof_ok_packet(data: &[u8]) -> bool {
        if data.first() != Some(&0xFE) {
            return false;
        }
        // Same structure check as is_result_set_ok_packet but for 0xFE header.
        let mut reader = PacketReader::new(&data[1..]);
        reader.read_lenenc_int().is_ok()
            && reader.read_lenenc_int().is_ok()
            && reader.read_u16_le().is_ok()
            && reader.read_u16_le().is_ok()
    }

    /// Parse an incoming row packet or classify it as a result-set terminator.
    ///
    /// In `CLIENT_DEPRECATE_EOF` mode, packets starting with `0x00` are
    /// ambiguous: they may be a valid data row (first column is empty string)
    /// or an OK terminator. We parse as a row first and only classify as
    /// terminator if row parsing fails and the packet has OK structure.
    fn parse_data_row_or_terminator(
        data: &[u8],
        columns: &[MySqlColumn],
        deprecate_eof: bool,
    ) -> Result<Option<Vec<MySqlValue>>, MySqlError> {
        if Self::is_eof_packet(data) {
            return Ok(None);
        }

        // In CLIENT_DEPRECATE_EOF mode the server sends an OK packet
        // instead of EOF to terminate the result set.  That OK may use
        // either a 0x00 or 0xFE header byte.  The 0xFE case with a
        // non-empty info string (len ≥ 9) passes through is_eof_packet,
        // so we must check for it explicitly here.
        if deprecate_eof && matches!(data.first(), Some(&0x00 | &0xFE)) {
            return match Self::parse_text_row(data, columns) {
                Ok(values) => Ok(Some(values)),
                Err(row_err) => {
                    if Self::is_result_set_ok_packet(data) || Self::is_deprecate_eof_ok_packet(data)
                    {
                        Ok(None)
                    } else {
                        Err(row_err)
                    }
                }
            };
        }

        Self::parse_text_row(data, columns).map(Some)
    }

    /// Parse a text format value.
    fn parse_text_value(data: &[u8], col: &MySqlColumn) -> Result<MySqlValue, MySqlError> {
        let text = match Self::parse_string_or_bytes_value(data, col)? {
            MySqlValue::Bytes(bytes) => return Ok(MySqlValue::Bytes(bytes)),
            MySqlValue::Text(text) => text,
            value => {
                return Err(MySqlError::Protocol(format!(
                    "unexpected string parser value: {value:?}"
                )));
            }
        };

        let parse_err = |typ: &str| {
            MySqlError::Protocol(format!("cannot parse {typ} from text value: {text:?}"))
        };
        if Self::is_unsigned_int_column(col) {
            let value = text.parse().map_err(|_| parse_err("UNSIGNED"))?;
            return Ok(Self::unsigned_int_value(value, col.column_type));
        }
        Ok(match col.column_type {
            column_type::MYSQL_TYPE_TINY => {
                MySqlValue::Tiny(text.parse().map_err(|_| parse_err("TINY"))?)
            }
            column_type::MYSQL_TYPE_SHORT | column_type::MYSQL_TYPE_YEAR => {
                MySqlValue::Short(text.parse().map_err(|_| parse_err("SHORT"))?)
            }
            column_type::MYSQL_TYPE_LONG | column_type::MYSQL_TYPE_INT24 => {
                MySqlValue::Long(text.parse().map_err(|_| parse_err("LONG"))?)
            }
            column_type::MYSQL_TYPE_LONGLONG => {
                MySqlValue::LongLong(text.parse().map_err(|_| parse_err("LONGLONG"))?)
            }
            column_type::MYSQL_TYPE_FLOAT => {
                MySqlValue::Float(text.parse().map_err(|_| parse_err("FLOAT"))?)
            }
            column_type::MYSQL_TYPE_DOUBLE
            | column_type::MYSQL_TYPE_DECIMAL
            | column_type::MYSQL_TYPE_NEWDECIMAL => {
                MySqlValue::Double(text.parse().map_err(|_| parse_err("DOUBLE"))?)
            }
            _ => MySqlValue::Text(text),
        })
    }

    fn parse_string_or_bytes_value(
        data: &[u8],
        col: &MySqlColumn,
    ) -> Result<MySqlValue, MySqlError> {
        if Self::is_binary_payload_column(col) {
            return Ok(MySqlValue::Bytes(data.to_vec()));
        }

        match std::str::from_utf8(data) {
            Ok(text) => Ok(MySqlValue::Text(text.to_string())),
            // A column type this client does not know (MySQL 9's VECTOR, 242)
            // with a binary payload comes back as bytes, as on the binary
            // protocol, instead of failing the query.
            Err(_) if !Self::is_known_column_type(col.column_type) => {
                Ok(MySqlValue::Bytes(data.to_vec()))
            }
            Err(e) => Err(MySqlError::Protocol(format!("invalid UTF-8: {e}"))),
        }
    }

    /// The types in [`column_type`]: 0 to 13, 15, 16 and 245 to 255.
    #[inline]
    const fn is_known_column_type(column_type: u8) -> bool {
        matches!(column_type, 0..=13 | 15 | 16 | 245..=255)
    }

    #[inline]
    fn is_binary_payload_column(col: &MySqlColumn) -> bool {
        matches!(
            col.column_type,
            column_type::MYSQL_TYPE_GEOMETRY | column_type::MYSQL_TYPE_BIT
        ) || (col.charset == MYSQL_BINARY_CHARSET_ID
            && Self::is_string_like_column_type(col.column_type))
    }

    #[inline]
    const fn is_string_like_column_type(column_type: u8) -> bool {
        matches!(
            column_type,
            column_type::MYSQL_TYPE_VARCHAR
                | column_type::MYSQL_TYPE_VAR_STRING
                | column_type::MYSQL_TYPE_STRING
                | column_type::MYSQL_TYPE_TINY_BLOB
                | column_type::MYSQL_TYPE_MEDIUM_BLOB
                | column_type::MYSQL_TYPE_LONG_BLOB
                | column_type::MYSQL_TYPE_BLOB
        )
    }

    /// Execute a command (DEPRECATED — use [`Self::execute_static_sql`] for
    /// trusted-literal SQL or the prepared-statement APIs for parameterized
    /// commands).
    ///
    /// See [`Self::execute_static_sql`] for the same implementation under the
    /// explicit-opt-in name (br-asupersync-0fxbp6).
    #[deprecated(
        since = "0.3.2",
        note = "use execute_static_sql for trusted-literal SQL or the prepared-statement APIs for parameterized commands (br-asupersync-0fxbp6)"
    )]
    pub async fn execute(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        self.execute_unchecked_internal(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) command
    /// (INSERT, UPDATE, DELETE) and return affected rows.
    ///
    /// # Security
    ///
    /// **This function performs NO parameterization.** The `sql` string is
    /// sent directly to the server as a `COM_QUERY`. Concatenating untrusted
    /// input into `sql` is a classic SQL injection vector.
    ///
    /// Use this only for static literals (`"START TRANSACTION"`, `"COMMIT"`,
    /// `"ROLLBACK"`, schema migrations from version-controlled files, etc.)
    /// or values you fully control. For anything derived from external
    /// input, use the prepared-statement APIs.
    ///
    /// If a previous transaction was dropped without commit/rollback,
    /// an implicit ROLLBACK is issued first.
    ///
    /// SECURITY: Made private to prevent SQL injection attacks. Use prepared statements
    /// for dynamic queries or specific safe wrapper methods for static literals.
    async fn execute_unchecked_internal(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        // SECURITY: Validate SQL for potential injection patterns
        if let Err(injection_error) = self.validate_sql_security(sql) {
            return Outcome::Err(injection_error);
        }
        self.execute_sql_exchange(cx, sql)
            .await
            .map(|result| result.affected_rows)
    }

    /// The COM_QUERY exchange behind [`Self::execute_static_sql`] (after its
    /// SQL heuristic) and [`Self::execute_trusted_sql`] (which has none).
    async fn execute_sql_exchange(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<MySqlExecResult, MySqlError> {
        self.execute_sql_exchange_impl(cx, sql, None).await
    }

    /// Managed transaction completion must receive one idle OK response.
    /// Ordinary caller-supplied SQL retains its result-set behavior. A valid
    /// server error also retains the normal in-sync recovery/retry path.
    async fn execute_idle_session_control(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<(), MySqlError> {
        self.execute_sql_exchange_impl(cx, sql, Some(MySqlTransactionControl::Idle))
            .await
            .map(|_| ())
    }

    /// START must establish an active transaction before a guard or callback
    /// can own it (br-asupersync-2oh2u.6.5). A server ERR remains a refusal,
    /// while malformed or interrupted acknowledgements cannot admit a body.
    async fn execute_active_transaction_control(
        &mut self,
        cx: &Cx,
        sql: &str,
        read_only: Option<bool>,
    ) -> Outcome<(), MySqlError> {
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.validate_sql_security(sql) {
            return Outcome::Err(error);
        }
        self.execute_sql_exchange_impl(cx, sql, Some(MySqlTransactionControl::Active { read_only }))
            .await
            .map(|_| ())
    }

    async fn execute_sql_exchange_impl(
        &mut self,
        cx: &Cx,
        sql: &str,
        control: Option<MySqlTransactionControl>,
    ) -> Outcome<MySqlExecResult, MySqlError> {
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        if let Err(error) = self.forget_prepared_statements_before(cx, sql).await {
            return outcome_from_error(error);
        }
        // br-asupersync-22i5tn: mark query_in_flight for the duration
        // of the wire exchange. See `query_unchecked` for the
        // rationale. Delegates to `_inner` so the flag-clear runs on
        // every return path.
        let was_closed_at_entry = self.inner.closed;
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let apply_outcome = if Self::is_session_control_statement(sql) {
            Outcome::Ok(())
        } else {
            self.apply_statement_timeout(cx).await
        };
        let result = match apply_outcome {
            Outcome::Ok(()) => self.execute_unchecked_inner_impl(cx, sql, control).await,
            Outcome::Err(err) => Outcome::Err(err),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        };
        // br-asupersync-server-stack-hardening-eeexl1.1.2: see
        // `query_unchecked_internal` — drain-phase KILL QUERY before the
        // Cancelled outcome resolves.
        if matches!(result, Outcome::Cancelled(_))
            && self.inner.closed
            && !was_closed_at_entry
            && !Self::is_session_control_statement(sql)
        {
            self.wire_cancel_in_drain(cx).await;
        }
        if control.is_some() && self.inner.closed {
            // Retire an interrupted or malformed control exchange even if the
            // caller keeps the connection. A checkpoint before any exchange
            // and an ordinary server ERR leave `closed` false and preserve
            // the existing rollback/retry behavior.
            self.mark_unusable_after_cleanup_failure();
        }
        self.inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        result
    }

    async fn execute_unchecked_inner_impl(
        &mut self,
        cx: &Cx,
        sql: &str,
        control: Option<MySqlTransactionControl>,
    ) -> Outcome<MySqlExecResult, MySqlError> {
        let starting_transaction = matches!(control, Some(MySqlTransactionControl::Active { .. }));
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }

        if let Err(e) = self.drain_abandoned_transaction(cx).await {
            return outcome_from_error(e);
        }

        // Send COM_QUERY
        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_QUERY);
        buf.write_bytes(sql.as_bytes());
        let packet = buf.build_packet();

        // Mark closed before the protocol exchange so that if this future is
        // dropped mid-write or mid-read (e.g. by task cancellation), the
        // connection stays closed and prevents protocol desynchronization.
        self.inner.closed = true;
        if starting_transaction {
            // No guard exists until START is acknowledged. Retain its debt
            // if this future is dropped after writing any part of the request.
            self.inner.needs_rollback = true;
        }

        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            return outcome_from_error(e);
        }
        self.inner.sequence = packet.next_sequence;

        // Read response
        let (data, seq) = match self.read_packet(Some(cx)).await {
            Ok(p) => p,
            Err(e) => return outcome_from_error(e),
        };
        self.inner.sequence = seq.wrapping_add(1);

        if data.is_empty() {
            return Outcome::Err(MySqlError::Protocol("empty execute response".to_string()));
        }

        if control.is_some() && !matches!(data[0], 0x00 | 0xFF) {
            return Outcome::Err(MySqlError::Protocol(format!(
                "unexpected response to {sql}: expected a transaction-control OK packet"
            )));
        }

        let multi_result_session = self.inner.capabilities
            & (capability::CLIENT_MULTI_RESULTS | capability::CLIENT_PS_MULTI_RESULTS)
            != 0;
        if multi_result_session && !matches!(data[0], 0x00 | 0xFF) {
            // Only internal single-status setup uses this path on the isolated
            // multi-result session. A row set cannot complete that exchange.
            return Outcome::Err(MySqlError::Protocol(
                "unexpected row set for multi-result session setup".to_string(),
            ));
        }

        match data[0] {
            0x00 => {
                // OK packet
                match Self::parse_ok_packet(&data) {
                    Ok(ok) => {
                        if let Some(control) = control
                            && let Err(error) =
                                Self::validate_transaction_control_ok(&ok, sql, control)
                        {
                            return Outcome::Err(error);
                        }
                        self.inner.status_flags = ok.status_flags;
                        if multi_result_session && ok.status_flags & 0x0008 != 0 {
                            return Outcome::Err(MySqlError::Protocol(
                                "unexpected additional results for multi-result session setup"
                                    .to_string(),
                            ));
                        }
                        if starting_transaction {
                            self.inner.needs_rollback = false;
                        }
                        self.inner.closed = false;
                        Outcome::Ok(MySqlExecResult {
                            affected_rows: ok.affected_rows,
                            last_insert_id: ok.last_insert_id,
                        })
                    }
                    Err(e) => {
                        // Preserve legacy behavior. The opt-in profile must
                        // prove the final status before clearing its poison.
                        self.inner.closed = multi_result_session || control.is_some();
                        Outcome::Err(e)
                    }
                }
            }
            0xFF => {
                // ERR packet
                let err = Self::parse_error(&data);
                if matches!(&err, MySqlError::Server { .. }) {
                    if starting_transaction {
                        // ERR carries no status update. A refusal from idle
                        // needs no compensating ROLLBACK before a begin retry;
                        // retain any pre-existing active transaction instead.
                        self.inner.needs_rollback = self.inner.status_flags & 0x2001 != 0;
                    }
                    self.inner.closed = false;
                }
                Outcome::Err(err)
            }
            0xFB => Outcome::Err(MySqlError::Protocol(
                "LOAD DATA LOCAL INFILE request rejected: client local infile is disabled by default"
                    .to_string(),
            )),
            _ => {
                // Result set - consume it and return 0 affected rows
                match self.read_result_set(cx, &data).await {
                    Ok(_) => {
                        self.inner.closed = false;
                        Outcome::Ok(MySqlExecResult {
                            affected_rows: 0,
                            last_insert_id: 0,
                        })
                    }
                    Err(MySqlError::Cancelled(r)) => Outcome::Cancelled(r),
                    Err(e) => outcome_from_error(e),
                }
            }
        }
    }

    /// Begin a transaction.
    pub async fn begin(&mut self, cx: &Cx) -> Outcome<MySqlTransaction<'_>, MySqlError> {
        trace_database_transaction(cx, "mysql", "begin", "start");
        match self
            .execute_active_transaction_control(cx, "START TRANSACTION", None)
            .await
        {
            // Reserve the obligation only after START TRANSACTION succeeds:
            // an ObligationToken is a drop bomb, so reserving before a fallible
            // begin would panic on the error/cancel paths.
            Outcome::Ok(_) => {
                trace_database_transaction(cx, "mysql", "begin", "ok");
                let read_only = self.inner.status_flags & 0x2000 != 0;
                Outcome::Ok(MySqlTransaction {
                    conn: self,
                    finished: false,
                    isolation_level: None,
                    read_only,
                    obligation: reserve_transaction_obligation(cx),
                })
            }
            Outcome::Err(e) => {
                trace_database_transaction(cx, "mysql", "begin", "err");
                outcome_from_error(e)
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "mysql", "begin", "cancelled");
                Outcome::Cancelled(r)
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "mysql", "begin", "panicked");
                Outcome::Panicked(p)
            }
        }
    }

    /// Read the session isolation level. MariaDB before 11.1 and MySQL
    /// before 5.7.20 have no `transaction_isolation` variable (ERR 1193,
    /// unknown system variable) and report the level as `tx_isolation`.
    async fn read_session_isolation(&mut self, cx: &Cx) -> Outcome<Vec<MySqlRow>, MySqlError> {
        match self
            .query_unchecked_internal(cx, "SELECT @@SESSION.transaction_isolation AS isolation")
            .await
        {
            Outcome::Err(MySqlError::Server { code: 1193, .. }) => {
                self.query_unchecked_internal(cx, "SELECT @@SESSION.tx_isolation AS isolation")
                    .await
            }
            other => other,
        }
    }

    /// br-asupersync-rsifm3 — Begin a transaction with explicit isolation
    /// level and read-only configuration.
    ///
    /// Reads the session isolation level, sends
    /// `SET SESSION TRANSACTION ISOLATION LEVEL <level>`, then
    /// `START TRANSACTION [READ ONLY|READ WRITE]`, and verifies
    /// `@@SESSION.transaction_isolation` reports the requested level.
    /// MySQL/MariaDB do not support setting the level inside the START
    /// TRANSACTION statement itself, so this is several round-trips.
    ///
    /// The SESSION form is used deliberately: the next-transaction form
    /// (`SET TRANSACTION ...` without `SESSION`) never changes
    /// `@@SESSION.transaction_isolation`, so the verification could only
    /// pass when the requested level equalled the session default (found
    /// against MySQL 8.0 by the real-server suite). The previous session
    /// level is restored when the transaction ends: on commit, rollback, or
    /// the implicit rollback of an abandoned transaction.
    ///
    /// On failure of the `SET SESSION` half, no transaction is started and
    /// the connection state is unchanged.
    ///
    /// A verification failure drives rollback and session restoration before
    /// returning the original error. After cancellation, that cleanup has at
    /// most 500ms (or the configured connect timeout, when smaller) and a
    /// 32-poll masking budget. Unresponsive or invalid cleanup replies retire
    /// the connection. Healthy, uncancelled cleanup has no additional timeout.
    pub async fn begin_with_isolation(
        &mut self,
        cx: &Cx,
        level: IsolationLevel,
        read_only: bool,
    ) -> Outcome<MySqlTransaction<'_>, MySqlError> {
        trace_database_transaction(cx, "mysql", "begin_with_isolation", "start");
        // Read the session level first so it can be restored when the
        // transaction ends. `SET TRANSACTION ISOLATION LEVEL X` (the
        // next-transaction form) leaves `@@SESSION.transaction_isolation`
        // untouched on MySQL 8 and MariaDB, so the verification below could
        // only ever pass when `level` equalled the session default. Setting
        // the SESSION level makes the verification meaningful; the previous
        // level is put back on commit/rollback/abandon-drain.
        let previous_level = match self.read_session_isolation(cx).await {
            Outcome::Ok(rows) => rows
                .first()
                .and_then(|r| r.get_str("isolation").ok())
                .and_then(IsolationLevel::from_server_string),
            Outcome::Err(e) => {
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "err");
                return outcome_from_error(e);
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "cancelled");
                return Outcome::Cancelled(r);
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "panicked");
                return Outcome::Panicked(p);
            }
        };
        let set_sql = format!("SET SESSION TRANSACTION ISOLATION LEVEL {level}");
        match self.execute_unchecked_internal(cx, &set_sql).await {
            Outcome::Ok(_) => {}
            Outcome::Err(e) => {
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "err");
                return outcome_from_error(e);
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "cancelled");
                return Outcome::Cancelled(r);
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "panicked");
                return Outcome::Panicked(p);
            }
        }
        // From here on the session level differs from what the caller had;
        // every exit path must run through a restore (explicit, or via the
        // abandoned-transaction drain).
        self.inner.session_isolation_restore = previous_level.filter(|prev| *prev != level);
        let access_mode = if read_only { "READ ONLY" } else { "READ WRITE" };
        let start_sql = format!("START TRANSACTION {access_mode}");
        match self
            .execute_active_transaction_control(cx, &start_sql, Some(read_only))
            .await
        {
            Outcome::Ok(_) => {}
            Outcome::Err(e) => {
                self.restore_session_isolation(cx).await;
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "err");
                return outcome_from_error(e);
            }
            Outcome::Cancelled(r) => {
                self.restore_session_isolation(cx).await;
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "cancelled");
                return Outcome::Cancelled(r);
            }
            Outcome::Panicked(p) => {
                self.restore_session_isolation(cx).await;
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "panicked");
                return Outcome::Panicked(p);
            }
        }

        // br-asupersync-dvgvcu — verify the server actually applied
        // the requested isolation level. `SET TRANSACTION ISOLATION
        // LEVEL X` can be silently overridden by server-side
        // configuration (super_read_only, replication mode, certain
        // permission downgrades) — without this verify a caller that
        // requests SERIALIZABLE could be silently transacting at
        // REPEATABLE READ or worse, breaking correctness assumptions
        // for read-modify-write workloads.
        let observed_level = match self.read_session_isolation(cx).await {
            Outcome::Ok(rows) => match rows
                .first()
                .and_then(|r| r.get_str("isolation").ok())
                .map(str::to_string)
            {
                Some(s) => s,
                None => {
                    // Verification query returned no usable row —
                    // roll back and surface as mismatch with empty
                    // observed value so the caller sees the silent
                    // failure mode.
                    self.rollback_isolated_begin_or_mark(cx).await;
                    trace_database_transaction(cx, "mysql", "begin_with_isolation", "err");
                    return Outcome::Err(MySqlError::IsolationLevelMismatch {
                        requested: level,
                        observed: String::new(),
                    });
                }
            },
            Outcome::Err(e) => {
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "err");
                return outcome_from_error(e);
            }
            Outcome::Cancelled(r) => {
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "cancelled");
                return Outcome::Cancelled(r);
            }
            Outcome::Panicked(p) => {
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "panicked");
                return Outcome::Panicked(p);
            }
        };

        match IsolationLevel::from_server_string(&observed_level) {
            Some(parsed) if parsed == level => {
                let obligation = reserve_transaction_obligation(cx);
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "ok");
                Outcome::Ok(MySqlTransaction {
                    conn: self,
                    finished: false,
                    isolation_level: Some(level),
                    read_only,
                    obligation,
                })
            }
            _ => {
                // Mismatch — roll back the in-flight transaction
                // before returning so the connection is clean.
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "mysql", "begin_with_isolation", "err");
                Outcome::Err(MySqlError::IsolationLevelMismatch {
                    requested: level,
                    observed: observed_level,
                })
            }
        }
    }

    /// br-asupersync-9g47af — once `START TRANSACTION` succeeds, any verification
    /// failure must either return the connection to idle or mark it for orphan
    /// cleanup before the caller can reuse it.
    /// Puts the session isolation level back to what it was before
    /// `begin_with_isolation` changed it. A restore failure leaves the
    /// session at an unexpected level, so the connection is marked for
    /// orphan cleanup rather than reused silently.
    async fn restore_session_isolation(&mut self, cx: &Cx) {
        let Some(previous) = self.inner.session_isolation_restore.take() else {
            return;
        };
        let restore_sql = format!("SET SESSION TRANSACTION ISOLATION LEVEL {previous}");
        match self.execute_idle_session_control(cx, &restore_sql).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => {
                self.mark_unusable_after_cleanup_failure();
                cx.trace(&format!(
                    "restoring the session isolation level failed; marking connection for orphan cleanup: {err:?}"
                ));
            }
            Outcome::Cancelled(reason) => {
                self.mark_unusable_after_cleanup_failure();
                cx.trace(&format!(
                    "restoring the session isolation level was cancelled; marking connection for orphan cleanup: {reason}"
                ));
            }
            Outcome::Panicked(_) => {
                self.mark_unusable_after_cleanup_failure();
                cx.trace(
                    "restoring the session isolation level panicked; marking connection for orphan cleanup",
                );
            }
        }
    }

    fn transaction_cleanup_grace(&self) -> std::time::Duration {
        const CANCEL_CLEANUP_GRACE: std::time::Duration = std::time::Duration::from_millis(500);
        self.options
            .as_ref()
            .and_then(|target| target.options.connect_timeout)
            .map_or(CANCEL_CLEANUP_GRACE, |bound| {
                bound.min(CANCEL_CLEANUP_GRACE)
            })
    }

    async fn rollback_isolated_begin_or_mark(&mut self, cx: &Cx) {
        let cleanup_grace = self.transaction_cleanup_grace();
        let result =
            crate::database::transaction::run_transaction_cleanup(cx, cleanup_grace, async {
                let result = self
                    .execute_idle_session_control(cx, "ROLLBACK AND NO CHAIN NO RELEASE")
                    .await;
                if result.is_ok() {
                    // Both acknowledgements belong to this cleanup. Restoring
                    // outside the mask would discard a healthy session merely
                    // because its owning begin was cancelled during rollback.
                    self.restore_session_isolation(cx).await;
                }
                result
            })
            .await;
        match result {
            Some(Outcome::Ok(_)) => {}
            Some(Outcome::Err(err)) => {
                self.mark_unusable_after_cleanup_failure();
                cx.trace(&format!(
                    "begin_with_isolation cleanup rollback failed; marking connection for orphan cleanup: {:?}",
                    err
                ));
            }
            Some(Outcome::Cancelled(reason)) => {
                self.mark_unusable_after_cleanup_failure();
                cx.trace(&format!(
                    "begin_with_isolation cleanup rollback was cancelled; marking connection for orphan cleanup: {reason}"
                ));
            }
            Some(Outcome::Panicked(_)) => {
                self.mark_unusable_after_cleanup_failure();
                cx.trace(
                    "begin_with_isolation cleanup rollback panicked; marking connection for orphan cleanup",
                );
            }
            None => {
                // The unanswered exchange has been dropped before retiring
                // the retained socket. Its rollback debt cannot be forgiven.
                self.mark_unusable_after_cleanup_failure();
                self.inner
                    .query_in_flight
                    .store(false, std::sync::atomic::Ordering::Release);
                cx.trace("begin_with_isolation cleanup grace expired; retiring connection");
            }
        }
        // Publish the original verification outcome through ordinary
        // Cx::spawn even when cancellation arrived during masked cleanup.
        if cx.is_cancel_requested() {
            let _ = cx.checkpoint();
        }
    }

    fn mark_unusable_after_cleanup_failure(&mut self) {
        self.inner.needs_rollback = true;
        self.inner.closed = true;
        let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
    }

    /// Ping the server.
    pub async fn ping(&mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        let result = self.ping_inner(cx).await;
        if matches!(result, Outcome::Cancelled(_)) && self.inner.closed {
            // PING has no server query to kill, but a partial exchange must
            // close promptly even when the caller retains the poisoned handle.
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
        }
        result
    }

    async fn ping_inner(&mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }

        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_PING);
        let packet = buf.build_packet();

        self.inner.closed = true;

        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            return outcome_from_error(e);
        }
        self.inner.sequence = packet.next_sequence;

        let (data, seq) = match self.read_packet(Some(cx)).await {
            Ok(p) => p,
            Err(e) => return outcome_from_error(e),
        };
        self.inner.sequence = seq.wrapping_add(1);

        match data.first() {
            Some(0x00) => match Self::parse_ok_packet(&data) {
                Ok(ok) => {
                    self.inner.status_flags = ok.status_flags;
                    self.inner.closed = false;
                    Outcome::Ok(())
                }
                Err(e) => {
                    self.inner.closed = false;
                    Outcome::Err(e)
                }
            },
            Some(0xFF) => {
                let err = Self::parse_error(&data);
                if matches!(&err, MySqlError::Server { .. }) {
                    self.inner.closed = false;
                }
                Outcome::Err(err)
            }
            _ => Outcome::Err(MySqlError::Protocol("unexpected ping response".to_string())),
        }
    }

    /// Get the server version string.
    #[must_use]
    pub fn server_version(&self) -> &str {
        &self.inner.server_version
    }

    /// Get the connection ID.
    #[must_use]
    pub fn connection_id(&self) -> u32 {
        self.inner.connection_id
    }

    /// Check if the connection is in a transaction.
    #[must_use]
    pub fn in_transaction(&self) -> bool {
        self.inner.status_flags & 0x0001 != 0 // SERVER_STATUS_IN_TRANS
    }

    /// ERR packets contain no transaction status. Share the same reconciliation
    /// across collected statements and transaction-owned streaming operations.
    async fn reconcile_transaction_server_error(
        &mut self,
        cx: &Cx,
        finished: &mut bool,
        error: &MySqlError,
    ) {
        let MySqlError::Server { code, .. } = error else {
            return;
        };
        if self.inner.closed {
            // A failed cursor/upload or partial exchange already retired its
            // transport. Never append a status probe to that dirty response.
            self.inner.needs_rollback = true;
            return;
        }
        if *code == 1213 {
            // Preserve the existing deadlock error shape: check_open reports
            // that the server ended the transaction, rather than a local end.
            self.inner.status_flags &= !0x0001; // SERVER_STATUS_IN_TRANS
            return;
        }

        // Keep the rollback fence armed across the probe. If it is dropped
        // after writing, ping also leaves the transport closed. No observer
        // can mistake the old IN_TRANS bit for current server evidence.
        let rollback_required = self.inner.needs_rollback;
        self.inner.needs_rollback = true;
        if matches!(self.ping(cx).await, Outcome::Ok(())) {
            self.inner.needs_rollback = rollback_required;
            if !self.in_transaction() {
                *finished = true;
                self.restore_session_isolation(cx).await;
            }
        } else {
            // Even a framed ERR or malformed OK leaves the server's state
            // unverified. Preserve the statement error, but retire this
            // session instead of granting reuse on its cached status flags.
            self.mark_unusable_after_cleanup_failure();
        }
    }

    fn autocommit_enabled(&self) -> bool {
        self.inner.status_flags & 0x0002 != 0 // SERVER_STATUS_AUTOCOMMIT
    }

    /// Whether the session's autocommit mode differs from the one it had when
    /// the connection was established. A borrower that ran
    /// `SET autocommit = 0` would otherwise leave the next borrower's
    /// acknowledged writes in an implicit transaction, rolled back when that
    /// connection is discarded.
    fn autocommit_changed(&self) -> bool {
        self.autocommit_enabled() != self.inner.connect_autocommit
    }

    /// Advance the logical prepared-statement epoch for pooled reuse.
    fn invalidate_prepared_statements_for_pool_return(&mut self) {
        self.inner.prepared_statement_epoch = self.inner.prepared_statement_epoch.wrapping_add(1);
    }

    async fn capture_pool_session_baseline(&mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        // Capture before the first borrower can change any session variable.
        // In particular, do not infer a charset name from a collation ID:
        // supported collations differ across MySQL and MariaDB versions.
        let original_row_limit = self.inner.max_result_rows;
        self.inner.max_result_rows = 1;
        let baseline = self
            .query_unchecked_inner_impl(cx, POOL_SESSION_BASELINE_SQL)
            .await;
        self.inner.max_result_rows = original_row_limit;
        let rows = match baseline {
            Outcome::Ok(rows) => rows,
            other => {
                self.mark_unusable_after_cleanup_failure();
                return other.map(|_| ());
            }
        };
        if self.inner.status_flags & 0x0009 != 0 {
            self.mark_unusable_after_cleanup_failure();
            return Outcome::Err(MySqlError::Protocol(
                "unexpected transaction or extra results in MySQL pool session baseline"
                    .to_string(),
            ));
        }
        match MySqlPoolReset::from_rows(&rows, self.inner.connect_autocommit) {
            Ok(reset) => {
                self.pool_reset = Some(reset);
                Outcome::Ok(())
            }
            Err(error) => {
                self.mark_unusable_after_cleanup_failure();
                Outcome::Err(error)
            }
        }
    }

    /// Finish a reset before any borrower command or cache lookup. This gate
    /// remains active when the pool disables checkout validation.
    async fn reset_pooled_session(&mut self, cx: &Cx) -> Result<(), MySqlError> {
        let Some(reset) = self.pool_reset.as_ref().filter(|reset| reset.pending) else {
            return Ok(());
        };
        let restore_sql = reset.restore_sql.clone();
        if self.inner.closed {
            self.mark_unusable_after_cleanup_failure();
            return Err(MySqlError::ConnectionClosed);
        }
        let Some(database) = self
            .options
            .as_ref()
            .and_then(|target| target.options.database.as_ref())
            .filter(|database| !database.is_empty())
            .cloned()
        else {
            self.mark_unusable_after_cleanup_failure();
            return Err(MySqlError::Protocol(
                "MySQL pool session reset requires an initial database".to_string(),
            ));
        };

        // Poison before the first checkpoint or write. Dropping this future,
        // including reset_and_return, can never recycle a partial exchange.
        // Session reset is not a user query and must not dispatch KILL QUERY.
        self.inner.closed = true;
        let bound = self
            .options
            .as_ref()
            .and_then(|target| target.options.connect_timeout)
            .unwrap_or(MYSQL_CONNECT_TIMEOUT);
        let result = match crate::time::timeout(
            cx.now(),
            bound,
            self.reset_pooled_session_inner(cx, &restore_sql, &database),
        )
        .await
        {
            Ok(result) => result,
            // Timeout can win before the socket future is repolled. Keep
            // cancellation acknowledgement and precedence at that boundary.
            Err(_) => Err(match io_cancel_reason(Some(cx)) {
                Some(reason) => MySqlError::Cancelled(reason),
                None => MySqlError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MySQL pool session reset timed out",
                )),
            }),
        };
        if let Err(error) = result {
            self.mark_unusable_after_cleanup_failure();
            return Err(error);
        }

        // COM_RESET_CONNECTION destroyed these server handles. Closing their
        // old numeric IDs now could close a newly allocated statement instead.
        drop(self.inner.prepared_cache.clear_returning_ids());
        self.inner.applied_max_execution_time_ms = None;
        self.inner.max_execution_time_uncertain = false;
        self.inner.session_isolation_restore = None;
        self.inner.needs_rollback = false;
        self.pool_reset
            .as_mut()
            .expect("reset baseline remains present")
            .pending = false;
        self.inner.closed = false;
        Ok(())
    }

    async fn reset_pooled_session_inner(
        &mut self,
        cx: &Cx,
        restore_sql: &str,
        database: &str,
    ) -> Result<(), MySqlError> {
        if cx.checkpoint().is_err() {
            return Err(MySqlError::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            ));
        }
        self.pool_reset_command_expect_ok(cx, command::COM_RESET_CONNECTION, &[], "session reset")
            .await?;
        self.pool_reset_command_expect_ok(
            cx,
            command::COM_QUERY,
            restore_sql.as_bytes(),
            "session charset restore",
        )
        .await?;
        // RESET does not restore the initially selected database. Use the
        // protocol command, so arbitrary configured database names stay data.
        self.pool_reset_command_expect_ok(
            cx,
            command::COM_INIT_DB,
            database.as_bytes(),
            "session database restore",
        )
        .await?;
        if self.autocommit_changed() {
            return Err(MySqlError::Protocol(
                "MySQL pool session reset did not restore autocommit".to_string(),
            ));
        }
        // A cancel arriving with the final response is still acknowledged.
        // Refuse reuse if cancellation interrupted this ownership boundary.
        if cx.checkpoint().is_err() {
            return Err(MySqlError::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            ));
        }
        Ok(())
    }

    async fn pool_reset_command_expect_ok(
        &mut self,
        cx: &Cx,
        command: u8,
        body: &[u8],
        what: &str,
    ) -> Result<(), MySqlError> {
        let mut packet = PacketBuffer::new();
        packet.set_sequence(0);
        packet.write_byte(command);
        packet.write_bytes(body);
        let packet = packet.build_packet();
        self.write_all(Some(cx), &packet.bytes).await?;
        self.inner.sequence = packet.next_sequence;
        let (data, sequence) = self.read_packet(Some(cx)).await?;
        self.inner.sequence = sequence.wrapping_add(1);
        match data.first() {
            Some(0x00) => {
                let ok = Self::parse_ok_packet(&data)?;
                Self::validate_idle_session_ok(&ok, what)?;
                self.inner.status_flags = ok.status_flags;
                Ok(())
            }
            Some(0xFF) => Err(Self::parse_error(&data)),
            _ => Err(MySqlError::Protocol(format!(
                "unexpected response to {what}"
            ))),
        }
    }

    /// `USE` and a `SET` of sql_mode change what a prepared statement means:
    /// MySQL binds a statement to the default database and the parse-time
    /// sql_mode in effect when it was prepared, and re-binds neither later.
    fn statement_rebinds_prepared_statements(sql: &str) -> bool {
        // The verb is read past leading `/* */`, `-- ` and `#` comments and
        // inside a `/*! */` version comment, whose text MySQL runs. Trusted
        // SQL skips the static check that refused comments, and a
        // comment-prefixed `USE` kept the cache, so statements prepared for
        // the old database kept reaching it. A comment that never ends clears
        // the cache (fail closed). The helper sits below the line-pinned code
        // (br-asupersync-qml5yb).
        mysql_statement_rebinds_prepared_statements(sql)
    }

    /// Before a statement that re-binds prepared statements, empty the
    /// prepared-statement cache and close its statements. Otherwise
    /// `prepare` would keep returning a statement bound to the previous
    /// database, and its reads and writes would silently reach that
    /// database's tables: after a `USE` on the same checkout, or for the
    /// next pooled tenant.
    async fn forget_prepared_statements_before(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Result<(), MySqlError> {
        if !Self::statement_rebinds_prepared_statements(sql) {
            return Ok(());
        }
        for statement_id in self.inner.prepared_cache.clear_returning_ids() {
            self.close_prepared_statement_id(cx, statement_id).await?;
        }
        Ok(())
    }

    /// After a prepared statement that re-binds the others ran (a prepared
    /// `SET sql_mode`), close every other cached statement, as
    /// [`Self::forget_prepared_statements_before`] does for the text paths.
    /// The statement that ran stays cached and open (br-asupersync-i5e6x9).
    async fn forget_prepared_statements_after(
        &mut self,
        cx: &Cx,
        statement_id: u32,
    ) -> Result<(), MySqlError> {
        if !self.inner.prepared_cache.rebinds(statement_id) {
            return Ok(());
        }
        for other in self
            .inner
            .prepared_cache
            .clear_except_returning_ids(statement_id)
        {
            self.close_prepared_statement_id(cx, other).await?;
        }
        Ok(())
    }

    /// Returns prepared-statement cache effectiveness counters for this
    /// connection (br-asupersync-server-stack-hardening-eeexl1.5).
    #[must_use]
    pub fn prepared_cache_stats(&self) -> MySqlPreparedCacheStats {
        self.inner.prepared_cache.stats()
    }

    /// Close the connection.
    pub async fn close(&mut self) -> Result<(), MySqlError> {
        if self.inner.closed {
            return Ok(());
        }

        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_QUIT);
        let packet = buf.build_packet();
        let _ = self.write_all(None, &packet.bytes).await;

        let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
        self.inner.closed = true;
        Ok(())
    }

    /// Prepare a statement for later execution.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let stmt = conn.prepare(cx, "SELECT id FROM users WHERE active = ?").await?;
    /// let rows1 = conn.query_prepared(cx, &stmt, &[&true]).await?;
    /// let rows2 = conn.query_prepared(cx, &stmt, &[&false]).await?;
    /// ```
    pub async fn prepare(&mut self, cx: &Cx, sql: &str) -> Outcome<MySqlStatement, MySqlError> {
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let result = self.prepare_inner(cx, sql).await;
        if matches!(result, Outcome::Cancelled(_)) && self.inner.closed {
            self.wire_cancel_in_drain(cx).await;
        }
        self.inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        result
    }

    async fn prepare_inner(&mut self, cx: &Cx, sql: &str) -> Outcome<MySqlStatement, MySqlError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }

        if let Err(e) = self.drain_abandoned_transaction(cx).await {
            return outcome_from_error(e);
        }

        if let Some(cached) = self.inner.prepared_cache.get_and_touch(
            sql,
            self.inner.connection_id,
            self.inner.prepared_statement_epoch,
        ) {
            return Outcome::Ok(cached);
        }

        // Build COM_STMT_PREPARE packet
        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_STMT_PREPARE);
        buf.write_bytes(sql.as_bytes());
        let packet = buf.build_packet();

        // Mark closed before the protocol exchange to prevent desync on cancel
        self.inner.closed = true;

        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            return outcome_from_error(e);
        }
        self.inner.sequence = packet.next_sequence;

        // Read prepare response
        let (response_data, seq) = match self.read_packet(Some(cx)).await {
            Ok((data, seq)) => (data, seq),
            Err(e) => return outcome_from_error(e),
        };
        self.inner.sequence = seq.wrapping_add(1);

        if response_data.is_empty() {
            return Outcome::Err(MySqlError::InvalidPacket("Empty prepare response".into()));
        }

        // Check for error response
        if response_data[0] == 0xff {
            let err = Self::parse_error(&response_data);
            if matches!(&err, MySqlError::Server { .. }) {
                self.inner.closed = false;
            }
            return Outcome::Err(err);
        }

        // Parse prepare OK response
        if response_data[0] != 0x00 {
            return Outcome::Err(MySqlError::InvalidPacket("Invalid prepare response".into()));
        }

        if response_data.len() < 12 {
            return Outcome::Err(MySqlError::InvalidPacket(
                "Prepare response too short".into(),
            ));
        }

        let parsed_header = (|| {
            let mut reader = PacketReader::new(&response_data[1..]);
            let statement_id = reader.read_u32_le()?;
            let column_count = reader.read_u16_le()?;
            let param_count = reader.read_u16_le()?;
            let _reserved = reader.read_byte()?; // Should be 0x00
            let _warning_count = reader.read_u16_le()?;
            Ok((statement_id, column_count, param_count))
        })();
        let (statement_id, column_count, param_count) = match parsed_header {
            Ok(header) => header,
            Err(e) => {
                return outcome_from_error(e);
            }
        };
        let expects_metadata_eof = Self::expects_metadata_eof(self.inner.capabilities);

        // Read parameter metadata if any
        let mut params = Vec::new();
        if param_count > 0 {
            for _ in 0..param_count {
                let (param_data, seq) = match self.read_packet(Some(cx)).await {
                    Ok((data, seq)) => (data, seq),
                    Err(e) => return outcome_from_error(e),
                };
                self.inner.sequence = seq.wrapping_add(1);

                let param = match Self::parse_column_definition(&param_data) {
                    Ok(column) => column,
                    Err(e) => return outcome_from_error(e),
                };
                params.push(param);
            }

            if expects_metadata_eof {
                if let Err(e) = self.read_metadata_eof(cx, "parameters").await {
                    return outcome_from_error(e);
                }
            }
        }

        // Read column metadata if any
        let mut columns = Vec::new();
        if column_count > 0 {
            for _ in 0..column_count {
                let (col_data, seq) = match self.read_packet(Some(cx)).await {
                    Ok((data, seq)) => (data, seq),
                    Err(e) => return outcome_from_error(e),
                };
                self.inner.sequence = seq.wrapping_add(1);

                let column = match Self::parse_column_definition(&col_data) {
                    Ok(column) => column,
                    Err(e) => return outcome_from_error(e),
                };
                columns.push(column);
            }

            if expects_metadata_eof {
                if let Err(e) = self.read_metadata_eof(cx, "columns").await {
                    return outcome_from_error(e);
                }
            }
        }

        self.inner.closed = false;

        let stmt = MySqlStatement {
            statement_id,
            owner_connection_id: self.inner.connection_id,
            owner_prepared_statement_epoch: self.inner.prepared_statement_epoch,
            owner_origin: Arc::clone(&self.inner.prepared_cache.origin),
            param_count,
            column_count,
            params,
            columns,
        };

        let evicted_statement_id = self
            .inner
            .prepared_cache
            .insert_returning_evicted_id(sql.to_string(), stmt.clone());
        if let Some(statement_id) = evicted_statement_id
            && let Err(err) = self.close_prepared_statement_id(cx, statement_id).await
        {
            return outcome_from_error(err);
        }

        Outcome::Ok(stmt)
    }

    async fn close_prepared_statement_id(
        &mut self,
        cx: &Cx,
        statement_id: u32,
    ) -> Result<(), MySqlError> {
        if self.inner.closed {
            return Err(MySqlError::ConnectionClosed);
        }

        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_STMT_CLOSE);
        buf.write_u32_le(statement_id);
        let packet = buf.build_packet();

        self.inner.closed = true;
        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
            return Err(e);
        }
        self.inner.sequence = 0;
        self.inner.closed = false;
        Ok(())
    }

    /// Execute a prepared statement that returns rows.
    ///
    /// br-asupersync-1cjrtx: drain-parity wrapper — mirrors the
    /// `query_unchecked_internal` pattern so prepared statements get the
    /// same drop-time KILL coverage (br-asupersync-22i5tn) and drain-phase
    /// wire cancel (br-asupersync-server-stack-hardening-eeexl1.1.2) as the
    /// simple-protocol paths. Prepared statements are data statements by
    /// construction, so no control-verb exemption applies here; the killer
    /// connection itself uses the simple protocol and cannot re-enter this
    /// path.
    pub async fn query_prepared(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        let was_closed_at_entry = self.inner.closed;
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let result = self.query_prepared_inner_impl(cx, stmt, params).await;
        if matches!(result, Outcome::Cancelled(_)) && self.inner.closed && !was_closed_at_entry {
            self.wire_cancel_in_drain(cx).await;
        }
        self.inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        result
    }

    fn validate_prepared_statement_owner(&self, stmt: &MySqlStatement) -> Result<(), MySqlError> {
        if stmt.owner_connection_id != self.inner.connection_id {
            return Err(MySqlError::InvalidParameter(format!(
                "prepared statement belongs to connection {} but current connection is {}",
                stmt.owner_connection_id, self.inner.connection_id
            )));
        }
        if stmt.owner_prepared_statement_epoch != self.inner.prepared_statement_epoch {
            return Err(MySqlError::InvalidParameter(format!(
                "prepared statement belongs to pooled checkout epoch {} but current epoch is {}",
                stmt.owner_prepared_statement_epoch, self.inner.prepared_statement_epoch
            )));
        }
        // Wire connection IDs are scoped to one server, and may also be
        // recycled after a disconnect. Matching those IDs and checkout epochs
        // cannot authorize a handle from another physical connection.
        if !Arc::ptr_eq(&stmt.owner_origin, &self.inner.prepared_cache.origin) {
            return Err(MySqlError::InvalidParameter(
                "prepared statement belongs to a different MySQL connection".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate, bind, and start one binary-protocol query. Collecting and
    /// streaming readers share this admission and first-packet boundary.
    async fn start_prepared_query(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<Vec<u8>, MySqlError> {
        self.start_prepared_query_with_flags(cx, stmt, params, 0)
            .await
    }

    async fn start_prepared_query_with_flags(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
        flags: u8,
    ) -> Outcome<Vec<u8>, MySqlError> {
        self.start_prepared_query_with_budget(cx, stmt, params, flags, None)
            .await
    }

    async fn start_prepared_query_with_budget(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
        flags: u8,
        response_bytes: Option<&mut usize>,
    ) -> Outcome<Vec<u8>, MySqlError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }

        if let Err(error) = self.validate_prepared_statement_owner(stmt) {
            return Outcome::Err(error);
        }

        if params.len() != stmt.param_count as usize {
            return Outcome::Err(MySqlError::InvalidParameter(format!(
                "Expected {} parameters, got {}",
                stmt.param_count,
                params.len()
            )));
        }

        if let Err(e) = self.drain_abandoned_transaction(cx).await {
            return outcome_from_error(e);
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Build COM_STMT_EXECUTE packet
        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_STMT_EXECUTE);
        buf.write_u32_le(stmt.statement_id);
        buf.write_byte(flags);
        buf.write_u32_le(1); // iteration count

        if let Err(e) = write_stmt_execute_params(&mut buf, params) {
            return outcome_from_error(e);
        }

        let packet = buf.build_packet();

        // Mark closed before the protocol exchange
        self.inner.closed = true;

        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            return outcome_from_error(e);
        }
        self.inner.sequence = packet.next_sequence;

        // Read response
        let (response_data, seq) =
            match self.read_packet_with_budget(Some(cx), response_bytes).await {
                Ok((data, seq)) => (data, seq),
                Err(e) => return outcome_from_error(e),
            };
        self.inner.sequence = seq.wrapping_add(1);

        if response_data.is_empty() {
            return Outcome::Err(MySqlError::InvalidPacket(
                "Empty prepared query response".into(),
            ));
        }

        Outcome::Ok(response_data)
    }

    async fn query_prepared_inner_impl(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        let response_data = match self.start_prepared_query(cx, stmt, params).await {
            Outcome::Ok(response) => response,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        match response_data[0] {
            0x00 => match Self::parse_ok_packet(&response_data) {
                Ok(ok_packet) => {
                    self.inner.status_flags = ok_packet.status_flags;
                    self.inner.closed = false;
                    match self
                        .forget_prepared_statements_after(cx, stmt.statement_id)
                        .await
                    {
                        Ok(()) => Outcome::Ok(Vec::new()),
                        Err(e) => outcome_from_error(e),
                    }
                }
                Err(e) => {
                    self.inner.closed = false;
                    outcome_from_error(e)
                }
            },
            0xFF => {
                let err = Self::parse_error(&response_data);
                if matches!(&err, MySqlError::Server { .. }) {
                    self.inner.closed = false;
                }
                Outcome::Err(err)
            }
            _ => match self.read_binary_result_set(cx, &response_data).await {
                Ok(rows) => {
                    self.inner.closed = false;
                    Outcome::Ok(rows)
                }
                Err(MySqlError::Cancelled(reason)) => Outcome::Cancelled(reason),
                Err(e) => outcome_from_error(e),
            },
        }
    }

    /// Execute a prepared statement that does not return rows.
    ///
    /// br-asupersync-1cjrtx: see [`Self::query_prepared`] — same drain-parity
    /// wrapper (drop-time KILL coverage + drain-phase wire cancel).
    pub async fn execute_prepared(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<u64, MySqlError> {
        self.execute_prepared_result(cx, stmt, params)
            .await
            .map(|result| result.affected_rows)
    }

    /// [`Self::execute_prepared`], returning the generated `AUTO_INCREMENT`
    /// value with the affected rows, so an INSERT learns its new key without
    /// a second `SELECT LAST_INSERT_ID()` round trip.
    pub async fn execute_prepared_result(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlExecResult, MySqlError> {
        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }
        if let Err(error) = self.reset_pooled_session(cx).await {
            return outcome_from_error(error);
        }
        let was_closed_at_entry = self.inner.closed;
        self.inner
            .query_in_flight
            .store(true, std::sync::atomic::Ordering::Release);
        let result = self.execute_prepared_inner_impl(cx, stmt, params).await;
        if matches!(result, Outcome::Cancelled(_)) && self.inner.closed && !was_closed_at_entry {
            self.wire_cancel_in_drain(cx).await;
        }
        self.inner
            .query_in_flight
            .store(false, std::sync::atomic::Ordering::Release);
        result
    }

    async fn execute_prepared_inner_impl(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlExecResult, MySqlError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        if self.inner.closed {
            return Outcome::Err(MySqlError::ConnectionClosed);
        }

        if let Err(error) = self.validate_prepared_statement_owner(stmt) {
            return Outcome::Err(error);
        }

        if params.len() != stmt.param_count as usize {
            return Outcome::Err(MySqlError::InvalidParameter(format!(
                "Expected {} parameters, got {}",
                stmt.param_count,
                params.len()
            )));
        }

        if let Err(e) = self.drain_abandoned_transaction(cx).await {
            return outcome_from_error(e);
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Build COM_STMT_EXECUTE packet (same as query_prepared)
        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_STMT_EXECUTE);
        buf.write_u32_le(stmt.statement_id);
        buf.write_byte(0x00); // flags
        buf.write_u32_le(1); // iteration count

        if let Err(e) = write_stmt_execute_params(&mut buf, params) {
            return outcome_from_error(e);
        }

        let packet = buf.build_packet();

        // Mark closed before the protocol exchange
        self.inner.closed = true;

        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            return outcome_from_error(e);
        }
        self.inner.sequence = packet.next_sequence;

        // Read response
        let (response_data, seq) = match self.read_packet(Some(cx)).await {
            Ok((data, seq)) => (data, seq),
            Err(e) => return outcome_from_error(e),
        };
        self.inner.sequence = seq.wrapping_add(1);

        if response_data.is_empty() {
            return Outcome::Err(MySqlError::InvalidPacket("Empty execute response".into()));
        }

        // Check for error response
        if response_data[0] == 0xff {
            let err = Self::parse_error(&response_data);
            if matches!(&err, MySqlError::Server { .. }) {
                self.inner.closed = false;
            }
            return Outcome::Err(err);
        }

        // Parse OK packet
        if response_data[0] == 0x00 {
            let ok_packet = match Self::parse_ok_packet(&response_data) {
                Ok(packet) => packet,
                Err(e) => {
                    self.inner.closed = false;
                    return outcome_from_error(e);
                }
            };
            self.inner.status_flags = ok_packet.status_flags;
            self.inner.closed = false;
            if let Err(e) = self
                .forget_prepared_statements_after(cx, stmt.statement_id)
                .await
            {
                return outcome_from_error(e);
            }
            return Outcome::Ok(MySqlExecResult {
                affected_rows: ok_packet.affected_rows,
                last_insert_id: ok_packet.last_insert_id,
            });
        }

        Outcome::Err(MySqlError::InvalidPacket(
            "Unexpected execute response".into(),
        ))
    }

    /// Set the maximum number of rows returned from a single result set.
    ///
    /// Default is 1,000,000. Set to `usize::MAX` to disable.
    pub fn set_max_result_rows(&mut self, max: usize) {
        self.inner.max_result_rows = max;
    }

    /// Returns the current max result row limit.
    #[must_use]
    pub fn max_result_rows(&self) -> usize {
        self.inner.max_result_rows
    }

    // ========================================================================
    // Internal helpers
    // ========================================================================

    /// If a prior transaction was dropped without commit/rollback, issue
    /// an implicit ROLLBACK to return the connection to a clean state.
    async fn drain_abandoned_transaction(&mut self, cx: &Cx) -> Result<(), MySqlError> {
        if !self.inner.needs_rollback {
            return Ok(());
        }

        // Mark the connection closed while we perform the rollback.
        // If this future is dropped mid-flight (e.g. by timeout), the connection
        // will remain closed, preventing protocol desynchronization.
        self.inner.closed = true;

        // A session's completion_type can make a bare ROLLBACK start another
        // transaction or disconnect. Recovery owns the entire boundary and
        // must leave this connection idle before admitting the caller's SQL.
        self.raw_query_expect_idle_ok(cx, "ROLLBACK AND NO CHAIN NO RELEASE", "implicit ROLLBACK")
            .await?;
        // The abandoned transaction may have been opened by
        // `begin_with_isolation`; put the session level back before the
        // connection is reused. Keep both debts until all acknowledgements
        // arrive, including if this future is dropped during restoration.
        if let Some(previous) = self.inner.session_isolation_restore {
            let restore_sql = format!("SET SESSION TRANSACTION ISOLATION LEVEL {previous}");
            self.raw_query_expect_idle_ok(cx, &restore_sql, "session isolation restore")
                .await?;
        }
        self.inner.session_isolation_restore = None;
        self.inner.needs_rollback = false;
        self.inner.closed = false;
        Ok(())
    }

    async fn raw_query_expect_idle_ok(
        &mut self,
        cx: &Cx,
        sql: &str,
        what: &str,
    ) -> Result<(), MySqlError> {
        let ok = self.raw_query_expect_ok(cx, sql, what).await?;
        if let Err(error) = Self::validate_idle_session_ok(&ok, what) {
            self.mark_unusable_after_cleanup_failure();
            return Err(error);
        }
        Ok(())
    }

    /// Sends one `COM_QUERY` on the raw stream and requires an OK packet.
    /// Used on cleanup paths under their caller's `Cx`. Any failure
    /// shuts the socket down: the connection stays `closed` and cannot be
    /// reused with a desynchronized protocol state.
    async fn raw_query_expect_ok(
        &mut self,
        cx: &Cx,
        sql: &str,
        what: &str,
    ) -> Result<OkPacket, MySqlError> {
        self.inner.closed = true;
        let mut buf = PacketBuffer::new();
        buf.set_sequence(0);
        buf.write_byte(command::COM_QUERY);
        buf.write_bytes(sql.as_bytes());
        let packet = buf.build_packet();

        if let Err(e) = self.write_all(Some(cx), &packet.bytes).await {
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
            return Err(e);
        }
        self.inner.sequence = packet.next_sequence;

        let (data, seq) = match self.read_packet(Some(cx)).await {
            Ok(res) => res,
            Err(e) => {
                let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                return Err(e);
            }
        };
        self.inner.sequence = seq.wrapping_add(1);

        match data.first() {
            Some(0x00) => {
                let ok = match Self::parse_ok_packet(&data) {
                    Ok(ok) => ok,
                    Err(error) => {
                        let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                        return Err(error);
                    }
                };
                if ok.status_flags & 0x0008 != 0 {
                    // Session-control commands are single-result exchanges,
                    // regardless of negotiated capabilities. Never let unread
                    // setup results become the next query's response.
                    let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                    return Err(MySqlError::Protocol(format!(
                        "unexpected additional results for {what}"
                    )));
                }
                self.inner.status_flags = ok.status_flags;
                Ok(ok)
            }
            Some(0xFF) => {
                let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                Err(Self::parse_error(&data))
            }
            _ => {
                let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                Err(MySqlError::Protocol(format!(
                    "unexpected response to {what}"
                )))
            }
        }
    }

    /// Write data to the stream.
    async fn write_all(&mut self, cx: Option<&Cx>, data: &[u8]) -> Result<(), MySqlError> {
        write_all_to(cx, &mut self.inner.stream, data).await
    }

    /// Read exactly `len` bytes.
    async fn read_exact(&mut self, cx: Option<&Cx>, buf: &mut [u8]) -> Result<(), MySqlError> {
        read_exact_from(cx, &mut self.inner.stream, buf).await
    }

    /// Read a complete packet.
    async fn read_packet(&mut self, cx: Option<&Cx>) -> Result<(Vec<u8>, u8), MySqlError> {
        self.read_packet_with_budget(cx, None).await
    }

    /// Optional response-wide wire budget, charged before allocating each
    /// fragment. Ordinary connections keep their established packet limit.
    async fn read_packet_with_budget(
        &mut self,
        cx: Option<&Cx>,
        mut remaining: Option<&mut usize>,
    ) -> Result<(Vec<u8>, u8), MySqlError> {
        let mut expected_seq = self.inner.sequence;
        let mut last_seq;
        let mut data = Vec::new();

        loop {
            if remaining.as_ref().is_some_and(|bytes| **bytes < 4) {
                return Err(MySqlError::Protocol(
                    "multi-result response exceeds its wire byte limit".to_string(),
                ));
            }
            let mut header = [0u8; 4];
            self.read_exact(cx, &mut header).await?;

            let (len, seq) = match Self::decode_packet_header(header, expected_seq) {
                Ok(decoded) => decoded,
                Err(mismatch) => {
                    if remaining.is_some() {
                        // An unsolicited error must not bypass a bounded
                        // exchange's allocation limit while diagnosing it.
                        return Err(mismatch);
                    }
                    return Err(self.unsolicited_server_error(cx, header, mismatch).await);
                }
            };
            last_seq = seq;
            if let Some(bytes) = remaining.as_deref_mut() {
                let charge = len as usize + 4;
                if charge > *bytes {
                    return Err(MySqlError::Protocol(
                        "multi-result response exceeds its wire byte limit".to_string(),
                    ));
                }
                *bytes -= charge;
            }

            if len > 0 {
                let start = data.len();
                let new_len = start.saturating_add(len as usize);
                if new_len > MAX_REASSEMBLED_PACKET_SIZE {
                    return Err(MySqlError::Protocol(format!(
                        "packet payload {new_len} exceeds maximum allowed {MAX_REASSEMBLED_PACKET_SIZE}"
                    )));
                }
                data.resize(new_len, 0);
                self.read_exact(cx, &mut data[start..]).await?;
            }

            expected_seq = expected_seq.wrapping_add(1);

            if len < MAX_PACKET_SIZE {
                self.inner.last_exchange_at = cx.map_or_else(crate::time::wall_now, Cx::now);
                return Ok((data, last_seq));
            }
        }
    }

    /// A server that drops a connection first sends an unsolicited ERR packet
    /// with sequence 0. MySQL 8.0.24 and later do this for an idle connection
    /// (error 4031, "disconnected by the server because of inactivity"). The
    /// next command then reads that packet out of sequence. Mark the
    /// connection closed and report the server's reason as a transient
    /// ConnectionAborted I/O error, instead of a protocol desync, so callers
    /// retry on a fresh connection. It is deliberately not a `Server` error,
    /// because callers treat those as answers on a live connection and reopen
    /// it. Anything else stays the original `mismatch`.
    async fn unsolicited_server_error(
        &mut self,
        cx: Option<&Cx>,
        header: [u8; 4],
        mismatch: MySqlError,
    ) -> MySqlError {
        let len = u32::from(header[0]) | (u32::from(header[1]) << 8) | (u32::from(header[2]) << 16);
        if header[3] != 0 || len == 0 || len >= MAX_PACKET_SIZE {
            return mismatch;
        }
        let mut payload = vec![0u8; len as usize];
        if self.read_exact(cx, &mut payload).await.is_err() || payload.first() != Some(&0xFF) {
            return mismatch;
        }
        self.inner.closed = true;
        // Server error Display is sanitized, so name the error by code and
        // SQLSTATE rather than repeating the server's text.
        let detail = match Self::parse_error(&payload) {
            MySqlError::Server {
                code, sql_state, ..
            } => format!("MySQL error {code}, SQLSTATE {sql_state}"),
            other => other.to_string(),
        };
        MySqlError::Io(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("server closed the connection: {detail}"),
        ))
    }

    #[inline]
    fn decode_packet_header(header: [u8; 4], expected_seq: u8) -> Result<(u32, u8), MySqlError> {
        let len = u32::from(header[0]) | (u32::from(header[1]) << 8) | (u32::from(header[2]) << 16);
        let seq = header[3];

        if seq != expected_seq {
            return Err(MySqlError::Protocol(format!(
                "packet sequence mismatch: expected {expected_seq}, got {seq}"
            )));
        }

        // Guard against oversized packets (max MySQL packet is 16 MB minus 1 byte)
        if len > MAX_PACKET_SIZE {
            return Err(MySqlError::Protocol(format!(
                "packet length {len} exceeds maximum allowed {MAX_PACKET_SIZE}"
            )));
        }

        Ok((len, seq))
    }

    /// Parse an error packet and return the error.
    fn parse_error(data: &[u8]) -> MySqlError {
        if data.is_empty() || data[0] != 0xFF {
            return MySqlError::Protocol("not an error packet".to_string());
        }

        let mut reader = PacketReader::new(&data[1..]);
        let code = match reader.read_u16_le() {
            Ok(c) => c,
            Err(e) => return e,
        };

        // Check for SQL state marker
        let sql_state = if reader.remaining() > 0 && data.get(reader.pos + 1) == Some(&b'#') {
            reader.pos += 1; // skip #
            reader.read_bytes(5).map_or_else(
                |_| "HY000".to_string(),
                |state| std::str::from_utf8(state).unwrap_or("HY000").to_string(),
            )
        } else {
            "HY000".to_string()
        };

        let message = std::str::from_utf8(reader.read_rest())
            .unwrap_or("unknown error")
            .to_string();

        MySqlError::Server {
            code,
            sql_state,
            message,
        }
    }
}

fn cleartext_auth_password_length(password: &str) -> Result<usize, MySqlError> {
    if password.as_bytes().contains(&0) {
        return Err(MySqlError::InvalidParameter(
            "MySQL full-auth password contains a NUL byte".to_string(),
        ));
    }
    password
        .len()
        .checked_add(1)
        .filter(|length| *length < MAX_PACKET_SIZE as usize)
        .ok_or_else(|| {
            MySqlError::InvalidParameter(
                "MySQL password exceeds the authentication packet limit".to_string(),
            )
        })
}

/// Frame a NUL-terminated password without a non-zeroizing intermediate copy.
/// Reserve the complete packet before appending the password so reallocation
/// cannot leave an unscrubbed old allocation behind. Drop scrubs on success,
/// write failure, and cancellation of the authentication future.
fn cleartext_auth_packet(
    sequence: u8,
    prefix: &[u8],
    password: &str,
    suffix: &[u8],
) -> Result<ZeroizingBytes<Vec<u8>>, MySqlError> {
    let password_length = cleartext_auth_password_length(password)?;
    let length = prefix
        .len()
        .checked_add(password_length)
        .and_then(|length| length.checked_add(suffix.len()))
        .filter(|length| *length < MAX_PACKET_SIZE as usize)
        .ok_or_else(|| {
            MySqlError::InvalidParameter(
                "MySQL password exceeds the authentication packet limit".to_string(),
            )
        })?;
    let mut packet = ZeroizingBytes::new(Vec::with_capacity(length + 4));
    let length_bytes = u32::try_from(length)
        .expect("authentication payload is bounded to 24 bits")
        .to_le_bytes();
    packet.0.extend_from_slice(&length_bytes[..3]);
    packet.0.push(sequence);
    packet.0.extend_from_slice(prefix);
    packet.0.extend_from_slice(password.as_bytes());
    packet.0.push(0);
    packet.0.extend_from_slice(suffix);
    Ok(packet)
}

fn validate_auth_plugin_switch(
    initial_plugin: &str,
    switch_plugin: &str,
    options: &MySqlConnectOptions,
) -> Result<(), MySqlError> {
    let is_downgrade = matches!(
        (initial_plugin, switch_plugin),
        (
            "caching_sha2_password" | "sha256_password",
            "mysql_native_password"
        )
    );

    if is_downgrade && !options.insecure_allow_auth_switch_downgrade {
        return Err(MySqlError::UnsupportedAuthPlugin(format!(
            "auth switch downgrade from {initial_plugin} to {switch_plugin} rejected by default \
             — set MySqlConnectOptions::insecure_allow_auth_switch_downgrade = true to opt in"
        )));
    }

    Ok(())
}

// ============================================================================
// Prepared Statements
// ============================================================================

/// Trait for types that can be bound to MySQL prepared statement parameters.
pub trait ToSql: Sync {
    /// Encode this value for MySQL protocol.
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError>;

    /// The MySQL type code for this value.
    fn mysql_type_code(&self) -> u8;

    /// Whether this parameter is SQL NULL and must be represented in the
    /// COM_STMT_EXECUTE NULL bitmap instead of the value stream.
    fn is_null(&self) -> bool {
        false
    }

    /// Whether this parameter is an UNSIGNED integer.
    ///
    /// The MySQL binary protocol's per-parameter type field is a 2-byte
    /// value where the high byte's bit `0x80` is the UNSIGNED flag.
    /// Without setting it, the server interprets every numeric parameter
    /// as signed: `u32::MAX` round-trips as `-1`, `u64 > i64::MAX` lands
    /// negative, and `WHERE id = ?` predicates against `BIGINT UNSIGNED`
    /// columns silently miss their target row.
    ///
    /// Default `false`; integer impls below override for unsigned types.
    /// (br-asupersync-mx5b9p)
    fn is_unsigned(&self) -> bool {
        false
    }
}

trait StaticMySqlTypeInfo {
    fn static_mysql_type_code() -> u8;

    fn static_is_unsigned() -> bool {
        false
    }
}

impl ToSql for bool {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(vec![u8::from(*self)])
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_TINY
    }

    fn is_unsigned(&self) -> bool {
        // Bool is encoded as a 1-byte tinyint; treating it as unsigned
        // matches MySQL's BOOL alias for TINYINT(1) and avoids any
        // sign-extension surprise on the server side.
        true
    }
}

impl StaticMySqlTypeInfo for bool {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_TINY
    }

    fn static_is_unsigned() -> bool {
        true
    }
}

// ----- Signed integers --------------------------------------------------

impl ToSql for i8 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok((*self as u8).to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_TINY
    }
}

impl StaticMySqlTypeInfo for i8 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_TINY
    }
}

impl ToSql for i16 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_SHORT
    }
}

impl StaticMySqlTypeInfo for i16 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_SHORT
    }
}

impl ToSql for i32 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_LONG
    }
}

impl StaticMySqlTypeInfo for i32 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_LONG
    }
}

impl ToSql for i64 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_LONGLONG
    }
}

impl StaticMySqlTypeInfo for i64 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_LONGLONG
    }
}

// ----- Unsigned integers (br-asupersync-mx5b9p) ------------------------
//
// Each unsigned int impl sets `is_unsigned() = true` so
// `write_stmt_execute_params` can OR in the UNSIGNED flag in the
// per-parameter type field. Without these the calling code couldn't
// even pass a `&u32` to `query_prepared` (no impl existed) — the
// silent at-most-half-range bug was previously hidden behind a
// compile error rather than a wrong-data error, but downstream
// callers were forced to cast and lose the unsigned semantics.

impl ToSql for u8 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_TINY
    }

    fn is_unsigned(&self) -> bool {
        true
    }
}

impl StaticMySqlTypeInfo for u8 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_TINY
    }

    fn static_is_unsigned() -> bool {
        true
    }
}

impl ToSql for u16 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_SHORT
    }

    fn is_unsigned(&self) -> bool {
        true
    }
}

impl StaticMySqlTypeInfo for u16 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_SHORT
    }

    fn static_is_unsigned() -> bool {
        true
    }
}

impl ToSql for u32 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_LONG
    }

    fn is_unsigned(&self) -> bool {
        true
    }
}

impl StaticMySqlTypeInfo for u32 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_LONG
    }

    fn static_is_unsigned() -> bool {
        true
    }
}

impl ToSql for u64 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_LONGLONG
    }

    fn is_unsigned(&self) -> bool {
        true
    }
}

impl StaticMySqlTypeInfo for u64 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_LONGLONG
    }

    fn static_is_unsigned() -> bool {
        true
    }
}

impl ToSql for usize {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        // Always serialize as 8 bytes so the wire encoding is stable
        // regardless of host pointer width (32-bit vs 64-bit Rust
        // targets must produce identical packets for the same value).
        Ok((*self as u64).to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_LONGLONG
    }

    fn is_unsigned(&self) -> bool {
        true
    }
}

impl StaticMySqlTypeInfo for usize {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_LONGLONG
    }

    fn static_is_unsigned() -> bool {
        true
    }
}

impl ToSql for f32 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_FLOAT
    }
}

impl StaticMySqlTypeInfo for f32 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_FLOAT
    }
}

impl ToSql for f64 {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(self.to_le_bytes().to_vec())
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_DOUBLE
    }
}

impl StaticMySqlTypeInfo for f64 {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_DOUBLE
    }
}

impl ToSql for str {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(encode_lenenc_bytes(self.as_bytes()))
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_VAR_STRING
    }
}

impl StaticMySqlTypeInfo for str {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_VAR_STRING
    }
}

impl ToSql for String {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        self.as_str().to_sql()
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_VAR_STRING
    }
}

impl StaticMySqlTypeInfo for String {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_VAR_STRING
    }
}

impl ToSql for [u8] {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        Ok(encode_lenenc_bytes(self))
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_BLOB
    }
}

impl StaticMySqlTypeInfo for [u8] {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_BLOB
    }
}

impl ToSql for Vec<u8> {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        self.as_slice().to_sql()
    }

    fn mysql_type_code(&self) -> u8 {
        mysql_type::MYSQL_TYPE_BLOB
    }
}

impl StaticMySqlTypeInfo for Vec<u8> {
    fn static_mysql_type_code() -> u8 {
        mysql_type::MYSQL_TYPE_BLOB
    }
}

impl<T: StaticMySqlTypeInfo + ?Sized> StaticMySqlTypeInfo for &T {
    fn static_mysql_type_code() -> u8 {
        T::static_mysql_type_code()
    }

    fn static_is_unsigned() -> bool {
        T::static_is_unsigned()
    }
}

impl<T: ToSql + StaticMySqlTypeInfo> ToSql for Option<T> {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        match self {
            Some(value) => value.to_sql(),
            None => Ok(vec![]),
        }
    }

    fn mysql_type_code(&self) -> u8 {
        match self {
            Some(value) => value.mysql_type_code(),
            None => T::static_mysql_type_code(),
        }
    }

    fn is_null(&self) -> bool {
        self.is_none()
    }

    fn is_unsigned(&self) -> bool {
        match self {
            Some(value) => value.is_unsigned(),
            None => T::static_is_unsigned(),
        }
    }
}

impl<T: ToSql + ?Sized> ToSql for &T {
    fn to_sql(&self) -> Result<Vec<u8>, MySqlError> {
        (*self).to_sql()
    }

    fn mysql_type_code(&self) -> u8 {
        (*self).mysql_type_code()
    }

    fn is_null(&self) -> bool {
        (*self).is_null()
    }

    fn is_unsigned(&self) -> bool {
        (*self).is_unsigned()
    }
}

fn write_stmt_execute_params(
    buf: &mut PacketBuffer,
    params: &[&dyn ToSql],
) -> Result<(), MySqlError> {
    if params.is_empty() {
        return Ok(());
    }

    let mut null_bitmap = vec![0; params.len().div_ceil(8)];
    for (idx, param) in params.iter().enumerate() {
        if param.is_null() {
            null_bitmap[idx / 8] |= 1 << (idx % 8);
        }
    }
    buf.write_bytes(&null_bitmap);

    // Always send fresh parameter type metadata with the execute packet.
    buf.write_byte(0x01);
    for param in params {
        // Per the MySQL Internals manual (COM_STMT_EXECUTE), each
        // parameter's type is a 2-byte LE field where the LO byte
        // carries a MYSQL_TYPE value and the HI byte's bit 0x80 is the
        // UNSIGNED flag. Without the flag, every numeric parameter is
        // interpreted as signed by the server — which silently rewrites
        // u32::MAX to -1, anything past i64::MAX to negative, and
        // breaks predicates against BIGINT UNSIGNED columns.
        // (br-asupersync-mx5b9p)
        let mut type_field = u16::from(param.mysql_type_code());
        if param.is_unsigned() {
            type_field |= param_flag::UNSIGNED_LE_U16;
        }
        buf.write_u16_le(type_field);
    }

    for param in params {
        if param.is_null() {
            continue;
        }
        buf.write_bytes(&param.to_sql()?);
    }

    Ok(())
}

fn encode_lenenc_bytes(data: &[u8]) -> Vec<u8> {
    let mut buf = PacketBuffer::new();
    buf.write_lenenc_int(u64::try_from(data.len()).unwrap_or(u64::MAX));
    buf.write_bytes(data);
    buf.buf
}

/// MySQL type codes for protocol.
mod mysql_type {
    pub const MYSQL_TYPE_TINY: u8 = 1;
    pub const MYSQL_TYPE_SHORT: u8 = 2;
    pub const MYSQL_TYPE_LONG: u8 = 3;
    pub const MYSQL_TYPE_FLOAT: u8 = 4;
    pub const MYSQL_TYPE_DOUBLE: u8 = 5;
    pub const MYSQL_TYPE_LONGLONG: u8 = 8;
    pub const MYSQL_TYPE_VAR_STRING: u8 = 253;
    pub const MYSQL_TYPE_BLOB: u8 = 252;
}

/// COM_STMT_EXECUTE parameter-type flags.
///
/// The 2-byte type field per parameter in COM_STMT_EXECUTE is documented
/// in the MySQL Internals manual as `MYSQL_TYPE_<n> | flag<<8`. The only
/// flag in current use is `UNSIGNED = 0x80` (bit 7 of the high byte).
/// In the little-endian wire u16 that means bit 0x80_00.
mod param_flag {
    pub const UNSIGNED_LE_U16: u16 = 0x80_00;
}

/// A MySQL prepared statement.
///
/// Handles, including clones, belong to the physical connection that prepared
/// them. Equal server-reported connection IDs on different servers do not make
/// their statement handles interchangeable.
///
/// When pooling connections, use [`MySqlConnectionManager`] so prepared
/// handles are invalidated across pool handoff and cannot leak into a
/// later logical session on the same physical connection.
#[derive(Debug, Clone)]
pub struct MySqlStatement {
    /// Server-side statement ID.
    statement_id: u32,
    /// Server connection/session that owns this statement.
    owner_connection_id: u32,
    /// Logical pool-borrow epoch that prepared this statement.
    owner_prepared_statement_epoch: u64,
    /// Identity of the physical connection's prepared-statement namespace.
    owner_origin: Arc<()>,
    /// Number of parameters.
    param_count: u16,
    /// Number of columns.
    column_count: u16,
    /// Parameter metadata.
    params: Vec<MySqlColumn>,
    /// Result column metadata.
    columns: Vec<MySqlColumn>,
}

impl MySqlStatement {
    /// Server-side connection/session that prepared this statement.
    #[must_use]
    pub fn owner_connection_id(&self) -> u32 {
        self.owner_connection_id
    }

    /// Logical pool-borrow epoch that prepared this statement.
    #[must_use]
    pub fn owner_prepared_statement_epoch(&self) -> u64 {
        self.owner_prepared_statement_epoch
    }

    /// Number of parameters in this statement.
    #[must_use]
    pub fn param_count(&self) -> u16 {
        self.param_count
    }

    /// Number of result columns.
    #[must_use]
    pub fn column_count(&self) -> u16 {
        self.column_count
    }

    /// Parameter metadata returned by the server.
    #[must_use]
    pub fn params(&self) -> &[MySqlColumn] {
        &self.params
    }

    /// Result column metadata returned by the server.
    #[must_use]
    pub fn columns(&self) -> &[MySqlColumn] {
        &self.columns
    }
}

/// Snapshot of MySQL prepared-statement cache effectiveness counters
/// (br-asupersync-server-stack-hardening-eeexl1.5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MySqlPreparedCacheStats {
    /// Lookups that found a cached statement.
    pub hits: u64,
    /// Lookups that missed and had to prepare on the wire.
    pub misses: u64,
    /// Entries removed to keep the cache bounded.
    pub evictions: u64,
}

impl MySqlPreparedCacheStats {
    /// Total lookups (`hits + misses`).
    #[must_use]
    pub const fn lookups(&self) -> u64 {
        self.hits + self.misses
    }

    /// Cache hit ratio in `[0.0, 1.0]`, or `0.0` when there were no lookups.
    #[must_use]
    pub fn hit_ratio(&self) -> f64 {
        let total = self.lookups();
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

/// Bounded LRU cache for server-side MySQL prepared statements.
struct MySqlPreparedStatementCache {
    /// Created once per physical connection and retained when entries are
    /// cleared, including pool session reset. Held statements keep the identity
    /// alive after disconnect, preventing allocation reuse from aliasing it.
    origin: Arc<()>,
    entries: HashMap<String, MySqlStatement>,
    lru: VecDeque<String>,
    cap: usize,
    stats: MySqlPreparedCacheStats,
    /// Cached statements that re-bind the others when they run, such as a
    /// prepared `SET sql_mode` (br-asupersync-i5e6x9).
    rebinding_ids: Vec<u32>,
}

impl MySqlPreparedStatementCache {
    fn new(cap: usize) -> Self {
        Self {
            origin: Arc::new(()),
            entries: HashMap::with_capacity(cap.min(64)),
            lru: VecDeque::with_capacity(cap.min(64)),
            cap,
            stats: MySqlPreparedCacheStats::default(),
            rebinding_ids: Vec::new(),
        }
    }

    /// Whether running this cached statement re-binds the other statements.
    fn rebinds(&self, statement_id: u32) -> bool {
        self.rebinding_ids.contains(&statement_id)
    }

    fn stats(&self) -> MySqlPreparedCacheStats {
        self.stats
    }

    fn get_and_touch(
        &mut self,
        sql: &str,
        owner_connection_id: u32,
        owner_prepared_statement_epoch: u64,
    ) -> Option<MySqlStatement> {
        let Some(mut stmt) = self.entries.get(sql).cloned() else {
            self.stats.misses += 1;
            return None;
        };

        self.stats.hits += 1;
        stmt.owner_connection_id = owner_connection_id;
        stmt.owner_prepared_statement_epoch = owner_prepared_statement_epoch;
        if let Some(pos) = self.lru.iter().position(|key| key == sql) {
            if let Some(key) = self.lru.remove(pos) {
                self.lru.push_back(key);
            }
        }
        Some(stmt)
    }

    fn insert_returning_evicted_id(&mut self, sql: String, stmt: MySqlStatement) -> Option<u32> {
        if self.cap == 0 {
            self.stats.evictions += 1;
            return Some(stmt.statement_id);
        }

        let mut evicted = None;
        if let Some(old) = self.entries.remove(&sql) {
            if let Some(pos) = self.lru.iter().position(|key| key == &sql) {
                self.lru.remove(pos);
            }
            evicted = Some(old.statement_id);
        } else if self.entries.len() >= self.cap
            && let Some(victim_sql) = self.lru.pop_front()
            && let Some(victim_stmt) = self.entries.remove(&victim_sql)
        {
            evicted = Some(victim_stmt.statement_id);
        }

        if let Some(evicted) = evicted {
            self.stats.evictions += 1;
            self.rebinding_ids.retain(|&id| id != evicted);
        }
        if mysql_statement_rebinds_prepared_statements(&sql) {
            self.rebinding_ids.push(stmt.statement_id);
        }
        self.lru.push_back(sql.clone());
        self.entries.insert(sql, stmt);
        evicted
    }

    /// Empty the cache, returning the statement ids to close.
    fn clear_returning_ids(&mut self) -> Vec<u32> {
        self.lru.clear();
        self.rebinding_ids.clear();
        self.entries
            .drain()
            .map(|(_, stmt)| stmt.statement_id)
            .collect()
    }

    /// Empty the cache except for `keep`, returning the statement ids to
    /// close.
    fn clear_except_returning_ids(&mut self, keep: u32) -> Vec<u32> {
        let mut closed = Vec::new();
        self.entries.retain(|_, stmt| {
            let kept = stmt.statement_id == keep;
            if !kept {
                closed.push(stmt.statement_id);
            }
            kept
        });
        let entries = &self.entries;
        self.lru.retain(|sql| entries.contains_key(sql));
        self.rebinding_ids.retain(|&id| id == keep);
        closed
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Realized effectiveness of the prepared-statement cache over a workload
/// (br-asupersync-server-stack-hardening-eeexl1.5 AC8).
///
/// Exposed only under `test-internals` so production callers cannot depend on
/// it; it backs the `mysql_prepared_cache` benchmark and its assertion test.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct PreparedCacheBenchReport {
    /// Hit/miss/eviction counters realized by the production cache.
    pub stats: MySqlPreparedCacheStats,
    /// Total query executions issued by the workload.
    pub executions: u64,
    /// Wire prepares actually issued (cache misses).
    pub prepares_issued: u64,
    /// Wire prepares avoided by cache reuse (cache hits).
    pub prepares_avoided: u64,
}

#[cfg(feature = "test-internals")]
impl PreparedCacheBenchReport {
    /// Fraction of executions that reused a cached statement (and so avoided a
    /// wire prepare round-trip), in `[0.0, 1.0]`. This is the headline
    /// "cache benefit" figure for AC8.
    #[must_use]
    pub fn prepares_avoided_ratio(&self) -> f64 {
        self.stats.hit_ratio()
    }
}

/// Drive the production [`MySqlPreparedStatementCache`] through a repeated-query
/// workload and return the realized cache effectiveness
/// (br-asupersync-server-stack-hardening-eeexl1.5 AC8).
///
/// `distinct_queries` distinct SQL texts form the working set; the workload
/// makes `repetitions` passes over them in order — a hot repeated-query loop.
/// Every miss constructs a fresh statement and inserts it (modeling one wire
/// `COM_STMT_PREPARE`), every hit reuses the cached handle (one prepare
/// avoided). The cache is the real bounded LRU, so the returned counters
/// reflect genuine eviction/LRU behavior at the chosen `capacity`.
///
/// Exposed only under `test-internals`.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
#[must_use]
pub fn bench_prepared_cache_repeated_workload(
    capacity: usize,
    distinct_queries: usize,
    repetitions: usize,
) -> PreparedCacheBenchReport {
    let mut cache = MySqlPreparedStatementCache::new(capacity);
    let queries: Vec<String> = (0..distinct_queries)
        .map(|i| format!("SELECT c0, c1 FROM bench_t WHERE k = ? /* q{i} */"))
        .collect();
    // Distinct statement ids so evictions surface distinct COM_STMT_CLOSE ids,
    // matching how a real server hands them out.
    let mut next_statement_id: u32 = 1;
    let mut executions: u64 = 0;
    for _ in 0..repetitions {
        for sql in &queries {
            executions += 1;
            // Fixed owner id/epoch: one logical checkout reusing one session.
            if cache.get_and_touch(sql, 1, 1).is_none() {
                let stmt = MySqlStatement {
                    statement_id: next_statement_id,
                    owner_connection_id: 1,
                    owner_prepared_statement_epoch: 1,
                    owner_origin: Arc::clone(&cache.origin),
                    param_count: 1,
                    column_count: 2,
                    params: Vec::new(),
                    columns: Vec::new(),
                };
                next_statement_id = next_statement_id.wrapping_add(1);
                cache.insert_returning_evicted_id(sql.clone(), stmt);
            }
        }
    }
    let stats = cache.stats();
    PreparedCacheBenchReport {
        stats,
        executions,
        prepares_issued: stats.misses,
        prepares_avoided: stats.hits,
    }
}

const DEFAULT_MYSQL_IDLE_PING_THRESHOLD: std::time::Duration = std::time::Duration::from_secs(30);
const DEFAULT_MYSQL_IDLE_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl MySqlConnection {
    /// Non-blocking check of an idle MySQL socket for EOF, socket error, or
    /// unsolicited server packet (e.g. error 4031 idle timeout or 1053
    /// shutdown). MySQL sends no asynchronous notices on an idle connection,
    /// so any ready byte or EOF means the connection must be discarded.
    async fn probe_idle_socket(&mut self, cx: &Cx) -> bool {
        std::future::poll_fn(|task_cx| {
            if cx.checkpoint().is_err() {
                return Poll::Ready(false);
            }
            let mut probe = [0u8; 1];
            let mut read_buf = ReadBuf::new(&mut probe);
            match Pin::new(&mut self.inner.stream).poll_read(task_cx, &mut read_buf) {
                Poll::Pending => Poll::Ready(true),
                Poll::Ready(Ok(()) | Err(_)) => {
                    self.inner.closed = true;
                    let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                    Poll::Ready(false)
                }
            }
        })
        .await
    }

    /// Runs `COM_PING` bounded by `timeout`. Any error, timeout, or mid-ping
    /// cancellation leaves the connection closed and shut down so the pool
    /// discards it.
    async fn ping_with_timeout(&mut self, cx: &Cx, timeout: std::time::Duration) -> bool {
        use std::future::Future;

        if cx.checkpoint().is_err() {
            return false;
        }
        let deadline = cx.now() + timeout;
        let mut sleeper = std::pin::pin!(cx.sleep_until_on_clock(deadline));
        let ok = {
            let mut ping_fut = std::pin::pin!(self.ping_inner(cx));
            std::future::poll_fn(|task_cx| {
                if cx.checkpoint().is_err() {
                    return Poll::Ready(false);
                }
                if let Poll::Ready(outcome) = ping_fut.as_mut().poll(task_cx) {
                    return Poll::Ready(matches!(outcome, Outcome::Ok(())));
                }
                if sleeper.as_mut().poll_deadline(task_cx).is_ready() {
                    return Poll::Ready(false);
                }
                Poll::Pending
            })
            .await
        };
        if !ok {
            self.inner.closed = true;
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
        }
        ok
    }
}

/// Pool manager for MySQL connections.
///
/// This manager treats each checkout as a distinct logical session for
/// prepared statements. When a connection is returned to the pool, it
/// advances the prepared-statement epoch before the next borrower can
/// reuse that physical socket. A retained [`MySqlStatement`] from an
/// earlier checkout therefore fails closed even if the pool later
/// reuses the same server `connection_id`.
pub struct MySqlConnectionManager {
    options: MySqlConnectOptions,
    reset_session_on_return: bool,
    idle_ping_threshold: std::time::Duration,
    ping_timeout: std::time::Duration,
}

impl fmt::Debug for MySqlConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MySqlConnectionManager")
            .field("options", &self.options)
            .field("reset_session_on_return", &self.reset_session_on_return)
            .field("idle_ping_threshold", &self.idle_ping_threshold)
            .field("ping_timeout", &self.ping_timeout)
            .finish()
    }
}

impl MySqlConnectionManager {
    /// Create a new manager that mints connections using `options`.
    #[must_use]
    pub fn new(options: MySqlConnectOptions) -> Self {
        Self {
            options,
            reset_session_on_return: false,
            idle_ping_threshold: DEFAULT_MYSQL_IDLE_PING_THRESHOLD,
            ping_timeout: DEFAULT_MYSQL_IDLE_PING_TIMEOUT,
        }
    }

    /// Set the idle duration after which checkout validation sends `COM_PING`
    /// (default: 30 seconds).
    #[must_use]
    pub fn idle_ping_threshold(mut self, threshold: std::time::Duration) -> Self {
        self.idle_ping_threshold = threshold;
        self
    }

    /// Set the timeout applied to idle `COM_PING` validation probes (default: 5 seconds).
    #[must_use]
    pub fn ping_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.ping_timeout = timeout;
        self
    }

    /// Isolate the server session between borrowers of a pooled connection.
    ///
    /// Disabled by default. When enabled, returned connections run
    /// `COM_RESET_CONNECTION` before their next use, clearing user variables,
    /// temporary tables, advisory locks and server prepared statements. The
    /// manager captures the initial charset/collation and restores them, the
    /// initial autocommit mode, and the configured database after each reset.
    /// It also clears the returning borrower's statement-timeout override and
    /// restores the default client result-row limit. Cache counters continue
    /// to describe the physical connection, but its cached statements do not
    /// survive a reset.
    ///
    /// A nonempty initial database in the connection options is required for
    /// reuse: the protocol cannot undo a later `USE` back to no database, so
    /// connections without one are discarded on return. Unsupported reset
    /// commands, reset/restoration errors and cancellation likewise discard
    /// the connection; they never fall back to reusing a dirty session.
    /// The complete reset and restoration exchange uses `connect_timeout`
    /// from the connection options as its upper bound (30 seconds when unset),
    /// so even an unbounded caller cannot hold a pool slot forever. Timeout
    /// closes and discards the session without issuing `KILL QUERY`.
    ///
    /// Ordinary guard drop defers the wire reset until checkout validation or
    /// the next request, including when validation is disabled. Server state
    /// such as advisory locks survives while that connection is idle. Use
    /// [`AsyncPooledConnection::reset_and_return`](crate::database::pool::AsyncPooledConnection::reset_and_return)
    /// to await the reset before returning the connection to the idle pool.
    #[must_use]
    pub fn reset_session_on_return(mut self, enabled: bool) -> Self {
        self.reset_session_on_return = enabled;
        self
    }

    /// Returns the options this manager uses to mint connections.
    #[must_use]
    pub fn options(&self) -> &MySqlConnectOptions {
        &self.options
    }
}

impl crate::database::pool::AsyncConnectionManager for MySqlConnectionManager {
    type Connection = MySqlConnection;
    type Error = MySqlError;

    async fn connect(&self, cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
        MySqlConnection::connect_bounded(
            cx,
            self.options.clone(),
            self.reset_session_on_return,
            #[cfg(feature = "tls")]
            None,
        )
        .await
    }

    async fn is_valid(&self, cx: &Cx, conn: &mut Self::Connection) -> bool {
        let idle_age = std::time::Duration::from_nanos(
            cx.now()
                .as_nanos()
                .saturating_sub(conn.inner.last_exchange_at.as_nanos()),
        );
        let idle_age_ms = idle_age.as_millis().to_string();

        if cx.checkpoint().is_err()
            || conn.inner.closed
            || conn.in_transaction()
            || conn.inner.needs_rollback
            || conn.autocommit_changed()
        {
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "mysql"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", "local_unusable"),
                ],
            );
            return false;
        }

        // Check (a): zero-wait non-blocking read to catch EOF, resets, or
        // unsolicited server ERR packets (e.g. 4031 / 1053) at any idle age.
        if !conn.probe_idle_socket(cx).await {
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "mysql"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", "socket_dead"),
                ],
            );
            return false;
        }

        if conn.pool_reset.as_ref().is_some_and(|reset| reset.pending) {
            let ok = conn.reset_pooled_session(cx).await.is_ok();
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "mysql"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", if ok { "reset_ok" } else { "reset_failed" }),
                ],
            );
            return ok;
        }

        // Check (b): past the idle threshold, run a bounded `COM_PING` to
        // catch silent firewall blackholes.
        if idle_age >= self.idle_ping_threshold {
            let ok = conn.ping_with_timeout(cx, self.ping_timeout).await;
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "mysql"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", if ok { "ping_ok" } else { "ping_failed" }),
                ],
            );
            return ok;
        }

        cx.trace_with_fields(
            "database.pool.is_valid",
            &[
                ("backend", "mysql"),
                ("idle_age_ms", &idle_age_ms),
                ("probe_result", "alive_fast"),
            ],
        );
        true
    }

    async fn reset_on_return(&self, cx: &Cx, conn: &mut Self::Connection) -> bool {
        conn.reset_pooled_session(cx).await.is_ok()
    }

    fn release_check(&self, conn: &mut Self::Connection) -> bool {
        if conn.inner.closed
            || conn.in_transaction()
            || conn.inner.needs_rollback
            || conn.autocommit_changed()
        {
            return false;
        }

        if self.reset_session_on_return {
            let Some(reset) = conn.pool_reset.as_mut() else {
                return false;
            };
            reset.pending = true;
            // Clear the previous borrower's settings now. Clearing them only
            // during the deferred reset would erase the next borrower's
            // explicit override set before their first query.
            conn.inner.statement_timeout_override = None;
            conn.inner.max_result_rows = DEFAULT_MAX_RESULT_ROWS;
        }
        conn.invalidate_prepared_statements_for_pool_return();
        true
    }
}

// ============================================================================
// Transaction
// ============================================================================

/// A MySQL transaction.
///
/// The transaction will be rolled back on drop if not committed.
pub struct MySqlTransaction<'a> {
    conn: &'a mut MySqlConnection,
    finished: bool,
    /// br-asupersync-rsifm3 — isolation level if explicitly set via
    /// [`MySqlConnection::begin_with_isolation`], else `None`.
    isolation_level: Option<IsolationLevel>,
    /// br-asupersync-rsifm3 — `true` iff opened READ ONLY.
    read_only: bool,
    /// br-asupersync-server-stack-hardening-eeexl1.5 — the open transaction's
    /// obligation. Reserved at `begin` when running inside a non-root region;
    /// `commit` consumes it via `commit()`, while rollback (explicit or on
    /// drop/cancel) consumes it via `abort()`. `None` at the root region
    /// (obligations must be non-root, ASUP-E103) — still rolled back via
    /// poison-on-drop, just not obligation-tracked.
    obligation: Option<ObligationToken<TransactionKind>>,
}

/// Reserve a transaction obligation scoped to the caller's current region.
///
/// Returns `None` at the root region: obligations must be scoped to a
/// non-root structured-concurrency region (ASUP-E103), so a transaction begun
/// outside any child region is intentionally not obligation-tracked. It still
/// rolls back on drop via the connection poison flag.
fn reserve_transaction_obligation(cx: &Cx) -> Option<ObligationToken<TransactionKind>> {
    let region = cx.region_id();
    if region.as_u64() == 0 {
        None
    } else {
        Some(ObligationToken::reserve("db-transaction:mysql", region))
    }
}

impl MySqlTransaction<'_> {
    /// Returns the isolation level explicitly requested for this transaction
    /// (via [`MySqlConnection::begin_with_isolation`]). Returns `None` for
    /// transactions opened with the plain [`MySqlConnection::begin`], which
    /// use the connection default (typically `REPEATABLE READ` for InnoDB).
    #[must_use]
    pub const fn isolation_level(&self) -> Option<IsolationLevel> {
        self.isolation_level
    }

    /// Returns `true` if this transaction was opened READ ONLY.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    #[must_use]
    pub(crate) const fn requires_rollback_before_commit(&self) -> bool {
        self.conn.inner.needs_rollback
    }

    pub(crate) fn poison_for_rollback(&mut self) {
        self.conn.inner.needs_rollback = true;
    }

    /// Refuses statements on a finished transaction, and on one that must roll
    /// back.
    ///
    /// Inside a live transaction the connection owes a ROLLBACK only after a
    /// savepoint was dropped without release or rollback. The work since that
    /// savepoint is still applied, so the transaction can only roll back. Left
    /// to the connection, the next statement would send that ROLLBACK, discard
    /// the whole transaction, and run itself in autocommit mode.
    fn check_open(&self) -> Result<(), MySqlError> {
        if self.finished {
            return Err(MySqlError::TransactionFinished);
        }
        if self.conn.inner.needs_rollback {
            return Err(MySqlError::Protocol(
                "transaction must roll back: a savepoint was dropped without release or rollback"
                    .to_string(),
            ));
        }
        // The server can end the transaction on its own: a DDL statement
        // commits it implicitly, and InnoDB rolls it back on a deadlock. A
        // statement after that would autocommit, and a COMMIT would report
        // the whole unit as committed.
        if !self.conn.in_transaction() {
            return Err(Self::server_ended_error());
        }
        Ok(())
    }

    fn server_ended_error() -> MySqlError {
        MySqlError::Protocol(
            "the server ended this transaction (an implicit commit or a rollback); \
             its statements did not run as one unit"
                .to_string(),
        )
    }

    /// ER_LOCK_DEADLOCK (1213): InnoDB rolled the whole transaction back
    /// and ended it. An ERR packet carries no status flags, so the cached
    /// IN_TRANS bit still reads open; clear it so `check_open` refuses the
    /// statements and the commit that would otherwise run outside it.
    ///
    /// Another server error can end the transaction too: a statement that
    /// commits implicitly (DDL, for one) commits it before it fails. Ask the
    /// server: a COM_PING's OK packet carries the current status flags. A
    /// transaction the server ended is finished, so its statements, commit and
    /// rollback report that instead of running in autocommit or claiming to
    /// undo committed work. When the ping fails the state is unknown, and
    /// the transaction can only roll back (br-asupersync-i5e6x9 F6).
    async fn note_server_rollback<T>(
        &mut self,
        cx: &Cx,
        outcome: Outcome<T, MySqlError>,
    ) -> Outcome<T, MySqlError> {
        if let Outcome::Err(error) = &outcome {
            self.conn
                .reconcile_transaction_server_error(cx, &mut self.finished, error)
                .await;
        }
        outcome
    }

    /// Commit the transaction.
    ///
    /// Fails without sending COMMIT when a savepoint was dropped without
    /// release or rollback; dropping the transaction then rolls it back.
    /// Completion explicitly suppresses the session's `completion_type`
    /// chaining/disconnection behavior and requires an idle acknowledgement.
    pub async fn commit(mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        if self.finished {
            trace_database_transaction(cx, "mysql", "commit", "already_finished");
            return Outcome::Err(MySqlError::TransactionFinished);
        }
        if let Err(error) = self.check_open() {
            trace_database_transaction(cx, "mysql", "commit", "rollback_required");
            return Outcome::Err(error);
        }
        trace_database_transaction(cx, "mysql", "commit", "start");
        match self
            .conn
            .execute_idle_session_control(cx, "COMMIT AND NO CHAIN NO RELEASE")
            .await
        {
            Outcome::Ok(_) => {
                self.finished = true;
                // COMMIT is already acknowledged. Resolve its obligation before
                // any post-commit await: dropping a session-restore future must
                // not record this committed transaction as aborted.
                if let Some(token) = self.obligation.take() {
                    let _ = token.commit();
                }
                self.conn.restore_session_isolation(cx).await;
                trace_database_transaction(cx, "mysql", "commit", "ok");
                Outcome::Ok(())
            }
            Outcome::Err(e) => {
                trace_database_transaction(cx, "mysql", "commit", "err");
                outcome_from_error(e)
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "mysql", "commit", "cancelled");
                Outcome::Cancelled(r)
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "mysql", "commit", "panicked");
                Outcome::Panicked(p)
            }
        }
    }

    /// Rollback the transaction, requiring an idle acknowledgement without
    /// chaining a new transaction or releasing the session.
    ///
    /// Cancellation is masked while attempting the rollback and any session
    /// isolation restoration. Once cancellation is observed, cleanup has at
    /// most 500ms (or the configured connect timeout, when smaller), as well
    /// as a 32-poll masking budget. An unresponsive session is closed rather
    /// than leaving its transaction open on a retained connection. A verified
    /// rollback remains successful if subsequent session restoration fails;
    /// that connection is discarded. Without cancellation, this method does
    /// not impose an additional timeout.
    /// A synchronized server-ended transaction is refused before wire I/O;
    /// a rollback cannot undo work already committed implicitly by the server.
    pub async fn rollback(mut self, cx: &Cx) -> Outcome<(), MySqlError> {
        if self.finished {
            trace_database_transaction(cx, "mysql", "rollback", "already_finished");
            return Outcome::Err(MySqlError::TransactionFinished);
        }
        if !self.conn.inner.closed && !self.conn.inner.needs_rollback && !self.conn.in_transaction()
        {
            trace_database_transaction(cx, "mysql", "rollback", "server_ended");
            // There is no live transaction to drain. Still acknowledge an
            // already-cancelled caller so its typed result is preserved.
            if cx.checkpoint().is_err() {
                return Outcome::Cancelled(
                    cx.cancel_reason()
                        .unwrap_or_else(|| CancelReason::user("cancelled")),
                );
            }
            return Outcome::Err(Self::server_ended_error());
        }
        trace_database_transaction(cx, "mysql", "rollback", "start");
        // A savepoint that was dropped owes exactly the ROLLBACK that follows. Left in place, the
        // debt would be paid by another one before it. Unless the server acknowledges this one,
        // `Drop` or the retirement of the connection puts the debt back.
        self.conn.inner.needs_rollback = false;
        let cleanup_grace = self.conn.transaction_cleanup_grace();
        let result =
            crate::database::transaction::run_transaction_cleanup(cx, cleanup_grace, async {
                let result = self
                    .conn
                    .execute_idle_session_control(cx, "ROLLBACK AND NO CHAIN NO RELEASE")
                    .await;
                if result.is_ok() {
                    self.finished = true;
                    // The idle acknowledgement settled the transaction;
                    // resolve its obligation before another await.
                    if let Some(token) = self.obligation.take() {
                        let _ = token.abort();
                    }
                    self.conn.restore_session_isolation(cx).await;
                }
                result
            })
            .await;
        let result = result.unwrap_or_else(|| {
            // The inner future has been dropped before retiring its socket.
            // Poll-budget masking alone cannot wake an unanswered exchange.
            self.conn.mark_unusable_after_cleanup_failure();
            self.conn
                .inner
                .query_in_flight
                .store(false, std::sync::atomic::Ordering::Release);
            if self.finished {
                Outcome::Ok(())
            } else {
                let _ = cx.checkpoint();
                Outcome::Cancelled(
                    cx.cancel_reason()
                        .unwrap_or_else(|| CancelReason::user("cancelled")),
                )
            }
        });
        match result {
            Outcome::Ok(()) => {
                // Cleanup completed under the mask. Acknowledge afterwards so
                // an ordinary Cx::spawn preserves this authoritative result.
                if cx.is_cancel_requested() {
                    let _ = cx.checkpoint();
                }
                trace_database_transaction(cx, "mysql", "rollback", "ok");
                Outcome::Ok(())
            }
            Outcome::Err(e) => {
                // Preserve cancellation attribution when the masked cleanup
                // fails, including the historical failed-peer case.
                if cx.is_cancel_requested() {
                    let _ = cx.checkpoint();
                    trace_database_transaction(cx, "mysql", "rollback", "cancelled");
                    return Outcome::Cancelled(
                        cx.cancel_reason()
                            .unwrap_or_else(|| CancelReason::user("cancelled")),
                    );
                }
                trace_database_transaction(cx, "mysql", "rollback", "err");
                outcome_from_error(e)
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "mysql", "rollback", "cancelled");
                Outcome::Cancelled(r)
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "mysql", "rollback", "panicked");
                Outcome::Panicked(p)
            }
        }
    }

    /// Execute a simple query within this transaction (DEPRECATED — see
    /// [`Self::query_static_sql`]).
    #[deprecated(
        since = "0.3.2",
        note = "use query_static_sql for trusted-literal SQL or the prepared-statement APIs for parameterized queries (br-asupersync-0fxbp6)"
    )]
    pub async fn query(&mut self, cx: &Cx, sql: &str) -> Outcome<Vec<MySqlRow>, MySqlError> {
        self.query_unchecked_internal(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) query within
    /// this transaction.
    ///
    /// **Security:** Made private to prevent SQL injection. Use prepared statements
    /// for dynamic queries or specific safe wrapper methods for static literals.
    async fn query_unchecked_internal(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let outcome = self.conn.query_unchecked_internal(cx, sql).await;
        self.note_server_rollback(cx, outcome).await
    }

    /// Execute a simple command within this transaction (DEPRECATED — see
    /// [`Self::execute_static_sql`]).
    #[deprecated(
        since = "0.3.2",
        note = "use execute_static_sql for trusted-literal SQL or the prepared-statement APIs for parameterized commands (br-asupersync-0fxbp6)"
    )]
    pub async fn execute(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        self.execute_unchecked_internal(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) command
    /// within this transaction.
    ///
    /// **Security:** Made private to prevent SQL injection. Use prepared statements
    /// for dynamic queries or specific safe wrapper methods for static literals.
    async fn execute_unchecked_internal(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let outcome = self.conn.execute_unchecked_internal(cx, sql).await;
        self.note_server_rollback(cx, outcome).await
    }

    /// Execute static SQL within transaction (safe wrapper).
    /// Only allows whitelisted static SQL patterns.
    pub async fn execute_static_sql(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        self.execute_unchecked_internal(cx, sql).await
    }

    /// Query static SQL within transaction (safe wrapper).
    /// Only allows whitelisted static SQL patterns.
    pub async fn query_static_sql(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        self.query_unchecked_internal(cx, sql).await
    }

    /// Execute one statement within this transaction exactly as given,
    /// without the static-SQL heuristic (see
    /// [`MySqlConnection::execute_trusted_sql`] for what that heuristic
    /// refuses and the caller's obligation).
    pub async fn execute_trusted_sql(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, MySqlError> {
        self.execute_trusted_sql_result(cx, sql)
            .await
            .map(|result| result.affected_rows)
    }

    /// [`Self::execute_trusted_sql`], returning the generated
    /// `AUTO_INCREMENT` value with the affected rows.
    pub async fn execute_trusted_sql_result(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<MySqlExecResult, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let outcome = self.conn.execute_sql_exchange(cx, sql).await;
        self.note_server_rollback(cx, outcome).await
    }

    /// Run one query within this transaction exactly as given, without the
    /// static-SQL heuristic (see [`MySqlConnection::execute_trusted_sql`]).
    pub async fn query_trusted_sql(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let outcome = self.conn.query_sql_exchange(cx, sql).await;
        self.note_server_rollback(cx, outcome).await
    }

    /// Prepare a statement within this transaction.
    pub async fn prepare(&mut self, cx: &Cx, sql: &str) -> Outcome<MySqlStatement, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let outcome = self.conn.prepare(cx, sql).await;
        self.note_server_rollback(cx, outcome).await
    }

    /// Execute a prepared statement within this transaction.
    pub async fn execute_prepared(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<u64, MySqlError> {
        self.execute_prepared_result(cx, stmt, params)
            .await
            .map(|result| result.affected_rows)
    }

    /// [`Self::execute_prepared`], returning the generated `AUTO_INCREMENT`
    /// value with the affected rows.
    pub async fn execute_prepared_result(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlExecResult, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let outcome = self.conn.execute_prepared_result(cx, stmt, params).await;
        self.note_server_rollback(cx, outcome).await
    }

    /// Query a prepared statement within this transaction.
    pub async fn query_prepared(
        &mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<Vec<MySqlRow>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let outcome = self.conn.query_prepared(cx, stmt, params).await;
        self.note_server_rollback(cx, outcome).await
    }

    /// Stream rows while retaining exclusive ownership of this transaction.
    ///
    /// The stream must be exhausted, finished, aborted, or dropped before the
    /// transaction can be used again. A clean server error is reconciled with
    /// the server's transaction state before it is returned. An abandoned or
    /// malformed exchange retires the connection rather than escaping into
    /// autocommit. Use [`Self::query_stream_params`] for dynamic values.
    pub async fn query_stream<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn
            .query_stream_with_transaction_state(cx, sql, Some(&mut self.finished))
            .await
    }

    /// Stream binary rows from a prepared statement within this transaction.
    ///
    /// Statement ownership, parameter encoding, deadlines, and cancellation
    /// use the existing prepared-query path. The returned stream borrows the
    /// transaction, not the statement or parameter slice.
    pub async fn query_stream_prepared<'a>(
        &'a mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn
            .query_stream_prepared_with_transaction_state(
                cx,
                stmt,
                params,
                Some(&mut self.finished),
            )
            .await
    }

    /// Prepare or reuse a statement, then stream its parameterized rows.
    /// Refuses a poisoned or server-ended transaction before preparation.
    pub async fn query_stream_params<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<MySqlRowStream<'a>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        let stmt = match self.prepare(cx, sql).await {
            Outcome::Ok(stmt) => stmt,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        self.query_stream_prepared(cx, &stmt, params).await
    }

    /// Open a prepared, read-only cursor within this transaction.
    ///
    /// Each fetch requests at most `fetch_rows` rows. Exhaust or close the
    /// cursor before continuing the transaction. Failed or abandoned fetches
    /// retain the existing connection-retirement behavior.
    pub async fn query_cursor_prepared<'a>(
        &'a mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[&dyn ToSql],
        fetch_rows: u32,
    ) -> Outcome<MySqlCursor<'a>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn
            .query_cursor_prepared_with_transaction_state(
                cx,
                stmt,
                params,
                fetch_rows,
                Some(&mut self.finished),
            )
            .await
    }

    /// Prepare or reuse a statement and open its bounded read-only cursor.
    /// A zero fetch size is refused before preparation or other wire work.
    pub async fn query_cursor_params<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
        fetch_rows: u32,
    ) -> Outcome<MySqlCursor<'a>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        if fetch_rows == 0 {
            return Outcome::Err(MySqlError::InvalidParameter(
                "cursor fetch_rows must be nonzero".to_string(),
            ));
        }
        let stmt = match self.prepare(cx, sql).await {
            Outcome::Ok(stmt) => stmt,
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        self.query_cursor_prepared(cx, &stmt, params, fetch_rows)
            .await
    }

    /// Bind an incremental BLOB/TEXT upload within this transaction.
    ///
    /// Transaction state is checked before ordinary values are encoded. The
    /// upload borrows this transaction until execution, query, abort, or drop;
    /// failed execution and abandoned writes retire the connection. Aborting
    /// an upload resets its bindings without rolling back the transaction.
    pub async fn long_data<'a>(
        &'a mut self,
        cx: &Cx,
        stmt: &MySqlStatement,
        params: &[MySqlLongDataParam<'_>],
    ) -> Outcome<MySqlLongData<'a>, MySqlError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn
            .long_data_with_transaction_state(cx, stmt, params, Some(&mut self.finished))
            .await
    }
}

impl Drop for MySqlTransaction<'_> {
    fn drop(&mut self) {
        // Resolve the obligation first: a transaction dropped without an
        // explicit commit rolls back, so abort() is the correct discharge and
        // it disarms the token's own leak panic.
        if let Some(token) = self.obligation.take() {
            let _ = token.abort();
        }
        if !self.finished {
            // Mark the connection so the next command will issue an implicit
            // ROLLBACK before proceeding. We cannot await inside Drop, so
            // the actual ROLLBACK is deferred to `drain_abandoned_transaction`.
            self.poison_for_rollback();
        }
    }
}

#[doc(hidden)]
pub fn fuzz_parse_ok_packet_fields(data: &[u8]) -> Result<(u64, u16), MySqlError> {
    MySqlConnection::parse_ok_packet(data).map(|packet| (packet.affected_rows, packet.status_flags))
}

#[doc(hidden)]
pub fn fuzz_parse_handshake_protocol_41(
    data: &[u8],
    connects_with_db: bool,
) -> Result<FuzzHandshakeProtocol41, MySqlError> {
    const MIN_HANDSHAKE_SIZE: usize = 35;
    if data.len() < MIN_HANDSHAKE_SIZE {
        return Err(MySqlError::InvalidPacket(format!(
            "handshake packet too short: {} bytes, minimum required: {}",
            data.len(),
            MIN_HANDSHAKE_SIZE
        )));
    }

    let mut reader = PacketReader::new(data);

    let protocol_version = reader.read_byte()?;
    if protocol_version != 10 {
        return Err(MySqlError::Protocol(format!(
            "unsupported protocol version: {protocol_version}"
        )));
    }

    let _server_version = reader.read_null_terminated()?;
    let _connection_id = reader.read_u32_le()?;
    let auth_data_1 = reader.read_bytes(8)?;
    let _filler = reader.read_byte()?;
    let cap_lower = reader.read_u16_le()?;
    let _charset = reader.read_byte()?;
    let _status_flags = reader.read_u16_le()?;
    let cap_upper = reader.read_u16_le()?;
    let server_capabilities = u32::from(cap_lower) | (u32::from(cap_upper) << 16);

    let missing_required_caps = (capability::CLIENT_PROTOCOL_41
        | capability::CLIENT_SECURE_CONNECTION)
        & !server_capabilities;
    if missing_required_caps != 0 {
        let mut missing = Vec::new();
        if missing_required_caps & capability::CLIENT_PROTOCOL_41 != 0 {
            missing.push("CLIENT_PROTOCOL_41");
        }
        if missing_required_caps & capability::CLIENT_SECURE_CONNECTION != 0 {
            missing.push("CLIENT_SECURE_CONNECTION");
        }
        return Err(MySqlError::Protocol(format!(
            "server handshake missing required capabilities: {}",
            missing.join(", ")
        )));
    }

    let auth_data_len = reader.read_byte()?;
    let _reserved = reader.read_bytes(10)?;

    let mut auth_plugin_data_len = auth_data_1.len();
    if server_capabilities & capability::CLIENT_SECURE_CONNECTION != 0 {
        let part2_len = std::cmp::max(13, auth_data_len.saturating_sub(8)) as usize;
        let auth_data_2 = reader.read_bytes(part2_len.min(reader.remaining()))?;
        let end = if auth_data_2.last() == Some(&0) {
            auth_data_2.len() - 1
        } else {
            auth_data_2.len()
        };
        auth_plugin_data_len += end;
    }

    let auth_plugin_name =
        if server_capabilities & capability::CLIENT_PLUGIN_AUTH != 0 && reader.remaining() > 0 {
            reader.read_null_terminated()?.to_string()
        } else {
            "mysql_native_password".to_string()
        };

    let client_capabilities =
        MySqlConnection::client_handshake_response_capabilities(connects_with_db);
    let negotiated_capabilities =
        MySqlConnection::negotiated_capabilities(server_capabilities, client_capabilities);

    Ok(FuzzHandshakeProtocol41 {
        server_capabilities,
        client_capabilities,
        negotiated_capabilities,
        auth_plugin_name,
        auth_plugin_data_len,
    })
}

#[doc(hidden)]
pub fn fuzz_parse_column_definition(data: &[u8]) -> Result<MySqlColumn, MySqlError> {
    MySqlConnection::parse_column_definition(data)
}

#[doc(hidden)]
pub fn fuzz_decode_packet_header(
    header: [u8; 4],
    expected_seq: u8,
) -> Result<(u32, u8), MySqlError> {
    MySqlConnection::decode_packet_header(header, expected_seq)
}

#[doc(hidden)]
#[must_use]
pub fn fuzz_parse_error_packet(data: &[u8]) -> MySqlError {
    MySqlConnection::parse_error(data)
}

#[doc(hidden)]
pub fn fuzz_parse_text_row(
    data: &[u8],
    columns: &[MySqlColumn],
) -> Result<Vec<MySqlValue>, MySqlError> {
    MySqlConnection::parse_text_row(data, columns)
}

#[doc(hidden)]
pub fn fuzz_parse_binary_row(
    data: &[u8],
    columns: &[MySqlColumn],
) -> Result<Vec<MySqlValue>, MySqlError> {
    MySqlConnection::parse_binary_row(data, columns)
}

#[doc(hidden)]
pub fn fuzz_parse_data_row_or_terminator(
    data: &[u8],
    columns: &[MySqlColumn],
    deprecate_eof: bool,
) -> Result<Option<Vec<MySqlValue>>, MySqlError> {
    MySqlConnection::parse_data_row_or_terminator(data, columns, deprecate_eof)
}

#[doc(hidden)]
pub fn fuzz_build_stmt_execute_packet(
    statement_id: u32,
    params: &[&dyn ToSql],
) -> Result<Vec<u8>, MySqlError> {
    let mut buf = PacketBuffer::new();
    buf.set_sequence(0);
    buf.write_byte(command::COM_STMT_EXECUTE);
    buf.write_u32_le(statement_id);
    buf.write_byte(0x00);
    buf.write_u32_le(1);
    write_stmt_execute_params(&mut buf, params)?;
    Ok(buf.build_packet().bytes)
}

/// Whether `sql` is a `USE`, or a `SET` that changes sql_mode, once the
/// comments MySQL skips before a statement are skipped. The text of a
/// `/*!NNNNN ... */` version comment (MariaDB's `/*M!NNNNNN ... */` too) is
/// part of the statement, so it is read. A server older than the comment's
/// version skips it instead (and MySQL skips every `/*M!` comment), so the
/// statement after the comment is read as well, and either reading that
/// rebinds answers `true`. A `/*` comment that never ends answers `true`, and
/// so does SQL with more than 16 executable comments; text that is only a
/// `#` or `-- ` comment runs nothing and answers `false`.
fn mysql_statement_rebinds_prepared_statements(sql: &str) -> bool {
    let mut executable_comments = 16;
    mysql_statement_rebinds_within(sql, &mut executable_comments)
}

fn mysql_statement_rebinds_within(sql: &str, executable_comments: &mut u32) -> bool {
    let mut rest = sql;
    loop {
        rest = rest.trim_start();
        if let Some(body) = rest
            .strip_prefix("/*!")
            .or_else(|| rest.strip_prefix("/*M!"))
        {
            let text = body.trim_start_matches(|c: char| c.is_ascii_digit());
            let Some((_, skipped)) = text.split_once("*/") else {
                return true;
            };
            // Each executable comment is read both ways; the budget bounds
            // the work SQL full of them could cost.
            if *executable_comments == 0 {
                return true;
            }
            *executable_comments -= 1;
            if mysql_statement_rebinds_within(skipped, executable_comments) {
                return true;
            }
            rest = text;
        } else if let Some(body) = rest.strip_prefix("/*") {
            let Some((_, after)) = body.split_once("*/") else {
                return true;
            };
            rest = after;
        } else if rest.starts_with('#')
            || rest
                .strip_prefix("--")
                .is_some_and(|after| after.chars().next().is_none_or(char::is_whitespace))
        {
            let Some((_, after)) = rest.split_once('\n') else {
                return false;
            };
            rest = after;
        } else {
            break;
        }
    }
    // MySQL ends a word at the first character that a name cannot have, so
    // `SET@@sql_mode = ''` and `USE#x` with the name on the next line are
    // statements like any other.
    let verb = rest
        .split(|c: char| c.is_ascii() && !c.is_ascii_alphanumeric() && !matches!(c, '_' | '$'))
        .next()
        .unwrap_or("");
    verb.eq_ignore_ascii_case("USE")
        || (verb.eq_ignore_ascii_case("SET") && rest.to_ascii_lowercase().contains("sql_mode"))
}

#[cfg(test)]
include!("mysql_tests.rs");

// MySQL LOAD DATA LOCAL INFILE security audit
#[cfg(test)]
#[path = "mysql_load_data_infile_security_audit.rs"]
mod mysql_load_data_infile_security_audit;
