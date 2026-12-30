//! PostgreSQL async client with wire protocol implementation.
#![allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::needless_pass_by_ref_mut,
    clippy::match_same_arms
)]
//!
//! This module provides a pure-Rust PostgreSQL client implementing the wire protocol
//! with full Cx integration, SCRAM-SHA-256 authentication, and cancel-correct semantics.
//!
//! # Design
//!
//! Unlike SQLite which uses a blocking pool, PostgreSQL communicates over TCP
//! using an async connection. All operations integrate with [`Cx`] for checkpointing
//! and cancellation.
//!
//! # Example
//!
//! ```ignore
//! use asupersync::database::PgConnection;
//!
//! async fn example(cx: &Cx) -> Result<(), PgError> {
//!     let mut conn = PgConnection::connect(cx, "postgres://user:pass@localhost/db").await?;
//!
//!     let rows = conn.query_params(cx,
//!         "SELECT id, name FROM users WHERE active = $1",
//!         &[&true],
//!     ).await?;
//!     for row in &rows {
//!         let id: i32 = row.get_typed("id")?;
//!         let name: String = row.get_typed("name")?;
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
use crate::tls::{TlsConnector, TlsStream};
use crate::types::{CancelReason, Outcome};
use crate::util::erase_send;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

#[path = "postgres_tls.rs"]
mod tls_options;
pub use tls_options::{PgTlsOptions, PgTlsVerification};

#[path = "postgres/cursor.rs"]
mod cursor;
pub use cursor::{PgCursor, PgCursorComplete, PgCursorConfig};

#[path = "postgres/array.rs"]
mod array;
pub use array::{PgArray, PgArrayDimension};

#[path = "postgres/binary_copy.rs"]
mod binary_copy;
pub use binary_copy::{PgBinaryCopyConfig, PgBinaryCopyIn, PgBinaryCopyOut, PgBinaryCopyRow};

/// Logical replication protocol messages produced by PostgreSQL's pgoutput plugin.
#[path = "postgres/pgoutput.rs"]
pub mod pgoutput;
/// Owned logical replication connections, streaming events, and feedback.
#[path = "postgres/replication.rs"]
pub mod replication;

// ============================================================================
// Error Types
// ============================================================================

/// PostgreSQL ErrorResponse diagnostic fields per protocol documentation.
///
/// Captures actionable debugging information like constraint names, table names,
/// schema names, and column names that help developers understand what went wrong.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct PgErrorDiagnostic {
    /// Constraint name ('c' field) - crucial for constraint violation debugging.
    pub constraint_name: Option<String>,
    /// Table name ('t' field) - identifies which table caused the error.
    pub table_name: Option<String>,
    /// Schema name ('s' field) - schema context for the error.
    pub schema_name: Option<String>,
    /// Column name ('n' field) - specific column that caused the error.
    pub column_name: Option<String>,
    /// Severity ('S' field) - ERROR, FATAL, PANIC, WARNING, etc.
    pub severity: Option<String>,
    /// Routine name ('R' field) - PostgreSQL function where error occurred.
    pub routine_name: Option<String>,
    /// Position ('P' field) - character position in the query where error occurred.
    pub position: Option<String>,
    /// Internal position ('p' field) - position in internally generated query.
    pub internal_position: Option<String>,
    /// Internal query ('q' field) - the internally generated query.
    pub internal_query: Option<String>,
    /// Where context ('W' field) - context where error occurred.
    pub where_context: Option<String>,
    /// File name ('F' field) - source file where error occurred (debug builds).
    pub file_name: Option<String>,
    /// Line number ('L' field) - source line where error occurred (debug builds).
    pub line_number: Option<String>,
}

/// Error type for PostgreSQL operations.
#[derive(Debug)]
pub enum PgError {
    /// I/O error during communication.
    Io(io::Error),
    /// Protocol error (malformed message).
    Protocol(String),
    /// Authentication failed.
    AuthenticationFailed(String),
    /// Server error response.
    Server {
        /// PostgreSQL error code (e.g., "42P01").
        code: String,
        /// Error message.
        message: String,
        /// Optional detail.
        detail: Option<String>,
        /// Optional hint.
        hint: Option<String>,
        /// Diagnostic fields from PostgreSQL protocol for actionable debugging.
        diagnostic: PgErrorDiagnostic,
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
        /// Actual type OID.
        actual_oid: u32,
    },
    /// Invalid connection URL.
    InvalidUrl(String),
    /// TLS required but not available.
    TlsRequired,
    /// TLS handshake or configuration error.
    Tls(String),
    /// Transaction already finished.
    TransactionFinished,
    /// Unsupported authentication method.
    UnsupportedAuth(String),
    /// br-asupersync-dvgvcu — `begin_with_isolation` issued a
    /// `BEGIN ISOLATION LEVEL X` but the server-reported value of
    /// `SHOW transaction_isolation` did not match the requested
    /// level. Rollback cleanup is attempted before this error is returned.
    /// If cleanup cannot be acknowledged, rollback debt remains and pool
    /// reuse is refused. Protocol uncertainty also closes the connection.
    IsolationLevelMismatch {
        /// The level the caller requested.
        requested: IsolationLevel,
        /// The raw value the server reported via `SHOW transaction_isolation`.
        observed: String,
    },
}

impl PgError {
    /// Returns the PostgreSQL error code, if this is a server error.
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Server { code, .. } => Some(code),
            _ => None,
        }
    }

    /// Returns `true` if this is a serialization failure (SQLSTATE `40001`).
    ///
    /// Serialization failures occur with `SERIALIZABLE` or `REPEATABLE READ`
    /// isolation levels when a concurrent transaction conflicts. These are
    /// safe to retry.
    #[must_use]
    pub fn is_serialization_failure(&self) -> bool {
        self.code() == Some("40001")
    }

    /// Returns `true` if this is a deadlock detected error (SQLSTATE `40P01`).
    #[must_use]
    pub fn is_deadlock(&self) -> bool {
        self.code() == Some("40P01")
    }

    /// Returns `true` if this is a unique violation error (SQLSTATE `23505`).
    #[must_use]
    pub fn is_unique_violation(&self) -> bool {
        self.code() == Some("23505")
    }

    /// Returns `true` if this is any constraint violation (SQLSTATE class `23`).
    #[must_use]
    pub fn is_constraint_violation(&self) -> bool {
        self.sqlstate_class() == Some(*b"23")
    }

    /// The first two bytes of a server error's SQLSTATE. Compared as bytes:
    /// the code comes from the server, and slicing a str at 2 would panic
    /// on a non-ASCII code.
    fn sqlstate_class(&self) -> Option<[u8; 2]> {
        let code = self.code()?.as_bytes();
        Some([*code.first()?, *code.get(1)?])
    }

    /// Returns `true` if this is a connection-level error.
    ///
    /// Includes I/O errors, connection closed, TLS failures,
    /// SQLSTATE class `08` (connection exception), and PostgreSQL shutdown
    /// codes `57P01` (`admin_shutdown`), `57P02` (`crash_shutdown`), and
    /// `57P03` (`cannot_connect_now`). Does not match `57014` (`query_canceled`).
    #[must_use]
    pub fn is_connection_error(&self) -> bool {
        matches!(
            self,
            Self::Io(_) | Self::ConnectionClosed | Self::TlsRequired | Self::Tls(_)
        ) || self.sqlstate_class() == Some(*b"08")
            || matches!(self.code(), Some("57P01" | "57P02" | "57P03"))
    }

    /// Returns `true` if this error is transient and may succeed on retry.
    ///
    /// Transient errors include serialization failures, deadlocks,
    /// connection exceptions (class `08`), insufficient resources (class `53`),
    /// and PostgreSQL shutdown codes `57P01`, `57P02`, and `57P03` (excluding
    /// `57014` `query_canceled`).
    #[must_use]
    pub fn is_transient(&self) -> bool {
        if matches!(self, Self::Io(_) | Self::ConnectionClosed) {
            return true;
        }
        if matches!(self.code(), Some("57P01" | "57P02" | "57P03")) {
            return true;
        }
        matches!(
            self.sqlstate_class().as_ref(),
            Some(
                b"40" // transaction rollback (serialization, deadlock)
                | b"08" // connection exception
                | b"53" // insufficient resources
            )
        )
    }

    /// Returns `true` if this error is safe to retry automatically.
    ///
    /// Currently equivalent to [`is_transient`](Self::is_transient), but may
    /// diverge if policy-level retry exclusions are added.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        self.is_transient()
    }

    /// Returns the SQLSTATE error code if this is a server error, or a
    /// synthetic code for non-server errors.
    #[must_use]
    pub fn error_code(&self) -> Option<&str> {
        self.code()
    }
}

impl fmt::Display for PgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "PostgreSQL I/O error: {e}"),
            Self::Protocol(msg) => write!(f, "PostgreSQL protocol error: {msg}"),
            Self::AuthenticationFailed(msg) => write!(f, "PostgreSQL authentication failed: {msg}"),
            Self::Server {
                code,
                message,
                detail,
                hint,
                diagnostic,
            } => {
                write!(f, "PostgreSQL error [{code}]: {message}")?;
                if let Some(d) = detail {
                    write!(f, " (detail: {d})")?;
                }
                if let Some(h) = hint {
                    write!(f, " (hint: {h})")?;
                }

                // Show actionable diagnostic fields for better debugging
                if let Some(constraint) = &diagnostic.constraint_name {
                    write!(f, " (constraint: {constraint})")?;
                }
                if let Some(table) = &diagnostic.table_name {
                    write!(f, " (table: {table})")?;
                }
                if let Some(schema) = &diagnostic.schema_name {
                    write!(f, " (schema: {schema})")?;
                }
                if let Some(column) = &diagnostic.column_name {
                    write!(f, " (column: {column})")?;
                }
                if let Some(position) = &diagnostic.position {
                    write!(f, " (position: {position})")?;
                }

                Ok(())
            }
            Self::Cancelled(reason) => write!(f, "PostgreSQL operation cancelled: {reason}"),
            Self::ConnectionClosed => write!(f, "PostgreSQL connection is closed"),
            Self::ColumnNotFound(name) => write!(f, "Column not found: {name}"),
            Self::TypeConversion {
                column,
                expected,
                actual_oid,
            } => write!(
                f,
                "Type conversion error for column {column}: expected {expected}, got OID {actual_oid}"
            ),
            Self::InvalidUrl(msg) => write!(f, "Invalid PostgreSQL URL: {msg}"),
            Self::TlsRequired => write!(f, "TLS required but not available"),
            Self::Tls(msg) => write!(f, "PostgreSQL TLS error: {msg}"),
            Self::TransactionFinished => write!(f, "Transaction already finished"),
            Self::UnsupportedAuth(method) => {
                write!(f, "Unsupported authentication method: {method}")
            }
            Self::IsolationLevelMismatch {
                requested,
                observed,
            } => write!(
                f,
                "PostgreSQL isolation level mismatch: requested {requested}, server reported \
                 {observed:?} — silent downgrade detected, rollback cleanup attempted \
                 (br-asupersync-dvgvcu)"
            ),
        }
    }
}

impl std::error::Error for PgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PgError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

// ============================================================================
// PostgreSQL Wire Protocol Types
// ============================================================================

/// PostgreSQL type OIDs for common types.
pub mod oid {
    /// Boolean type.
    pub const BOOL: u32 = 16;
    /// Binary data.
    pub const BYTEA: u32 = 17;
    /// Single character.
    pub const CHAR: u32 = 18;
    /// System identifier (`name`), as in the catalog's `relname`.
    pub const NAME: u32 = 19;
    /// Object identifier.
    pub const OID: u32 = 26;
    /// 16-bit integer.
    pub const INT2: u32 = 21;
    /// 32-bit integer.
    pub const INT4: u32 = 23;
    /// 64-bit integer.
    pub const INT8: u32 = 20;
    /// Single-precision float.
    pub const FLOAT4: u32 = 700;
    /// Double-precision float.
    pub const FLOAT8: u32 = 701;
    /// Arbitrary precision decimal.
    pub const NUMERIC: u32 = 1700;
    /// Variable-length character string.
    pub const VARCHAR: u32 = 1043;
    /// Text (unlimited length).
    pub const TEXT: u32 = 25;
    /// Date.
    pub const DATE: u32 = 1082;
    /// Timestamp without timezone.
    pub const TIMESTAMP: u32 = 1114;
    /// Time interval.
    pub const INTERVAL: u32 = 1186;
    /// Timestamp with timezone.
    pub const TIMESTAMPTZ: u32 = 1184;
    /// UUID.
    pub const UUID: u32 = 2950;
    /// JSON.
    pub const JSON: u32 = 114;
    /// JSONB (binary JSON).
    pub const JSONB: u32 = 3802;
    /// Blank-padded character string.
    pub const BPCHAR: u32 = 1042;
    /// `bool[]`.
    pub const BOOL_ARRAY: u32 = 1000;
    /// `bytea[]`.
    pub const BYTEA_ARRAY: u32 = 1001;
    /// `"char"[]`.
    pub const CHAR_ARRAY: u32 = 1002;
    /// `name[]`.
    pub const NAME_ARRAY: u32 = 1003;
    /// `int2[]`.
    pub const INT2_ARRAY: u32 = 1005;
    /// `int4[]`.
    pub const INT4_ARRAY: u32 = 1007;
    /// `text[]`.
    pub const TEXT_ARRAY: u32 = 1009;
    /// `bpchar[]`.
    pub const BPCHAR_ARRAY: u32 = 1014;
    /// `varchar[]`.
    pub const VARCHAR_ARRAY: u32 = 1015;
    /// `int8[]`.
    pub const INT8_ARRAY: u32 = 1016;
    /// `float4[]`.
    pub const FLOAT4_ARRAY: u32 = 1021;
    /// `float8[]`.
    pub const FLOAT8_ARRAY: u32 = 1022;
    /// `oid[]`.
    pub const OID_ARRAY: u32 = 1028;
    /// `timestamp[]`.
    pub const TIMESTAMP_ARRAY: u32 = 1115;
    /// `date[]`.
    pub const DATE_ARRAY: u32 = 1182;
    /// `timestamptz[]`.
    pub const TIMESTAMPTZ_ARRAY: u32 = 1185;
    /// `interval[]`.
    pub const INTERVAL_ARRAY: u32 = 1187;
    /// `numeric[]`.
    pub const NUMERIC_ARRAY: u32 = 1231;
    /// `json[]`.
    pub const JSON_ARRAY: u32 = 199;
    /// `uuid[]`.
    pub const UUID_ARRAY: u32 = 2951;
    /// `jsonb[]`.
    pub const JSONB_ARRAY: u32 = 3807;

    /// The element type of a built-in one-dimensional array type.
    #[must_use]
    pub const fn array_element(array_oid: u32) -> Option<u32> {
        Some(match array_oid {
            BOOL_ARRAY => BOOL,
            BYTEA_ARRAY => BYTEA,
            CHAR_ARRAY => CHAR,
            NAME_ARRAY => NAME,
            INT2_ARRAY => INT2,
            INT4_ARRAY => INT4,
            TEXT_ARRAY => TEXT,
            BPCHAR_ARRAY => BPCHAR,
            VARCHAR_ARRAY => VARCHAR,
            INT8_ARRAY => INT8,
            FLOAT4_ARRAY => FLOAT4,
            FLOAT8_ARRAY => FLOAT8,
            OID_ARRAY => OID,
            TIMESTAMP_ARRAY => TIMESTAMP,
            DATE_ARRAY => DATE,
            TIMESTAMPTZ_ARRAY => TIMESTAMPTZ,
            INTERVAL_ARRAY => INTERVAL,
            NUMERIC_ARRAY => NUMERIC,
            JSON_ARRAY => JSON,
            UUID_ARRAY => UUID,
            JSONB_ARRAY => JSONB,
            _ => return None,
        })
    }
}

/// Column description from RowDescription message.
#[derive(Debug, Clone)]
pub struct PgColumn {
    /// Column name.
    pub name: String,
    /// Table OID (0 if not a table column).
    pub table_oid: u32,
    /// Column attribute number.
    pub column_id: i16,
    /// Type OID.
    pub type_oid: u32,
    /// Type size (-1 for variable length).
    pub type_size: i16,
    /// Type modifier.
    pub type_modifier: i32,
    /// Format code (0 = text, 1 = binary).
    pub format_code: i16,
}

/// A value from a PostgreSQL row.
#[derive(Debug, Clone, PartialEq)]
pub enum PgValue {
    /// NULL value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// 16-bit integer.
    Int2(i16),
    /// 32-bit integer.
    Int4(i32),
    /// 64-bit integer.
    Int8(i64),
    /// Single-precision float.
    Float4(f32),
    /// Double-precision float.
    Float8(f64),
    /// Text value.
    Text(String),
    /// Binary data.
    Bytes(Vec<u8>),
}

impl PgValue {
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
            _ => None,
        }
    }

    /// Try to get as i32.
    #[must_use]
    pub fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Int4(v) => Some(*v),
            Self::Int2(v) => Some(i32::from(*v)),
            _ => None,
        }
    }

    /// Try to get as i64.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int8(v) => Some(*v),
            Self::Int4(v) => Some(i64::from(*v)),
            Self::Int2(v) => Some(i64::from(*v)),
            _ => None,
        }
    }

    /// Try to get as f64.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float8(v) => Some(*v),
            Self::Float4(v) => Some(f64::from(*v)),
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

impl fmt::Display for PgValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => write!(f, "NULL"),
            Self::Bool(v) => write!(f, "{v}"),
            Self::Int2(v) => write!(f, "{v}"),
            Self::Int4(v) => write!(f, "{v}"),
            Self::Int8(v) => write!(f, "{v}"),
            Self::Float4(v) => write!(f, "{v}"),
            Self::Float8(v) => write!(f, "{v}"),
            Self::Text(v) => write!(f, "{v}"),
            Self::Bytes(v) => write!(f, "<bytes {} len>", v.len()),
        }
    }
}

// ============================================================================
// Type-safe Parameter Encoding/Decoding (Extended Query Protocol)
// ============================================================================

/// Wire format for parameter and result values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Text format (default for Simple Query Protocol).
    Text = 0,
    /// Binary format (more efficient for numeric types).
    Binary = 1,
}

/// Indicates whether a parameter value is NULL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsNull {
    /// Value is SQL NULL.
    Yes,
    /// Value is not NULL.
    No,
}

/// Encode a Rust value into a PostgreSQL wire-format parameter.
///
/// Implementations write binary-format bytes into `buf` and return
/// [`IsNull::No`], or write nothing and return [`IsNull::Yes`] for NULL.
///
/// # Extensibility
///
/// Downstream crates can implement this for custom PostgreSQL types
/// (pgvector, PostGIS, etc.):
///
/// ```ignore
/// impl ToSql for PgVector {
///     fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
///         for &v in &self.0 {
///             buf.extend_from_slice(&v.to_be_bytes());
///         }
///         Ok(IsNull::No)
///     }
///     fn type_oid(&self) -> u32 { 0 } // let server infer
/// }
/// ```
pub trait ToSql: Sync {
    /// Encode this value into `buf`. Return [`IsNull::Yes`] for NULL
    /// (leaving `buf` unmodified).
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError>;

    /// PostgreSQL type OID. Return `0` to let the server infer.
    fn type_oid(&self) -> u32;

    /// Wire format for this parameter. Defaults to [`Format::Binary`].
    fn format(&self) -> Format {
        Format::Binary
    }

    /// Whether this is a `SystemTime` (or an `Option`, reference or array of
    /// them): a prepared statement refuses one where the server typed the
    /// parameter as a built-in type other than `timestamptz`. Implementations
    /// outside this crate keep the default, so their binds behave as before.
    #[doc(hidden)]
    fn binds_system_time(&self) -> bool {
        false
    }
}

/// Decode a PostgreSQL wire-format value into a Rust type.
///
/// # Extensibility
///
/// Downstream crates can implement this for custom types:
///
/// ```ignore
/// impl FromSql for PgVector {
///     fn from_sql(data: &[u8], _oid: u32, format: Format) -> Result<Self, PgError> {
///         // parse text or binary representation
///         Err(PgError::Protocol("parse pgvector".into()))
///     }
///     fn accepts(oid: u32) -> bool { true } // pgvector OID is dynamic
/// }
/// ```
pub trait FromSql: Sized {
    /// Decode a non-NULL value from raw wire bytes.
    fn from_sql(data: &[u8], oid: u32, format: Format) -> Result<Self, PgError>;

    /// Decode a SQL NULL. Defaults to returning an error.
    fn from_sql_null() -> Result<Self, PgError> {
        Err(PgError::Protocol("unexpected NULL value".to_string()))
    }

    /// Whether this type can decode values with the given OID.
    fn accepts(oid: u32) -> bool;
}

// ---- Built-in ToSql implementations ----

impl ToSql for bool {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.push(u8::from(*self));
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::BOOL
    }
}

impl ToSql for i16 {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(&self.to_be_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::INT2
    }
}

impl ToSql for i32 {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(&self.to_be_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::INT4
    }
}

impl ToSql for i64 {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(&self.to_be_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::INT8
    }
}

impl ToSql for f32 {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(&self.to_be_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::FLOAT4
    }
}

impl ToSql for f64 {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(&self.to_be_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::FLOAT8
    }
}

impl ToSql for str {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(self.as_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::TEXT
    }
    fn format(&self) -> Format {
        Format::Text
    }
}

impl ToSql for String {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(self.as_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::TEXT
    }
    fn format(&self) -> Format {
        Format::Text
    }
}

impl ToSql for [u8] {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(self);
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::BYTEA
    }
}

impl ToSql for Vec<u8> {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(self);
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::BYTEA
    }
}

impl<T: ToSql> ToSql for Option<T> {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        self.as_ref().map_or(Ok(IsNull::Yes), |v| v.to_sql(buf))
    }
    fn type_oid(&self) -> u32 {
        self.as_ref().map_or(0, ToSql::type_oid)
    }
    fn format(&self) -> Format {
        match self {
            Some(v) => v.format(),
            None => Format::Binary,
        }
    }
    fn binds_system_time(&self) -> bool {
        self.as_ref().is_some_and(ToSql::binds_system_time)
    }
}

impl<T: ToSql + ?Sized> ToSql for &T {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        (*self).to_sql(buf)
    }
    fn type_oid(&self) -> u32 {
        (*self).type_oid()
    }
    fn format(&self) -> Format {
        (*self).format()
    }
    fn binds_system_time(&self) -> bool {
        (*self).binds_system_time()
    }
}

// ---- Built-in FromSql implementations ----

impl FromSql for bool {
    fn from_sql(data: &[u8], _oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Binary => match data {
                [0] => Ok(false),
                [1] => Ok(true),
                [value] => Err(PgError::Protocol(format!(
                    "bool requires 0 or 1 in binary format, got {value}"
                ))),
                _ => Err(PgError::Protocol(format!(
                    "bool requires exactly 1 byte, got {}",
                    data.len()
                ))),
            },
            Format::Text => {
                let s = std::str::from_utf8(data)
                    .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
                match s {
                    "t" | "true" | "1" | "yes" | "on" => Ok(true),
                    "f" | "false" | "0" | "no" | "off" => Ok(false),
                    _ => Err(PgError::Protocol(format!("invalid bool text: {s}"))),
                }
            }
        }
    }
    fn accepts(oid: u32) -> bool {
        oid == oid::BOOL
    }
}

impl FromSql for i16 {
    fn from_sql(data: &[u8], _oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Binary => {
                if data.len() < 2 {
                    return Err(PgError::Protocol("int2 requires 2 bytes".into()));
                }
                Ok(Self::from_be_bytes([data[0], data[1]]))
            }
            Format::Text => {
                let s = std::str::from_utf8(data)
                    .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid int2: {e}")))
            }
        }
    }
    fn accepts(oid: u32) -> bool {
        oid == oid::INT2
    }
}

impl FromSql for i32 {
    fn from_sql(data: &[u8], type_oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Binary => {
                if data.len() < 4 {
                    return Err(PgError::Protocol("int4 requires 4 bytes".into()));
                }
                Ok(Self::from_be_bytes([data[0], data[1], data[2], data[3]]))
            }
            Format::Text => {
                let s = std::str::from_utf8(data)
                    .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
                if type_oid == oid::OID {
                    // Unsigned: above 2^31 it keeps the bits, as in binary.
                    return s
                        .parse::<u32>()
                        .map(u32::cast_signed)
                        .map_err(|e| PgError::Protocol(format!("invalid oid: {e}")));
                }
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid int4: {e}")))
            }
        }
    }
    fn accepts(oid: u32) -> bool {
        matches!(oid, oid::INT4 | oid::OID)
    }
}

impl FromSql for i64 {
    fn from_sql(data: &[u8], _oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Binary => {
                if data.len() < 8 {
                    return Err(PgError::Protocol("int8 requires 8 bytes".into()));
                }
                Ok(Self::from_be_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ]))
            }
            Format::Text => {
                let s = std::str::from_utf8(data)
                    .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid int8: {e}")))
            }
        }
    }
    fn accepts(oid: u32) -> bool {
        oid == oid::INT8
    }
}

impl FromSql for f32 {
    fn from_sql(data: &[u8], _oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Binary => {
                if data.len() < 4 {
                    return Err(PgError::Protocol("float4 requires 4 bytes".into()));
                }
                Ok(Self::from_be_bytes([data[0], data[1], data[2], data[3]]))
            }
            Format::Text => {
                let s = std::str::from_utf8(data)
                    .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid float4: {e}")))
            }
        }
    }
    fn accepts(oid: u32) -> bool {
        oid == oid::FLOAT4
    }
}

impl FromSql for f64 {
    fn from_sql(data: &[u8], _oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Binary => {
                if data.len() < 8 {
                    return Err(PgError::Protocol("float8 requires 8 bytes".into()));
                }
                Ok(Self::from_be_bytes([
                    data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
                ]))
            }
            Format::Text => {
                let s = std::str::from_utf8(data)
                    .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid float8: {e}")))
            }
        }
    }
    fn accepts(oid: u32) -> bool {
        oid == oid::FLOAT8
    }
}

/// Text types retain their contents. Binary UUID, date, timestamp and interval
/// values are rendered in PostgreSQL-compatible text, including infinities and
/// BC dates. Binary `timestamptz` has no session time zone, so its finite values
/// are rendered in UTC with an explicit `+00` offset. Text-format values retain
/// the server's chosen representation and time zone.
impl FromSql for String {
    fn from_sql(data: &[u8], oid: u32, format: Format) -> Result<Self, PgError> {
        if format == Format::Binary {
            match oid {
                oid::UUID => return decode_binary_uuid_to_text(data),
                oid::DATE => return decode_binary_date_to_text(data),
                oid::TIMESTAMP => return decode_binary_timestamp_to_text(data, false),
                oid::TIMESTAMPTZ => return decode_binary_timestamp_to_text(data, true),
                oid::INTERVAL => return decode_binary_interval_to_text(data),
                _ => {}
            }
        }
        let mut data = data;
        if format == Format::Binary && oid == oid::JSONB {
            if data.first() == Some(&1) {
                data = &data[1..];
            } else if !data.is_empty() {
                return Err(PgError::Protocol(format!(
                    "unsupported JSONB version: {}",
                    data[0]
                )));
            }
        }
        std::str::from_utf8(data)
            .map(std::string::ToString::to_string)
            .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))
    }
    fn accepts(oid: u32) -> bool {
        matches!(
            oid,
            oid::TEXT
                | oid::VARCHAR
                | oid::BPCHAR
                | oid::NAME
                | oid::CHAR
                | oid::JSON
                | oid::JSONB
                | oid::UUID
                | oid::DATE
                | oid::INTERVAL
                | oid::TIMESTAMP
                | oid::TIMESTAMPTZ
        )
    }
}

/// Decode bytea text in PostgreSQL's escape output format (`bytea_output =
/// 'escape'`): `\\` is one backslash, `\ooo` one octal byte, and any other
/// byte stands for itself. Hex output always starts with `\x`, which escape
/// output never does, since it doubles every backslash.
fn decode_bytea_escape(text: &[u8]) -> Result<Vec<u8>, PgError> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, tail)) = rest.split_first() {
        if byte != b'\\' {
            bytes.push(byte);
            rest = tail;
            continue;
        }
        match tail {
            [b'\\', after @ ..] => {
                bytes.push(b'\\');
                rest = after;
            }
            [
                high @ b'0'..=b'3',
                mid @ b'0'..=b'7',
                low @ b'0'..=b'7',
                after @ ..,
            ] => {
                bytes.push(((high - b'0') << 6) | ((mid - b'0') << 3) | (low - b'0'));
                rest = after;
            }
            _ => {
                return Err(PgError::Protocol(
                    "invalid bytea escape sequence".to_string(),
                ));
            }
        }
    }
    Ok(bytes)
}

impl FromSql for Vec<u8> {
    fn from_sql(data: &[u8], type_oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Binary => Ok(data.to_vec()),
            Format::Text => {
                let s = std::str::from_utf8(data)
                    .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
                s.strip_prefix("\\x").map_or_else(
                    || {
                        if type_oid == oid::BYTEA {
                            decode_bytea_escape(data)
                        } else {
                            Ok(data.to_vec())
                        }
                    },
                    |hex_str| {
                        hex::decode(hex_str)
                            .map_err(|e| PgError::Protocol(format!("invalid bytea hex: {e}")))
                    },
                )
            }
        }
    }
    fn accepts(oid: u32) -> bool {
        oid == oid::BYTEA
    }
}

impl<T: FromSql> FromSql for Option<T> {
    fn from_sql(data: &[u8], oid: u32, format: Format) -> Result<Self, PgError> {
        T::from_sql(data, oid, format).map(Some)
    }
    fn from_sql_null() -> Result<Self, PgError> {
        Ok(None)
    }
    fn accepts(oid: u32) -> bool {
        T::accepts(oid)
    }
}

// ---- Untyped text ----

/// A text parameter whose type the server infers from the statement, as libpq
/// sends parameters by default.
///
/// `str` and `String` bind as `text`, which PostgreSQL does not convert to
/// most other types implicitly, so `"6f1c…"` bound for a `uuid` column fails
/// with "column is of type uuid but expression is of type text" unless the
/// SQL casts it (`$1::uuid`). `Untyped` leaves the type unspecified: the
/// server reads the text with the input function of whatever type the
/// position needs (a `uuid`, `numeric`, `inet`, `date` or `interval`
/// column, or the other side of a comparison).
///
/// Where nothing in the statement fixes a type (a bare `SELECT $1`, or an
/// overloaded function such as `length($1)`), PostgreSQL resolves the
/// parameter as `text` or reports it ambiguous; cast it in the SQL there.
///
/// ```ignore
/// conn.execute_params(&cx, "INSERT INTO users (id) VALUES ($1)", &[&Untyped(id)]).await;
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Untyped<'a>(pub &'a str);

impl ToSql for Untyped<'_> {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        buf.extend_from_slice(self.0.as_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        0
    }
    fn format(&self) -> Format {
        Format::Text
    }
}

// ---- Timestamps ----

/// Microseconds from the Unix epoch to PostgreSQL's epoch, 2000-01-01 UTC.
const PG_EPOCH_UNIX_MICROS: i64 = 946_684_800_000_000;

/// PostgreSQL's `FirstNormalObjectId`: OIDs below it are the built-in types;
/// domains, extension types and other user-defined types get one at or above.
const FIRST_NORMAL_OBJECT_ID: u32 = 16_384;

/// `SystemTime` binds as `timestamptz`, in binary (microseconds since
/// 2000-01-01 UTC; a sub-microsecond remainder is truncated toward the past).
/// Bound into a `timestamp without time zone` column by
/// [`PgConnection::execute_params`], the instant is converted to the session's
/// `TimeZone`, as PostgreSQL converts any `timestamptz`. A prepared statement
/// whose parameter the server typed as another built-in type refuses it (cast
/// the parameter, `$1::timestamptz`): in a `timestamp` the binary value would
/// be stored unconverted, as UTC wall-clock time, and other types would read
/// its bytes as their own. A domain or other user-defined type is left to the
/// server, which decodes a domain over `timestamptz` correctly.
impl ToSql for std::time::SystemTime {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        let micros = system_time_unix_micros(*self)?
            .checked_sub(PG_EPOCH_UNIX_MICROS)
            .ok_or_else(timestamp_out_of_range)?;
        buf.extend_from_slice(&micros.to_be_bytes());
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::TIMESTAMPTZ
    }
    fn binds_system_time(&self) -> bool {
        true
    }
}

/// `timestamptz` decodes into `SystemTime`. Text values must be in the ISO
/// `DateStyle` (the server default); `infinity` and `-infinity` have no
/// `SystemTime` and fail to decode.
///
/// A `timestamp without time zone` is refused: it is a wall-clock time in a
/// zone the value does not record, so no instant follows from it. Select it as
/// `col AT TIME ZONE 'UTC'` (or the zone it was written in), which is a
/// `timestamptz` (br-asupersync-qml5yb).
impl FromSql for std::time::SystemTime {
    fn from_sql(data: &[u8], oid: u32, format: Format) -> Result<Self, PgError> {
        if oid == oid::TIMESTAMP {
            return Err(PgError::Protocol(
                "a timestamp without time zone has no SystemTime; select it AT TIME ZONE \
                 'UTC' (or the zone it was written in) to get a timestamptz"
                    .into(),
            ));
        }
        let unix_micros = match format {
            Format::Binary => {
                let raw: [u8; 8] = data
                    .try_into()
                    .map_err(|_| PgError::Protocol("timestamp requires 8 bytes".into()))?;
                let micros = i64::from_be_bytes(raw);
                if micros == i64::MAX || micros == i64::MIN {
                    return Err(infinite_timestamp());
                }
                micros
                    .checked_add(PG_EPOCH_UNIX_MICROS)
                    .ok_or_else(timestamp_out_of_range)?
            }
            Format::Text => parse_pg_timestamp_text(data)?,
        };
        let magnitude = std::time::Duration::from_micros(unix_micros.unsigned_abs());
        if unix_micros >= 0 {
            std::time::UNIX_EPOCH.checked_add(magnitude)
        } else {
            std::time::UNIX_EPOCH.checked_sub(magnitude)
        }
        .ok_or_else(timestamp_out_of_range)
    }
    fn accepts(oid: u32) -> bool {
        oid == oid::TIMESTAMPTZ
    }
}

fn timestamp_out_of_range() -> PgError {
    PgError::Protocol("timestamp is out of range".into())
}

fn infinite_timestamp() -> PgError {
    PgError::Protocol("an infinite timestamp has no SystemTime value".into())
}

/// Microseconds since the Unix epoch, truncated toward the past.
fn system_time_unix_micros(time: std::time::SystemTime) -> Result<i64, PgError> {
    match time.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_micros()).map_err(|_| timestamp_out_of_range()),
        Err(before) => {
            let before = before.duration();
            let micros = before.as_micros() + u128::from(before.subsec_nanos() % 1_000 != 0);
            i64::try_from(micros)
                .map(|micros| -micros)
                .map_err(|_| timestamp_out_of_range())
        }
    }
}

/// Days from 1970-01-01 to a proleptic Gregorian date (astronomical year
/// numbering, so 1 BC is year 0).
const fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Parses `timestamp`/`timestamptz` text in the ISO `DateStyle`
/// (`2026-10-08 06:45:50.25+05:30`, `0044-03-15 12:00:00+00:19:32 BC`) into
/// microseconds since the Unix epoch. Without an offset the value is UTC.
fn parse_pg_timestamp_text(data: &[u8]) -> Result<i64, PgError> {
    let text =
        std::str::from_utf8(data).map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
    if matches!(text, "infinity" | "-infinity") {
        return Err(infinite_timestamp());
    }
    let invalid = || {
        PgError::Protocol(format!(
            "unrecognized timestamp {text:?}; SystemTime decodes the ISO DateStyle"
        ))
    };
    let number = |digits: &str| -> Result<i64, PgError> {
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        digits.parse().map_err(|_| invalid())
    };
    let (body, before_christ) = text
        .strip_suffix(" BC")
        .map_or((text, false), |body| (body, true));
    let (date, time) = body.split_once(' ').ok_or_else(invalid)?;
    let mut date_parts = date.split('-');
    let (Some(year), Some(month), Some(day), None) = (
        date_parts.next(),
        date_parts.next(),
        date_parts.next(),
        date_parts.next(),
    ) else {
        return Err(invalid());
    };
    let (year, month, day) = (number(year)?, number(month)?, number(day)?);
    // PostgreSQL's timestamps end in year 294276; a larger year can only be
    // crafted text, and would overflow the arithmetic below
    // (br-asupersync-qml5yb).
    if year > 294_276 {
        return Err(timestamp_out_of_range());
    }
    let year = if before_christ { 1 - year } else { year };

    let (clock, offset) = time
        .find(['+', '-'])
        .map_or((time, None), |at| (&time[..at], Some(&time[at..])));
    let (hms, fraction) = clock.split_once('.').unwrap_or((clock, ""));
    let mut clock_parts = hms.split(':');
    let (Some(hour), Some(minute), Some(second), None) = (
        clock_parts.next(),
        clock_parts.next(),
        clock_parts.next(),
        clock_parts.next(),
    ) else {
        return Err(invalid());
    };
    let (hour, minute, second) = (number(hour)?, number(minute)?, number(second)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 24
        || minute > 59
        || second > 60
        || fraction.len() > 6
    {
        return Err(invalid());
    }
    let fraction_micros = if fraction.is_empty() {
        0
    } else {
        number(fraction)? * 10_i64.pow(6 - u32::try_from(fraction.len()).map_err(|_| invalid())?)
    };

    let offset_seconds = match offset {
        None => 0,
        Some(offset) => {
            let (sign, magnitude) = offset.split_at(1);
            let mut offset_parts = magnitude.split(':');
            let hours = number(offset_parts.next().ok_or_else(invalid)?)?;
            let minutes = offset_parts.next().map_or(Ok(0), number)?;
            let seconds = offset_parts.next().map_or(Ok(0), number)?;
            if offset_parts.next().is_some() || hours > 24 || minutes > 59 || seconds > 59 {
                return Err(invalid());
            }
            let total = hours * 3_600 + minutes * 60 + seconds;
            if sign == "-" { -total } else { total }
        }
    };

    let local_seconds = days_from_civil(year, month, day)
        .checked_mul(86_400)
        .and_then(|seconds| seconds.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or_else(timestamp_out_of_range)?;
    local_seconds
        .checked_sub(offset_seconds)
        .and_then(|seconds| seconds.checked_mul(1_000_000))
        .and_then(|micros| micros.checked_add(fraction_micros))
        .ok_or_else(timestamp_out_of_range)
}

// ---- JSON ----

/// `serde_json::Value` binds as `jsonb`, in text format, so it fits a `json`
/// or `jsonb` parameter whether the type comes from this binding or from the
/// server's inference for a prepared statement.
impl ToSql for serde_json::Value {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        serde_json::to_writer(&mut *buf, self)
            .map_err(|e| PgError::Protocol(format!("JSON encoding failed: {e}")))?;
        Ok(IsNull::No)
    }
    fn type_oid(&self) -> u32 {
        oid::JSONB
    }
    fn format(&self) -> Format {
        Format::Text
    }
}

/// `json` and `jsonb` decode into `serde_json::Value`.
impl FromSql for serde_json::Value {
    fn from_sql(data: &[u8], oid: u32, format: Format) -> Result<Self, PgError> {
        let json = match (format, data.split_first()) {
            (Format::Binary, Some((&1, json))) if oid == oid::JSONB => json,
            (Format::Binary, Some((&version, _))) if oid == oid::JSONB => {
                return Err(PgError::Protocol(format!(
                    "unsupported JSONB version: {version}"
                )));
            }
            _ => data,
        };
        serde_json::from_slice(json).map_err(|e| PgError::Protocol(format!("invalid JSON: {e}")))
    }
    fn accepts(oid: u32) -> bool {
        matches!(oid, oid::JSON | oid::JSONB)
    }
}

// ---- One-dimensional arrays ----

/// A Rust type that binds as an element of a PostgreSQL array.
///
/// `Vec<T>` and `[T]` of these types bind as the matching array type, so a
/// batch lookup such as `WHERE id = ANY($1)` takes a `Vec<i64>`, and
/// `Option<T>` elements bind SQL NULLs. Arrays are sent in binary format; each
/// element is encoded by its own [`ToSql`] implementation, which must produce
/// the binary form of [`Self::ELEMENT_OID`]. An element whose
/// [`ToSql::format`] is [`Format::Text`] is refused, except for the text
/// types (`text`, `varchar`, `bpchar`, `json`), whose text is their binary
/// form. Decoding goes through `Vec<T>`'s [`FromSql`] implementation, for any
/// element type `T` that implements [`FromSql`].
/// [`PgArray<T>`] uses the same element contract while retaining multiple
/// dimensions and nondefault lower bounds.
pub trait PgArrayElement: ToSql {
    /// The array type a `[Self]` binds as.
    const ARRAY_OID: u32;
    /// The element type written into the array header.
    const ELEMENT_OID: u32;
}

macro_rules! pg_array_element {
    ($($ty:ty => $element:ident, $array:ident;)*) => {
        $(impl PgArrayElement for $ty {
            const ARRAY_OID: u32 = oid::$array;
            const ELEMENT_OID: u32 = oid::$element;
        })*
    };
}

pg_array_element! {
    bool => BOOL, BOOL_ARRAY;
    i16 => INT2, INT2_ARRAY;
    i32 => INT4, INT4_ARRAY;
    i64 => INT8, INT8_ARRAY;
    f32 => FLOAT4, FLOAT4_ARRAY;
    f64 => FLOAT8, FLOAT8_ARRAY;
    String => TEXT, TEXT_ARRAY;
    &str => TEXT, TEXT_ARRAY;
    Vec<u8> => BYTEA, BYTEA_ARRAY;
    std::time::SystemTime => TIMESTAMPTZ, TIMESTAMPTZ_ARRAY;
}

impl<T: PgArrayElement> PgArrayElement for Option<T> {
    const ARRAY_OID: u32 = T::ARRAY_OID;
    const ELEMENT_OID: u32 = T::ELEMENT_OID;
}

impl<T: PgArrayElement> ToSql for [T] {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        encode_binary_array(self, buf)
    }
    fn type_oid(&self) -> u32 {
        T::ARRAY_OID
    }
    fn binds_system_time(&self) -> bool {
        self.iter().any(ToSql::binds_system_time)
    }
}

impl<T: PgArrayElement> ToSql for Vec<T> {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        encode_binary_array(self, buf)
    }
    fn type_oid(&self) -> u32 {
        T::ARRAY_OID
    }
    fn binds_system_time(&self) -> bool {
        self.as_slice().binds_system_time()
    }
}

fn array_length(value: usize, what: &str) -> Result<i32, PgError> {
    i32::try_from(value).map_err(|_| PgError::Protocol(format!("array {what} exceeds i32::MAX")))
}

/// Element types whose text form is also their binary form, so an element
/// that encodes itself as text is still valid inside a binary array.
/// (`namerecv` reads the identifier's text, as `textrecv` does.)
fn text_is_binary(element_oid: u32) -> bool {
    matches!(
        element_oid,
        oid::TEXT | oid::VARCHAR | oid::BPCHAR | oid::JSON | oid::NAME
    )
}

/// A binary `text[]` parameter sent as another text-family array type: its
/// header's element OID (after the dimension count and the has-NULL flag)
/// is rewritten, and the elements, whose bytes are the same, are kept.
struct TextArrayAs<'a> {
    inner: &'a dyn ToSql,
    array_oid: u32,
    element_oid: u32,
}

impl ToSql for TextArrayAs<'_> {
    fn to_sql(&self, buf: &mut Vec<u8>) -> Result<IsNull, PgError> {
        let start = buf.len();
        let null = self.inner.to_sql(buf)?;
        if null == IsNull::No && buf.len() >= start + 12 {
            buf[start + 8..start + 12].copy_from_slice(&self.element_oid.to_be_bytes());
        }
        Ok(null)
    }
    fn type_oid(&self) -> u32 {
        self.array_oid
    }
    fn format(&self) -> Format {
        self.inner.format()
    }
}

/// PostgreSQL's binary array format: dimension count, has-NULL flag, element
/// type, then one (length, lower bound) pair per dimension and each element
/// as a length (-1 for NULL) followed by its bytes.
fn encode_binary_array<T: PgArrayElement>(
    elements: &[T],
    buf: &mut Vec<u8>,
) -> Result<IsNull, PgError> {
    let count = array_length(elements.len(), "length")?;
    let header = buf.len();
    buf.extend_from_slice(&i32::from(count > 0).to_be_bytes());
    buf.extend_from_slice(&0_i32.to_be_bytes());
    buf.extend_from_slice(&T::ELEMENT_OID.to_be_bytes());
    if count > 0 {
        buf.extend_from_slice(&count.to_be_bytes());
        buf.extend_from_slice(&1_i32.to_be_bytes());
    }
    let mut has_null = false;
    let mut element = Vec::new();
    for value in elements {
        element.clear();
        match value.to_sql(&mut element)? {
            IsNull::Yes => {
                has_null = true;
                buf.extend_from_slice(&(-1_i32).to_be_bytes());
            }
            IsNull::No => {
                // The server reads every element as the binary form of the
                // element type: a text-encoded int4 "1234" would be stored
                // as 825373492.
                if value.format() == Format::Text && !text_is_binary(T::ELEMENT_OID) {
                    return Err(PgError::Protocol(format!(
                        "array element of type OID {} encodes as text; a binary array needs \
                         its binary form",
                        T::ELEMENT_OID
                    )));
                }
                buf.extend_from_slice(&array_length(element.len(), "element")?.to_be_bytes());
                buf.extend_from_slice(&element);
            }
        }
    }
    if has_null {
        buf[header + 4..header + 8].copy_from_slice(&1_i32.to_be_bytes());
    }
    Ok(IsNull::No)
}

fn array_element_oid(array_oid: u32) -> Result<u32, PgError> {
    oid::array_element(array_oid).ok_or_else(|| {
        PgError::Protocol(format!(
            "type OID {array_oid} is not a supported one-dimensional array type"
        ))
    })
}

fn decode_array_element<T: FromSql>(
    element: Option<&[u8]>,
    element_oid: u32,
    format: Format,
) -> Result<T, PgError> {
    element.map_or_else(T::from_sql_null, |bytes| {
        T::from_sql(bytes, element_oid, format)
    })
}

/// Decode PostgreSQL's binary array format (see [`encode_binary_array`]).
fn decode_binary_array<T: FromSql>(data: &[u8], array_oid: u32) -> Result<Vec<T>, PgError> {
    fn read_i32(data: &[u8], at: &mut usize) -> Result<i32, PgError> {
        let bytes = data
            .get(*at..*at + 4)
            .ok_or_else(|| PgError::Protocol("truncated binary array".to_string()))?;
        *at += 4;
        Ok(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
    let mut at = 0;
    let dimensions = read_i32(data, &mut at)?;
    let _has_null = read_i32(data, &mut at)?;
    let element_oid = read_i32(data, &mut at)?.cast_unsigned();
    if let Ok(expected) = array_element_oid(array_oid)
        && expected != element_oid
    {
        return Err(PgError::Protocol(format!(
            "array element type OID {element_oid} does not match array type OID {array_oid}"
        )));
    }
    let count = match dimensions {
        0 => 0,
        1 => {
            let count = read_i32(data, &mut at)?;
            let _lower_bound = read_i32(data, &mut at)?;
            usize::try_from(count)
                .map_err(|_| PgError::Protocol(format!("negative array length {count}")))?
        }
        _ => {
            return Err(PgError::Protocol(format!(
                "{dimensions}-dimensional arrays are not supported; decode one dimension"
            )));
        }
    };
    // Every element costs at least its 4-byte length on the wire.
    let mut values = Vec::with_capacity(count.min(data.len() / 4));
    for _ in 0..count {
        let length = read_i32(data, &mut at)?;
        let element = if length == -1 {
            None
        } else {
            let end = usize::try_from(length)
                .ok()
                .and_then(|length| at.checked_add(length))
                .ok_or_else(|| {
                    PgError::Protocol(format!("invalid binary array element length {length}"))
                })?;
            let bytes = data
                .get(at..end)
                .ok_or_else(|| PgError::Protocol("truncated binary array element".to_string()))?;
            at = end;
            Some(bytes)
        };
        values.push(decode_array_element(element, element_oid, Format::Binary)?);
    }
    if at != data.len() {
        return Err(PgError::Protocol(
            "trailing bytes after binary array".to_string(),
        ));
    }
    Ok(values)
}

/// Decode PostgreSQL's text array output: `{a,"b c",NULL}`, optionally
/// prefixed by non-default bounds (`[0:2]={...}`). Quoted elements unescape
/// `\\` and `\"`; an unquoted `NULL` is SQL NULL.
fn decode_text_array<T: FromSql>(data: &[u8], array_oid: u32) -> Result<Vec<T>, PgError> {
    let element_oid = array_element_oid(array_oid)?;
    let malformed = |why: &str| PgError::Protocol(format!("malformed array text: {why}"));
    let mut text = data;
    if text.first() == Some(&b'[') {
        let equals = text
            .iter()
            .position(|&byte| byte == b'=')
            .ok_or_else(|| malformed("bounds without '='"))?;
        // One `[lower:upper]` pair per dimension.
        if text[..equals].split(|&byte| byte == b':').nth(2).is_some() {
            return Err(PgError::Protocol(
                "multi-dimensional arrays are not supported; decode one dimension".to_string(),
            ));
        }
        text = &text[equals + 1..];
    }
    let inner = text
        .strip_prefix(b"{")
        .and_then(|rest| rest.strip_suffix(b"}"))
        .ok_or_else(|| malformed("missing braces"))?;
    let mut values = Vec::new();
    if inner.is_empty() {
        return Ok(values);
    }
    let mut at = 0;
    let mut element = Vec::new();
    loop {
        element.clear();
        let quoted = inner.get(at) == Some(&b'"');
        if quoted {
            at += 1;
            loop {
                match inner.get(at) {
                    Some(b'"') => {
                        at += 1;
                        break;
                    }
                    Some(b'\\') => {
                        let escaped = *inner
                            .get(at + 1)
                            .ok_or_else(|| malformed("dangling escape"))?;
                        element.push(escaped);
                        at += 2;
                    }
                    Some(&byte) => {
                        element.push(byte);
                        at += 1;
                    }
                    None => return Err(malformed("unterminated quoted element")),
                }
            }
        } else {
            while let Some(&byte) = inner.get(at) {
                match byte {
                    b',' => break,
                    b'{' | b'}' => {
                        return Err(PgError::Protocol(
                            "multi-dimensional arrays are not supported; decode one dimension"
                                .to_string(),
                        ));
                    }
                    _ => {
                        element.push(byte);
                        at += 1;
                    }
                }
            }
        }
        let value = if !quoted && element.eq_ignore_ascii_case(b"NULL") {
            None
        } else {
            Some(element.as_slice())
        };
        values.push(decode_array_element(value, element_oid, Format::Text)?);
        match inner.get(at) {
            None => return Ok(values),
            Some(b',') => at += 1,
            Some(_) => return Err(malformed("expected ',' between elements")),
        }
    }
}

impl<T: FromSql> FromSql for Vec<T> {
    fn from_sql(data: &[u8], oid: u32, format: Format) -> Result<Self, PgError> {
        match format {
            Format::Text => decode_text_array(data, oid),
            Format::Binary => decode_binary_array(data, oid),
        }
    }
    fn accepts(array_oid: u32) -> bool {
        oid::array_element(array_oid).is_some_and(T::accepts)
    }
}

/// Convert a [`PgValue`] to text-format bytes for [`FromSql`] decoding.
fn pg_value_to_text_bytes(val: &PgValue) -> Vec<u8> {
    match val {
        PgValue::Null => unreachable!("caller must handle NULL"),
        PgValue::Bool(b) => {
            if *b {
                b"t".to_vec()
            } else {
                b"f".to_vec()
            }
        }
        PgValue::Int2(v) => v.to_string().into_bytes(),
        PgValue::Int4(v) => v.to_string().into_bytes(),
        PgValue::Int8(v) => v.to_string().into_bytes(),
        PgValue::Float4(v) => v.to_string().into_bytes(),
        PgValue::Float8(v) => v.to_string().into_bytes(),
        PgValue::Text(s) => s.as_bytes().to_vec(),
        PgValue::Bytes(b) => b.clone(),
    }
}

fn pg_value_to_wire_bytes(val: &PgValue, oid: u32, format: Format) -> Result<Vec<u8>, PgError> {
    Ok(match format {
        Format::Text => match val {
            PgValue::Bytes(bytes) if oid == oid::BYTEA => {
                // Calculate capacity with overflow protection for hex encoding (2 chars per byte + "\\x" prefix)
                let capacity = bytes.len().saturating_mul(2).saturating_add(2);
                let mut out = Vec::with_capacity(capacity);
                out.extend_from_slice(b"\\x");
                out.extend_from_slice(hex::encode(bytes).as_bytes());
                out
            }
            _ => pg_value_to_text_bytes(val),
        },
        Format::Binary => match val {
            PgValue::Null => unreachable!("caller must handle NULL"),
            PgValue::Bool(v) => vec![u8::from(*v)],
            PgValue::Int2(v) => v.to_be_bytes().to_vec(),
            PgValue::Int4(v) => v.to_be_bytes().to_vec(),
            PgValue::Int8(v) => v.to_be_bytes().to_vec(),
            PgValue::Float4(v) => v.to_be_bytes().to_vec(),
            PgValue::Float8(v) => v.to_be_bytes().to_vec(),
            PgValue::Text(text) => {
                if oid == oid::JSONB {
                    // Calculate capacity with overflow protection for JSONB prefix (1 byte + text)
                    let mut out = Vec::with_capacity(text.len().saturating_add(1));
                    out.push(1);
                    out.extend_from_slice(text.as_bytes());
                    out
                } else {
                    text.as_bytes().to_vec()
                }
            }
            PgValue::Bytes(bytes) => bytes.clone(),
        },
    })
}

/// Some binary scalars have already been rendered by `parse_binary_value`.
/// Their original wire bytes cannot be recovered by copying the text, so a
/// typed decoder must receive that text with the matching format. Other binary
/// values can be stored as UTF-8 too (including raw timestamptz and arrays);
/// those must retain their binary format even when represented as `Text`.
fn pg_value_decode_format(value: &PgValue, column: &PgColumn) -> Format {
    if column.format_code != 1
        || (matches!(value, PgValue::Text(_))
            && matches!(
                column.type_oid,
                oid::DATE | oid::TIMESTAMP | oid::INTERVAL | oid::NUMERIC | oid::UUID
            ))
    {
        Format::Text
    } else {
        Format::Binary
    }
}

/// A row from a PostgreSQL query result.
#[derive(Debug, Clone)]
pub struct PgRow {
    /// Column metadata.
    columns: Arc<Vec<PgColumn>>,
    /// Column name to index mapping.
    column_indices: Arc<BTreeMap<String, usize>>,
    /// Row values.
    values: Vec<PgValue>,
}

impl PgRow {
    /// Get a value by column name.
    pub fn get(&self, column: &str) -> Result<&PgValue, PgError> {
        let idx = self
            .column_indices
            .get(column)
            .ok_or_else(|| PgError::ColumnNotFound(column.to_string()))?;
        self.values
            .get(*idx)
            .ok_or_else(|| PgError::ColumnNotFound(column.to_string()))
    }

    /// Get a value by column index.
    pub fn get_idx(&self, idx: usize) -> Result<&PgValue, PgError> {
        self.values
            .get(idx)
            .ok_or_else(|| PgError::ColumnNotFound(format!("index {idx}")))
    }

    /// Get an i32 value by column name.
    pub fn get_i32(&self, column: &str) -> Result<i32, PgError> {
        let idx = *self
            .column_indices
            .get(column)
            .ok_or_else(|| PgError::ColumnNotFound(column.to_string()))?;
        let val = &self.values[idx];
        val.as_i32().ok_or_else(|| PgError::TypeConversion {
            column: column.to_string(),
            expected: "i32",
            actual_oid: self.columns.get(idx).map_or(0, |col| col.type_oid),
        })
    }

    /// Get an i64 value by column name.
    pub fn get_i64(&self, column: &str) -> Result<i64, PgError> {
        let idx = *self
            .column_indices
            .get(column)
            .ok_or_else(|| PgError::ColumnNotFound(column.to_string()))?;
        let val = &self.values[idx];
        val.as_i64().ok_or_else(|| PgError::TypeConversion {
            column: column.to_string(),
            expected: "i64",
            actual_oid: self.columns.get(idx).map_or(0, |col| col.type_oid),
        })
    }

    /// Get a string value by column name.
    pub fn get_str(&self, column: &str) -> Result<&str, PgError> {
        let idx = *self
            .column_indices
            .get(column)
            .ok_or_else(|| PgError::ColumnNotFound(column.to_string()))?;
        let val = &self.values[idx];
        val.as_str().ok_or_else(|| PgError::TypeConversion {
            column: column.to_string(),
            expected: "string",
            actual_oid: self.columns.get(idx).map_or(0, |col| col.type_oid),
        })
    }

    /// Get a bool value by column name.
    pub fn get_bool(&self, column: &str) -> Result<bool, PgError> {
        let idx = *self
            .column_indices
            .get(column)
            .ok_or_else(|| PgError::ColumnNotFound(column.to_string()))?;
        let val = &self.values[idx];
        val.as_bool().ok_or_else(|| PgError::TypeConversion {
            column: column.to_string(),
            expected: "bool",
            actual_oid: self.columns.get(idx).map_or(0, |col| col.type_oid),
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
    pub fn columns(&self) -> &[PgColumn] {
        &self.columns
    }

    /// Get a typed value by column name using the [`FromSql`] trait.
    ///
    /// This works for rows from both the Simple Query and Extended Query
    /// protocols and preserves the original wire format of each column where
    /// possible when re-decoding through [`FromSql::from_sql`].
    ///
    /// ```ignore
    /// let id: i32 = row.get_typed("id")?;
    /// let name: String = row.get_typed("name")?;
    /// let score: Option<f64> = row.get_typed("score")?;
    /// ```
    pub fn get_typed<T: FromSql>(&self, column: &str) -> Result<T, PgError> {
        let idx = self
            .column_indices
            .get(column)
            .ok_or_else(|| PgError::ColumnNotFound(column.to_string()))?;
        let col = &self.columns[*idx];
        let val = &self.values[*idx];
        if val.is_null() {
            return T::from_sql_null();
        }
        let format = pg_value_decode_format(val, col);
        let bytes = pg_value_to_wire_bytes(val, col.type_oid, format)?;
        T::from_sql(&bytes, col.type_oid, format)
    }

    /// Get a typed value by column index using the [`FromSql`] trait.
    pub fn get_typed_idx<T: FromSql>(&self, idx: usize) -> Result<T, PgError> {
        let col = self
            .columns
            .get(idx)
            .ok_or_else(|| PgError::ColumnNotFound(format!("index {idx}")))?;
        let val = self
            .values
            .get(idx)
            .ok_or_else(|| PgError::ColumnNotFound(format!("index {idx}")))?;
        if val.is_null() {
            return T::from_sql_null();
        }
        let format = pg_value_decode_format(val, col);
        let bytes = pg_value_to_wire_bytes(val, col.type_oid, format)?;
        T::from_sql(&bytes, col.type_oid, format)
    }
}

// ============================================================================
// Streaming Query API (DEFECT FIX)
// ============================================================================

/// Streaming query result iterator for bounded-memory row processing.
///
/// DEFECT FIX: This provides streaming iteration over query results to address
/// the memory usage issue where all rows are collected into `Vec<PgRow>` before
/// returning (lines 3524, 5436). With this API, memory usage is O(1) per row
/// instead of O(result_set_size).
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
pub struct PgRowStream<'a> {
    connection: &'a mut PgConnection,
    columns: Option<Arc<Vec<PgColumn>>>,
    column_indices: Option<Arc<BTreeMap<String, usize>>>,
    finished: bool,
    pending_row_count: u64,
}

impl PgRowStream<'_> {
    /// Get the next row from the stream.
    ///
    /// Returns `Ok(Some(row))` for the next row, `Ok(None)` when the stream
    /// is complete, or `Err(...)` on protocol errors.
    pub async fn next(&mut self, cx: &Cx) -> Outcome<Option<PgRow>, PgError> {
        if self.finished {
            return Outcome::Ok(None);
        }

        if cx.checkpoint().is_err() {
            self.finished = true;
            return self.connection.cancel_in_flight(cx).await;
        }

        loop {
            let (msg_type, data) = match self.connection.read_message(cx).await {
                Ok(m) => m,
                Err(e) => {
                    self.finished = true;
                    return self.connection.fail_in_flight(e);
                }
            };

            match msg_type {
                b'T' => {
                    // RowDescription - set up column metadata
                    match self.connection.parse_row_description(&data) {
                        Ok((cols, indices)) => {
                            self.columns = Some(Arc::new(cols));
                            self.column_indices = Some(Arc::new(indices));
                        }
                        Err(e) => return Outcome::Err(e),
                    }
                }
                b'D' => {
                    // DataRow - parse and return single row
                    let (Some(cols), Some(indices)) = (&self.columns, &self.column_indices) else {
                        return Outcome::Err(PgError::Protocol(
                            "received DataRow before RowDescription in streaming query".to_string(),
                        ));
                    };

                    match self.connection.parse_data_row(&data, cols) {
                        Ok(values) => {
                            self.pending_row_count += 1;
                            return Outcome::Ok(Some(PgRow {
                                columns: cols.clone(),
                                column_indices: indices.clone(),
                                values,
                            }));
                        }
                        Err(e) => return Outcome::Err(e),
                    }
                }
                b'C' => {
                    // CommandComplete. A SET or DDL run through a stream
                    // updates the session flags as the query loops do.
                    if let Some(tag) = PgConnection::parse_command_tag(&data) {
                        if PgConnection::command_tag_requires_prepared_cache_invalidation(tag) {
                            self.connection
                                .invalidate_prepared_cache_after_schema_or_session_change();
                        }
                        if PgConnection::command_tag_requires_session_discard(tag) {
                            self.connection.inner.needs_discard = true;
                        }
                    }
                }
                b'1' | b'2' | b'n' | b's' | b'I' => {
                    // ParseComplete, BindComplete, NoData, PortalSuspended
                    // and EmptyQueryResponse carry nothing for the stream.
                }
                b'Z' => {
                    // ReadyForQuery - stream complete
                    self.finished = true;
                    self.connection.inner.closed = false;
                    if let Err(e) = self.connection.handle_ready_for_query(&data) {
                        return Outcome::Err(e);
                    }
                    return Outcome::Ok(None);
                }
                b'E' => {
                    // ErrorResponse. The server still answers Sync with
                    // ReadyForQuery; read up to it so the connection is in
                    // step (and open) again before the error is reported.
                    let err = match self.connection.parse_error_response(&data) {
                        Ok(err) | Err(err) => err,
                    };
                    self.finished = true;
                    if let Err(drain_err) = self.connection.drain_to_ready(cx).await {
                        return self.connection.fail_in_flight(drain_err);
                    }
                    return Outcome::Err(err);
                }
                _ => match self
                    .connection
                    .handle_async_backend_message(msg_type, &data)
                {
                    Ok(true) => {}
                    // A COPY or any other exchange a row stream cannot run:
                    // fail, rather than wait forever after CopyInResponse or
                    // skip CopyData and report success.
                    Ok(false) => {
                        self.finished = true;
                        return self.connection.fail_in_flight(unexpected_backend_message(
                            "streaming query response",
                            msg_type,
                        ));
                    }
                    Err(err) => return self.connection.fail_in_flight(err),
                },
            }
        }
    }

    /// Get the number of rows processed so far by this stream.
    pub fn row_count(&self) -> u64 {
        self.pending_row_count
    }
}

impl PgConnection {
    /// Execute a streaming query with bounded memory usage.
    ///
    /// DEFECT FIX: This replaces the collect-all-rows pattern with streaming
    /// iteration. Memory usage is O(1) per row instead of O(result_set_size).
    ///
    /// # Security
    /// Same as [`Self::query_unchecked`] - no parameterization performed.
    pub async fn query_stream<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<PgRowStream<'a>, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Send Query message
        let mut buf = MessageBuffer::new();
        buf.write_cstring(sql);
        let query_msg = match buf.build_message(FrontendMessage::Query as u8) {
            Ok(m) => m,
            Err(e) => return Outcome::Err(e),
        };

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // A stream reconciles the session's statement_timeout like any other
        // query, or it would run under whatever the last query left there.
        if !Self::is_session_control_statement(sql) {
            match self.apply_statement_timeout(cx).await {
                Outcome::Ok(()) => {}
                Outcome::Err(err) => return Outcome::Err(err),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }

        // Mark closed until ReadyForQuery so cancellation or drop cannot leave
        // a half-consumed stream available for a new protocol exchange.
        self.inner.closed = true;

        if let Err(err) = self.write_all(cx, &query_msg).await {
            return self.fail_in_flight(err);
        }

        // Return streaming iterator
        Outcome::Ok(PgRowStream {
            connection: self,
            columns: None,
            column_indices: None,
            finished: false,
            pending_row_count: 0,
        })
    }

    /// Execute a parameterized streaming query with bounded memory usage.
    ///
    /// DEFECT FIX: Streaming version of query_params for large result sets.
    pub async fn query_stream_params<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<PgRowStream<'a>, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Use extended query protocol for parameterized queries
        let stmt_name = ""; // Unnamed statement
        let portal_name = ""; // Unnamed portal

        let param_oids: Vec<u32> = params.iter().map(ToSql::type_oid).collect();
        let parse_msg = match build_parse_msg(stmt_name, sql, &param_oids) {
            Ok(msg) => msg,
            Err(e) => return Outcome::Err(e),
        };
        let bind_msg = match build_bind_msg(portal_name, stmt_name, params, Format::Text) {
            Ok(msg) => msg,
            Err(e) => return Outcome::Err(e),
        };
        // Execute never sends a RowDescription. Without this Describe the
        // stream met its first DataRow with no column metadata and failed
        // every query that returns rows.
        let describe_msg = match build_describe_msg(b'P', portal_name) {
            Ok(msg) => msg,
            Err(e) => return Outcome::Err(e),
        };
        let execute_msg = match build_execute_msg(portal_name, 0) {
            Ok(msg) => msg,
            Err(e) => return Outcome::Err(e),
        };
        let sync_msg = match build_sync_msg() {
            Ok(msg) => msg,
            Err(e) => return Outcome::Err(e),
        };

        // Calculate total length with overflow protection for message concatenation
        let total = parse_msg
            .len()
            .saturating_add(bind_msg.len())
            .saturating_add(describe_msg.len())
            .saturating_add(execute_msg.len())
            .saturating_add(sync_msg.len());
        let mut combined = Vec::with_capacity(total);
        combined.extend_from_slice(&parse_msg);
        combined.extend_from_slice(&bind_msg);
        combined.extend_from_slice(&describe_msg);
        combined.extend_from_slice(&execute_msg);
        combined.extend_from_slice(&sync_msg);

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        self.inner.closed = true;

        if let Err(err) = self.write_all(cx, &combined).await {
            return self.fail_in_flight(err);
        }

        // Return streaming iterator
        Outcome::Ok(PgRowStream {
            connection: self,
            columns: None,
            column_indices: None,
            finished: false,
            pending_row_count: 0,
        })
    }
}

// ============================================================================
// Wire Protocol Encoding/Decoding
// ============================================================================

/// Frontend (client) message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum FrontendMessage {
    /// Bind message.
    Bind = b'B',
    /// Close message.
    Close = b'C',
    /// Describe message.
    Describe = b'D',
    /// Execute message.
    Execute = b'E',
    /// Parse message.
    Parse = b'P',
    /// Simple query.
    Query = b'Q',
    /// Sync message.
    Sync = b'S',
    /// Terminate message.
    Terminate = b'X',
    /// Password message (authentication).
    Password = b'p',
    /// Copy data message.
    CopyData = b'd',
    /// Copy done message.
    CopyDone = b'c',
    /// Copy fail message.
    CopyFail = b'f',
}

/// Backend (server) message types.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)]
enum BackendMessage {
    /// Authentication request.
    Authentication = b'R',
    /// Backend key data.
    BackendKeyData = b'K',
    /// Bind complete.
    #[allow(dead_code)]
    BindComplete = b'2',
    /// Close complete.
    CloseComplete = b'3',
    /// Command complete.
    CommandComplete = b'C',
    /// Data row.
    DataRow = b'D',
    /// Error response.
    ErrorResponse = b'E',
    /// No data (prepared statement returns no columns).
    #[allow(dead_code)]
    NoData = b'n',
    /// Notice response.
    NoticeResponse = b'N',
    /// Parameter description.
    #[allow(dead_code)]
    ParameterDescription = b't',
    /// Parameter status.
    ParameterStatus = b'S',
    /// Parse complete.
    ParseComplete = b'1',
    /// Portal suspended.
    PortalSuspended = b's',
    /// Ready for query.
    ReadyForQuery = b'Z',
    /// Row description.
    RowDescription = b'T',
    /// Copy in response.
    #[cfg(feature = "postgres")]
    #[allow(dead_code)]
    CopyInResponse = b'G',
    /// Copy out response.
    #[cfg(feature = "postgres")]
    #[allow(dead_code)]
    CopyOutResponse = b'H',
    /// Copy both response.
    #[cfg(feature = "postgres")]
    #[allow(dead_code)]
    CopyBothResponse = b'W',
    /// Copy data message.
    #[cfg(feature = "postgres")]
    #[allow(dead_code)]
    CopyData = b'd',
    /// Copy done message.
    #[cfg(feature = "postgres")]
    #[allow(dead_code)]
    CopyDone = b'c',
}

/// Buffer for building protocol messages.
struct MessageBuffer {
    buf: Vec<u8>,
    /// Set when a caller supplied a string containing an embedded NUL to
    /// [`MessageBuffer::write_cstring`]. Because a PostgreSQL C-string cannot
    /// carry an interior NUL, the buffer is "poisoned" and the finalizing
    /// `build_*` call fails closed rather than emitting a truncated,
    /// injection-prone message.
    nul_error: Option<String>,
}

impl MessageBuffer {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
            nul_error: None,
        }
    }

    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            nul_error: None,
        }
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.buf.clear();
        self.nul_error = None;
    }

    fn write_byte(&mut self, b: u8) {
        self.buf.push(b);
    }

    fn write_i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_bytes(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn write_cstring(&mut self, s: &str) {
        // Prevent protocol injection: a PostgreSQL C-string is NUL-terminated,
        // so a caller-supplied embedded NUL cannot be represented. The previous
        // behavior truncated at the first NUL and continued, guarded only by a
        // `debug_assert!` — meaning release builds silently emitted a truncated
        // string followed by whatever bytes trailed the NUL (a
        // truncation-injection hazard). Instead, poison the buffer so the
        // finalizing `build_message` / `build_startup_message` fails closed with
        // an error in both debug and release builds. Nothing is appended for the
        // offending field, keeping the poisoned buffer unambiguous.
        let bytes = s.as_bytes();
        if let Some(pos) = bytes.iter().position(|&b| b == 0) {
            if self.nul_error.is_none() {
                self.nul_error = Some(format!(
                    "C-string contains embedded NUL byte at offset {pos}"
                ));
            }
            return;
        }
        self.buf.extend_from_slice(bytes);
        self.buf.push(0);
    }

    fn write_startup_cstring(&mut self, context: &str, s: &str) -> Result<(), PgError> {
        if s.as_bytes().contains(&0) {
            return Err(PgError::Protocol(format!(
                "{context} contains embedded NUL byte"
            )));
        }
        self.buf.extend_from_slice(s.as_bytes());
        self.buf.push(0);
        Ok(())
    }

    /// Build a typed message with length prefix.
    fn build_message(&mut self, msg_type: u8) -> Result<Vec<u8>, PgError> {
        if let Some(err) = &self.nul_error {
            return Err(PgError::Protocol(err.clone()));
        }
        // PostgreSQL protocol uses i32 for message length. Guard against
        // overflow for pathologically large messages (> 2 GiB payload).
        let payload_len = self.buf.len().saturating_add(4); // +4 for length field
        let len: i32 = i32::try_from(payload_len).map_err(|_| {
            PgError::Protocol("message payload exceeds PostgreSQL 2 GiB limit".into())
        })?;
        let mut result = Vec::with_capacity(1 + 4 + self.buf.len());
        result.push(msg_type);
        result.extend_from_slice(&len.to_be_bytes());
        result.extend_from_slice(&self.buf);
        Ok(result)
    }

    /// Build a startup message (no type byte, includes protocol version).
    fn build_startup_message(&mut self) -> Result<Vec<u8>, PgError> {
        if let Some(err) = &self.nul_error {
            return Err(PgError::Protocol(err.clone()));
        }
        let payload_len = self.buf.len().saturating_add(4);
        let len: i32 = i32::try_from(payload_len).map_err(|_| {
            PgError::Protocol("message payload exceeds PostgreSQL 2 GiB limit".into())
        })?;
        let mut result = Vec::with_capacity(4 + self.buf.len());
        result.extend_from_slice(&len.to_be_bytes());
        result.extend_from_slice(&self.buf);
        Ok(result)
    }

    #[cfg(test)]
    fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

/// Message reader for parsing backend messages.
struct MessageReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> MessageReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_byte(&mut self) -> Result<u8, PgError> {
        if self.pos >= self.data.len() {
            return Err(PgError::Protocol("unexpected end of message".to_string()));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_i16(&mut self) -> Result<i16, PgError> {
        if self.pos + 2 > self.data.len() {
            return Err(PgError::Protocol("unexpected end of message".to_string()));
        }
        let v = i16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    fn read_i32(&mut self) -> Result<i32, PgError> {
        if self.pos + 4 > self.data.len() {
            return Err(PgError::Protocol("unexpected end of message".to_string()));
        }
        let v = i32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    fn read_i64(&mut self) -> Result<i64, PgError> {
        if self.pos + 8 > self.data.len() {
            return Err(PgError::Protocol("unexpected end of message".to_string()));
        }
        let v = i64::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
            self.data[self.pos + 4],
            self.data[self.pos + 5],
            self.data[self.pos + 6],
            self.data[self.pos + 7],
        ]);
        self.pos += 8;
        Ok(v)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], PgError> {
        if len > self.data.len().saturating_sub(self.pos) {
            return Err(PgError::Protocol("unexpected end of message".to_string()));
        }
        let data = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(data)
    }

    fn read_cstring(&mut self) -> Result<&'a str, PgError> {
        let start = self.pos;
        while self.pos < self.data.len() && self.data[self.pos] != 0 {
            self.pos += 1;
        }
        if self.pos >= self.data.len() {
            return Err(PgError::Protocol("unterminated string".to_string()));
        }
        let s = std::str::from_utf8(&self.data[start..self.pos])
            .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;
        self.pos += 1; // skip null terminator
        Ok(s)
    }

    fn ensure_consumed(&self, context: &str) -> Result<(), PgError> {
        let remaining = self.remaining();
        if remaining == 0 {
            Ok(())
        } else {
            Err(PgError::Protocol(format!(
                "{context} message has {remaining} trailing byte(s)"
            )))
        }
    }
}

// ============================================================================
// SCRAM-SHA-256 Authentication
// ============================================================================

/// SCRAM channel-binding mode. Drives the GS2 header and the `c=` value.
/// (br-asupersync-7n2xsi)
#[derive(Debug, Clone)]
#[allow(dead_code)]
enum ScramChannelBinding {
    /// No TLS — `n,,` GS2 header. Used with `SCRAM-SHA-256` over plain TCP.
    None,
    /// TLS in use, but server did NOT advertise `SCRAM-SHA-256-PLUS`.
    /// Send `y,,` GS2 to signal client supports channel binding even though
    /// the server didn't offer it. If a MITM stripped `-PLUS` from the
    /// mechanism advertisement, the real server will detect the mismatch
    /// (it would have advertised `-PLUS`) and abort the handshake — this
    /// is the RFC 5802 §6 channel-binding-downgrade detection.
    SupportedNotUsed,
    /// TLS in use AND `SCRAM-SHA-256-PLUS` selected. `cbind_data` is the
    /// `tls-server-end-point` channel-binding bytes (RFC 5929):
    /// SHA-256(leaf-cert-DER). The GS2 header is
    /// `p=tls-server-end-point,,` and the `c=` value carries the
    /// base64-encoded GS2-header || cbind_data.
    TlsServerEndPoint { cbind_data: Vec<u8> },
}

impl ScramChannelBinding {
    /// SASL mechanism name to send in SASLInitialResponse.
    fn mechanism(&self) -> &'static str {
        match self {
            Self::TlsServerEndPoint { .. } => "SCRAM-SHA-256-PLUS",
            Self::None | Self::SupportedNotUsed => "SCRAM-SHA-256",
        }
    }

    /// GS2 header prefix that goes both into client-first and (base64-encoded
    /// alongside any cbind data) into the `c=` value of client-final.
    fn gs2_header(&self) -> &'static str {
        match self {
            Self::None => "n,,",
            Self::SupportedNotUsed => "y,,",
            Self::TlsServerEndPoint { .. } => "p=tls-server-end-point,,",
        }
    }

    /// Bytes to base64-encode for the `c=` field: GS2 header || cbind_data.
    fn c_field_bytes(&self) -> Vec<u8> {
        let mut out = self.gs2_header().as_bytes().to_vec();
        if let Self::TlsServerEndPoint { cbind_data } = self {
            out.extend_from_slice(cbind_data);
        }
        out
    }
}

/// Compute the `tls-server-end-point` channel-binding data per RFC 5929 with
/// the TLS module's selection, as libpq and the server do: RSASSA-PSS uses the
/// hash in its parameters (SHA-256 for PSS failed SHA-384/512 `-PLUS` logins).
/// A certificate it refuses keeps the earlier rule: the RSA or ECDSA signature
/// hash, and SHA-256 for anything else (MD5, SHA-1, Ed25519, unparseable).
#[cfg(feature = "tls")]
fn tls_server_end_point_cbind(cert_der: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    const RSA: [u8; 8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01];
    const ECDSA: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03];
    let certificate = crate::tls::Certificate::from_der(cert_der);
    if let Ok(binding) = certificate.tls_server_end_point_channel_binding() {
        return binding;
    }
    // The last arc of {sha224,sha384,sha512}WithRSAEncryption is 14, 12, 13
    // and of ecdsa-with-SHA{224,384,512} 1, 3, 4.
    let suffix = certificate_signature_algorithm(cert_der).and_then(|oid| match oid.split_last() {
        Some((&last, arcs)) if arcs == RSA || arcs == ECDSA => Some((arcs == RSA, last)),
        _ => None,
    });
    match suffix {
        Some((true, 14) | (false, 1)) => sha2::Sha224::digest(cert_der).to_vec(),
        Some((true, 12) | (false, 3)) => sha2::Sha384::digest(cert_der).to_vec(),
        Some((true, 13) | (false, 4)) => sha2::Sha512::digest(cert_der).to_vec(),
        _ => sha2::Sha256::digest(cert_der).to_vec(),
    }
}

/// The DER contents of a certificate's outer `signatureAlgorithm` OID, or
/// `None` if the bytes do not start with a well-formed `Certificate`.
#[cfg(feature = "tls")]
fn certificate_signature_algorithm(cert_der: &[u8]) -> Option<&[u8]> {
    let (0x30, certificate, _) = der_tlv(cert_der)? else {
        return None;
    };
    let (0x30, _tbs_certificate, rest) = der_tlv(certificate)? else {
        return None;
    };
    let (0x30, algorithm, _) = der_tlv(rest)? else {
        return None;
    };
    match der_tlv(algorithm)? {
        (0x06, oid, _) => Some(oid),
        _ => None,
    }
}

/// Split one DER element off `input`: its tag, contents and what follows.
#[cfg(feature = "tls")]
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > std::mem::size_of::<usize>() || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        let len = bytes
            .iter()
            .fold(0_usize, |len, &byte| (len << 8) | usize::from(byte));
        (len, rest)
    };
    (rest.len() >= len).then(|| {
        let (contents, rest) = rest.split_at(len);
        (tag, contents, rest)
    })
}

/// Constant-time equality for a secret expected byte string against an
/// attacker-controlled actual value.
///
/// SCRAM server signatures are fixed-size SHA-256 MACs, so length mismatches
/// are public. We still walk the full expected length to avoid turning
/// truncated attacker inputs into a variable-time prefix oracle.
#[inline]
fn scram_constant_time_eq_expected_len(expected: &[u8], actual: &[u8]) -> bool {
    use std::hint::black_box;

    let mut diff = u8::from(expected.len() != actual.len());

    // Constant-time byte comparison: every expected byte is visited
    // regardless of earlier mismatches, and missing actual bytes compare
    // against 0 rather than short-circuiting.
    #[allow(clippy::needless_range_loop)]
    for i in 0..expected.len() {
        let actual_byte = actual.get(i).copied().unwrap_or(0);
        diff |= expected[i] ^ actual_byte;
    }

    black_box(diff) == 0
}

#[derive(Debug)]
struct ScramServerFirst<'a> {
    full_nonce: &'a str,
    salt: Vec<u8>,
    iterations: u32,
}

#[inline]
fn is_scram_nonce_byte(byte: u8) -> bool {
    matches!(byte, b'!'..=b'+' | b'-'..=b'~')
}

/// Precomputed HMAC-SHA-256 key schedule whose password-equivalent material is
/// wiped on every exit path, including cancellation between PBKDF2 rounds.
struct ScramHmacSha256Key {
    inner_pad: zeroize::Zeroizing<[u8; SCRAM_HMAC_BLOCK_LEN]>,
    outer_pad: zeroize::Zeroizing<[u8; SCRAM_HMAC_BLOCK_LEN]>,
}

// Keep the dependency feature that wipes transient SHA-256 compression and
// buffer state as a compile-time part of this authentication contract.
const _: fn() = {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<sha2::Sha256>
};

impl ScramHmacSha256Key {
    fn new(key: &[u8]) -> Self {
        use sha2::{Digest, Sha256};

        let mut key_block = zeroize::Zeroizing::new([0; SCRAM_HMAC_BLOCK_LEN]);
        if key.len() > SCRAM_HMAC_BLOCK_LEN {
            let digest: zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]> =
                zeroize::Zeroizing::new(Sha256::digest(key).into());
            key_block[..SCRAM_SHA256_LEN].copy_from_slice(&digest[..]);
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }

        let mut inner_pad = zeroize::Zeroizing::new([0x36; SCRAM_HMAC_BLOCK_LEN]);
        let mut outer_pad = zeroize::Zeroizing::new([0x5c; SCRAM_HMAC_BLOCK_LEN]);
        for ((inner, outer), key_byte) in inner_pad
            .iter_mut()
            .zip(outer_pad.iter_mut())
            .zip(key_block.iter())
        {
            *inner ^= *key_byte;
            *outer ^= *key_byte;
        }

        Self {
            inner_pad,
            outer_pad,
        }
    }

    fn digest(&self, data: &[u8]) -> zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]> {
        self.digest_segments(&[data])
    }

    fn digest_segments(&self, segments: &[&[u8]]) -> zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]> {
        use sha2::{Digest, Sha256};

        let mut inner = Sha256::new();
        inner.update(&self.inner_pad[..]);
        for segment in segments {
            inner.update(*segment);
        }
        let inner_hash: zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]> =
            zeroize::Zeroizing::new(inner.finalize().into());

        let mut outer = Sha256::new();
        outer.update(&self.outer_pad[..]);
        outer.update(&inner_hash[..]);
        zeroize::Zeroizing::new(outer.finalize().into())
    }
}

/// SCRAM-SHA-256 authentication state machine.
///
/// br-asupersync-r2l1ze: `password` is held in a [`SecretString`] so the
/// plaintext bytes are zeroized when the `ScramAuth` value is dropped
/// (i.e. when the SCRAM exchange completes or is cancelled). A successful
/// server-first exchange wipes it earlier, immediately after the only PBKDF2
/// derivation. Heap snapshots, core dumps, or attached debuggers reading stale
/// memory after auth completes recover only zero bytes.
struct ScramAuth {
    /// Password — wiped on drop (br-asupersync-r2l1ze).
    password: SecretString,
    /// Client nonce.
    client_nonce: String,
    /// One-shot expected server verifier. All other derived state is discarded
    /// after client-final construction.
    expected_server_signature: Option<zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]>>,
    /// Client first message bare.
    client_first_bare: String,
    /// Channel-binding mode (br-asupersync-7n2xsi).
    cb: ScramChannelBinding,
}

impl ScramAuth {
    fn new(cx: &Cx, username: &str, password: &str, cb: ScramChannelBinding) -> Self {
        // Generate client nonce (24 random bytes, base64 encoded)
        let mut nonce_bytes = [0u8; 24];
        cx.random_bytes(&mut nonce_bytes);
        let client_nonce =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, nonce_bytes);

        // RFC 5802: escape '=' as '=3D' and ',' as '=2C' in username
        let escaped_username = username.replace('=', "=3D").replace(',', "=2C");
        let client_first_bare = format!("n={escaped_username},r={client_nonce}");

        Self {
            password: SecretString::new(password),
            client_nonce,
            expected_server_signature: None,
            client_first_bare,
            cb,
        }
    }

    /// Generate the client-first message.
    /// gs2-header carries the channel-binding mode (br-asupersync-7n2xsi):
    ///   `n,,`                       no TLS / no CB support
    ///   `y,,`                       TLS but server didn't advertise -PLUS
    ///   `p=tls-server-end-point,,`  TLS + -PLUS selected
    fn client_first_message(&self) -> Vec<u8> {
        format!("{}{}", self.cb.gs2_header(), self.client_first_bare).into_bytes()
    }

    fn parse_server_first<'a>(
        &self,
        server_first: &'a str,
    ) -> Result<ScramServerFirst<'a>, PgError> {
        if server_first.len() > MAX_SCRAM_SERVER_FIRST_LEN {
            return Err(PgError::AuthenticationFailed(format!(
                "SCRAM server-first message is {} bytes; maximum is {MAX_SCRAM_SERVER_FIRST_LEN}",
                server_first.len()
            )));
        }

        // Parse server-first-message: r=<nonce>,s=<salt>,i=<iterations>
        let mut server_nonce: Option<&str> = None;
        let mut salt = None;
        let mut iterations: Option<u32> = None;

        for part in server_first.split(',') {
            if part.starts_with("m=") {
                return Err(PgError::AuthenticationFailed(
                    "unsupported SCRAM mandatory extension".to_string(),
                ));
            } else if let Some(value) = part.strip_prefix("r=") {
                if server_nonce.replace(value).is_some() {
                    return Err(PgError::AuthenticationFailed(
                        "duplicate server nonce".to_string(),
                    ));
                }
            } else if let Some(value) = part.strip_prefix("s=") {
                if value.len() > MAX_SCRAM_SALT_B64_LEN {
                    return Err(PgError::AuthenticationFailed(format!(
                        "SCRAM salt encoding is {} bytes; maximum is {MAX_SCRAM_SALT_B64_LEN}",
                        value.len()
                    )));
                }
                let decoded =
                    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, value)
                        .map_err(|e| PgError::AuthenticationFailed(format!("invalid salt: {e}")))?;
                if decoded.is_empty() || decoded.len() > MAX_SCRAM_SALT_LEN {
                    return Err(PgError::AuthenticationFailed(format!(
                        "SCRAM salt is {} bytes; expected 1..={MAX_SCRAM_SALT_LEN}",
                        decoded.len()
                    )));
                }
                if salt.replace(decoded).is_some() {
                    return Err(PgError::AuthenticationFailed("duplicate salt".to_string()));
                }
            } else if let Some(value) = part.strip_prefix("i=") {
                if value.starts_with('0')
                    || value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(PgError::AuthenticationFailed(format!(
                        "invalid iterations: {value}"
                    )));
                }
                let parsed = value.parse::<u32>().map_err(|e| {
                    PgError::AuthenticationFailed(format!("invalid iterations: {e}"))
                })?;
                if iterations.replace(parsed).is_some() {
                    return Err(PgError::AuthenticationFailed(
                        "duplicate iterations".to_string(),
                    ));
                }
            } else if !part.contains('=') {
                return Err(PgError::AuthenticationFailed(
                    "invalid SCRAM server-first attribute".to_string(),
                ));
            }
        }

        let full_nonce = server_nonce
            .ok_or_else(|| PgError::AuthenticationFailed("missing server nonce".to_string()))?;
        let salt = salt.ok_or_else(|| PgError::AuthenticationFailed("missing salt".to_string()))?;
        let iterations = iterations
            .ok_or_else(|| PgError::AuthenticationFailed("missing iterations".to_string()))?;
        if !(MIN_SCRAM_PBKDF2_ITERATIONS..=MAX_SCRAM_PBKDF2_ITERATIONS).contains(&iterations) {
            return Err(PgError::AuthenticationFailed(format!(
                "SCRAM iteration count {iterations} outside safe range {MIN_SCRAM_PBKDF2_ITERATIONS}..={MAX_SCRAM_PBKDF2_ITERATIONS}"
            )));
        }

        if full_nonce.len() > MAX_SCRAM_NONCE_LEN {
            return Err(PgError::AuthenticationFailed(format!(
                "SCRAM server nonce is {} bytes; maximum is {MAX_SCRAM_NONCE_LEN}",
                full_nonce.len()
            )));
        }
        if !full_nonce.bytes().all(is_scram_nonce_byte) {
            return Err(PgError::AuthenticationFailed(
                "SCRAM server nonce contains an invalid byte".to_string(),
            ));
        }
        // The server must preserve our nonce and contribute at least one byte
        // of its own; equality provides no freshness contribution from it.
        if !full_nonce.starts_with(&self.client_nonce)
            || full_nonce.len() == self.client_nonce.len()
        {
            return Err(PgError::AuthenticationFailed(
                "server nonce must extend the client nonce".to_string(),
            ));
        }

        Ok(ScramServerFirst {
            full_nonce,
            salt,
            iterations,
        })
    }

    /// Process server-first message and generate client-final message.
    async fn process_server_first(
        &mut self,
        cx: &Cx,
        server_first: &str,
    ) -> Result<Vec<u8>, PgError> {
        let ScramServerFirst {
            full_nonce,
            salt,
            iterations,
        } = self.parse_server_first(server_first)?;

        // Compute salted password using PBKDF2-SHA256
        let salted_password_result =
            Self::pbkdf2_sha256(cx, self.password.as_str(), &salt, iterations).await;
        // No later SCRAM step needs the plaintext password. Wipe it on both the
        // success and cancellation/error paths as soon as PBKDF2 releases it.
        self.password.explicit_zeroize();
        let salted_password = salted_password_result?;

        // Compute client key and stored key
        let client_key = Self::hmac_sha256(&salted_password[..], b"Client Key");
        let stored_key = Self::sha256(&client_key[..]);

        // Build client-final-message-without-proof. The `c=` field is the
        // base64 encoding of GS2-header || cbind_data, where the GS2 header
        // matches the one we sent in client-first. For -PLUS this carries the
        // tls-server-end-point hash so the server can verify channel binding;
        // for `y,,` (TLS but no -PLUS advertised) this signals the
        // downgrade-detection request to the server. (br-asupersync-7n2xsi)
        let channel_binding = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            self.cb.c_field_bytes(),
        );
        let client_final_without_proof = format!("c={channel_binding},r={full_nonce}");

        // Build auth message
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );

        // Compute client signature and proof
        let client_signature = Self::hmac_sha256(&stored_key[..], auth_message.as_bytes());
        let client_proof: zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]> =
            zeroize::Zeroizing::new(std::array::from_fn(|index| {
                client_key[index] ^ client_signature[index]
            }));
        let client_proof_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &client_proof[..],
        );

        // Derive the verifier while the single salted-password result is live.
        // Server-final then performs only bounded decoding and comparison.
        let server_key = Self::hmac_sha256(&salted_password[..], b"Server Key");
        self.expected_server_signature =
            Some(Self::hmac_sha256(&server_key[..], auth_message.as_bytes()));

        // Build client-final-message
        let client_final = format!("{client_final_without_proof},p={client_proof_b64}");
        Ok(client_final.into_bytes())
    }

    /// Verify server-final message.
    fn verify_server_final(&mut self, server_final: &str) -> Result<(), PgError> {
        let expected_sig = self.expected_server_signature.take().ok_or_else(|| {
            PgError::AuthenticationFailed(
                "SCRAM state error: missing expected server signature".to_string(),
            )
        })?;
        if server_final.len() > MAX_SCRAM_SERVER_FINAL_LEN {
            return Err(PgError::AuthenticationFailed(format!(
                "SCRAM server-final message is {} bytes; maximum is {MAX_SCRAM_SERVER_FINAL_LEN}",
                server_final.len()
            )));
        }

        // Parse server-final-message: either v=<server-signature> or e=<server-error>
        let mut server_sig_b64 = None;
        let mut server_error = None;

        for part in server_final.split(',') {
            if part.starts_with("m=") {
                return Err(PgError::AuthenticationFailed(
                    "unsupported SCRAM mandatory extension".to_string(),
                ));
            } else if let Some(value) = part.strip_prefix("v=") {
                if server_sig_b64.replace(value).is_some() {
                    return Err(PgError::AuthenticationFailed(
                        "duplicate server signature".to_string(),
                    ));
                }
            } else if let Some(value) = part.strip_prefix("e=") {
                if server_error.replace(value).is_some() {
                    return Err(PgError::AuthenticationFailed(
                        "duplicate server error".to_string(),
                    ));
                }
            }
        }

        if server_sig_b64.is_some() && server_error.is_some() {
            return Err(PgError::AuthenticationFailed(
                "invalid server-final: verifier and error both present".to_string(),
            ));
        }

        if let Some(server_error) = server_error {
            return Err(PgError::AuthenticationFailed(format!(
                "server rejected SCRAM exchange: {server_error}"
            )));
        }

        let server_sig_b64 = server_sig_b64
            .ok_or_else(|| PgError::AuthenticationFailed("invalid server-final".to_string()))?;

        let server_sig =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, server_sig_b64)
                .map_err(|e| {
                    PgError::AuthenticationFailed(format!("invalid server signature: {e}"))
                })?;
        if server_sig.len() != SCRAM_SHA256_LEN {
            return Err(PgError::AuthenticationFailed(format!(
                "invalid SCRAM server signature length: expected {SCRAM_SHA256_LEN}, got {}",
                server_sig.len()
            )));
        }

        if !scram_constant_time_eq_expected_len(&expected_sig[..], &server_sig) {
            return Err(PgError::AuthenticationFailed(
                "server signature mismatch".to_string(),
            ));
        }

        Ok(())
    }

    /// PBKDF2-SHA256 key derivation.
    async fn pbkdf2_sha256(
        cx: &Cx,
        password: &str,
        salt: &[u8],
        iterations: u32,
    ) -> Result<zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]>, PgError> {
        if iterations == 0 {
            return Err(PgError::AuthenticationFailed(
                "SCRAM PBKDF2 iteration count must be nonzero".to_string(),
            ));
        }
        if cx.checkpoint().is_err() {
            return Err(cancelled_error(cx));
        }

        // Precompute zeroizing inner/outer pads once. This removes both the
        // per-round heap allocation and repeated key-pad construction while
        // ensuring all password-equivalent state live across a yield is wiped.
        let keyed = ScramHmacSha256Key::new(password.as_bytes());
        let block_index = 1u32.to_be_bytes();
        let mut u = keyed.digest_segments(&[salt, &block_index]);
        let mut result = zeroize::Zeroizing::new(*u);

        for iteration in 1..iterations {
            if iteration.is_multiple_of(SCRAM_PBKDF2_YIELD_INTERVAL) {
                if cx.checkpoint().is_err() {
                    return Err(cancelled_error(cx));
                }
                crate::runtime::yield_now().await;
                if cx.checkpoint().is_err() {
                    return Err(cancelled_error(cx));
                }
            }

            u = keyed.digest(&u[..]);
            for (accumulator, value) in result.iter_mut().zip(u.iter()) {
                *accumulator ^= value;
            }
        }

        if cx.checkpoint().is_err() {
            return Err(cancelled_error(cx));
        }
        Ok(result)
    }

    /// HMAC-SHA256.
    fn hmac_sha256(key: &[u8], data: &[u8]) -> zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]> {
        ScramHmacSha256Key::new(key).digest(data)
    }

    /// SHA-256 hash.
    fn sha256(data: &[u8]) -> zeroize::Zeroizing<[u8; SCRAM_SHA256_LEN]> {
        use sha2::{Digest, Sha256};
        zeroize::Zeroizing::new(Sha256::digest(data).into())
    }
}

// ============================================================================
// Connection URL Parsing
// ============================================================================

/// Parsed PostgreSQL connection URL.
#[derive(Clone)]
pub struct PgConnectOptions {
    /// Host name or IP address, or, as in libpq, the directory of the
    /// server's Unix-domain socket when it is an absolute path (the client
    /// then connects to `<host>/.s.PGSQL.<port>`, and `ssl_mode` does not
    /// apply). Unix-domain sockets are available on Unix platforms only.
    /// A configured password must be asked for, over a socket too: a server
    /// that accepts the connection with peer or trust authentication instead
    /// is refused, so a socket URL relying on those carries no password.
    pub host: String,
    /// Port number (default 5432).
    pub port: u16,
    /// Database name.
    pub database: String,
    /// Username.
    pub user: String,
    /// Password.
    ///
    /// br-asupersync-r2l1ze: stored in a [`SecretString`] so the
    /// plaintext bytes are zeroized when `PgConnectOptions` is dropped.
    pub password: Option<SecretString>,
    /// Application name.
    pub application_name: Option<String>,
    /// Connect timeout.
    pub connect_timeout: Option<std::time::Duration>,
    /// SSL mode.
    pub ssl_mode: SslMode,
}

impl std::fmt::Debug for PgConnectOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConnectOptions")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("application_name", &self.application_name)
            .field("connect_timeout", &self.connect_timeout)
            .field("ssl_mode", &self.ssl_mode)
            .finish()
    }
}

/// SSL connection mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SslMode {
    /// Never use SSL.
    Disable,
    /// Prefer SSL if available (default).
    #[default]
    Prefer,
    /// Require SSL.
    Require,
}

/// br-asupersync-rsifm3 — Postgres transaction isolation level.
///
/// Used by [`PgConnection::begin_with_isolation`] to emit a single atomic
/// `BEGIN ISOLATION LEVEL X [READ ONLY|READ WRITE]` statement. Setting the
/// level via a separate `SET TRANSACTION ISOLATION LEVEL X` after `BEGIN`
/// also works in Postgres but costs an extra round-trip and leaves the
/// typed [`PgTransaction`] wrapper without introspection of the level in
/// effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationLevel {
    /// `READ UNCOMMITTED` — Postgres treats this as `READ COMMITTED`.
    ReadUncommitted,
    /// `READ COMMITTED` — Postgres default.
    ReadCommitted,
    /// `REPEATABLE READ` — snapshot isolation; reads see a consistent
    /// snapshot of the database as it existed at transaction start.
    RepeatableRead,
    /// `SERIALIZABLE` — strongest level; transactions are guaranteed to be
    /// equivalent to some serial execution. Required for correctness in
    /// workloads with read-modify-write hazards.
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

    /// br-asupersync-dvgvcu — Parse the value returned by
    /// `SHOW transaction_isolation`. Postgres reports these as
    /// lowercase with spaces (`read uncommitted`, `read committed`,
    /// `repeatable read`, `serializable`). The match is
    /// case-insensitive and tolerates either separator. Note
    /// Postgres collapses `read uncommitted` to behave like
    /// `read committed` internally; the server-reported string
    /// still distinguishes the two. The verifier therefore checks
    /// for exact requested-level match — a Postgres downgrade of
    /// `read uncommitted` to `read committed` is reported as a
    /// mismatch (the operator can opt out by requesting
    /// `read committed` directly).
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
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

/// Query parameters that [`PgConnectOptions::parse`] reads only when the
/// host is a Unix-domain socket directory.
#[derive(Default)]
struct SocketFormParams<'a> {
    port: Option<&'a str>,
    user: Option<&'a str>,
    password: Option<&'a str>,
    /// A parameter of that form this client cannot honour.
    unsupported: Option<&'a str>,
    /// One of `host`, `port`, `user` and `password` given more than once.
    repeated: Option<&'a str>,
}

impl PgConnectOptions {
    /// Parse a connection URL.
    ///
    /// Format: `postgres://user:password@host:port/database?options`
    ///
    /// A Unix-domain socket directory is given percent-encoded as the host
    /// (`postgres://user@%2Fvar%2Frun%2Fpostgresql/db`) or, with no host in
    /// the URL, as the `host` parameter (`postgres:///db?host=/var/run/postgresql`).
    /// For a socket the `port`, `user` and `password` parameters are read
    /// too; `requirepeer` and `dbname` are refused, and so is a value the URL
    /// already gives or gives twice. URLs that name a TCP host ignore those
    /// parameters.
    /// Use [`Self::parse_with_tls`] for `verify-ca`, `verify-full`, or
    /// `sslrootcert`, which cannot be represented by this legacy struct alone.
    pub fn parse(url: &str) -> Result<Self, PgError> {
        Self::parse_url(url, false).map(|(options, _)| options)
    }

    /// Parse a URL without discarding explicit TLS trust policy.
    ///
    /// The returned pair is accepted by [`PgConnection::connect_with_tls_options`].
    /// `verify-ca` and `verify-full` both require TLS; `sslrootcert` is a
    /// percent-decoded PEM file path. Other existing URL options are preserved.
    /// Certificate revocation lists are not checked, so `sslcrl` and
    /// `sslcrldir` are refused when the URL also selects `verify-ca`,
    /// `verify-full` or `sslrootcert`. Without those, they are ignored, as in
    /// v0.4.3.
    pub fn parse_with_tls(url: &str) -> Result<(Self, PgTlsOptions), PgError> {
        Self::parse_url(url, true)
    }

    fn parse_url(url: &str, extended_tls: bool) -> Result<(Self, PgTlsOptions), PgError> {
        let url = url
            .strip_prefix("postgres://")
            .or_else(|| url.strip_prefix("postgresql://"))
            .ok_or_else(|| PgError::InvalidUrl("URL must start with postgres://".to_string()))?;

        // Split into auth@hostport/database?params
        let (auth_host, params) = url.split_once('?').unwrap_or((url, ""));
        let (auth_host_db, _params_str) = (auth_host, params);

        // Split host/database
        let (auth_host, database) = auth_host_db
            .rsplit_once('/')
            .ok_or_else(|| PgError::InvalidUrl("missing database name".to_string()))?;
        if database.is_empty() {
            return Err(PgError::InvalidUrl("missing database name".to_string()));
        }

        // Split auth@host
        let (user, password, host_port) = if let Some((auth, host)) = auth_host.rsplit_once('@') {
            let (user, password) = auth
                .split_once(':')
                .map_or((auth, None), |(u, p)| (u, Some(p)));
            (percent_decode(user), password.map(percent_decode), host)
        } else {
            ("postgres".to_string(), None, auth_host)
        };
        // The authority names a user (not `@host` or `:pw@host`).
        let user_given = auth_host.contains('@') && !user.is_empty();

        // Split host:port (handle IPv6 addresses like [::1]:5432)
        let (host, port) = if host_port.starts_with('[') {
            // IPv6 literal: [::1]:5432
            if let Some((bracket_host, rest)) = host_port.split_once(']') {
                let h = bracket_host.trim_start_matches('[');
                let p = if rest.is_empty() {
                    5432u16
                } else if let Some(port_str) = rest.strip_prefix(':') {
                    port_str
                        .parse()
                        .map_err(|_| PgError::InvalidUrl(format!("invalid port: {port_str}")))?
                } else {
                    return Err(PgError::InvalidUrl(format!(
                        "invalid host/port segment: {host_port}"
                    )));
                };
                (h, p)
            } else {
                return Err(PgError::InvalidUrl(format!(
                    "invalid IPv6 host literal: {host_port}"
                )));
            }
        } else if host_port.matches(':').count() > 1 {
            (host_port, 5432)
        } else {
            match host_port.rsplit_once(':') {
                Some((h, p)) => (
                    h,
                    p.parse()
                        .map_err(|_| PgError::InvalidUrl(format!("invalid port: {p}")))?,
                ),
                None => (host_port, 5432),
            }
        };
        // Parse query parameters
        let mut ssl_mode = SslMode::Prefer;
        let mut host_param = None;
        let mut socket_params = SocketFormParams::default();
        let mut application_name = None;
        let mut connect_timeout = None;
        let mut tls = PgTlsOptions::default();
        let mut verification = None;
        let mut explicit_roots = false;
        let mut revocation_list = None;
        for kv in params.split('&').filter(|s| !s.is_empty()) {
            if let Some((key, value)) = kv.split_once('=') {
                match key {
                    "sslmode" => {
                        verification = None;
                        ssl_mode = match value {
                            "disable" => SslMode::Disable,
                            "prefer" => SslMode::Prefer,
                            "require" => SslMode::Require,
                            "verify-ca" | "verify-full" if extended_tls => {
                                verification = Some(if value == "verify-ca" {
                                    PgTlsVerification::VerifyCa
                                } else {
                                    PgTlsVerification::VerifyFull
                                });
                                SslMode::Require
                            }
                            _ => {
                                return Err(PgError::InvalidUrl(format!(
                                    "unknown sslmode: {value}"
                                )));
                            }
                        };
                    }
                    "sslrootcert" => {
                        if !extended_tls {
                            return Err(PgError::InvalidUrl(
                                "sslrootcert requires PgConnectOptions::parse_with_tls".into(),
                            ));
                        }
                        let path = percent_decode(value);
                        if path.is_empty() {
                            return Err(PgError::InvalidUrl("sslrootcert path is empty".into()));
                        }
                        tls = tls.root_certificate_file(path);
                        explicit_roots = true;
                    }
                    "application_name" => {
                        application_name = Some(percent_decode(value));
                    }
                    "connect_timeout" => {
                        let secs = value.parse::<u64>().map_err(|_| {
                            PgError::InvalidUrl(format!("invalid connect_timeout: {value}"))
                        })?;
                        // As in libpq, zero means wait indefinitely (it used
                        // to fail every connect at once).
                        connect_timeout =
                            (secs != 0).then_some(std::time::Duration::from_secs(secs));
                    }
                    "sslcrl" | "sslcrldir" => revocation_list = Some(key),
                    // libpq's `postgres:///db?host=/var/run/postgresql`: the
                    // host (usually a Unix-socket directory) as a parameter.
                    // It is read only when the URL names no host, where it
                    // used to be refused as a missing host.
                    "host" => {
                        if host_param.replace(percent_decode(value)).is_some() {
                            socket_params.repeated = Some(key);
                        }
                    }
                    // Read only for a socket host, below.
                    "port" | "user" | "password" => {
                        let slot = match key {
                            "port" => &mut socket_params.port,
                            "user" => &mut socket_params.user,
                            _ => &mut socket_params.password,
                        };
                        if slot.replace(value).is_some() {
                            socket_params.repeated = Some(key);
                        }
                    }
                    "dbname" | "requirepeer" => socket_params.unsupported = Some(key),
                    _ => {} // ignore unknown parameters
                }
            }
        }

        // Revocation lists are not checked. A URL that selects a trust policy
        // v0.4.3 could not express (verify-ca, verify-full or sslrootcert) is
        // refused rather than having its revocation list dropped silently.
        // Other URLs ignore the list, as v0.4.3 did: `PgConnection::connect`
        // parses with this function, and those URLs must keep connecting. So
        // does sslmode=disable, which uses no TLS and so drops no policy.
        if let Some(key) = revocation_list
            && extended_tls
            && ssl_mode != SslMode::Disable
            && (verification.is_some() || explicit_roots)
        {
            return Err(PgError::InvalidUrl(format!(
                "{key} is not supported: certificate revocation lists are not checked"
            )));
        }

        if let Some(verification) = verification {
            tls = tls.verification(verification);
        }
        let (mut user, mut password, mut port) = (user, password, port);
        let decoded_host = percent_decode(host);
        if host.is_empty() || unix_socket_path(&decoded_host, port).is_some() {
            // libpq's socket forms name the rest of their target in the query
            // as well. Ignoring `port` or `user` connected to another
            // cluster's socket, or as `postgres`, without an error, so they
            // are read here. A value the URL gives twice, or a parameter this
            // client cannot honour (`requirepeer`, `dbname`), is refused
            // (br-asupersync-qml5yb).
            if let Some(key) = socket_params.unsupported {
                return Err(PgError::InvalidUrl(format!(
                    "the {key} parameter is not supported"
                )));
            }
            let twice = |name: &str| PgError::InvalidUrl(format!("the URL gives the {name} twice"));
            if let Some(key) = socket_params.repeated {
                return Err(twice(key));
            }
            // A socket directory in the authority and a `host` parameter.
            if !host.is_empty() && host_param.is_some() {
                return Err(twice("host"));
            }
            if let Some(value) = socket_params.port {
                if host_port.contains(':') {
                    return Err(twice("port"));
                }
                port = value
                    .parse()
                    .map_err(|_| PgError::InvalidUrl(format!("invalid port: {value}")))?;
            }
            if let Some(value) = socket_params.user {
                if user_given {
                    return Err(twice("user"));
                }
                user = percent_decode(value);
            }
            if let Some(value) = socket_params.password {
                if password.is_some() {
                    return Err(twice("password"));
                }
                password = Some(percent_decode(value));
            }
        }
        let host = if host.is_empty() {
            host_param
                .filter(|host| !host.is_empty())
                .ok_or_else(|| PgError::InvalidUrl("missing host".to_string()))?
        } else {
            decoded_host
        };
        Ok((
            Self {
                host,
                port,
                database: percent_decode(database),
                user,
                // br-asupersync-r2l1ze: wrap the parsed password (whose
                // owned `String` allocation came from `percent_decode`)
                // into a `SecretString` so its bytes are zeroized on drop.
                // `from_string` reuses the existing allocation — the bytes
                // wiped at drop are the same bytes that were in memory
                // during connection setup.
                password: password.map(SecretString::from_string),
                application_name,
                connect_timeout,
                ssl_mode,
            },
            tls,
        ))
    }
}

// ============================================================================
// PostgreSQL Stream (plain or TLS)
// ============================================================================

/// Transport stream that may be plain TCP, TLS-encrypted, or a Unix-domain
/// socket.
enum PgStream {
    /// Plain TCP connection.
    Plain(TcpStream),
    /// TLS-encrypted TCP connection.
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream<TcpStream>>),
    /// Unix-domain socket connection (a host given as a directory path).
    #[cfg(unix)]
    Unix(crate::net::unix::UnixStream),
}

impl PgStream {
    /// Shut down the underlying transport.
    fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.shutdown(how),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.get_ref().shutdown(how),
            #[cfg(unix)]
            Self::Unix(s) => s.shutdown(how),
        }
    }

    /// Whether this is a Unix-domain socket, which TLS settings do not apply
    /// to (as in libpq).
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

    /// br-asupersync-1wygbs: best-effort PostgreSQL Terminate frame
    /// (`'X'` 0x58 followed by big-endian 4-byte length=4) before TCP
    /// shutdown. Per the PostgreSQL FE/BE protocol, a backend that
    /// sees its TCP peer disappear without a prior Terminate retains
    /// session-scoped state (prepared statements, temp tables,
    /// advisory locks, idle-in-transaction state) until tcp_keepalive
    /// or idle_session_timeout fires — typically minutes to hours.
    /// Sending the Terminate first prompts immediate cleanup.
    ///
    /// The write is intentionally NON-blocking and best-effort: this
    /// runs from `Drop`, so it cannot await, cannot park the thread,
    /// and must tolerate any error (already-closed socket, broken
    /// pipe, partial write). Each successful 5-byte write closes the
    /// server-side leak; a failure leaves us no worse off than the
    /// previous shutdown-only behaviour.
    ///
    /// TLS is intentionally skipped — encrypting the frame would
    /// require driving an async TLS handshake from sync Drop. The
    /// subsequent underlying TCP shutdown still releases the transport even
    /// when the closed connection object remains alive. An orderly TLS close
    /// with a Terminate frame uses the explicit async close path.
    fn try_send_terminate_frame(&self) {
        const TERMINATE_FRAME: [u8; 5] = [b'X', 0, 0, 0, 4];
        match self {
            Self::Plain(s) => {
                // Grab the inner std::net::TcpStream — set non-blocking
                // so a stalled peer cannot park this thread, then write
                // the 5 bytes. Errors are silently dropped: a failed
                // Terminate is no worse than the pre-fix shutdown-only
                // behaviour.
                if let Some(std_stream) = s.try_as_std() {
                    let _ = std_stream.set_nonblocking(true);
                    use std::io::Write;
                    let mut writer = std_stream;
                    let _ = writer.write_all(&TERMINATE_FRAME);
                }
            }
            #[cfg(feature = "tls")]
            Self::Tls(_) => {
                // See doc — TLS path requires async TLS encrypt; left
                // for a future async-helper refactor.
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                // The socket is already non-blocking; a peer that stopped
                // reading leaves the frame unsent, as on TCP.
                use std::io::Write;
                let mut writer = s.as_std();
                let _ = writer.write_all(&TERMINATE_FRAME);
            }
        }
    }

    /// Whether this stream is TLS-encrypted. Used by SCRAM channel-binding
    /// selection (br-asupersync-7n2xsi).
    #[cfg(feature = "tls")]
    fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
    }

    /// Fallback for builds without the `tls` feature — there is no TLS path,
    /// so SCRAM channel binding is always disabled.
    #[cfg(not(feature = "tls"))]
    #[allow(dead_code)]
    fn is_tls(&self) -> bool {
        false
    }

    /// DER bytes of the TLS peer leaf certificate, when the stream is
    /// TLS-encrypted and the handshake produced a server cert.
    /// Returns `None` for plain TCP streams. Used to compute the
    /// `tls-server-end-point` channel-binding data for SCRAM-SHA-256-PLUS.
    /// (br-asupersync-7n2xsi)
    #[cfg(feature = "tls")]
    fn peer_leaf_certificate_der(&self) -> Option<Vec<u8>> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(s) => s.peer_leaf_certificate_der(),
            #[cfg(unix)]
            Self::Unix(_) => None,
        }
    }
}

impl AsyncRead for PgStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // SAFETY: we only project to one field at a time and both variants are Unpin.
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PgStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "tls")]
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(feature = "tls")]
            Self::Tls(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            #[cfg(feature = "tls")]
            Self::Tls(s) => s.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(s) => s.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "tls")]
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "tls")]
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

// ============================================================================
// PostgreSQL Connection
// ============================================================================

/// Maximum rows accepted per result set before closing the connection.
const DEFAULT_MAX_RESULT_ROWS: usize = 1_000_000;

/// Default cap on the per-connection prepared-statement cache.
///
/// br-asupersync-cvkoe9: pre-fix every distinct prepare() call allocated
/// a new server-side named statement that lived until DEALLOCATE or
/// session end. For long-lived pooled connections (default
/// max_lifetime 3600s in src/database/pool.rs) the server-side
/// pg_prepared_statements table grew monotonically with cumulative
/// distinct prepares — a real connection-scoped memory leak with no
/// upper bound. Post-fix the cache caps at this value, returns cached
/// statements on repeat-SQL hits, and sends DEALLOCATE for the LRU
/// entry on eviction.
pub const DEFAULT_MAX_PREPARED_STATEMENTS: usize = 256;

/// br-asupersync-7v80ju: hard cap on the size of the per-connection
/// deallocate-retry queue.
///
/// If a server is rejecting CLOSE messages faster than we can drain them, we
/// mark the connection unhealthy well before the queue itself grows large
/// enough to leak memory on the client side.
pub const DEALLOCATE_RETRY_QUEUE_CAP: usize = 64;

/// br-asupersync-7v80ju: consecutive CLOSE failures before eviction.
///
/// Three consecutive failures is a deliberate trade-off — one transient packet
/// loss is forgiven, but a systematically-misbehaving server (or a
/// desynchronised wire) is caught quickly.
pub const DEALLOCATE_FAILURE_UNHEALTHY_THRESHOLD: u32 = 3;

/// Bounded LRU cache for server-side prepared statements.
///
/// Keyed by SQL string (cheap given typical SQL is < 1 KB and there
/// are at most `cap` entries). LRU order is tracked by a
/// `VecDeque<String>` of SQL keys — most-recently-used at the BACK,
/// least-recently-used at the FRONT. On insert at cap the FRONT entry
/// is evicted and returned to the caller for DEALLOCATE.
struct PreparedStatementCache {
    /// SQL → cached statement metadata.
    entries: HashMap<String, PgStatement>,
    /// LRU order: front = least recently used, back = most recently used.
    /// Each String here is also a key in `entries`.
    lru: VecDeque<String>,
    /// Maximum entries before eviction. Setting to 0 effectively
    /// disables caching (every prepare() goes straight to wire + the
    /// just-inserted entry is evicted on the very next insert).
    cap: usize,
    /// br-asupersync-server-stack-hardening-eeexl1.5 — cache effectiveness
    /// counters. The cache is owned by a single `PgConnection` and only
    /// touched under `&mut self`, so plain counters (no atomics) are correct.
    stats: PreparedCacheStats,
}

/// Snapshot of `PreparedStatementCache` effectiveness counters
/// (br-asupersync-server-stack-hardening-eeexl1.5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PreparedCacheStats {
    /// Lookups that found a cached statement.
    pub hits: u64,
    /// Lookups that missed (the statement had to be prepared on the wire).
    pub misses: u64,
    /// Entries removed to make room (LRU eviction) or replaced.
    pub evictions: u64,
}

impl PreparedCacheStats {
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

impl PreparedStatementCache {
    fn new(cap: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(cap.min(64)),
            lru: VecDeque::with_capacity(cap.min(64)),
            cap,
            stats: PreparedCacheStats::default(),
        }
    }

    /// Returns the current effectiveness counters.
    fn stats(&self) -> PreparedCacheStats {
        self.stats
    }

    /// Look up a cached statement. Returns a clone of the cached metadata
    /// AND moves the SQL key to the back of the LRU queue (most-recently
    /// used). Returns `None` on miss.
    fn get_and_touch(&mut self, sql: &str) -> Option<PgStatement> {
        let Some(stmt) = self.entries.get(sql).cloned() else {
            self.stats.misses += 1;
            return None;
        };
        self.stats.hits += 1;
        // Move to back of LRU.
        if let Some(pos) = self.lru.iter().position(|s| s == sql) {
            if let Some(key) = self.lru.remove(pos) {
                self.lru.push_back(key);
            }
        }
        Some(stmt)
    }

    /// Insert a new statement into the cache. If the cache is at capacity,
    /// evicts the least-recently-used entry and returns its server-side
    /// name so the caller can send DEALLOCATE. If the SQL is already
    /// present, REPLACES the entry (returning the old name for DEALLOCATE
    /// — Postgres requires the old statement be closed before re-Parsing
    /// the same name, but here the names are unique per insert so we
    /// only return the OLD entry's name).
    fn insert_returning_evicted_name(&mut self, sql: String, stmt: PgStatement) -> Option<String> {
        // Reject zero-cap configs cleanly: insert returns evicted-self.
        if self.cap == 0 {
            self.stats.evictions += 1;
            return Some(stmt.name);
        }
        let mut evicted = None;
        // If SQL already cached (rare — would mean caller didn't check
        // get_and_touch first), close the OLD server-side name.
        if let Some(old) = self.entries.remove(&sql) {
            if let Some(pos) = self.lru.iter().position(|s| s == &sql) {
                self.lru.remove(pos);
            }
            evicted = Some(old.name);
        } else if self.entries.len() >= self.cap {
            // At cap. Evict LRU = front of queue.
            if let Some(victim_sql) = self.lru.pop_front() {
                if let Some(victim_stmt) = self.entries.remove(&victim_sql) {
                    evicted = Some(victim_stmt.name);
                }
            }
        }
        if evicted.is_some() {
            self.stats.evictions += 1;
        }
        self.lru.push_back(sql.clone());
        self.entries.insert(sql, stmt);
        evicted
    }

    /// Clear the cache and return all server-side statement names that must
    /// be closed later. Names are returned in LRU order for deterministic
    /// cleanup and test assertions.
    fn clear_returning_names(&mut self) -> Vec<String> {
        let mut names = Vec::with_capacity(self.entries.len());
        while let Some(sql) = self.lru.pop_front() {
            if let Some(stmt) = self.entries.remove(&sql) {
                names.push(stmt.name);
            }
        }
        if !self.entries.is_empty() {
            names.extend(self.entries.drain().map(|(_, stmt)| stmt.name));
        }
        names
    }

    /// Remove a cached statement by its server-side statement name.
    ///
    /// Returns `true` when the name was present and removed from both
    /// the entry map and the LRU queue.
    fn remove_by_statement_name(&mut self, statement_name: &str) -> bool {
        let Some(sql) = self
            .entries
            .iter()
            .find_map(|(sql, stmt)| (stmt.name == statement_name).then(|| sql.clone()))
        else {
            return false;
        };

        self.entries.remove(&sql);
        if let Some(pos) = self.lru.iter().position(|key| key == &sql) {
            self.lru.remove(pos);
        }
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Inner connection state.
struct PgConnectionInner {
    /// Transport stream (plain TCP or TLS).
    stream: PgStream,
    /// Original connection options retained for safe idle reconnect.
    options: PgConnectOptions,
    /// The full trust policy must survive reconnect without widening its roots.
    tls_options: PgTlsOptions,
    /// Server process ID.
    process_id: i32,
    /// Secret key for cancel requests.
    secret_key: i32,
    /// Cancellation endpoint captured from the connected transport. A fresh
    /// `CancelRequest` must reach the server that issued BackendKeyData even
    /// if DNS changes before cancellation. This never retains a password.
    cancel_target: CancelTarget,
    /// Server parameters.
    parameters: BTreeMap<String, String>,
    /// Transaction status.
    transaction_status: u8,
    /// Whether the connection is closed.
    closed: bool,
    /// True when [`PgConnection::close`] was called explicitly. Explicitly
    /// closed connections stay closed; reconnect only covers remote idle drops
    /// and failed in-flight exchanges where the caller did not request close.
    explicitly_closed: bool,
    /// Whether a rollback is needed before the next operation (orphaned transaction).
    needs_rollback: bool,
    /// Persistent session dirtiness from commands such as SET/RESET/DISCARD.
    /// Rolling back a later transaction does not prove that earlier session
    /// changes were undone. Temporary pool exclusion for an orphaned
    /// transaction is derived from `needs_rollback` by `needs_discard()`.
    needs_discard: bool,
    /// Counter for generating unique prepared statement names. It carries
    /// over a transparent reconnect, so a name is never reused.
    next_stmt_id: u32,
    /// Bumped by every transparent reconnect. A `PgStatement` prepared on
    /// an earlier session is re-prepared before use instead of binding a
    /// name that, on the new backend, names nothing or another statement.
    session_generation: u64,
    /// Maximum number of rows to accept per result set before closing the
    /// connection. Prevents unbounded memory growth from runaway queries or
    /// a malicious server sending an endless DataRow stream.
    max_result_rows: usize,
    /// Bounded LRU cache of server-side prepared statements (br-asupersync-cvkoe9).
    /// Pre-fix this connection leaked one server-side prepared statement per
    /// distinct prepare() call; post-fix the cache caps at
    /// [`DEFAULT_MAX_PREPARED_STATEMENTS`] entries with DEALLOCATE on
    /// eviction. Repeat-SQL prepares hit the fast path (no wire exchange).
    prepared_cache: PreparedStatementCache,
    /// br-asupersync-7v80ju: server-side prepared statement names that
    /// were evicted from `prepared_cache` but whose corresponding
    /// CLOSE message never reached the server (or whose response was
    /// lost). Pre-fix the eviction was fire-and-forget — a transient
    /// network blip silently leaked the server-side statement. The
    /// retry queue is drained at the start of public query, execute,
    /// and prepare paths via `flush_pending_deallocates`. Bounded by
    /// `DEALLOCATE_RETRY_QUEUE_CAP` so a misbehaving server cannot
    /// itself force unbounded growth on the client.
    deallocate_retry_queue: VecDeque<String>,
    /// br-asupersync-7v80ju: number of CONSECUTIVE failed CLOSE
    /// attempts since the last successful one. Reset to 0 on any
    /// success; once it crosses
    /// `DEALLOCATE_FAILURE_UNHEALTHY_THRESHOLD` the connection sets
    /// `unhealthy = true` so the pool evicts it on next return.
    consecutive_deallocate_failures: u32,
    /// br-asupersync-7v80ju: set to true once the connection has
    /// suffered too many CLOSE failures in a row to be trusted. The
    /// connection still services in-flight requests but must be
    /// removed from the pool. Exposed via
    /// [`PgConnection::is_unhealthy`].
    unhealthy: bool,
    /// LISTEN channels established by [`PgConnection::listen`]. These are
    /// replayed after an idle reconnect so notification consumers do not lose
    /// subscriptions across server-side idle timeouts.
    subscribed_channels: BTreeSet<String>,
    notifications: NotificationBuffer,
    backend_frame: BackendFrame,
    /// br-asupersync-server-stack-hardening-eeexl1.1.2: per-connection
    /// statement-timeout override. The effective per-query timeout is
    /// `min(remaining Cx budget, this override)`; see
    /// [`PgConnection::set_statement_timeout_override`].
    statement_timeout_override: Option<std::time::Duration>,
    /// br-asupersync-server-stack-hardening-eeexl1.1.2: the
    /// `statement_timeout` (in ms) this client last applied to the server
    /// session, so unchanged timeouts cost zero extra wire traffic.
    /// `None` means the session is at its server-side default (we never set
    /// it, or we restored it with `SET statement_timeout TO DEFAULT`).
    applied_statement_timeout_ms: Option<u64>,
    /// The session's `statement_timeout` may differ from
    /// `applied_statement_timeout_ms`: a managed SET did not complete, or
    /// one sent inside a transaction block was kept or undone when the block
    /// ended. The next query sends its SET even if the value is unchanged.
    statement_timeout_uncertain: bool,
    /// A managed SET ran inside the current transaction block.
    statement_timeout_set_in_block: bool,
    /// Set when a pool that resets sessions took this connection back
    /// ([`PgConnectionManager::reset_session_on_return`]): the next request
    /// first runs `DISCARD ALL`, so the previous borrower's session state
    /// cannot reach the next one.
    pending_session_reset: bool,
    /// Timestamp of the last completed server exchange (connect, query,
    /// reset, or sync ping), used by [`PgConnectionManager::is_valid`] to
    /// decide when an idle connection exceeds the ping threshold.
    last_exchange_at: crate::types::Time,
}

/// The socket a host names when it is an absolute path: libpq's
/// `<directory>/.s.PGSQL.<port>`. Any other host is a TCP host.
fn unix_socket_path(host: &str, port: u16) -> Option<std::path::PathBuf> {
    host.starts_with('/')
        .then(|| std::path::Path::new(host).join(format!(".s.PGSQL.{port}")))
}

/// The sockets a CancelRequest travels over, closed after the frame.
trait CancelRequestSocket {
    fn shutdown_both(&self);
}

impl CancelRequestSocket for TcpStream {
    fn shutdown_both(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(unix)]
impl CancelRequestSocket for crate::net::unix::UnixStream {
    fn shutdown_both(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

/// The concrete transport endpoint that issued the session's BackendKeyData.
#[derive(Clone, Debug, PartialEq, Eq)]
enum CancelEndpoint {
    Tcp(std::net::SocketAddr),
    #[cfg(unix)]
    Unix(std::path::PathBuf),
}

/// Coordinates needed to send a PG `CancelRequest` on a fresh socket.
#[derive(Clone, Debug)]
struct CancelTarget {
    endpoint: CancelEndpoint,
    /// Hard upper bound on the whole cancel exchange, including connect and
    /// frame write. Kept short so cleanup does not inherit an arbitrarily
    /// long original connection timeout. No DNS lookup is needed.
    connect_timeout: std::time::Duration,
}

impl CancelTarget {
    fn from_connected_stream(
        options: &PgConnectOptions,
        stream: &PgStream,
    ) -> Result<Self, PgError> {
        let endpoint = match stream {
            PgStream::Plain(stream) => CancelEndpoint::Tcp(stream.peer_addr()?),
            #[cfg(feature = "tls")]
            PgStream::Tls(stream) => CancelEndpoint::Tcp(stream.get_ref().peer_addr()?),
            #[cfg(unix)]
            PgStream::Unix(_) => {
                CancelEndpoint::Unix(unix_socket_path(&options.host, options.port).ok_or_else(
                    || PgError::Protocol("Unix connection has no cancellation socket path".into()),
                )?)
            }
        };
        // CancelRequest is best-effort signaling — bound the entire exchange
        // to 500ms (or the user's configured connect_timeout, whichever is
        // smaller) so a cancelling caller can't be stalled by an
        // unreachable host on the cancel path.
        let cap = std::time::Duration::from_millis(500);
        let connect_timeout = options.connect_timeout.map_or(cap, |t| t.min(cap));
        Ok(Self {
            endpoint,
            connect_timeout,
        })
    }
}

impl Drop for PgConnectionInner {
    /// br-asupersync-1wygbs: best-effort PostgreSQL Terminate frame
    /// before TCP shutdown. The previous shape only called
    /// `stream.shutdown(Both)`, which leaves session-scoped backend
    /// state (prepared statements, temp tables, advisory locks,
    /// idle-in-transaction state) live on the server until
    /// tcp_keepalive / idle_session_timeout fires (default
    /// minutes-to-hours). After 2-3 connection-drop cycles,
    /// pg_stat_activity / lock tables accumulate orphans.
    ///
    /// The fix sends the 5-byte Terminate message ([b'X', 0, 0, 0, 4])
    /// non-blocking before the shutdown. The write may fail (broken
    /// pipe, TLS, etc.), but every successful one prevents server-side
    /// leakage. TLS is intentionally NOT exercised here — encrypting
    /// the Terminate would require driving an async TLS handshake from
    /// inside Drop, which is impossible without blocking the calling
    /// thread on a runtime; for TLS the shutdown alone remains the
    /// current behaviour and the server still reclaims state via
    /// idle_session_timeout (slower but unavoidable in sync Drop).
    fn drop(&mut self) {
        if !self.closed {
            self.stream.try_send_terminate_frame();
            let _ = self.stream.shutdown(std::net::Shutdown::Both);
            self.closed = true;
        }
    }
}

#[cfg(any(test, feature = "test-internals"))]
fn test_cancel_target() -> CancelTarget {
    CancelTarget {
        endpoint: CancelEndpoint::Tcp(std::net::SocketAddr::from(([127, 0, 0, 1], 5432))),
        connect_timeout: std::time::Duration::from_millis(500),
    }
}

#[cfg(any(test, feature = "test-internals"))]
fn test_pg_connect_options() -> PgConnectOptions {
    PgConnectOptions {
        host: "127.0.0.1".to_string(),
        port: 5432,
        database: "testdb".to_string(),
        user: "postgres".to_string(),
        password: None,
        application_name: Some("asupersync-postgres-test".to_string()),
        connect_timeout: Some(std::time::Duration::from_secs(1)),
        ssl_mode: SslMode::Disable,
    }
}

/// An async PostgreSQL connection.
///
/// All operations integrate with [`Cx`] for cancellation and checkpointing.
///
/// [`Cx`]: crate::cx::Cx
pub struct PgConnection {
    /// Inner connection state.
    inner: PgConnectionInner,
    /// Identifies this logical connection even when its backend is replaced.
    /// Statement clones keep the allocation alive, so another connection can
    /// never inherit authority over an earlier connection's statement names.
    statement_origin: Arc<()>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PgOpenState {
    AlreadyOpen,
    Reconnected,
}

/// The acknowledgement required before a managed transaction changes state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PgTransactionControl {
    Begin,
    Commit,
    Rollback,
}

impl PgTransactionControl {
    const fn command_tag(self) -> &'static str {
        match self {
            Self::Begin => "BEGIN",
            Self::Commit => "COMMIT",
            Self::Rollback => "ROLLBACK",
        }
    }

    const fn ready_status(self) -> u8 {
        match self {
            Self::Begin => b'T',
            Self::Commit | Self::Rollback => b'I',
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum PgTransactionErrorPolicy {
    /// A synchronized server error remains usable for transaction retry.
    Resynchronize,
    /// Orphan cleanup cannot admit caller SQL after a refused rollback.
    Close,
}

/// Server metadata returned when a PostgreSQL `COPY ... FROM STDIN` command
/// enters COPY IN mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCopyInResponse {
    overall_format: Format,
    column_formats: Vec<Format>,
}

impl PgCopyInResponse {
    /// Overall COPY stream format requested by the backend.
    #[must_use]
    pub const fn overall_format(&self) -> Format {
        self.overall_format
    }

    /// Per-column COPY formats requested by the backend.
    #[must_use]
    pub fn column_formats(&self) -> &[Format] {
        &self.column_formats
    }
}

/// Summary returned after a `COPY ... FROM STDIN` stream completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCopyInComplete {
    affected_rows: u64,
    chunks_sent: u64,
    bytes_sent: u64,
    response: PgCopyInResponse,
}

impl PgCopyInComplete {
    /// Row count parsed from the backend `COPY n` command tag.
    #[must_use]
    pub const fn affected_rows(&self) -> u64 {
        self.affected_rows
    }

    /// Number of `CopyData` frames sent by the client.
    #[must_use]
    pub const fn chunks_sent(&self) -> u64 {
        self.chunks_sent
    }

    /// Total payload bytes sent across `CopyData` frames.
    #[must_use]
    pub const fn bytes_sent(&self) -> u64 {
        self.bytes_sent
    }

    /// COPY IN format metadata announced by the backend.
    #[must_use]
    pub const fn response(&self) -> &PgCopyInResponse {
        &self.response
    }
}

/// Active PostgreSQL `COPY ... FROM STDIN` stream.
///
/// The connection remains reserved until the stream is explicitly finished or
/// failed. Dropping an unfinished stream closes the connection to prevent a
/// later request from reusing a socket that is still in COPY mode.
#[derive(Debug)]
pub struct PgCopyIn<'a> {
    connection: &'a mut PgConnection,
    response: PgCopyInResponse,
    chunks_sent: u64,
    bytes_sent: u64,
    finished: bool,
}

/// Default maximum backend message body retained by a COPY OUT stream.
///
/// This is a per-message bound, not a limit on the complete export. Use
/// [`PgConnection::copy_out_with_buffer_limit`] for exports with larger rows.
pub const DEFAULT_MAX_COPY_OUT_MESSAGE_BYTES: usize = 1024 * 1024;

/// Format metadata for a PostgreSQL `COPY ... TO STDOUT` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCopyOutResponse {
    overall_format: Format,
    column_formats: Vec<Format>,
}

impl PgCopyOutResponse {
    /// Overall format announced by the backend.
    #[must_use]
    pub const fn overall_format(&self) -> Format {
        self.overall_format
    }

    /// Per-column formats announced by the backend.
    #[must_use]
    pub fn column_formats(&self) -> &[Format] {
        &self.column_formats
    }
}

/// Summary of a COPY OUT exchange that reached `ReadyForQuery` successfully.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCopyOutComplete {
    affected_rows: u64,
    chunks_received: u64,
    bytes_received: u64,
    response: PgCopyOutResponse,
}

impl PgCopyOutComplete {
    /// Row count in the backend's `COPY n` command tag.
    #[must_use]
    pub const fn affected_rows(&self) -> u64 {
        self.affected_rows
    }

    /// Number of received `CopyData` messages, including empty messages.
    #[must_use]
    pub const fn chunks_received(&self) -> u64 {
        self.chunks_received
    }

    /// Total payload bytes received, including chunks drained by `finish`.
    #[must_use]
    pub const fn bytes_received(&self) -> u64 {
        self.bytes_received
    }

    /// COPY OUT format metadata announced by the backend.
    #[must_use]
    pub const fn response(&self) -> &PgCopyOutResponse {
        &self.response
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PgCopyOutState {
    Data,
    CommandComplete,
    ReadyForQuery,
    ErrorDrain,
    Completed,
    Failed,
}

/// A bounded, caller-driven PostgreSQL `COPY ... TO STDOUT` stream.
///
/// The connection is exclusively borrowed while the export is active. Each
/// [`Self::next_chunk`] reads one `CopyData` payload; there is no background
/// reader or accumulated export buffer. Payloads are opaque bytes, including
/// binary COPY headers and trailers, rather than decoded query rows.
///
/// EOF is reported only after `CopyDone`, `CommandComplete`, and
/// `ReadyForQuery`. Dropping an unfinished stream closes the connection. A
/// server error preserves the connection only after its `ReadyForQuery` has
/// been read. Explicit cancellation sends the bounded PostgreSQL CancelRequest
/// and closes the connection, using the ordinary query cleanup path.
#[derive(Debug)]
pub struct PgCopyOut<'a> {
    connection: &'a mut PgConnection,
    response: PgCopyOutResponse,
    max_message_bytes: usize,
    chunks_received: u64,
    bytes_received: u64,
    affected_rows: Option<u64>,
    state: PgCopyOutState,
    pending_error: Option<PgError>,
    synchronized: bool,
}

impl fmt::Debug for PgConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConnection")
            .field("process_id", &self.inner.process_id)
            .field("closed", &self.inner.closed)
            .finish()
    }
}

#[inline]
fn cancelled_reason(cx: &Cx) -> CancelReason {
    cx.cancel_reason()
        .unwrap_or_else(|| CancelReason::user("cancelled"))
}

fn unexpected_backend_message(context: &str, msg_type: u8) -> PgError {
    let rendered = if msg_type.is_ascii_graphic() {
        format!("'{}'", char::from(msg_type))
    } else {
        format!("0x{msg_type:02X}")
    };
    PgError::Protocol(format!(
        "unexpected backend message in {context}: {rendered}"
    ))
}

fn row_returning_execute_error(api: &str, query_api: &str) -> PgError {
    PgError::Protocol(format!(
        "{api} cannot consume row-returning statements; use {query_api} instead"
    ))
}

#[inline]
fn cancelled_error(cx: &Cx) -> PgError {
    PgError::Cancelled(cancelled_reason(cx))
}

fn io_cancel_requested(cx: &Cx) -> bool {
    // A driverless request uses the process clock, even if the polling task
    // owns a virtual clock. Scope this override to the checkpoint so neither
    // the transport nor error classification borrows the wrong authority.
    let _caller = (!cx.has_timer()).then(|| Cx::set_current(Some(cx.clone())));
    cx.checkpoint().is_err()
}

/// Classify a zero-byte read from the peer.
///
/// `read_exact`'s in-poll cancel guard runs at the top of each poll, but the
/// `n == 0` check happens after the poll returns. Cancellation is set from
/// another thread (the deadline monitor, `cancel_with`), so it can land in that
/// window: the guard sees a live `cx`, the peer's hangup is observed, and the
/// EOF is reported as `Outcome::Err` even though a cancel was already pending.
/// Per the severity lattice (`Ok < Err < Cancelled < Panicked`), `Cancelled`
/// dominates and the caller should see 499, not 5xx (br-asupersync-xwanb4).
///
/// The downgrade is gated on cancellation *actually* being pending, mirroring
/// the established idiom in `src/transport/router.rs`. A peer that genuinely
/// hung up early with no cancel outstanding still reports `UnexpectedEof`; this
/// is not a license to suppress errors that happened before any cancel.
fn eof_or_cancelled(cx: &Cx) -> PgError {
    if io_cancel_requested(cx) {
        return cancelled_error(cx);
    }
    PgError::Io(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "unexpected end of stream",
    ))
}

fn io_or_cancelled(cx: &Cx, err: io::Error) -> PgError {
    // The ambient socket checkpoint can observe cancellation after our
    // explicit checkpoint passed. Preserve that signal as cancellation so
    // the connection still performs its server-side cancellation drain.
    if err.kind() == io::ErrorKind::Interrupted && io_cancel_requested(cx) {
        cancelled_error(cx)
    } else {
        PgError::Io(err)
    }
}

/// Owns exactly one cancellation-Waker registration on a `Cx` for the
/// lifetime of a socket poll loop.
///
/// The in-poll `cx.checkpoint()` guard only observes cancellation when the
/// task is polled. A read parked on a socket with no bytes arriving is never
/// polled again on its own, so an external `cancel_with` (the deadline
/// monitor, a sibling thread, a region cancel) used to be noticed only when
/// the server finally answered: the real-server suite measured `pg_sleep(30)`
/// running its full 30 s before `Outcome::Cancelled` surfaced. Registering the
/// task's Waker with the `Cx` makes the cancel wake the parked poll, after
/// which the checkpoint guard returns `PgError::Cancelled` and the connection's
/// I/O completion path sends `CancelRequest`. Same owned-token pattern as
/// the oneshot `RecvFuture`; a stale token from an earlier poll is refreshed
/// without allocation when the Waker is unchanged.
///
/// A separately supplied request context has not necessarily been admitted
/// as a runtime task, so its budget deadline has no automatic timer. Keep an
/// owned deadline wake on that context's actual clock, including when its
/// public time capability is restricted. Checkpoints still decide whether
/// cancellation is masked and when to acknowledge it.
struct CancelWakerGuard<'a> {
    cx: &'a Cx,
    token: Option<CancelWakerToken>,
    deadline: Option<crate::time::Sleep>,
}

impl<'a> CancelWakerGuard<'a> {
    fn new(cx: &'a Cx) -> Self {
        Self {
            cx,
            token: None,
            deadline: cx.budget_deadline_sleep(),
        }
    }

    fn refresh(&mut self, task_cx: &mut Context<'_>) {
        self.token = Some(self.cx.refresh_cancel_waker(self.token, task_cx.waker()));
        if self
            .deadline
            .as_mut()
            .is_some_and(|deadline| Pin::new(deadline).poll_deadline(task_cx).is_ready())
        {
            // An expired timer may be consumed under a mask. Retain the
            // cancellation registration so unmasking can wake the operation.
            self.deadline = None;
        }
    }

    fn is_cancelled(&self) -> bool {
        io_cancel_requested(self.cx)
    }
}

impl Drop for CancelWakerGuard<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

/// Read a complete buffer while preserving cancellation precedence at EOF.
///
/// Keeping the loop generic over the stream gives deterministic tests a narrow
/// seam for injecting cancellation from inside `poll_read`, after the guard has
/// run but before the empty-read classification below.
#[cfg(test)]
async fn read_exact_from<R>(cx: &Cx, stream: &mut R, buf: &mut [u8]) -> Result<(), PgError>
where
    R: AsyncRead + Unpin,
{
    let mut pos = 0;
    let mut cancel_wake = CancelWakerGuard::new(cx);
    while pos < buf.len() {
        let mut read_buf = ReadBuf::new(&mut buf[pos..]);
        std::future::poll_fn(|task_cx| {
            cancel_wake.refresh(task_cx);
            if cancel_wake.is_cancelled() {
                return Poll::Ready(Err(cancelled_error(cx)));
            }
            match Pin::new(&mut *stream).poll_read(task_cx, &mut read_buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(io_or_cancelled(cx, err))),
                Poll::Pending => Poll::Pending,
            }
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

const POSTGRES_PROTOCOL_VERSION_3_0: i32 = 196_608;
const MAX_BACKEND_MESSAGE_LEN: i32 = 64 * 1024 * 1024;
// Authentication messages are control-plane traffic. Keeping their wire bodies
// small prevents a peer from turning the generic 64 MiB data-frame allowance
// into a pre-authentication allocation attack.
const MAX_POSTGRES_AUTH_BODY_LEN: usize = 8 * 1024;
// These are local defensive ceilings, not RFC-wide SCRAM maxima. Native
// PostgreSQL emits challenges far below them (tens of bytes of nonce/salt).
const MAX_SCRAM_SERVER_FIRST_LEN: usize = 4 * 1024;
const MAX_SCRAM_SERVER_FINAL_LEN: usize = 2 * 1024;
const MAX_SCRAM_NONCE_LEN: usize = 256;
const MAX_SCRAM_SALT_LEN: usize = 64;
const MAX_SCRAM_SALT_B64_LEN: usize = 4 * ((MAX_SCRAM_SALT_LEN + 2) / 3);
const SCRAM_SHA256_LEN: usize = 32;
const SCRAM_HMAC_BLOCK_LEN: usize = 64;
// RFC 7677 and PostgreSQL use 4096 as the floor. Retain the existing
// compatibility ceiling, but make its work allocation-free and cooperative.
const MIN_SCRAM_PBKDF2_ITERATIONS: u32 = 4_096;
const MAX_SCRAM_PBKDF2_ITERATIONS: u32 = 600_000;
const SCRAM_PBKDF2_YIELD_INTERVAL: u32 = 1_024;
const MAX_NOTIFICATION_CHANNEL_NAME_BYTES: usize = 63;
const MAX_NOTIFICATION_PAYLOAD_BYTES: usize = 8_000;
/// Bounds on the ParameterStatus reports a connection keeps. PostgreSQL
/// reports about twenty parameters with short values; without a bound a
/// hostile server could grow the map while the connection idles.
const MAX_SERVER_PARAMETERS: usize = 256;
const MAX_SERVER_PARAMETER_BYTES: usize = 64 * 1024;
const COPY_TERMINAL_MASKED_POLLS: u32 = 64;

/// A PostgreSQL LISTEN/NOTIFY event, in server delivery order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgNotification {
    /// Process ID of the backend that sent the notification.
    pub process_id: i32,
    /// Channel on which the notification was sent.
    pub channel: String,
    /// Payload supplied to NOTIFY or `pg_notify`.
    pub payload: String,
}

type NotificationResponseFields = PgNotification;

/// An error from receiving PostgreSQL notifications.
#[derive(Debug)]
pub enum PgNotificationError {
    /// A connection or protocol failure. The connection is closed on failure.
    Database(PgError),
    /// Notifications were dropped after the retained FIFO prefix.
    ///
    /// The count saturates at `u64::MAX`. Calling `next` again resumes delivery.
    Overflow {
        /// Number of notifications dropped in this overflow episode.
        dropped: u64,
    },
}

impl fmt::Display for PgNotificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(err) => err.fmt(f),
            Self::Overflow { dropped } => write!(
                f,
                "PostgreSQL notification buffer overflow: {dropped} notifications dropped"
            ),
        }
    }
}

impl std::error::Error for PgNotificationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(err) => Some(err),
            Self::Overflow { .. } => None,
        }
    }
}

/// Default maximum number of retained PostgreSQL notifications per connection.
pub const DEFAULT_NOTIFICATION_CAPACITY: usize = 256;

struct NotificationBuffer {
    queue: VecDeque<PgNotification>,
    capacity: usize,
    dropped: u64,
}

impl Default for NotificationBuffer {
    fn default() -> Self {
        Self {
            queue: VecDeque::new(),
            capacity: DEFAULT_NOTIFICATION_CAPACITY,
            dropped: 0,
        }
    }
}

impl NotificationBuffer {
    fn push(&mut self, notification: PgNotification) {
        // Keep a contiguous prefix. Once a gap starts, do not append later
        // events until the consumer has observed that gap explicitly.
        if self.dropped != 0 || self.queue.len() >= self.capacity {
            self.dropped = self.dropped.saturating_add(1);
        } else {
            self.queue.push_back(notification);
        }
    }
}

/// Header and body progress belongs to the connection, never to a receive
/// future. Cancellation or dropping an idle receiver cannot lose frame bytes.
#[derive(Default)]
struct BackendFrame {
    header: [u8; 5],
    header_read: usize,
    body: Vec<u8>,
    body_read: usize,
    #[cfg(test)]
    pending_progress: Option<Arc<std::sync::atomic::AtomicUsize>>,
}

/// A borrowing notification receiver that drives an idle connection's socket.
///
/// Dropping this receiver leaves LISTEN subscriptions and buffered events in
/// place. Queries may run between borrows and retain interleaved notifications.
/// Finish any open transaction before waiting for delivery. Notifications are
/// not durable across disconnects, including a reconnect triggered by a query.
pub struct PgNotifications<'a> {
    connection: &'a mut PgConnection,
}

impl PgNotifications<'_> {
    /// Receive the next notification, waiting on the socket when necessary.
    ///
    /// Buffered events are returned in order, followed by an explicit overflow
    /// error if the bounded buffer dropped events. Cancellation takes precedence
    /// over dequeuing and preserves buffered events and partial frame progress.
    /// It neither sends CancelRequest nor closes an otherwise idle connection.
    /// A disconnected connection returns a database error; no automatic reconnect
    /// hides notifications lost while disconnected.
    pub async fn next(&mut self, cx: &Cx) -> Outcome<PgNotification, PgNotificationError> {
        // A resetting pool's next borrower must not receive the previous
        // borrower's notifications either.
        if self.connection.inner.pending_session_reset {
            match self.connection.reset_pooled_session(cx).await {
                Outcome::Ok(()) => {}
                Outcome::Err(err) => return Outcome::Err(PgNotificationError::Database(err)),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
        loop {
            if cx.checkpoint().is_err() {
                return Outcome::Cancelled(cancelled_reason(cx));
            }
            if let Some(notification) = self.connection.inner.notifications.queue.pop_front() {
                return Outcome::Ok(notification);
            }
            let dropped = std::mem::take(&mut self.connection.inner.notifications.dropped);
            if dropped != 0 {
                return Outcome::Err(PgNotificationError::Overflow { dropped });
            }
            if self.connection.inner.closed {
                return Outcome::Err(PgNotificationError::Database(PgError::ConnectionClosed));
            }
            let message = self
                .connection
                .read_message_buffered(cx, MAX_BACKEND_MESSAGE_LEN as usize - 4, "notification")
                .await;
            let (msg_type, data) = match message {
                Ok(message) => message,
                Err(PgError::Cancelled(reason)) => return Outcome::Cancelled(reason),
                Err(err) => {
                    self.connection.abort_in_flight_exchange();
                    return Outcome::Err(PgNotificationError::Database(err));
                }
            };
            let result = if msg_type == b'E' {
                match self.connection.parse_error_response(&data) {
                    Ok(err) | Err(err) => Err(err),
                }
            } else {
                match self
                    .connection
                    .handle_async_backend_message(msg_type, &data)
                {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(unexpected_backend_message("notification receive", msg_type)),
                    Err(err) => Err(err),
                }
            };
            if let Err(err) = result {
                self.connection.abort_in_flight_exchange();
                return Outcome::Err(PgNotificationError::Database(err));
            }
        }
    }
}

/// Structured `NotificationResponse` fields exposed only for fuzz/test seams.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FuzzNotificationResponse {
    /// Backend process ID that sent the notification.
    pub process_id: i32,
    /// Notification channel name.
    pub channel: String,
    /// Notification payload.
    pub payload: String,
}

#[cfg(feature = "test-internals")]
impl From<NotificationResponseFields> for FuzzNotificationResponse {
    fn from(fields: NotificationResponseFields) -> Self {
        Self {
            process_id: fields.process_id,
            channel: fields.channel,
            payload: fields.payload,
        }
    }
}

fn backend_message_body_len(len_i32: i32) -> Result<usize, PgError> {
    // Practical PostgreSQL message limit. The protocol allows up to 2 GiB
    // but legitimate messages rarely exceed a few tens of MiB even for large
    // COPY batches. Capping at 64 MiB prevents a malicious peer (or MitM on
    // an unencrypted connection) from forcing a multi-GiB allocation with a
    // single 5-byte header.
    if !(4..=MAX_BACKEND_MESSAGE_LEN).contains(&len_i32) {
        return Err(PgError::Protocol(format!(
            "invalid message length: {len_i32}"
        )));
    }
    Ok(len_i32 as usize - 4)
}

#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn test_backend_message_body_len(len_i32: i32) -> Result<usize, PgError> {
    backend_message_body_len(len_i32)
}

#[cfg(any(test, feature = "test-internals"))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct PgStartupMessage {
    protocol_version: i32,
    parameters: BTreeMap<String, String>,
}

#[cfg(any(test, feature = "test-internals"))]
fn parse_startup_message(frame: &[u8]) -> Result<PgStartupMessage, PgError> {
    if frame.len() < 8 {
        return Err(PgError::Protocol("startup message too short".to_string()));
    }

    let len_i32 = i32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let body_len = backend_message_body_len(len_i32)?;
    let declared_len = body_len
        .checked_add(4)
        .ok_or_else(|| PgError::Protocol("startup message length overflow".to_string()))?;
    if frame.len() != declared_len {
        return Err(PgError::Protocol(format!(
            "startup message length mismatch: declared {declared_len}, actual {}",
            frame.len()
        )));
    }

    let mut reader = MessageReader::new(&frame[4..]);
    let protocol_version = reader.read_i32()?;
    if protocol_version != POSTGRES_PROTOCOL_VERSION_3_0 {
        return Err(PgError::Protocol(format!(
            "unsupported startup protocol version: {protocol_version}"
        )));
    }

    let mut parameters = BTreeMap::new();
    loop {
        if reader.remaining() == 0 {
            return Err(PgError::Protocol(
                "startup parameter list missing terminator".to_string(),
            ));
        }
        if reader.data[reader.pos] == 0 {
            reader.pos += 1;
            reader.ensure_consumed("StartupMessage")?;
            break;
        }

        let name = reader.read_cstring()?;
        validate_startup_parameter_name(name)?;
        if reader.remaining() == 0 {
            return Err(PgError::Protocol(format!(
                "startup parameter {name:?} missing value"
            )));
        }

        let value = reader.read_cstring()?;
        if parameters
            .insert(name.to_string(), value.to_string())
            .is_some()
        {
            return Err(PgError::Protocol(format!(
                "duplicate startup parameter: {name}"
            )));
        }
    }

    match parameters.get("user") {
        Some(user) if !user.is_empty() => Ok(PgStartupMessage {
            protocol_version,
            parameters,
        }),
        Some(_) => Err(PgError::Protocol(
            "startup parameter user cannot be empty".to_string(),
        )),
        None => Err(PgError::Protocol(
            "startup message missing required user parameter".to_string(),
        )),
    }
}

#[cfg(any(test, feature = "test-internals"))]
fn validate_startup_parameter_name(name: &str) -> Result<(), PgError> {
    if name.is_empty() {
        return Err(PgError::Protocol(
            "startup parameter name cannot be empty".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
    {
        return Err(PgError::Protocol(format!(
            "invalid startup parameter name: {name:?}"
        )));
    }
    Ok(())
}

fn validate_notification_channel_name(channel: &str) -> Result<(), PgError> {
    if channel.is_empty() {
        return Err(PgError::Protocol(
            "notification channel name cannot be empty".to_string(),
        ));
    }
    if channel.len() > MAX_NOTIFICATION_CHANNEL_NAME_BYTES {
        return Err(PgError::Protocol(format!(
            "notification channel name exceeds PostgreSQL {}-byte limit: {} bytes",
            MAX_NOTIFICATION_CHANNEL_NAME_BYTES,
            channel.len()
        )));
    }
    if channel.contains('\0') {
        return Err(PgError::Protocol(
            "notification channel name cannot contain NUL bytes".to_string(),
        ));
    }
    if channel.starts_with('.') || channel.ends_with('.') || channel.contains("..") {
        return Err(PgError::Protocol(
            "notification channel name must not contain empty path segments".to_string(),
        ));
    }
    if !channel
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        return Err(PgError::Protocol(
            "notification channel name may contain only ASCII letters, digits, underscores, and dots"
                .to_string(),
        ));
    }
    Ok(())
}

fn validate_notification_payload(payload: &str) -> Result<(), PgError> {
    if payload.len() > MAX_NOTIFICATION_PAYLOAD_BYTES {
        return Err(PgError::Protocol(format!(
            "notification payload exceeds PostgreSQL default {}-byte limit: {} bytes",
            MAX_NOTIFICATION_PAYLOAD_BYTES,
            payload.len()
        )));
    }
    Ok(())
}

fn quote_postgres_identifier(identifier: &str) -> String {
    // Calculate capacity with overflow protection for quoted identifier
    let mut quoted = String::with_capacity(identifier.len().saturating_add(2));
    quoted.push('"');
    for ch in identifier.chars() {
        if ch == '"' {
            quoted.push('"');
        }
        quoted.push(ch);
    }
    quoted.push('"');
    quoted
}

fn build_listen_sql(channel: &str) -> Result<String, PgError> {
    validate_notification_channel_name(channel)?;
    Ok(format!("LISTEN {}", quote_postgres_identifier(channel)))
}

fn build_unlisten_sql(channel: &str) -> Result<String, PgError> {
    validate_notification_channel_name(channel)?;
    Ok(format!("UNLISTEN {}", quote_postgres_identifier(channel)))
}

#[inline]
fn outcome_from_error<T>(err: PgError) -> Outcome<T, PgError> {
    match err {
        PgError::Cancelled(reason) => Outcome::Cancelled(reason),
        other => Outcome::Err(other),
    }
}

impl PgConnection {
    #[inline]
    fn abort_in_flight_exchange(&mut self) {
        let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
        self.inner.closed = true;
    }

    /// Sends a PostgreSQL `CancelRequest` frame on a fresh plain-TCP socket,
    /// awaited to completion
    /// (br-asupersync-server-stack-hardening-eeexl1.1.2; previously a
    /// detached fire-and-forget thread under br-asupersync-gvkj1r).
    ///
    /// Per the PG protocol (PG docs §53.2.7), cancellation of an in-flight
    /// query is signalled by opening a *separate* TCP connection to the
    /// same server and writing a 16-byte `CancelRequest` frame containing
    /// the target backend's process ID and cancellation key (both received
    /// in the original connection's `BackendKeyData` (`b'K'`) message).
    /// The server then sends `SIGINT` to the worker handling the cancelled
    /// query, which causes a quick rollback. Without this signal, just
    /// closing the original TCP socket leaves the server unaware — it may
    /// continue executing the query (holding locks, burning CPU) until it
    /// notices the closed socket on its next write attempt.
    ///
    /// Returns the failure stage plus error so the drain path can log the
    /// connection-close fallback distinctly. The entire exchange, including
    /// connecting to the captured endpoint and writing the frame, is bounded by
    /// [`CancelTarget::connect_timeout`] (clamped to 500ms at capture time).
    /// TLS is intentionally not negotiated: the CancelRequest
    /// exchange is defined pre-TLS in the protocol and carries only the
    /// `(process_id, secret_key)` pair issued by BackendKeyData.
    ///
    /// This future has no explicit `Cx` checkpoints. Its caller masks the
    /// ambient socket checkpoints during the bounded drain, allowing the
    /// side connection to make progress after the query was cancelled.
    async fn send_cancel_request(
        target: CancelTarget,
        process_id: i32,
        secret_key: i32,
    ) -> Result<(), (&'static str, std::io::Error)> {
        crate::time::timeout(
            crate::time::wall_now(),
            target.connect_timeout,
            Self::send_cancel_request_payload(target, process_id, secret_key),
        )
        .await
        .unwrap_or_else(|_| {
            Err((
                "timeout",
                io::Error::new(io::ErrorKind::TimedOut, "cancel-request exchange timed out"),
            ))
        })
    }

    async fn send_cancel_request_payload(
        target: CancelTarget,
        process_id: i32,
        secret_key: i32,
    ) -> Result<(), (&'static str, std::io::Error)> {
        match target.endpoint {
            CancelEndpoint::Tcp(address) => {
                let stream = TcpStream::connect_timeout(address, target.connect_timeout)
                    .await
                    .map_err(|err| ("connect", err))?;
                Self::write_cancel_request(stream, process_id, secret_key).await
            }
            #[cfg(unix)]
            CancelEndpoint::Unix(path) => {
                let stream = crate::net::unix::UnixStream::connect(&path)
                    .await
                    .map_err(|err| ("connect", err))?;
                Self::write_cancel_request(stream, process_id, secret_key).await
            }
        }
    }

    async fn write_cancel_request<S: AsyncWrite + Unpin + CancelRequestSocket>(
        mut stream: S,
        process_id: i32,
        secret_key: i32,
    ) -> Result<(), (&'static str, std::io::Error)> {
        // CancelRequest frame, all big-endian:
        //   length          = 16  (i32)
        //   request_code    = 80877102  (i32, magic per protocol)
        //   process_id      = i32 (from BackendKeyData)
        //   secret_key      = i32 (from BackendKeyData)
        let mut frame = [0u8; 16];
        frame[0..4].copy_from_slice(&16i32.to_be_bytes());
        frame[4..8].copy_from_slice(&80_877_102i32.to_be_bytes());
        frame[8..12].copy_from_slice(&process_id.to_be_bytes());
        frame[12..16].copy_from_slice(&secret_key.to_be_bytes());

        let mut written = 0usize;
        while written < frame.len() {
            let n = std::future::poll_fn(|task_cx| {
                Pin::new(&mut stream).poll_write(task_cx, &frame[written..])
            })
            .await
            .map_err(|err| ("write", err))?;
            if n == 0 {
                return Err((
                    "write",
                    std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "cancel-request socket accepted 0 bytes",
                    ),
                ));
            }
            written += n;
        }
        stream.shutdown_both();
        Ok(())
    }

    /// br-asupersync-server-stack-hardening-eeexl1.1.2: deliver the
    /// `CancelRequest` inside the drain phase, returning only once delivery
    /// completed or the connection-close fallback was taken. Every exit is
    /// logged distinctly so operators can tell "server told to abort" from
    /// "only the client socket was torn down".
    async fn wire_cancel_in_drain(&mut self, cx: &Cx) {
        const MASKED_WIRE_CANCEL_POLLS: u32 = 4096;

        // No backend identity yet (e.g. cancel during pre-startup
        // exchange) → nothing the server can match this cancel against.
        if self.inner.process_id == 0 && self.inner.secret_key == 0 {
            cx.trace(
                "client.wire_cancel proto=postgres outcome=skipped reason=no_backend_key \
                 fallback=connection_close",
            );
            return;
        }
        let target = self.inner.cancel_target.clone();
        let process_id = self.inner.process_id;
        let secret_key = self.inner.secret_key;
        // TcpStream checks the ambient context even when no Cx is passed to
        // its methods. Mask that context only while polling the bounded
        // cleanup, otherwise it rejects the CancelRequest's own connect/write.
        let ambient = Cx::current();
        let drain_cx = ambient.as_ref().unwrap_or(cx);
        let result = crate::combinator::commit_section(
            drain_cx,
            MASKED_WIRE_CANCEL_POLLS,
            Self::send_cancel_request(target, process_id, secret_key),
        )
        .await;
        match result {
            Ok(()) => cx.trace(&format!(
                "client.wire_cancel proto=postgres outcome=sent process_id={process_id}"
            )),
            Err((stage, err)) => cx.trace(&format!(
                "client.wire_cancel proto=postgres outcome=send_failed stage={stage} \
                 fallback=connection_close err={err}"
            )),
        }
    }

    #[inline]
    fn fail_in_flight<T>(&mut self, err: PgError) -> Outcome<T, PgError> {
        self.abort_in_flight_exchange();
        outcome_from_error(err)
    }

    /// Cancellation can be observed inside a parked read/write/flush rather
    /// than by the enclosing response loop. Deliver the server-side cancel
    /// before returning that error, so every protocol path shares the same
    /// cleanup ordering (br-asupersync-bi2462.110).
    async fn finish_io_result<T>(
        &mut self,
        cx: &Cx,
        result: Result<T, PgError>,
    ) -> Result<T, PgError> {
        if matches!(&result, Err(PgError::Cancelled(_))) {
            self.wire_cancel_in_drain(cx).await;
            self.abort_in_flight_exchange();
        }
        result
    }

    async fn ensure_open_for_request(&mut self, cx: &Cx) -> Outcome<PgOpenState, PgError> {
        if self.inner.pending_session_reset {
            // Once per checkout from a resetting pool. Erased, or every query repeats its `Send` proof.
            match erase_send(self.reset_pooled_session(cx)).await {
                Outcome::Ok(()) => {}
                Outcome::Err(err) => return Outcome::Err(err),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
        if !self.inner.closed {
            return Outcome::Ok(PgOpenState::AlreadyOpen);
        }
        self.reconnect_idle(cx).await
    }

    /// `DISCARD ALL` for a connection a resetting pool handed out again:
    /// session settings (including `set_config` values and the role),
    /// temporary tables, `LISTEN` registrations, session advisory locks, open
    /// cursors and prepared statements all end with the previous borrower.
    /// The client forgets what DISCARD removed: prepared statements (held
    /// handles re-prepare on use), subscriptions, buffered notifications and
    /// the applied `statement_timeout`. A connection that is closed needs no
    /// DISCARD: its transparent reconnect opens a fresh session, and it no
    /// longer replays the previous borrower's `LISTEN` channels.
    async fn reset_pooled_session(&mut self, cx: &Cx) -> Outcome<(), PgError> {
        if !self.inner.closed {
            // The minimal simple-Query exchange, which deliberately skips the
            // command-tag reactions (DISCARD would otherwise mark this
            // connection for discard).
            // Neither checkout validation nor reset_and_return supplies a
            // deadline to the manager. Bound this maintenance exchange even
            // when the borrower has an unbounded Cx, so a silent backend
            // cannot retain the pool slot indefinitely (br-asupersync-qml5yb).
            let bound = self
                .inner
                .options
                .connect_timeout
                .unwrap_or(self.inner.tls_options.connect_timeout_duration());
            let result = match crate::time::timeout(
                cx.now(),
                bound,
                self.run_managed_statement_timeout_set(cx, "DISCARD ALL"),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    // Expiry can win without repolling the socket. Close it
                    // before returning and keep the reset pending: a partial
                    // DISCARD must never reach another borrower.
                    self.abort_in_flight_exchange();
                    if cx.checkpoint().is_err() {
                        Outcome::Cancelled(cancelled_reason(cx))
                    } else {
                        Outcome::Err(PgError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "PostgreSQL pool session reset timed out",
                        )))
                    }
                }
            };
            match result {
                Outcome::Ok(()) => {}
                other => return other,
            }
        }
        // Includes notifications that arrived during the DISCARD exchange.
        self.inner.subscribed_channels.clear();
        self.inner.notifications = NotificationBuffer::default();
        if self.inner.closed {
            self.inner.pending_session_reset = false;
            return Outcome::Ok(());
        }
        // The server deallocated every prepared statement: forget them
        // without sending DEALLOCATE, and make held handles re-prepare.
        let _ = self.inner.prepared_cache.clear_returning_names();
        self.inner.deallocate_retry_queue.clear();
        self.inner.session_generation = self.inner.session_generation.wrapping_add(1);
        self.inner.applied_statement_timeout_ms = None;
        self.inner.statement_timeout_uncertain = false;
        self.inner.statement_timeout_set_in_block = false;
        self.inner.pending_session_reset = false;
        Outcome::Ok(())
    }

    async fn reconnect_idle(&mut self, cx: &Cx) -> Outcome<PgOpenState, PgError> {
        if self.inner.explicitly_closed
            || self.inner.transaction_status != b'I'
            || self.inner.needs_rollback
            || self.inner.needs_discard
        {
            return Outcome::Err(PgError::ConnectionClosed);
        }

        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(cancelled_reason(cx));
        }

        let options = self.inner.options.clone();
        let tls_options = self.inner.tls_options.clone();
        let max_result_rows = self.inner.max_result_rows;
        let statement_timeout_override = self.inner.statement_timeout_override;
        let subscribed_channels = self.inner.subscribed_channels.clone();

        let mut fresh = match Self::connect_with_tls_options(cx, options, tls_options).await {
            Outcome::Ok(conn) => conn,
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        fresh.inner.max_result_rows = max_result_rows;
        // A caller's statement-timeout bound outlives the socket. The fresh
        // session has applied none, so the next request re-sends the SET.
        fresh.inner.statement_timeout_override = statement_timeout_override;
        fresh.inner.subscribed_channels = subscribed_channels.clone();

        for channel in &subscribed_channels {
            let sql = match build_listen_sql(channel) {
                Ok(sql) => sql,
                Err(err) => return Outcome::Err(err),
            };
            match fresh.execute_unchecked_on_open(cx, &sql).await {
                Outcome::Ok(_) => {}
                Outcome::Err(err) => return Outcome::Err(err),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }

        let PgConnection { inner, .. } = fresh;
        let mut inner = inner;
        // Statement names keep counting, and handles prepared before this
        // reconnect are recognised as stale (see `session_generation`).
        inner.next_stmt_id = self.inner.next_stmt_id;
        inner.session_generation = self.inner.session_generation.wrapping_add(1);
        let fresh_notifications = std::mem::take(&mut inner.notifications);
        inner.notifications = std::mem::take(&mut self.inner.notifications);
        for notification in fresh_notifications.queue {
            inner.notifications.push(notification);
        }
        inner.notifications.dropped = inner
            .notifications
            .dropped
            .saturating_add(fresh_notifications.dropped);
        self.inner = inner;
        Outcome::Ok(PgOpenState::Reconnected)
    }

    #[inline]
    async fn ensure_no_orphaned_transaction(&mut self, cx: &Cx) -> Outcome<(), PgError> {
        if !self.inner.needs_rollback {
            return Outcome::Ok(());
        }
        // Boxed, because every request passes here and hardly one of them has a debt.
        match erase_send(self.clear_orphaned_transaction(cx)).await {
            Ok(()) => Outcome::Ok(()),
            Err(err) => outcome_from_error(err),
        }
    }

    fn handle_parameter_status(&mut self, data: &[u8]) -> Result<(), PgError> {
        let mut reader = MessageReader::new(data);
        let name = reader.read_cstring()?.to_string();
        let value = reader.read_cstring()?.to_string();
        reader.ensure_consumed("ParameterStatus")?;
        let bytes = name.len().saturating_add(value.len());
        if bytes > MAX_SERVER_PARAMETER_BYTES
            || (self.inner.parameters.len() >= MAX_SERVER_PARAMETERS
                && !self.inner.parameters.contains_key(&name))
        {
            return Err(PgError::Protocol(format!(
                "ParameterStatus of {bytes} bytes exceeds the client's bounds \
                 ({} parameters kept)",
                self.inner.parameters.len()
            )));
        }
        self.inner.parameters.insert(name, value);
        Ok(())
    }

    fn parse_notification_response_fields(
        data: &[u8],
    ) -> Result<NotificationResponseFields, PgError> {
        let mut reader = MessageReader::new(data);
        let process_id = reader.read_i32()?;
        let channel = reader.read_cstring()?.to_string();
        validate_notification_channel_name(&channel)?;
        let payload = reader.read_cstring()?.to_string();
        validate_notification_payload(&payload)?;
        reader.ensure_consumed("NotificationResponse")?;
        Ok(NotificationResponseFields {
            process_id,
            channel,
            payload,
        })
    }

    fn handle_notification_response(&mut self, data: &[u8]) -> Result<(), PgError> {
        let fields = Self::parse_notification_response_fields(data)?;
        self.inner.notifications.push(fields);
        Ok(())
    }

    fn handle_ready_for_query(&mut self, data: &[u8]) -> Result<(), PgError> {
        let status = Self::parse_ready_for_query_transaction_status(data)?;
        // A SET inside a transaction block is kept if the block commits and
        // undone if it rolls back, so the cached value is no longer known.
        if status == b'I' && self.inner.statement_timeout_set_in_block {
            self.inner.statement_timeout_set_in_block = false;
            self.inner.statement_timeout_uncertain = true;
        }
        self.inner.transaction_status = status;
        Ok(())
    }

    fn parse_ready_for_query_transaction_status(data: &[u8]) -> Result<u8, PgError> {
        match data {
            [status @ (b'I' | b'T' | b'E')] => Ok(*status),
            [status] => Err(PgError::Protocol(format!(
                "invalid ReadyForQuery transaction state byte: 0x{status:02X}"
            ))),
            _ => Err(PgError::Protocol(format!(
                "ReadyForQuery requires exactly 1 status byte, got {}",
                data.len()
            ))),
        }
    }

    fn handle_async_backend_message(&mut self, msg_type: u8, data: &[u8]) -> Result<bool, PgError> {
        match msg_type {
            b'N' => {
                self.parse_notice_response(data)?;
                Ok(true)
            }
            b'S' => {
                self.handle_parameter_status(data)?;
                Ok(true)
            }
            b'A' => {
                self.handle_notification_response(data)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn connect_tcp_with<F, Fut>(
        options: &PgConnectOptions,
        connect: F,
    ) -> Result<TcpStream, PgError>
    where
        F: FnOnce(String, Option<std::time::Duration>) -> Fut,
        Fut: std::future::Future<Output = io::Result<TcpStream>>,
    {
        let addr = format!("{}:{}", options.host, options.port);
        connect(addr, options.connect_timeout)
            .await
            .map_err(PgError::Io)
    }

    #[cfg(unix)]
    async fn connect_unix(path: &std::path::Path) -> Result<PgStream, PgError> {
        crate::net::unix::UnixStream::connect(path)
            .await
            .map(PgStream::Unix)
            .map_err(PgError::Io)
    }

    #[cfg(not(unix))]
    async fn connect_unix(_path: &std::path::Path) -> Result<PgStream, PgError> {
        Err(PgError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "Unix-domain sockets are not supported on this platform",
        )))
    }

    async fn connect_tcp(options: &PgConnectOptions) -> Result<TcpStream, PgError> {
        Self::connect_tcp_with(options, |addr, timeout| async move {
            if let Some(timeout) = timeout {
                TcpStream::connect_timeout(addr, timeout).await
            } else {
                TcpStream::connect(addr).await
            }
        })
        .await
        .map(TcpStream::without_nagle)
    }

    /// Connect to a PostgreSQL database.
    ///
    /// # Cancellation
    ///
    /// Cancellation wakes DNS, TCP, TLS, and authentication waits and drops
    /// incomplete transports. `connect_timeout` bounds the entire connection
    /// setup once; its default is thirty seconds. TLS additionally has a
    /// ten-second bound, configurable through [`Self::connect_with_tls_options`].
    pub async fn connect(cx: &Cx, url: &str) -> Outcome<Self, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(cancelled_reason(cx));
        }

        let (options, tls) = match PgConnectOptions::parse_with_tls(url) {
            Ok(opts) => opts,
            Err(e) => return Outcome::Err(e),
        };

        Self::connect_with_tls_options(cx, options, tls).await
    }

    /// Connect with explicit options.
    pub async fn connect_with_options(
        cx: &Cx,
        options: PgConnectOptions,
    ) -> Outcome<Self, PgError> {
        Self::connect_with_tls_options(cx, options, PgTlsOptions::default()).await
    }

    /// Connect with explicit CA trust, certificate verification, and TLS bounds.
    ///
    /// Selecting a verification mode with [`PgTlsOptions::verification`] requires
    /// TLS even if the legacy options specify `Prefer` or `Disable`. Cancellation
    /// and expiry drop the incomplete transport before returning. The TLS bound
    /// covers SSLRequest through the completed handshake. A separate whole-connect
    /// deadline covers DNS through ReadyForQuery and does not restart between
    /// stages. Synchronous CA-file loading cannot be preempted within a poll.
    pub async fn connect_with_tls_options(
        cx: &Cx,
        options: PgConnectOptions,
        tls: PgTlsOptions,
    ) -> Outcome<Self, PgError> {
        Self::connect_with_startup_mode(cx, options, tls, false).await
    }

    // A dedicated replication connection uses the existing transport, trust,
    // authentication, and connect deadline path without changing the public,
    // exhaustive PgConnectOptions struct or normal connection startup.
    async fn connect_with_startup_mode(
        cx: &Cx,
        options: PgConnectOptions,
        tls: PgTlsOptions,
        logical_replication: bool,
    ) -> Outcome<Self, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(cancelled_reason(cx));
        }
        let duration = options
            .connect_timeout
            .unwrap_or(tls.connect_timeout_duration());
        let now = crate::time::wall_now();
        let mut deadline = std::pin::pin!(crate::time::Sleep::after(now, duration));
        let mut connect = erase_send(Self::connect_with_tls_options_inner(
            cx,
            options,
            tls,
            logical_replication,
        ));
        let mut cancel_wake = CancelWakerGuard::new(cx);
        std::future::poll_fn(|task_cx| {
            cancel_wake.refresh(task_cx);
            if cancel_wake.is_cancelled() {
                return Poll::Ready(Outcome::Cancelled(cancelled_reason(cx)));
            }
            if deadline.as_mut().poll_deadline(task_cx).is_ready() {
                return Poll::Ready(Outcome::Err(PgError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PostgreSQL connection setup timed out",
                ))));
            }
            let result = connect.as_mut().poll(task_cx);
            if cancel_wake.is_cancelled() {
                Poll::Ready(Outcome::Cancelled(cancelled_reason(cx)))
            } else {
                result
            }
        })
        .await
    }

    async fn connect_with_tls_options_inner(
        cx: &Cx,
        mut options: PgConnectOptions,
        tls: PgTlsOptions,
        logical_replication: bool,
    ) -> Outcome<Self, PgError> {
        if tls.requires_tls() {
            options.ssl_mode = SslMode::Require;
        }

        #[cfg(feature = "tls")]
        let connector = if options.ssl_mode == SslMode::Disable {
            None
        } else {
            // Prepare trust before the TLS deadline. Defer any trust error
            // until the server accepts TLS so legacy Prefer still permits a
            // plaintext server to decline TLS when no roots are installed.
            Some(Self::build_postgres_tls_connector(&tls))
        };
        #[cfg(not(feature = "tls"))]
        if options.ssl_mode == SslMode::Require {
            return Outcome::Err(PgError::Tls(
                "TLS required but the `tls` feature is not enabled".into(),
            ));
        }

        // A host that is an absolute path names the directory of a Unix-domain
        // socket, as in libpq. TLS settings do not apply to it.
        let stream = if let Some(path) = unix_socket_path(&options.host, options.port) {
            match Self::connect_unix(&path).await {
                Ok(stream) => stream,
                Err(PgError::Io(error)) => return outcome_from_error(io_or_cancelled(cx, error)),
                Err(error) => return Outcome::Err(error),
            }
        } else {
            let tcp_stream = match Self::connect_tcp(&options).await {
                Ok(stream) => stream,
                Err(PgError::Io(error)) => return outcome_from_error(io_or_cancelled(cx, error)),
                Err(error) => return Outcome::Err(error),
            };

            // TLS negotiation based on ssl_mode
            match options.ssl_mode {
                SslMode::Disable => PgStream::Plain(tcp_stream),
                #[cfg(feature = "tls")]
                SslMode::Prefer | SslMode::Require => {
                    match Self::negotiate_tls(
                        cx,
                        tcp_stream,
                        &options,
                        &tls,
                        connector.expect("TLS connector was configured"),
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(PgError::Cancelled(reason)) => return Outcome::Cancelled(reason),
                        Err(e) => return outcome_from_error(e),
                    }
                }
                #[cfg(not(feature = "tls"))]
                SslMode::Require => {
                    return Outcome::Err(PgError::Tls(
                        "TLS required but the `tls` feature is not enabled".into(),
                    ));
                }
                #[cfg(not(feature = "tls"))]
                SslMode::Prefer => PgStream::Plain(tcp_stream),
            }
        };

        let cancel_target = match CancelTarget::from_connected_stream(&options, &stream) {
            Ok(target) => target,
            Err(PgError::Io(error)) => return outcome_from_error(io_or_cancelled(cx, error)),
            Err(error) => return Outcome::Err(error),
        };
        let mut conn = Self {
            statement_origin: Arc::new(()),
            inner: PgConnectionInner {
                stream,
                options: options.clone(),
                tls_options: tls,
                process_id: 0,
                secret_key: 0,
                cancel_target,
                parameters: BTreeMap::new(),
                transaction_status: b'I', // Idle
                closed: false,
                explicitly_closed: false,
                needs_rollback: false,
                needs_discard: false,
                next_stmt_id: 0,
                session_generation: 0,
                max_result_rows: DEFAULT_MAX_RESULT_ROWS,
                prepared_cache: PreparedStatementCache::new(DEFAULT_MAX_PREPARED_STATEMENTS),
                deallocate_retry_queue: VecDeque::new(),
                consecutive_deallocate_failures: 0,
                unhealthy: false,
                subscribed_channels: BTreeSet::new(),
                notifications: NotificationBuffer::default(),
                backend_frame: BackendFrame::default(),
                statement_timeout_override: None,
                applied_statement_timeout_ms: None,
                statement_timeout_uncertain: false,
                statement_timeout_set_in_block: false,
                pending_session_reset: false,
                last_exchange_at: cx.now(),
            },
        };

        // Send startup message
        if let Err(e) = conn.send_startup(cx, &options, logical_replication).await {
            return outcome_from_error(e);
        }

        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(cancelled_reason(cx));
        }

        // Handle authentication
        if let Err(e) = conn.authenticate(cx, &options).await {
            return match e {
                PgError::Cancelled(reason) => Outcome::Cancelled(reason),
                other => Outcome::Err(other),
            };
        }

        // Wait for ReadyForQuery
        if let Err(e) = conn.wait_for_ready(cx).await {
            return match e {
                PgError::Cancelled(reason) => Outcome::Cancelled(reason),
                other => Outcome::Err(other),
            };
        }

        Outcome::Ok(conn)
    }

    async fn cancel_in_flight<T>(&mut self, cx: &Cx) -> Outcome<T, PgError> {
        // Tell the server to abort the in-flight query via PostgreSQL's
        // CancelRequest protocol BEFORE we tear down the original socket.
        // Sending the cancel after the original close would still work, but
        // doing it first lets the server's SIGINT race the close-induced
        // read failure and minimizes the window in which the server keeps
        // holding locks for a query no one is listening for.
        // (br-asupersync-gvkj1r)
        //
        // br-asupersync-server-stack-hardening-eeexl1.1.2: the delivery is
        // awaited — this drain step resolves only after the CancelRequest
        // completed (or its connection-close fallback was logged), so a
        // caller observing `Outcome::Cancelled` knows the server-side abort
        // signal is no longer merely "scheduled".
        self.wire_cancel_in_drain(cx).await;

        // Once a caller cancels mid-flight we can't safely continue decoding
        // protocol messages for subsequent operations, so close this connection.
        self.abort_in_flight_exchange();
        Outcome::Cancelled(cancelled_reason(cx))
    }

    /// Negotiate TLS with the PostgreSQL server.
    ///
    /// Sends the 8-byte SSLRequest message and reads a single-byte response:
    /// - `S`: server accepts TLS — upgrade via `TlsConnector`.
    /// - `N`: server refuses TLS.
    #[cfg(feature = "tls")]
    async fn negotiate_tls(
        cx: &Cx,
        tcp: TcpStream,
        options: &PgConnectOptions,
        tls: &PgTlsOptions,
        connector: Result<TlsConnector, PgError>,
    ) -> Result<PgStream, PgError> {
        use std::future::Future;

        let duration = options
            .connect_timeout
            .map_or(tls.handshake_timeout_duration(), |timeout| {
                timeout.min(tls.handshake_timeout_duration())
            });
        // Sleep uses the polling runtime's clock. The explicit owner Cx may be
        // a separately cancelled context and supplies cancellation independently.
        let now = Cx::current()
            .and_then(|current| current.timer_driver())
            .map_or_else(crate::time::wall_now, |driver| driver.now());
        let mut deadline = std::pin::pin!(crate::time::Sleep::after(now, duration));
        let mut exchange =
            std::pin::pin!(Self::negotiate_tls_exchange(cx, tcp, options, connector));
        let mut cancel_wake = CancelWakerGuard::new(cx);
        std::future::poll_fn(|task_cx| {
            cancel_wake.refresh(task_cx);
            if cancel_wake.is_cancelled() {
                return Poll::Ready(Err(cancelled_error(cx)));
            }
            if deadline.as_mut().poll_deadline(task_cx).is_ready() {
                return Poll::Ready(Err(PgError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "PostgreSQL TLS negotiation timed out",
                ))));
            }
            let result = exchange.as_mut().poll(task_cx);
            // An ambient socket can observe cancellation inside this poll.
            // Keep owner cancellation attributed as Cancelled, including when
            // rustls wraps an Interrupted error in its TLS error type.
            if cancel_wake.is_cancelled() {
                Poll::Ready(Err(cancelled_error(cx)))
            } else {
                result
            }
        })
        .await
    }

    #[cfg(feature = "tls")]
    async fn negotiate_tls_exchange(
        cx: &Cx,
        mut tcp: TcpStream,
        options: &PgConnectOptions,
        connector: Result<TlsConnector, PgError>,
    ) -> Result<PgStream, PgError> {
        // SSLRequest message: 8 bytes total
        //   4 bytes: message length (8, including self)
        //   4 bytes: SSL request code 80877103
        let ssl_request: [u8; 8] = {
            let len = 8i32.to_be_bytes();
            let code = 80_877_103i32.to_be_bytes();
            [
                len[0], len[1], len[2], len[3], code[0], code[1], code[2], code[3],
            ]
        };

        let mut cancel_wake = CancelWakerGuard::new(cx);

        // Write SSLRequest
        {
            let mut pos = 0;
            while pos < ssl_request.len() {
                let written = std::future::poll_fn(|task_cx| {
                    cancel_wake.refresh(task_cx);
                    if cancel_wake.is_cancelled() {
                        return Poll::Ready(Err(cancelled_error(cx)));
                    }
                    match Pin::new(&mut tcp).poll_write(task_cx, &ssl_request[pos..]) {
                        Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
                        Poll::Ready(Err(err)) => Poll::Ready(Err(PgError::Io(err))),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await?;
                if written == 0 {
                    return Err(PgError::Io(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "failed to write SSLRequest",
                    )));
                }
                pos += written;
            }
        }

        // Read single-byte response
        let mut response = [0u8; 1];
        {
            let mut read_buf = ReadBuf::new(&mut response);
            std::future::poll_fn(|task_cx| {
                cancel_wake.refresh(task_cx);
                if cancel_wake.is_cancelled() {
                    return Poll::Ready(Err(cancelled_error(cx)));
                }
                match Pin::new(&mut tcp).poll_read(task_cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(PgError::Io(err))),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await?;
            if read_buf.filled().is_empty() {
                return Err(PgError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "server closed connection during TLS negotiation",
                )));
            }
        }

        match response[0] {
            b'S' => {
                // Server accepts TLS — perform handshake.
                let connector = connector?;
                let tls_stream = connector
                    .connect(&options.host, tcp)
                    .await
                    .map_err(|e| PgError::Tls(e.to_string()))?;
                Ok(PgStream::Tls(Box::new(tls_stream)))
            }
            b'N' => {
                // Server refuses TLS.
                if options.ssl_mode == SslMode::Require {
                    Err(PgError::TlsRequired)
                } else {
                    // Prefer mode: fall back to plain.
                    Ok(PgStream::Plain(tcp))
                }
            }
            other => Err(PgError::Protocol(format!(
                "unexpected TLS negotiation response: 0x{other:02X}"
            ))),
        }
    }

    /// Send the startup message.
    async fn send_startup(
        &mut self,
        cx: &Cx,
        options: &PgConnectOptions,
        logical_replication: bool,
    ) -> Result<(), PgError> {
        let mut buf = MessageBuffer::new();

        // Protocol version 3.0
        buf.write_i32(POSTGRES_PROTOCOL_VERSION_3_0); // 3 << 16

        // Parameters
        buf.write_startup_cstring("startup parameter name", "user")?;
        buf.write_startup_cstring("startup user", &options.user)?;

        buf.write_startup_cstring("startup parameter name", "database")?;
        buf.write_startup_cstring("startup database", &options.database)?;

        if logical_replication {
            buf.write_startup_cstring("startup parameter name", "replication")?;
            buf.write_startup_cstring("startup replication", "database")?;
        }

        if let Some(ref app_name) = options.application_name {
            buf.write_startup_cstring("startup parameter name", "application_name")?;
            buf.write_startup_cstring("startup application_name", app_name)?;
        }

        // Text is decoded as UTF-8, so ask the server to convert from the
        // database encoding instead of sending its bytes unchanged.
        buf.write_startup_cstring("startup parameter name", "client_encoding")?;
        buf.write_startup_cstring("startup client_encoding", "UTF8")?;

        // Terminating null
        buf.write_byte(0);

        let msg = buf.build_startup_message()?;
        self.write_all(cx, &msg).await?;

        Ok(())
    }

    /// Handle the authentication handshake.
    async fn authenticate(&mut self, cx: &Cx, options: &PgConnectOptions) -> Result<(), PgError> {
        let mut auth_challenged = false;
        loop {
            if cx.checkpoint().is_err() {
                return Err(PgError::Cancelled(cancelled_reason(cx)));
            }

            let (msg_type, data) = self
                .read_message_with_body_limit(
                    cx,
                    MAX_POSTGRES_AUTH_BODY_LEN,
                    "PostgreSQL authentication",
                )
                .await?;

            match msg_type {
                b'R' => {
                    // Authentication message
                    let mut reader = MessageReader::new(&data);
                    let auth_type = reader.read_i32()?;

                    match auth_type {
                        0 => {
                            // AuthenticationOk
                            if options.password.is_some() && !auth_challenged {
                                // Over a Unix-domain socket this is peer or
                                // trust authentication. It is refused all the
                                // same, since a socket another local process
                                // squats answers this way too; the message
                                // says so instead of hinting at an attack.
                                let socket = unix_socket_path(&options.host, options.port);
                                let reason = if socket.is_some() {
                                    "server accepted the Unix-domain socket connection without \
                                     asking for the configured password (peer or trust \
                                     authentication); leave the password out of a socket URL \
                                     that relies on it"
                                } else {
                                    "server accepted connection without challenging configured \
                                     password"
                                };
                                return Err(PgError::AuthenticationFailed(reason.to_string()));
                            }
                            return Ok(());
                        }
                        3 => {
                            // AuthenticationCleartextPassword
                            auth_challenged = true;
                            let password = options.password.as_ref().ok_or_else(|| {
                                PgError::AuthenticationFailed("password required".to_string())
                            })?;
                            self.send_password(cx, password.as_str()).await?;
                        }
                        5 => {
                            // AuthenticationMD5Password
                            auth_challenged = true;
                            let salt = reader.read_bytes(4)?;
                            let password = options.password.as_ref().ok_or_else(|| {
                                PgError::AuthenticationFailed("password required".to_string())
                            })?;
                            self.send_md5_password(cx, &options.user, password.as_str(), salt)
                                .await?;
                        }
                        10 => {
                            // AuthenticationSASL
                            let mechanisms = Self::read_sasl_mechanisms(&mut reader)?;

                            // SECURITY: Validate server only advertises acceptable SCRAM mechanisms
                            // Reject any SASL mechanism list containing non-SCRAM mechanisms to prevent
                            // downgrade attacks where server claims to support weak auth methods
                            Self::validate_sasl_mechanisms(&mechanisms)?;

                            // Channel-binding selection (br-asupersync-7n2xsi):
                            //   * If TLS is in use AND the server advertised
                            //     SCRAM-SHA-256-PLUS, use -PLUS with
                            //     tls-server-end-point cbind data computed
                            //     from the leaf cert. This is the strongest
                            //     posture and binds auth to the TLS channel.
                            //   * If TLS is in use but the server did NOT
                            //     advertise -PLUS, use SCRAM-SHA-256 with the
                            //     `y,,` supported-but-not-used GS2 header
                            //     (RFC 5802 §6). This is channel-binding
                            //     downgrade detection: a MITM that stripped
                            //     -PLUS is caught because the genuine server
                            //     would have offered it and aborts on `y,,`.
                            //   * Otherwise (plain TCP), use SCRAM-SHA-256
                            //     with `n,,` GS2 (no CB).
                            let cb = Self::pick_scram_channel_binding(
                                &mechanisms,
                                #[cfg(feature = "tls")]
                                {
                                    self.inner.stream.is_tls()
                                },
                                #[cfg(not(feature = "tls"))]
                                {
                                    false
                                },
                                #[cfg(feature = "tls")]
                                {
                                    self.inner.stream.peer_leaf_certificate_der()
                                },
                                #[cfg(not(feature = "tls"))]
                                {
                                    None::<Vec<u8>>
                                },
                            )?;
                            let chosen = cb.mechanism();
                            if mechanisms.iter().any(|m| m == chosen) {
                                let password = options.password.as_ref().ok_or_else(|| {
                                    PgError::AuthenticationFailed("password required".to_string())
                                })?;
                                self.authenticate_scram(cx, &options.user, password.as_str(), cb)
                                    .await?;
                                return Ok(());
                            }
                            return Err(PgError::UnsupportedAuth(format!(
                                "SASL mechanisms: {mechanisms:?}"
                            )));
                        }
                        11 => {
                            // AuthenticationSASLContinue - handled in authenticate_scram
                            return Err(PgError::Protocol("unexpected SASLContinue".to_string()));
                        }
                        12 => {
                            // AuthenticationSASLFinal - handled in authenticate_scram
                            return Err(PgError::Protocol("unexpected SASLFinal".to_string()));
                        }
                        _ => {
                            return Err(PgError::UnsupportedAuth(format!("auth type {auth_type}")));
                        }
                    }
                }
                b'E' => {
                    // ErrorResponse
                    return Err(self.parse_error_response(&data)?);
                }
                _ => {
                    return Err(PgError::Protocol(format!(
                        "unexpected message type: {}",
                        msg_type as char
                    )));
                }
            }
        }
    }

    #[cfg(feature = "tls")]
    fn build_postgres_tls_connector(options: &PgTlsOptions) -> Result<TlsConnector, PgError> {
        options.build_connector()
    }

    /// Choose a `ScramChannelBinding` based on advertised mechanisms, whether
    /// the connection is already TLS, and the presence of a TLS leaf
    /// certificate. See the call site in the SASL handler for the policy tree.
    /// (br-asupersync-7n2xsi)
    fn pick_scram_channel_binding(
        mechanisms: &[String],
        tls_active: bool,
        tls_leaf_cert: Option<Vec<u8>>,
    ) -> Result<ScramChannelBinding, PgError> {
        #[cfg(feature = "tls")]
        let server_offers_plus = mechanisms.iter().any(|m| m == "SCRAM-SHA-256-PLUS");

        #[cfg(feature = "tls")]
        if tls_active {
            // TLS connections MUST have a certificate for secure channel binding
            let cert = tls_leaf_cert.ok_or_else(|| {
                PgError::AuthenticationFailed(
                    "TLS peer certificate required for PostgreSQL SCRAM authentication".to_string(),
                )
            })?;

            return Ok(if server_offers_plus {
                ScramChannelBinding::TlsServerEndPoint {
                    cbind_data: tls_server_end_point_cbind(&cert),
                }
            } else {
                // TLS is in use but the server did not advertise -PLUS. Per
                // RFC 5802 §6, a channel-binding-capable client MUST send the
                // `y,,` GS2 header in this case (SupportedNotUsed). If a MITM
                // stripped -PLUS from the advertised mechanism list, the real
                // server — which would have offered -PLUS — sees the `y,,`
                // signal and aborts, making the downgrade detectable. Emitting
                // plain `n,,` here would silently mask that attack.
                ScramChannelBinding::SupportedNotUsed
            });
        }

        #[cfg(not(feature = "tls"))]
        let _ = (mechanisms, tls_active, tls_leaf_cert);

        Ok(ScramChannelBinding::None)
    }

    /// Read SASL mechanism list.
    fn read_sasl_mechanisms(reader: &mut MessageReader<'_>) -> Result<Vec<String>, PgError> {
        let mut mechanisms = Vec::new();
        loop {
            let mech = reader.read_cstring()?;
            if mech.is_empty() {
                break;
            }
            mechanisms.push(mech.to_string());
        }
        Ok(mechanisms)
    }

    /// Validate that server only advertises acceptable SCRAM mechanisms.
    ///
    /// This prevents downgrade attacks where a malicious server advertises
    /// weak authentication mechanisms alongside SCRAM to signal it accepts
    /// downgraded authentication. We enforce SCRAM-SHA-256 or better only.
    fn validate_sasl_mechanisms(mechanisms: &[String]) -> Result<(), PgError> {
        // Reject empty mechanism list
        if mechanisms.is_empty() {
            return Err(PgError::UnsupportedAuth(
                "Server advertised no SASL mechanisms".to_string(),
            ));
        }

        // Check that all mechanisms are acceptable SCRAM variants
        const ACCEPTABLE_MECHANISMS: &[&str] = &["SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"];

        for mechanism in mechanisms {
            if !ACCEPTABLE_MECHANISMS.contains(&mechanism.as_str()) {
                return Err(PgError::UnsupportedAuth(format!(
                    "Server advertised unacceptable SASL mechanism '{}'. Only SCRAM-SHA-256 and SCRAM-SHA-256-PLUS are allowed to prevent downgrade attacks",
                    mechanism
                )));
            }
        }

        // Ensure at least one SCRAM mechanism is available
        let has_scram = mechanisms
            .iter()
            .any(|m| m == "SCRAM-SHA-256" || m == "SCRAM-SHA-256-PLUS");

        if !has_scram {
            return Err(PgError::UnsupportedAuth(
                "Server must support SCRAM-SHA-256 or SCRAM-SHA-256-PLUS".to_string(),
            ));
        }

        Ok(())
    }

    /// Perform SCRAM authentication. The `cb` parameter chooses between
    /// `SCRAM-SHA-256` and `SCRAM-SHA-256-PLUS` and carries any
    /// `tls-server-end-point` channel-binding data. (br-asupersync-7n2xsi)
    async fn authenticate_scram(
        &mut self,
        cx: &Cx,
        username: &str,
        password: &str,
        cb: ScramChannelBinding,
    ) -> Result<(), PgError> {
        let mechanism = cb.mechanism();
        let mut scram = ScramAuth::new(cx, username, password, cb);

        // Send SASLInitialResponse
        let client_first = scram.client_first_message();
        let mut buf = MessageBuffer::new();
        buf.write_cstring(mechanism);
        let client_first_len = i32::try_from(client_first.len()).map_err(|_| {
            PgError::Protocol(format!(
                "SCRAM client-first message too large: {} bytes",
                client_first.len()
            ))
        })?;
        buf.write_i32(client_first_len);
        buf.write_bytes(&client_first);
        let msg = buf.build_message(FrontendMessage::Password as u8)?;
        self.write_all(cx, &msg).await?;

        if cx.checkpoint().is_err() {
            return Err(PgError::Cancelled(cancelled_reason(cx)));
        }

        // Receive SASLContinue
        let (msg_type, data) = self
            .read_message_with_body_limit(cx, MAX_SCRAM_SERVER_FIRST_LEN + 4, "SCRAM server-first")
            .await?;
        if msg_type == b'E' {
            return Err(self.parse_error_response(&data)?);
        }
        if msg_type != b'R' {
            return Err(PgError::Protocol(format!(
                "expected R, got {}",
                msg_type as char
            )));
        }

        let mut reader = MessageReader::new(&data);
        let auth_type = reader.read_i32()?;
        if auth_type != 11 {
            return Err(PgError::Protocol(format!(
                "expected SASLContinue (11), got {auth_type}"
            )));
        }
        let server_first = std::str::from_utf8(reader.read_bytes(reader.remaining())?)
            .map_err(|e| PgError::Protocol(format!("invalid server-first: {e}")))?;

        // Process server-first and send client-final
        let client_final = scram.process_server_first(cx, server_first).await?;
        let mut buf = MessageBuffer::new();
        buf.write_bytes(&client_final);
        let msg = buf.build_message(FrontendMessage::Password as u8)?;
        self.write_all(cx, &msg).await?;

        if cx.checkpoint().is_err() {
            return Err(PgError::Cancelled(cancelled_reason(cx)));
        }

        // Receive SASLFinal
        let (msg_type, data) = self
            .read_message_with_body_limit(cx, MAX_SCRAM_SERVER_FINAL_LEN + 4, "SCRAM server-final")
            .await?;
        if msg_type == b'E' {
            return Err(self.parse_error_response(&data)?);
        }
        if msg_type != b'R' {
            return Err(PgError::Protocol(format!(
                "expected R, got {}",
                msg_type as char
            )));
        }

        let mut reader = MessageReader::new(&data);
        let auth_type = reader.read_i32()?;
        if auth_type != 12 {
            return Err(PgError::Protocol(format!(
                "expected SASLFinal (12), got {auth_type}"
            )));
        }
        let server_final = std::str::from_utf8(reader.read_bytes(reader.remaining())?)
            .map_err(|e| PgError::Protocol(format!("invalid server-final: {e}")))?;

        // Verify server signature
        scram.verify_server_final(server_final)?;

        if cx.checkpoint().is_err() {
            return Err(PgError::Cancelled(cancelled_reason(cx)));
        }

        // Wait for AuthenticationOk
        let (msg_type, data) = self
            .read_message_with_body_limit(
                cx,
                MAX_POSTGRES_AUTH_BODY_LEN,
                "PostgreSQL authentication",
            )
            .await?;
        if msg_type == b'E' {
            return Err(self.parse_error_response(&data)?);
        }
        if msg_type != b'R' {
            return Err(PgError::Protocol(format!(
                "expected R, got {}",
                msg_type as char
            )));
        }

        let mut reader = MessageReader::new(&data);
        let auth_type = reader.read_i32()?;
        if auth_type != 0 {
            return Err(PgError::Protocol(format!(
                "expected AuthOk (0), got {auth_type}"
            )));
        }

        Ok(())
    }

    /// Send cleartext password.
    async fn send_password(&mut self, _cx: &Cx, _password: &str) -> Result<(), PgError> {
        // PostgreSQL cleartext password authentication is vulnerable to downgrade attacks
        // SCRAM-SHA-256 is the recommended secure authentication method
        // For security, we require SCRAM-SHA-256
        Err(PgError::UnsupportedAuth(
            "Cleartext password rejected - please use SCRAM-SHA-256".to_string(),
        ))
    }

    /// Send MD5-hashed password.
    #[allow(clippy::unused_async)]
    async fn send_md5_password(
        &mut self,
        _cx: &Cx,
        _user: &str,
        _password: &str,
        _salt: &[u8],
    ) -> Result<(), PgError> {
        // PostgreSQL MD5 auth uses MD5 not SHA256
        // SCRAM-SHA-256 is the recommended modern authentication
        // For now, we require SCRAM-SHA-256
        Err(PgError::UnsupportedAuth(
            "MD5 - please use SCRAM-SHA-256".to_string(),
        ))
    }

    /// Wait for ReadyForQuery message (handles ParameterStatus, BackendKeyData).
    async fn wait_for_ready(&mut self, cx: &Cx) -> Result<(), PgError> {
        loop {
            if cx.checkpoint().is_err() {
                return Err(PgError::Cancelled(cancelled_reason(cx)));
            }

            let (msg_type, data) = self.read_message(cx).await?;

            match msg_type {
                b'K' => {
                    // BackendKeyData
                    let mut reader = MessageReader::new(&data);
                    self.inner.process_id = reader.read_i32()?;
                    self.inner.secret_key = reader.read_i32()?;
                }
                b'S' => {
                    // ParameterStatus
                    self.handle_parameter_status(&data)?;
                }
                b'A' => {
                    // NotificationResponse can arrive asynchronously once the
                    // session is established; consume it without desyncing.
                    self.handle_notification_response(&data)?;
                }
                b'Z' => {
                    // ReadyForQuery
                    self.handle_ready_for_query(&data)?;
                    return Ok(());
                }
                b'E' => {
                    return Err(self.parse_error_response(&data)?);
                }
                b'N' => {
                    self.parse_notice_response(&data)?;
                }
                _ => {
                    return Err(unexpected_backend_message("startup sequence", msg_type));
                }
            }
        }
    }

    /// Sets the per-connection statement-timeout override
    /// (br-asupersync-server-stack-hardening-eeexl1.1.2).
    ///
    /// The effective timeout forwarded to the server before each query is
    /// `min(remaining Cx budget, this override)` — meet semantics: the
    /// override can only tighten what the ambient budget allows, and vice
    /// versa. `None` (the default) leaves the ambient budget as the only
    /// source. Delivery is `SET statement_timeout`, applied lazily and only
    /// when the effective value changed (the budget-derived component is
    /// bucketed — see `database::wire_statement_timeout_ms` — so
    /// back-to-back queries under one deadline reuse the session value).
    /// When no bound applies anymore, the session value is restored with
    /// `SET statement_timeout TO DEFAULT`.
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
    /// statement-timeout reconciliation
    /// (br-asupersync-server-stack-hardening-eeexl1.1.2). Two reasons:
    /// cleanup statements (`ROLLBACK`, `COMMIT`) are drain-critical and must
    /// not be aborted server-side by an almost-exhausted budget's tightened
    /// timeout, and control statements are near-instant so a timeout
    /// backstop buys nothing for an extra round-trip.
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
            "ABORT",
            "END",
            "START",
            "SAVEPOINT",
            "RELEASE",
            "SET",
            "RESET",
            "SHOW",
            "DEALLOCATE",
            "DISCARD",
            "LISTEN",
            "UNLISTEN",
            "NOTIFY",
        ]
        .iter()
        .any(|kw| verb.eq_ignore_ascii_case(kw))
    }

    /// br-asupersync-server-stack-hardening-eeexl1.1.2: reconcile the server
    /// session's `statement_timeout` with `min(remaining Cx budget,
    /// per-connection override)` before a query is sent.
    ///
    /// Zero wire traffic when the effective value is unchanged. The managed
    /// exchange deliberately bypasses [`Self::execute_unchecked_on_open`]:
    /// that path fail-closed marks every `SET` completion as
    /// discard-on-pool-return and invalidates the prepared-statement cache,
    /// which is correct for *user* session mutations but would make this
    /// client-managed, always-reconciled GUC unusable with pooling.
    async fn apply_statement_timeout(&mut self, cx: &Cx) -> Outcome<(), PgError> {
        // A transaction the caller dropped is rolled back first. In its
        // failed block the SET below could only fail (25P02), and every
        // later call would fail the same way.
        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        // In the caller's own failed block the SET fails too, which would
        // turn its ROLLBACK [TO SAVEPOINT] into an error. Nothing else runs
        // there, so nothing needs the timeout.
        if self.inner.transaction_status == b'E' {
            return Outcome::Ok(());
        }
        let override_timeout = self.inner.statement_timeout_override;
        // statement_timeout is an int setting: a budget past INT_MAX ms
        // (about 24.8 days) is sent as INT_MAX, since the server refuses a
        // larger value, and TO DEFAULT could be shorter than the budget.
        let effective_ms = crate::database::wire_statement_timeout_ms(cx, override_timeout)
            .map(|ms| ms.min(u64::from(i32::MAX.unsigned_abs())));
        if effective_ms == self.inner.applied_statement_timeout_ms
            && !self.inner.statement_timeout_uncertain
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
                    "client.budget_forwarded proto=postgres base_ms={base_ms} \
                     remaining_ns={remaining_ns} statement_timeout_ms={ms}"
                ));
                format!("SET statement_timeout = {ms}")
            }
            None => {
                cx.trace(&format!(
                    "client.budget_forwarded proto=postgres base_ms={base_ms} \
                     remaining_ns={remaining_ns} statement_timeout_ms=default"
                ));
                "SET statement_timeout TO DEFAULT".to_string()
            }
        };
        // Session state is uncertain until the exchange completes cleanly.
        self.inner.applied_statement_timeout_ms = None;
        self.inner.statement_timeout_uncertain = true;
        match self.run_managed_statement_timeout_set(cx, &sql).await {
            Outcome::Ok(()) => {
                self.inner.applied_statement_timeout_ms = effective_ms;
                self.inner.statement_timeout_uncertain = false;
                if self.inner.transaction_status != b'I' {
                    self.inner.statement_timeout_set_in_block = true;
                }
                Outcome::Ok(())
            }
            Outcome::Err(err) => Outcome::Err(err),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// Minimal simple-Query exchange for the client-managed
    /// `SET statement_timeout` reconciliation. Mirrors the
    /// [`Self::execute_unchecked_on_open`] response loop minus the
    /// session-discard and prepared-cache-invalidation reactions (see
    /// [`Self::apply_statement_timeout`] for why those must not fire here).
    async fn run_managed_statement_timeout_set(
        &mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<(), PgError> {
        let mut buf = MessageBuffer::new();
        buf.write_cstring(sql);
        let msg = match buf.build_message(FrontendMessage::Query as u8) {
            Ok(m) => m,
            Err(e) => return Outcome::Err(e),
        };

        // Same desync protection as the public query paths: stay closed
        // unless the exchange completes through ReadyForQuery.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &msg).await {
            return self.fail_in_flight(e);
        }

        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.read_message(cx).await {
                Ok(m) => m,
                Err(e) => return self.fail_in_flight(e),
            };

            match msg_type {
                b'C' | b'I' => {}
                b'Z' => {
                    self.inner.closed = false;
                    if let Err(e) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(e);
                    }
                    return Outcome::Ok(());
                }
                b'E' => {
                    return outcome_from_error(self.parse_error_and_drain(cx, &data).await);
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return self.fail_in_flight(e),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "managed statement_timeout SET response",
                        msg_type,
                    ));
                }
            }
        }
    }

    /// Execute a simple query (DEPRECATED — use [`Self::query_unchecked`] for
    /// trusted-literal SQL or [`Self::query_params`] for parameterized
    /// queries).
    ///
    /// See [`Self::query_unchecked`] for the same implementation under the
    /// explicit-opt-in name. This shim is retained for source compatibility
    /// during the migration window (br-asupersync-0fxbp6).
    #[deprecated(
        since = "0.3.2",
        note = "use query_unchecked for trusted-literal SQL or query_params for parameterized queries (br-asupersync-0fxbp6)"
    )]
    pub async fn query(&mut self, cx: &Cx, sql: &str) -> Outcome<Vec<PgRow>, PgError> {
        self.query_unchecked(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) query.
    ///
    /// # Security
    ///
    /// **This function performs NO parameterization.** The `sql` string is
    /// sent directly to the server as a Postgres protocol Query message. If
    /// any portion of `sql` is built from untrusted input
    /// (`format!`, `String::push_str`, concatenation, etc.) the connection
    /// is wide open to SQL injection.
    ///
    /// Use this only when:
    /// - `sql` is a static literal (e.g. `"BEGIN"`, `"COMMIT"`,
    ///   `"VACUUM ANALYZE"`), or
    /// - `sql` was built entirely from values you control end-to-end.
    ///
    /// For any value derived from a user, request body, URL parameter,
    /// header, file content, environment variable, or other external source,
    /// use [`Self::query_params`] instead. LISTEN / UNLISTEN notification
    /// channel names are SQL identifiers rather than values; use
    /// [`Self::listen`] / [`Self::unlisten`] instead of interpolating them into
    /// raw SQL.
    ///
    /// # Cancellation
    ///
    /// This operation checks for cancellation before starting.
    pub async fn query_unchecked(&mut self, cx: &Cx, sql: &str) -> Outcome<Vec<PgRow>, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        if !Self::is_session_control_statement(sql) {
            match self.apply_statement_timeout(cx).await {
                Outcome::Ok(()) => {}
                Outcome::Err(err) => return Outcome::Err(err),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }

        // Send Query message
        let mut buf = MessageBuffer::new();
        buf.write_cstring(sql);
        let msg = match buf.build_message(FrontendMessage::Query as u8) {
            Ok(m) => m,
            Err(e) => return Outcome::Err(e),
        };

        // Mark closed before the protocol exchange so that if this future is
        // dropped mid-write or mid-read (e.g. by task cancellation), the
        // connection stays closed and prevents protocol desynchronization.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &msg).await {
            return self.fail_in_flight(e);
        }

        // Process responses
        let mut columns: Option<Arc<Vec<PgColumn>>> = None;
        let mut column_indices: Option<Arc<BTreeMap<String, usize>>> = None;
        let mut rows = Vec::with_capacity(16);

        let mut invalidate_prepared_cache = false;
        let mut discard_on_pool_return = false;
        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.read_message(cx).await {
                Ok(m) => m,
                Err(e) => return self.fail_in_flight(e),
            };

            match msg_type {
                b'T' => {
                    // RowDescription
                    match self.parse_row_description(&data) {
                        Ok((cols, indices)) => {
                            columns = Some(Arc::new(cols));
                            column_indices = Some(Arc::new(indices));
                        }
                        Err(e) => return self.fail_in_flight(e),
                    }
                }
                b'D' => {
                    // DataRow — enforce max_result_rows to prevent OOM from
                    // runaway queries or a malicious server.
                    if rows.len() >= self.inner.max_result_rows {
                        return self.fail_in_flight(PgError::Protocol(format!(
                            "result set exceeded {} row limit",
                            self.inner.max_result_rows,
                        )));
                    }
                    let (Some(cols), Some(indices)) = (&columns, &column_indices) else {
                        return self.fail_in_flight(PgError::Protocol(
                            "received DataRow before RowDescription in simple query response"
                                .to_string(),
                        ));
                    };
                    match self.parse_data_row(&data, cols) {
                        Ok(values) => {
                            rows.push(PgRow {
                                columns: Arc::clone(cols),
                                column_indices: Arc::clone(indices),
                                values,
                            });
                        }
                        Err(e) => return self.fail_in_flight(e),
                    }
                }
                b'C' => {
                    // CommandComplete
                    if let Some(tag) = Self::parse_command_tag(&data) {
                        invalidate_prepared_cache |=
                            Self::command_tag_requires_prepared_cache_invalidation(tag);
                        discard_on_pool_return |= Self::command_tag_requires_session_discard(tag);
                    }
                }
                b'I' => {
                    // EmptyQueryResponse
                }
                b'Z' => {
                    // ReadyForQuery — protocol exchange completed cleanly.
                    self.inner.closed = false;
                    if let Err(e) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(e);
                    }
                    if invalidate_prepared_cache {
                        self.invalidate_prepared_cache_after_schema_or_session_change();
                    }
                    if discard_on_pool_return {
                        self.inner.needs_discard = true;
                    }
                    break;
                }
                b'E' => {
                    return outcome_from_error(self.parse_error_and_drain(cx, &data).await);
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return self.fail_in_flight(e),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "simple query response",
                        msg_type,
                    ));
                }
            }
        }

        Outcome::Ok(rows)
    }

    /// Execute a query and return first row.
    ///
    /// **Security:** see [`Self::query_unchecked`] — `sql` must be a trusted
    /// literal or fully caller-controlled. Use [`Self::query_one_params`] (or
    /// equivalent) for parameterized variants.
    pub async fn query_one(&mut self, cx: &Cx, sql: &str) -> Outcome<Option<PgRow>, PgError> {
        match self.query_unchecked(cx, sql).await {
            Outcome::Ok(mut rows) => {
                if rows.is_empty() {
                    Outcome::Ok(None)
                } else {
                    Outcome::Ok(Some(rows.remove(0)))
                }
            }
            Outcome::Err(e) => Outcome::Err(e),
            Outcome::Cancelled(r) => Outcome::Cancelled(r),
            Outcome::Panicked(p) => Outcome::Panicked(p),
        }
    }

    /// Execute a command (DEPRECATED — use [`Self::execute_unchecked`] for
    /// trusted-literal SQL or [`Self::execute_params`] for parameterized
    /// commands).
    ///
    /// See [`Self::execute_unchecked`] for the implementation under the
    /// explicit-opt-in name. This shim is retained for source compatibility
    /// during the migration window (br-asupersync-0fxbp6).
    #[deprecated(
        since = "0.3.2",
        note = "use execute_unchecked for trusted-literal SQL or execute_params for parameterized commands (br-asupersync-0fxbp6)"
    )]
    pub async fn execute(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, PgError> {
        self.execute_unchecked(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) command.
    ///
    /// # Security
    ///
    /// **This function performs NO parameterization.** The `sql` string is
    /// sent directly to the server as a Postgres protocol Query message.
    /// Concatenating untrusted input into `sql` is a classic SQL injection
    /// vector.
    ///
    /// Use this only for static literals (`"BEGIN"`, `"COMMIT"`,
    /// `"ROLLBACK"`, `"VACUUM"`, schema migrations from version-controlled
    /// files, etc.) or values you fully control. For anything derived from
    /// external input, use [`Self::execute_params`] instead. LISTEN / UNLISTEN
    /// notification channel names are identifiers, not bind parameters; use
    /// [`Self::listen`] / [`Self::unlisten`] / [`Self::notify`] instead of
    /// constructing raw SQL around them.
    pub async fn execute_unchecked(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }

        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        if !Self::is_session_control_statement(sql) {
            match self.apply_statement_timeout(cx).await {
                Outcome::Ok(()) => {}
                Outcome::Err(err) => return Outcome::Err(err),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }

        self.execute_unchecked_on_open(cx, sql).await
    }

    async fn execute_unchecked_on_open(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, PgError> {
        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Send Query message
        let mut buf = MessageBuffer::new();
        buf.write_cstring(sql);
        let msg = match buf.build_message(FrontendMessage::Query as u8) {
            Ok(m) => m,
            Err(e) => return Outcome::Err(e),
        };

        // Mark closed before the protocol exchange so that if this future is
        // dropped mid-write or mid-read (e.g. by task cancellation), the
        // connection stays closed and prevents protocol desynchronization.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &msg).await {
            return self.fail_in_flight(e);
        }

        // Process responses
        let mut affected_rows = 0u64;
        let mut saw_row_response = false;
        let mut invalidate_prepared_cache = false;
        // br-asupersync-server-stack-hardening-eeexl1.1.2: the execute path
        // was missing the session-discard reaction the query path has had
        // since br-asupersync-r8f4pq — a user-issued `SET`/`RESET`/`DISCARD`
        // through `execute_unchecked` left `needs_discard` unset, so a
        // pooled connection could hand ambiguous session GUC/role state to
        // its next tenant. Mirror the query loop exactly.
        let mut discard_on_pool_return = false;

        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.read_message(cx).await {
                Ok(m) => m,
                Err(e) => return self.fail_in_flight(e),
            };

            match msg_type {
                b'C' => {
                    // CommandComplete - parse affected rows
                    if let Some(tag) = Self::parse_command_tag(&data) {
                        if let Some(num) = Self::affected_rows_from_command_tag(tag) {
                            affected_rows = num;
                        }
                        invalidate_prepared_cache |=
                            Self::command_tag_requires_prepared_cache_invalidation(tag);
                        discard_on_pool_return |= Self::command_tag_requires_session_discard(tag);
                    }
                }
                b'T' | b'D' => {
                    // `execute()` is command-oriented and must not silently
                    // discard row-producing responses such as `SELECT` or
                    // `INSERT ... RETURNING`.
                    saw_row_response = true;
                }
                b'I' => {
                    // EmptyQueryResponse
                }
                b'Z' => {
                    // ReadyForQuery — protocol exchange completed cleanly.
                    self.inner.closed = false;
                    if let Err(e) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(e);
                    }
                    if discard_on_pool_return {
                        self.inner.needs_discard = true;
                    }
                    if saw_row_response {
                        return Outcome::Err(row_returning_execute_error("execute()", "query()"));
                    }
                    if invalidate_prepared_cache {
                        self.invalidate_prepared_cache_after_schema_or_session_change();
                    }
                    break;
                }
                b'E' => {
                    return outcome_from_error(self.parse_error_and_drain(cx, &data).await);
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return self.fail_in_flight(e),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "simple execute response",
                        msg_type,
                    ));
                }
            }
        }

        Outcome::Ok(affected_rows)
    }

    /// Start a PostgreSQL `COPY ... TO STDOUT` export.
    ///
    /// `sql` must be one trusted COPY statement. It is sent without SQL
    /// parameterization. Both text and binary exports preserve their exact
    /// payload bytes. The stream reads only when its caller requests the next
    /// chunk and bounds every backend message by
    /// [`DEFAULT_MAX_COPY_OUT_MESSAGE_BYTES`].
    pub async fn copy_out<'a>(&'a mut self, cx: &Cx, sql: &str) -> Outcome<PgCopyOut<'a>, PgError> {
        self.copy_out_with_buffer_limit(cx, sql, DEFAULT_MAX_COPY_OUT_MESSAGE_BYTES)
            .await
    }

    /// Start COPY OUT with an explicit maximum backend message body size.
    ///
    /// The bound is checked from each frame header before allocating its body.
    /// It applies to data and control messages, including format metadata and
    /// errors. It must be nonzero and no greater than the connection's protocol
    /// maximum of 64 MiB minus the four-byte length field. Applications remain
    /// responsible for bounding chunks they retain after receiving them.
    pub async fn copy_out_with_buffer_limit<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        max_message_bytes: usize,
    ) -> Outcome<PgCopyOut<'a>, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(cancelled_reason(cx));
        }
        if max_message_bytes == 0 || max_message_bytes > MAX_BACKEND_MESSAGE_LEN as usize - 4 {
            return Outcome::Err(PgError::Protocol(format!(
                "COPY OUT message limit must be between 1 and {} bytes",
                MAX_BACKEND_MESSAGE_LEN as usize - 4
            )));
        }
        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        let mut buffer = MessageBuffer::new();
        buffer.write_cstring(sql);
        let message = match buffer.build_message(FrontendMessage::Query as u8) {
            Ok(message) => message,
            Err(error) => return Outcome::Err(error),
        };
        self.inner.closed = true;
        if let Err(error) = self.write_all(cx, &message).await {
            return self.fail_in_flight(error);
        }

        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }
            let (message_type, data) = match self
                .read_message_with_body_limit(cx, max_message_bytes, "COPY OUT")
                .await
            {
                Ok(message) => message,
                Err(error) => return self.fail_in_flight(error),
            };
            match message_type {
                b'H' => {
                    let (overall_format, column_formats) =
                        match Self::parse_copy_response("CopyOutResponse", &data) {
                            Ok(formats) => formats,
                            Err(error) => return self.fail_in_flight(error),
                        };
                    if overall_format == Format::Text && column_formats.contains(&Format::Binary) {
                        return self.fail_in_flight(PgError::Protocol(
                            "text CopyOutResponse contains a binary column format".to_string(),
                        ));
                    }
                    return Outcome::Ok(PgCopyOut {
                        connection: self,
                        response: PgCopyOutResponse {
                            overall_format,
                            column_formats,
                        },
                        max_message_bytes,
                        chunks_received: 0,
                        bytes_received: 0,
                        affected_rows: None,
                        state: PgCopyOutState::Data,
                        pending_error: None,
                        synchronized: false,
                    });
                }
                b'E' => {
                    let error = match self.parse_error_response(&data) {
                        Ok(error) => error,
                        Err(error) => return self.fail_in_flight(error),
                    };
                    return outcome_from_error(
                        self.drain_copy_out_startup_error(cx, max_message_bytes, error)
                            .await,
                    );
                }
                _ => {
                    match self.handle_async_backend_message(message_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(error) => return self.fail_in_flight(error),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "COPY OUT startup",
                        message_type,
                    ));
                }
            }
        }
    }

    /// Keep the COPY OUT allocation bound in force even when the backend
    /// rejects the statement before entering COPY mode.
    async fn drain_copy_out_startup_error(
        &mut self,
        cx: &Cx,
        max_message_bytes: usize,
        server_error: PgError,
    ) -> PgError {
        loop {
            let (message_type, data) = match self
                .read_message_with_body_limit(cx, max_message_bytes, "COPY OUT error drain")
                .await
            {
                Ok(message) => message,
                Err(error) => {
                    self.abort_in_flight_exchange();
                    // A FATAL error is followed by EOF, not ReadyForQuery: keep
                    // the server's diagnostic rather than the transport's end.
                    // A protocol violation or cancellation is still reported.
                    return if matches!(error, PgError::Io(_)) {
                        server_error
                    } else {
                        error
                    };
                }
            };
            if message_type == b'Z' {
                if let Err(error) = self.handle_ready_for_query(&data) {
                    self.abort_in_flight_exchange();
                    return error;
                }
                self.inner.closed = false;
                return server_error;
            }
            match self.handle_async_backend_message(message_type, &data) {
                Ok(true) => {}
                Ok(false) => {
                    self.abort_in_flight_exchange();
                    return unexpected_backend_message("COPY OUT error drain", message_type);
                }
                Err(error) => {
                    self.abort_in_flight_exchange();
                    return error;
                }
            }
        }
    }

    /// Start a PostgreSQL `COPY ... FROM STDIN` operation.
    ///
    /// The SQL must be a trusted COPY statement that causes the backend to
    /// enter COPY IN mode. The returned [`PgCopyIn`] sends bounded `CopyData`
    /// frames and must be completed with [`PgCopyIn::finish`] or aborted with
    /// [`PgCopyIn::fail`].
    pub async fn copy_in<'a>(&'a mut self, cx: &Cx, sql: &str) -> Outcome<PgCopyIn<'a>, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(cancelled_reason(cx));
        }
        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        let mut buf = MessageBuffer::new();
        buf.write_cstring(sql);
        let msg = match buf.build_message(FrontendMessage::Query as u8) {
            Ok(msg) => msg,
            Err(err) => return Outcome::Err(err),
        };

        self.inner.closed = true;

        if let Err(err) = self.write_all(cx, &msg).await {
            return self.fail_in_flight(err);
        }

        let mut command_tag = None::<String>;
        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.read_message(cx).await {
                Ok(msg) => msg,
                Err(err) => return self.fail_in_flight(err),
            };

            match msg_type {
                b'G' => {
                    let (overall_format, column_formats) =
                        match Self::parse_copy_response("CopyInResponse", &data) {
                            Ok(parsed) => parsed,
                            Err(err) => return self.fail_in_flight(err),
                        };
                    return Outcome::Ok(PgCopyIn {
                        connection: self,
                        response: PgCopyInResponse {
                            overall_format,
                            column_formats,
                        },
                        chunks_sent: 0,
                        bytes_sent: 0,
                        finished: false,
                    });
                }
                b'C' => {
                    command_tag = Self::parse_command_tag(&data).map(str::to_string);
                }
                b'I' => {}
                b'Z' => {
                    self.inner.closed = false;
                    if let Err(err) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(err);
                    }
                    let suffix = command_tag
                        .as_deref()
                        .map_or(String::new(), |tag| format!("; command tag was {tag:?}"));
                    return Outcome::Err(PgError::Protocol(format!(
                        "COPY FROM statement did not enter COPY IN mode{suffix}"
                    )));
                }
                b'E' => {
                    return outcome_from_error(self.parse_error_and_drain(cx, &data).await);
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(err) => return self.fail_in_flight(err),
                    }
                    return self
                        .fail_in_flight(unexpected_backend_message("COPY IN startup", msg_type));
                }
            }
        }
    }

    /// Stream chunks into `COPY ... FROM STDIN` and finish with `CopyDone`.
    ///
    /// Each iterator item becomes one `CopyData` frame. If the iterator
    /// yields an error, the client sends `CopyFail`, drains back to
    /// `ReadyForQuery`, and returns the original source error. If cancellation
    /// is observed between chunks, the client also attempts `CopyFail` before
    /// returning cancellation.
    pub async fn copy_from_chunks<I, B>(
        &mut self,
        cx: &Cx,
        sql: &str,
        chunks: I,
    ) -> Outcome<PgCopyInComplete, PgError>
    where
        I: IntoIterator<Item = Result<B, PgError>>,
        B: AsRef<[u8]>,
    {
        let mut copy = match self.copy_in(cx, sql).await {
            Outcome::Ok(copy) => copy,
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };

        for chunk in chunks {
            if cx.checkpoint().is_err() {
                let reason = cancelled_reason(cx);
                let _ = copy.fail(cx, "COPY FROM cancelled before CopyDone").await;
                return Outcome::Cancelled(reason);
            }

            let chunk = match chunk {
                Ok(chunk) => chunk,
                Err(err) => match copy.fail(cx, "COPY FROM source error").await {
                    Outcome::Ok(()) => return Outcome::Err(err),
                    Outcome::Err(abort_err) => {
                        return Outcome::Err(PgError::Protocol(format!(
                            "{err}; additionally failed to abort COPY FROM: {abort_err}"
                        )));
                    }
                    Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                    Outcome::Panicked(payload) => return Outcome::Panicked(payload),
                },
            };

            match copy.send_chunk(cx, chunk.as_ref()).await {
                Outcome::Ok(()) => {}
                Outcome::Err(err) => return Outcome::Err(err),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }

        copy.finish(cx).await
    }

    /// Borrow a notification receiver. No background task is started.
    ///
    /// Call [`Self::listen`] first. The receiver drives socket reads while it is
    /// awaited; notifications encountered during queries remain queued as well.
    #[must_use]
    pub fn notifications(&mut self) -> PgNotifications<'_> {
        PgNotifications { connection: self }
    }

    /// Set the maximum number of retained notifications (default: 256).
    ///
    /// When full, retain the oldest events and count dropped newer events until
    /// the receiver reports [`PgNotificationError::Overflow`]. Shrinking below
    /// the current queue length drops its newest suffix under the same policy.
    pub fn set_notification_capacity(&mut self, capacity: std::num::NonZeroUsize) {
        let buffer = &mut self.inner.notifications;
        buffer.capacity = capacity.get();
        while buffer.queue.len() > buffer.capacity {
            buffer.queue.pop_back();
            buffer.dropped = buffer.dropped.saturating_add(1);
        }
    }

    /// Maximum number of retained notifications.
    #[must_use]
    pub fn notification_capacity(&self) -> usize {
        self.inner.notifications.capacity
    }

    /// Register a PostgreSQL LISTEN channel with identifier quoting and
    /// explicit length validation.
    pub async fn listen(&mut self, cx: &Cx, channel: &str) -> Outcome<(), PgError> {
        let sql = match build_listen_sql(channel) {
            Ok(sql) => sql,
            Err(err) => return Outcome::Err(err),
        };
        match self.execute_unchecked(cx, &sql).await {
            Outcome::Ok(_) => {
                self.inner.subscribed_channels.insert(channel.to_string());
                Outcome::Ok(())
            }
            Outcome::Err(err) => Outcome::Err(err),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// Stop listening on a PostgreSQL notification channel with the same
    /// validation rules as [`Self::listen`].
    pub async fn unlisten(&mut self, cx: &Cx, channel: &str) -> Outcome<(), PgError> {
        let sql = match build_unlisten_sql(channel) {
            Ok(sql) => sql,
            Err(err) => return Outcome::Err(err),
        };
        match self.execute_unchecked(cx, &sql).await {
            Outcome::Ok(_) => {
                self.inner.subscribed_channels.remove(channel);
                Outcome::Ok(())
            }
            Outcome::Err(err) => Outcome::Err(err),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// Send a PostgreSQL notification without exposing callers to raw NOTIFY
    /// channel-name interpolation.
    pub async fn notify(&mut self, cx: &Cx, channel: &str, payload: &str) -> Outcome<(), PgError> {
        if let Err(err) = validate_notification_channel_name(channel) {
            return Outcome::Err(err);
        }
        if let Err(err) = validate_notification_payload(payload) {
            return Outcome::Err(err);
        }
        let params = [&channel as &dyn ToSql, &payload as &dyn ToSql];
        match self
            .query_one_params(cx, "SELECT pg_catalog.pg_notify($1, $2)", &params)
            .await
        {
            Outcome::Ok(_) => Outcome::Ok(()),
            Outcome::Err(err) => Outcome::Err(err),
            Outcome::Cancelled(reason) => Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => Outcome::Panicked(payload),
        }
    }

    /// Begin a transaction.
    pub async fn begin(&mut self, cx: &Cx) -> Outcome<PgTransaction<'_>, PgError> {
        trace_database_transaction(cx, "postgres", "begin", "start");
        match self
            .execute_transaction_control(cx, "BEGIN", PgTransactionControl::Begin)
            .await
        {
            // Reserve the obligation ONLY after BEGIN succeeds: an
            // ObligationToken is a drop bomb, so reserving it before a fallible
            // BEGIN would panic on the error/cancel paths (token dropped
            // unconsumed). The transaction now owns it for its whole lifetime.
            Outcome::Ok(_) => {
                trace_database_transaction(cx, "postgres", "begin", "ok");
                Outcome::Ok(PgTransaction {
                    conn: self,
                    finished: false,
                    isolation_level: None,
                    read_only: false,
                    obligation: reserve_transaction_obligation(cx),
                })
            }
            Outcome::Err(e) => {
                trace_database_transaction(cx, "postgres", "begin", "err");
                Outcome::Err(e)
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "postgres", "begin", "cancelled");
                Outcome::Cancelled(r)
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "postgres", "begin", "panicked");
                Outcome::Panicked(p)
            }
        }
    }

    /// br-asupersync-rsifm3 — Begin a transaction with explicit isolation
    /// level and read-only configuration, atomically.
    ///
    /// Emits a single `BEGIN ISOLATION LEVEL <level> READ {ONLY|WRITE}`
    /// statement so the level is in effect from the very first query in
    /// the transaction. This avoids the two-round-trip
    /// `BEGIN; SET TRANSACTION ISOLATION LEVEL X` pattern and avoids the
    /// silent footgun of forgetting the SET (which leaves the transaction
    /// at the connection default — usually `READ COMMITTED`).
    ///
    /// The chosen level and read-only flag are recorded on the returned
    /// [`PgTransaction`] for introspection.
    /// Verification failures run rollback cleanup before returning the original
    /// error. After cancellation, that cleanup has the same bounded grace as
    /// [`PgTransaction::rollback`]; an unanswered rollback retires the connection
    /// and retains its rollback debt instead of admitting further operations.
    pub async fn begin_with_isolation(
        &mut self,
        cx: &Cx,
        level: IsolationLevel,
        read_only: bool,
    ) -> Outcome<PgTransaction<'_>, PgError> {
        trace_database_transaction(cx, "postgres", "begin_with_isolation", "start");
        let access_mode = if read_only { "READ ONLY" } else { "READ WRITE" };
        let sql = format!("BEGIN ISOLATION LEVEL {level} {access_mode}");
        match self
            .execute_transaction_control(cx, &sql, PgTransactionControl::Begin)
            .await
        {
            Outcome::Ok(_) => {}
            Outcome::Err(e) => {
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "err");
                return Outcome::Err(e);
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "cancelled");
                return Outcome::Cancelled(r);
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "panicked");
                return Outcome::Panicked(p);
            }
        }

        if cx.checkpoint().is_err() {
            self.rollback_isolated_begin_or_mark(cx).await;
            trace_database_transaction(cx, "postgres", "begin_with_isolation", "cancelled");
            return Outcome::Cancelled(cancelled_reason(cx));
        }

        // br-asupersync-dvgvcu — verify the server-applied
        // transaction isolation matches what was requested. The
        // BEGIN ISOLATION LEVEL form is atomic against the server's
        // own state, but Postgres deployments can layer
        // default_transaction_isolation overrides via ALTER ROLE /
        // ALTER DATABASE / GUC injection that would change the
        // effective level despite the BEGIN succeeding without
        // error. Without this verify, a caller that requests
        // SERIALIZABLE could be silently transacting at READ
        // COMMITTED, breaking correctness for read-modify-write.
        let observed_level = match self.query_unchecked(cx, "SHOW transaction_isolation").await {
            Outcome::Ok(rows) => match rows
                .first()
                .and_then(|r| r.get_str("transaction_isolation").ok())
                .map(str::to_string)
            {
                Some(s) => s,
                None => {
                    self.rollback_isolated_begin_or_mark(cx).await;
                    trace_database_transaction(cx, "postgres", "begin_with_isolation", "err");
                    return Outcome::Err(PgError::IsolationLevelMismatch {
                        requested: level,
                        observed: String::new(),
                    });
                }
            },
            Outcome::Err(e) => {
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "err");
                return Outcome::Err(e);
            }
            Outcome::Cancelled(r) => {
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "cancelled");
                return Outcome::Cancelled(r);
            }
            Outcome::Panicked(p) => {
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "panicked");
                return Outcome::Panicked(p);
            }
        };

        match IsolationLevel::from_server_string(&observed_level) {
            Some(parsed) if parsed == level => {
                let obligation = reserve_transaction_obligation(cx);
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "ok");
                Outcome::Ok(PgTransaction {
                    conn: self,
                    finished: false,
                    isolation_level: Some(level),
                    read_only,
                    obligation,
                })
            }
            _ => {
                self.rollback_isolated_begin_or_mark(cx).await;
                trace_database_transaction(cx, "postgres", "begin_with_isolation", "err");
                Outcome::Err(PgError::IsolationLevelMismatch {
                    requested: level,
                    observed: observed_level,
                })
            }
        }
    }

    fn transaction_cleanup_grace(&self) -> std::time::Duration {
        self.inner
            .options
            .connect_timeout
            .unwrap_or(self.inner.tls_options.connect_timeout_duration())
            .min(std::time::Duration::from_millis(500))
    }

    /// br-asupersync-9g47af — once `BEGIN ...` succeeds, any verification
    /// failure must either return the connection to idle or mark it for orphan
    /// cleanup before the caller can reuse it. Cancellation cannot leave this
    /// internal rollback parked indefinitely on an unresponsive server.
    async fn rollback_isolated_begin_or_mark(&mut self, cx: &Cx) {
        let cleanup_grace = self.transaction_cleanup_grace();
        let result = super::transaction::run_transaction_cleanup(
            cx,
            cleanup_grace,
            self.execute_transaction_control(cx, "ROLLBACK", PgTransactionControl::Rollback),
        )
        .await;
        let Some(result) = result else {
            // The pending cleanup has released its connection borrow. Keep
            // the unanswered rollback debt and retire the actual socket even
            // if the caller retains this connection after the failed begin.
            self.inner.needs_rollback = true;
            self.abort_in_flight_exchange();
            let _ = cx.checkpoint();
            cx.trace(
                "begin_with_isolation cleanup grace expired; closed connection with rollback pending",
            );
            return;
        };
        match result {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => {
                self.inner.needs_rollback = true;
                cx.trace(&format!(
                    "begin_with_isolation cleanup rollback failed; marking connection for orphan cleanup: {err}"
                ));
            }
            Outcome::Cancelled(reason) => {
                self.inner.needs_rollback = true;
                cx.trace(&format!(
                    "begin_with_isolation cleanup rollback was cancelled; marking connection for orphan cleanup: {reason}"
                ));
            }
            Outcome::Panicked(_) => {
                self.inner.needs_rollback = true;
                cx.trace(
                    "begin_with_isolation cleanup rollback panicked; marking connection for orphan cleanup",
                );
            }
        }
        // The caller returns its original verification failure. Acknowledge
        // cancellation outside cleanup's mask so the ordinary task boundary
        // preserves that typed result instead of replacing it with task cancel.
        if cx.is_cancel_requested() {
            let _ = cx.checkpoint();
        }
    }

    /// Get a server parameter.
    #[must_use]
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.inner.parameters.get(name).map(String::as_str)
    }

    /// Get the server version.
    #[must_use]
    pub fn server_version(&self) -> Option<&str> {
        self.parameter("server_version")
    }

    /// Check if the connection is in a transaction.
    #[must_use]
    pub fn in_transaction(&self) -> bool {
        self.inner.transaction_status == b'T' || self.inner.transaction_status == b'E'
    }

    /// br-asupersync-yl4gu1: returns `true` when this connection has
    /// been tagged as unsafe for pool recycling — typically because a
    /// `PgTransaction` was dropped without commit and the pending
    /// ROLLBACK has not yet executed. Pool implementations MUST
    /// consult this flag in their return path: when it is `true`,
    /// close the connection (`Self::close`) instead of returning it
    /// to the idle list. Failing to do so leaks an
    /// `idle_in_transaction` backend with locks held to the next
    /// tenant. Successful orphan rollback releases that temporary exclusion,
    /// but does not clear independent session dirtiness from SET/RESET/DISCARD.
    #[must_use]
    pub fn needs_discard(&self) -> bool {
        self.inner.needs_discard || self.inner.needs_rollback
    }

    /// Returns the prepared-statement cache effectiveness counters
    /// (hits / misses / evictions) for this connection
    /// (br-asupersync-server-stack-hardening-eeexl1.5). Use these to size the
    /// statement cache against a real workload and to confirm a repeated-query
    /// path is actually reusing prepared statements.
    #[must_use]
    pub fn prepared_cache_stats(&self) -> PreparedCacheStats {
        self.inner.prepared_cache.stats()
    }

    #[inline]
    fn transport_matches_ssl_mode(&self, ssl_mode: SslMode) -> bool {
        // TLS settings do not apply to a Unix-domain socket (as in libpq).
        if self.inner.stream.is_unix() {
            return true;
        }
        match ssl_mode {
            SslMode::Disable => !self.inner.stream.is_tls(),
            SslMode::Prefer => true,
            SslMode::Require => self.inner.stream.is_tls(),
        }
    }

    /// Close the connection.
    pub async fn close(&mut self) -> Result<(), PgError> {
        self.inner.explicitly_closed = true;
        if self.inner.closed {
            return Ok(());
        }

        // Send Terminate message
        let msg = [FrontendMessage::Terminate as u8, 0, 0, 0, 4]; // Type + length (4)
        let _ = self.write_all_unchecked(&msg).await;

        let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);

        self.inner.closed = true;
        Ok(())
    }

    // ========================================================================
    // Extended Query Protocol — parameterized queries
    // ========================================================================

    /// Execute a parameterized query using the Extended Query Protocol.
    ///
    /// Parameters use `$1`, `$2`, ... bind slots in SQL. This prevents
    /// SQL injection and enables type-safe binary parameter encoding.
    ///
    /// ```no_run
    /// # async fn f(conn: &mut asupersync::database::PgConnection, cx: &asupersync::Cx) -> asupersync::Outcome<(), asupersync::database::PgError> {
    /// let sql = "SELECT id, name FROM users WHERE active = $1 AND age > $2";
    /// let rows = conn.query_params(cx, sql, &[&true, &21i32]).await?;
    /// for row in &rows {
    ///     let id: i32 = row.get_typed("id")?;
    ///     let name: String = row.get_typed("name")?;
    /// }
    /// # asupersync::Outcome::Ok(()) }
    /// ```
    pub async fn query_params(
        &mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<Vec<PgRow>, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        let param_oids: Vec<u32> = params.iter().map(ToSql::type_oid).collect();
        let parse = match build_parse_msg("", sql, &param_oids) {
            Ok(p) => p,
            Err(e) => return Outcome::Err(e),
        };
        let bind = match build_bind_msg("", "", params, Format::Text) {
            Ok(b) => b,
            Err(e) => return Outcome::Err(e),
        };
        let describe = match build_describe_msg(b'P', "") {
            Ok(d) => d,
            Err(e) => return Outcome::Err(e),
        };
        let execute = match build_execute_msg("", 0) {
            Ok(e) => e,
            Err(err) => return Outcome::Err(err),
        };
        let sync = match build_sync_msg() {
            Ok(s) => s,
            Err(e) => return Outcome::Err(e),
        };

        // Combine into single write for reduced syscalls.
        // Calculate total length with overflow protection for message concatenation
        let total = parse
            .len()
            .saturating_add(bind.len())
            .saturating_add(describe.len())
            .saturating_add(execute.len())
            .saturating_add(sync.len());
        let mut combined = Vec::with_capacity(total);
        combined.extend_from_slice(&parse);
        combined.extend_from_slice(&bind);
        combined.extend_from_slice(&describe);
        combined.extend_from_slice(&execute);
        combined.extend_from_slice(&sync);

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Mark closed before the protocol exchange so that if this future is
        // dropped mid-write or mid-read, the connection stays closed and
        // prevents protocol desynchronization.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &combined).await {
            return self.fail_in_flight(e);
        }

        self.read_extended_query_results(cx).await
    }

    /// Execute a parameterized query and return the first row.
    pub async fn query_one_params(
        &mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<Option<PgRow>, PgError> {
        match self.query_params(cx, sql, params).await {
            Outcome::Ok(mut rows) => {
                if rows.is_empty() {
                    Outcome::Ok(None)
                } else {
                    Outcome::Ok(Some(rows.remove(0)))
                }
            }
            Outcome::Err(e) => Outcome::Err(e),
            Outcome::Cancelled(r) => Outcome::Cancelled(r),
            Outcome::Panicked(p) => Outcome::Panicked(p),
        }
    }

    /// Execute a parameterized command (INSERT, UPDATE, DELETE) using the
    /// Extended Query Protocol. Returns the number of affected rows.
    ///
    /// ```no_run
    /// # async fn f(conn: &mut asupersync::database::PgConnection, cx: &asupersync::Cx) -> asupersync::Outcome<u64, asupersync::database::PgError> {
    /// let sql = "UPDATE users SET active = $1 WHERE id = $2";
    /// let affected = conn.execute_params(cx, sql, &[&false, &42i32]).await?;
    /// # asupersync::Outcome::Ok(affected) }
    /// ```
    pub async fn execute_params(
        &mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<u64, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        let param_oids: Vec<u32> = params.iter().map(ToSql::type_oid).collect();
        let parse = match build_parse_msg("", sql, &param_oids) {
            Ok(p) => p,
            Err(e) => return Outcome::Err(e),
        };
        let bind = match build_bind_msg("", "", params, Format::Text) {
            Ok(b) => b,
            Err(e) => return Outcome::Err(e),
        };
        let execute = match build_execute_msg("", 0) {
            Ok(e) => e,
            Err(e) => return Outcome::Err(e),
        };
        let sync = match build_sync_msg() {
            Ok(s) => s,
            Err(e) => return Outcome::Err(e),
        };

        // Calculate total length with overflow protection for message concatenation
        let total = parse
            .len()
            .saturating_add(bind.len())
            .saturating_add(execute.len())
            .saturating_add(sync.len());
        let mut combined = Vec::with_capacity(total);
        combined.extend_from_slice(&parse);
        combined.extend_from_slice(&bind);
        combined.extend_from_slice(&execute);
        combined.extend_from_slice(&sync);

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Mark closed before the protocol exchange so that if this future is
        // dropped mid-write or mid-read, the connection stays closed and
        // prevents protocol desynchronization.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &combined).await {
            return self.fail_in_flight(e);
        }

        self.read_extended_execute_results(cx).await
    }

    /// Prepare a named statement for repeated execution.
    ///
    /// The server parses the SQL once and returns parameter/result metadata.
    /// Use [`query_prepared`](Self::query_prepared) or
    /// [`execute_prepared`](Self::execute_prepared) to run with different
    /// parameter values. Call [`close_statement`](Self::close_statement) when
    /// done to free server-side resources.
    ///
    /// ```ignore
    /// let stmt = conn.prepare(cx, "SELECT id FROM users WHERE active = $1").await?;
    /// let rows1 = conn.query_prepared(cx, &stmt, &[&true]).await?;
    /// let rows2 = conn.query_prepared(cx, &stmt, &[&false]).await?;
    /// conn.close_statement(cx, &stmt).await?;
    /// ```
    pub async fn prepare(&mut self, cx: &Cx, sql: &str) -> Outcome<PgStatement, PgError> {
        self.prepare_with_body_limit(cx, sql, MAX_BACKEND_MESSAGE_LEN as usize - 4)
            .await
    }

    async fn prepare_with_body_limit(
        &mut self,
        cx: &Cx,
        sql: &str,
        max_message_bytes: usize,
    ) -> Outcome<PgStatement, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // br-asupersync-7v80ju: piggy-back any pending DEALLOCATE
        // retries on this round-trip. flush_pending_deallocates is a
        // no-op when the queue is empty, so the steady-state cost is
        // a single VecDeque length check; only when a previous
        // eviction failed do we incur the per-statement Sync exchange.
        // Stops at the first failure to avoid hammering a flaky
        // server, leaving the remainder for the next query.
        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // br-asupersync-cvkoe9: fast-path for repeat-SQL. Bypasses the
        // Parse/Describe/Sync wire exchange entirely and returns the
        // cached metadata. Touching the entry promotes it to MRU in
        // the LRU queue so it survives the next eviction round.
        if let Some(cached) = self.inner.prepared_cache.get_and_touch(sql) {
            return Outcome::Ok(cached);
        }

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        let stmt_name = format!("__asupersync_s{}", self.inner.next_stmt_id);
        self.inner.next_stmt_id = self.inner.next_stmt_id.wrapping_add(1);

        // Parse with no type hints (let server infer from $N positions).
        let parse = match build_parse_msg(&stmt_name, sql, &[]) {
            Ok(p) => p,
            Err(e) => return Outcome::Err(e),
        };
        let describe = match build_describe_msg(b'S', &stmt_name) {
            Ok(d) => d,
            Err(e) => return Outcome::Err(e),
        };
        let sync = match build_sync_msg() {
            Ok(s) => s,
            Err(e) => return Outcome::Err(e),
        };

        // Calculate total length with overflow protection for message concatenation
        let total = parse
            .len()
            .saturating_add(describe.len())
            .saturating_add(sync.len());
        let mut combined = Vec::with_capacity(total);
        combined.extend_from_slice(&parse);
        combined.extend_from_slice(&describe);
        combined.extend_from_slice(&sync);

        // Mark closed before the protocol exchange to prevent desync on cancel.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &combined).await {
            return self.fail_in_flight(e);
        }

        // Read ParseComplete, ParameterDescription, RowDescription?, ReadyForQuery.
        let mut param_oids = Vec::new();
        let mut columns = Vec::new();

        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self
                .read_message_with_body_limit(cx, max_message_bytes, "prepared statement")
                .await
            {
                Ok(m) => m,
                Err(e) => return self.fail_in_flight(e),
            };

            match msg_type {
                b'1' => { /* ParseComplete */ }
                b't' => {
                    // ParameterDescription
                    match Self::parse_parameter_description(&data) {
                        Ok(oids) => param_oids = oids,
                        Err(e) => return self.fail_in_flight(e),
                    }
                }
                b'T' => {
                    // RowDescription
                    match self.parse_row_description(&data) {
                        Ok((cols, _)) => columns = cols,
                        Err(e) => return self.fail_in_flight(e),
                    }
                }
                b'n' => { /* NoData — statement returns no columns */ }
                b'Z' => {
                    // ReadyForQuery — protocol exchange completed cleanly.
                    self.inner.closed = false;
                    if let Err(e) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(e);
                    }
                    break;
                }
                b'E' => {
                    return outcome_from_error(
                        self.parse_error_and_drain_with_body_limit(cx, &data, max_message_bytes)
                            .await,
                    );
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return self.fail_in_flight(e),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "prepared statement setup",
                        msg_type,
                    ));
                }
            }
        }

        let stmt = PgStatement {
            name: stmt_name,
            sql: sql.to_string(),
            param_oids,
            columns,
            session_generation: self.inner.session_generation,
            connection_origin: Arc::clone(&self.statement_origin),
        };

        // br-asupersync-cvkoe9 + br-asupersync-7v80ju: insert into the
        // bounded LRU cache. If at capacity, the cache returns the LRU
        // entry's server-side name for DEALLOCATE. Pre-7v80ju the close
        // was fire-and-forget (`let _ = self.close_statement(...).await`),
        // so a transient close failure silently leaked the server-side
        // prepared statement. Now we route the close through
        // `try_close_or_enqueue_deallocate`, which:
        //   - on success: clears the connection's consecutive-failure
        //     counter,
        //   - on failure: pushes the victim name onto
        //     `deallocate_retry_queue` for the next query method to
        //     retry, and bumps the consecutive-failure counter (which
        //     marks the connection unhealthy at the configured
        //     threshold).
        // Either way the client-side cache entry is evicted, so a
        // repeat prepare() for the same SQL will re-Parse.
        let evicted_name = self
            .inner
            .prepared_cache
            .insert_returning_evicted_name(sql.to_string(), stmt.clone());
        if let Some(victim_name) = evicted_name {
            self.try_close_or_enqueue_deallocate(cx, victim_name).await;
        }

        Outcome::Ok(stmt)
    }

    /// br-asupersync-7v80ju: best-effort close of a single server-side
    /// prepared statement. On any failure path (connection error,
    /// cancellation, panic), the statement name is enqueued onto
    /// `deallocate_retry_queue` and the consecutive-failure counter is
    /// incremented; once the counter reaches
    /// [`DEALLOCATE_FAILURE_UNHEALTHY_THRESHOLD`] the connection is
    /// marked unhealthy and the pool will evict it on next return. On
    /// success the failure counter is reset to zero.
    async fn try_close_or_enqueue_deallocate(&mut self, cx: &Cx, victim_name: String) {
        let victim_stmt = PgStatement {
            name: victim_name.clone(),
            sql: String::new(),
            param_oids: Vec::new(),
            columns: Vec::new(),
            session_generation: self.inner.session_generation,
            connection_origin: Arc::clone(&self.statement_origin),
        };
        match self.close_statement_exchange(cx, &victim_stmt).await {
            Outcome::Ok(()) => {
                self.inner.consecutive_deallocate_failures = 0;
            }
            Outcome::Err(_) | Outcome::Panicked(_) => {
                // Real backend failure - increment failure counter
                self.enqueue_failed_deallocate(victim_name);
            }
            Outcome::Cancelled(_) => {
                // Caller cancellation - preserve statement for retry but don't count as backend failure
                self.enqueue_cancelled_deallocate(victim_name);
            }
        }
    }

    /// br-asupersync-7v80ju: push a failed-deallocate name onto the
    /// retry queue and bump the consecutive-failure counter. Bounded
    /// by [`DEALLOCATE_RETRY_QUEUE_CAP`]; when the queue is full the
    /// oldest pending name is dropped (we'd rather lose a single
    /// retry slot than leak unbounded memory on the client side).
    fn enqueue_failed_deallocate(&mut self, name: String) {
        if self.inner.deallocate_retry_queue.len() >= DEALLOCATE_RETRY_QUEUE_CAP {
            // Drop oldest to bound memory; the dropped name is now a
            // permanent server-side leak (1 prepared statement) but
            // we cap the BLAST RADIUS rather than letting the queue
            // itself become a leak vector.
            let _ = self.inner.deallocate_retry_queue.pop_front();
        }
        self.inner.deallocate_retry_queue.push_back(name);
        self.inner.consecutive_deallocate_failures =
            self.inner.consecutive_deallocate_failures.saturating_add(1);
        if self.inner.consecutive_deallocate_failures >= DEALLOCATE_FAILURE_UNHEALTHY_THRESHOLD {
            self.inner.unhealthy = true;
        }
    }

    /// Queue a statement name for later close when local state has already
    /// invalidated the cache entry but no backend failure has occurred.
    fn enqueue_local_deallocate(&mut self, name: String) {
        if self.inner.deallocate_retry_queue.len() >= DEALLOCATE_RETRY_QUEUE_CAP {
            let _ = self.inner.deallocate_retry_queue.pop_front();
        }
        self.inner.deallocate_retry_queue.push_back(name);
    }

    /// Enqueue a statement name for later deallocate retry due to caller
    /// cancellation. Unlike `enqueue_failed_deallocate`, this does NOT
    /// increment the consecutive failure counter or mark the connection
    /// unhealthy, since caller cancellation is not a backend failure.
    fn enqueue_cancelled_deallocate(&mut self, name: String) {
        self.enqueue_local_deallocate(name);
        // Notably: do NOT increment consecutive_deallocate_failures
        // or set unhealthy=true for caller cancellation
    }

    fn restore_deallocate_remainder(&mut self, remainder: Vec<String>) {
        let restore_len = remainder.len().min(DEALLOCATE_RETRY_QUEUE_CAP);
        let drop_count = remainder.len().saturating_sub(restore_len);
        if drop_count > 0 {
            // Drop the oldest entries to honour the CAP (older entries
            // are most likely to have been stale by now anyway).
            self.inner
                .deallocate_retry_queue
                .extend(remainder.into_iter().skip(drop_count));
        } else {
            self.inner.deallocate_retry_queue.extend(remainder);
        }
    }

    /// br-asupersync-7v80ju: drain the deallocate retry queue,
    /// retrying each pending CLOSE. Stops at the first failure (so we
    /// don't hammer a flaky server) and re-enqueues the name plus any
    /// remaining queue tail. Called at the start of public query,
    /// execute, and prepare paths so retries piggy-back on the next
    /// request.
    async fn flush_pending_deallocates(&mut self, cx: &Cx) -> Outcome<(), PgError> {
        // Drain the queue into a local Vec so we can re-enqueue the
        // remainder if any retry fails. Splitting the borrow this way
        // avoids holding `&mut self.inner.deallocate_retry_queue`
        // across the `.await` on close_statement.
        let mut pending = std::mem::take(&mut self.inner.deallocate_retry_queue).into_iter();
        let mut remainder: Vec<String> = Vec::new();
        while let Some(name) = pending.next() {
            let stmt = PgStatement {
                name: name.clone(),
                sql: String::new(),
                param_oids: Vec::new(),
                columns: Vec::new(),
                session_generation: self.inner.session_generation,
                connection_origin: Arc::clone(&self.statement_origin),
            };
            match self.close_statement_exchange(cx, &stmt).await {
                Outcome::Ok(()) => {
                    self.inner.consecutive_deallocate_failures = 0;
                }
                Outcome::Err(err) => {
                    // Real backend failure - increment failure counter and mark unhealthy
                    remainder.push(name);
                    self.inner.consecutive_deallocate_failures =
                        self.inner.consecutive_deallocate_failures.saturating_add(1);
                    if self.inner.consecutive_deallocate_failures
                        >= DEALLOCATE_FAILURE_UNHEALTHY_THRESHOLD
                    {
                        self.inner.unhealthy = true;
                    }
                    remainder.extend(pending);
                    self.restore_deallocate_remainder(remainder);
                    return if self.inner.closed {
                        Outcome::Err(err)
                    } else {
                        Outcome::Ok(())
                    };
                }
                Outcome::Panicked(payload) => {
                    remainder.push(name);
                    self.inner.consecutive_deallocate_failures =
                        self.inner.consecutive_deallocate_failures.saturating_add(1);
                    if self.inner.consecutive_deallocate_failures
                        >= DEALLOCATE_FAILURE_UNHEALTHY_THRESHOLD
                    {
                        self.inner.unhealthy = true;
                    }
                    remainder.extend(pending);
                    self.restore_deallocate_remainder(remainder);
                    return Outcome::Panicked(payload);
                }
                Outcome::Cancelled(reason) => {
                    // Caller cancellation - preserve name for retry but don't count as backend failure
                    remainder.push(name);
                    remainder.extend(pending);
                    self.restore_deallocate_remainder(remainder);
                    return Outcome::Cancelled(reason);
                }
            }
        }
        self.restore_deallocate_remainder(remainder);
        Outcome::Ok(())
    }

    async fn flush_pending_deallocates_before_request(&mut self, cx: &Cx) -> Outcome<(), PgError> {
        if !self.inner.deallocate_retry_queue.is_empty() {
            // Boxed, because every request passes here and hardly one of them finds a
            // statement to close.
            match erase_send(self.flush_pending_deallocates(cx)).await {
                Outcome::Ok(()) => {}
                failed => return failed,
            }
        }
        if self.inner.closed {
            Outcome::Err(PgError::ConnectionClosed)
        } else {
            Outcome::Ok(())
        }
    }

    /// br-asupersync-7v80ju: returns true when the connection has
    /// suffered enough consecutive deallocate failures to be
    /// considered untrustworthy. Pool implementations should observe
    /// this on connection return and evict-rather-than-recycle when
    /// it is true.
    #[must_use]
    pub fn is_unhealthy(&self) -> bool {
        self.inner.unhealthy
    }

    /// br-asupersync-7v80ju: number of pending CLOSE retries. Exposed
    /// for telemetry / pool decisions and for regression tests.
    #[must_use]
    pub fn pending_deallocate_count(&self) -> usize {
        self.inner.deallocate_retry_queue.len()
    }

    fn parse_command_tag(data: &[u8]) -> Option<&str> {
        std::str::from_utf8(data)
            .ok()
            .map(|tag| tag.trim_end_matches('\0'))
    }

    fn affected_rows_from_command_tag(tag: &str) -> Option<u64> {
        let mut parts = tag.split_ascii_whitespace();
        match parts.next()? {
            "INSERT" => {
                let _oid = parts.next()?;
                let count = parts.next()?;
                if parts.next().is_some() {
                    return None;
                }
                count.parse::<u64>().ok()
            }
            "UPDATE" | "DELETE" | "MERGE" | "SELECT" | "COPY" | "MOVE" | "FETCH" => {
                let count = parts.next()?;
                if parts.next().is_some() {
                    return None;
                }
                count.parse::<u64>().ok()
            }
            _ => None,
        }
    }

    fn command_tag_requires_prepared_cache_invalidation(tag: &str) -> bool {
        let Some(verb) = tag.split_ascii_whitespace().next() else {
            return false;
        };
        matches!(
            verb,
            "ALTER" | "CREATE" | "DEALLOCATE" | "DISCARD" | "DROP" | "RESET" | "SET"
        )
    }

    /// Fail closed for any command tag that may reflect a session mutation.
    ///
    /// PostgreSQL reports both `SET LOCAL ...` and session-scoped `SET ...`
    /// with the same `SET` command tag, so pooled reuse cannot distinguish
    /// whether the setting was transaction-local or session-wide from the
    /// backend response alone. Treating all `SET` completions as
    /// discard-on-pool-return ensures the next tenant never inherits
    /// ambiguous role/GUC state.
    fn command_tag_requires_session_discard(tag: &str) -> bool {
        let Some(verb) = tag.split_ascii_whitespace().next() else {
            return false;
        };
        matches!(verb, "DISCARD" | "RESET" | "SET")
    }

    fn invalidate_prepared_cache_after_schema_or_session_change(&mut self) {
        let stale_names = self.inner.prepared_cache.clear_returning_names();
        for name in stale_names {
            self.enqueue_local_deallocate(name);
        }
    }

    fn validate_prepared_bind_arity(
        stmt: &PgStatement,
        params: &[&dyn ToSql],
    ) -> Result<(), PgError> {
        let expected = stmt.param_oids.len();
        let got = params.len();
        if expected != got {
            return Err(PgError::Protocol(format!(
                "prepared statement '{}' expects {} parameters, got {}",
                stmt.name, expected, got
            )));
        }
        Ok(())
    }

    /// `prepare` sends no type hints, so the server infers each parameter's
    /// type. A binary integer bound where it inferred a float, or a binary
    /// float where it inferred an integer, has the same width, so the server
    /// reads the bytes as the other type and stores a wrong value without
    /// an error: `100i64` for a `double precision` parameter stored
    /// 4.94e-322. Those pairs are refused before anything is written. So is
    /// a binary number where it inferred a date, a time or `money` of the
    /// same width (`i64` or `f64` for `timestamp`, `timestamptz` or `time`;
    /// `i32` or `f32` for `date`; `f64` for `money`), which the server reads
    /// as microseconds or days since its epoch, or as cents, and a
    /// `SystemTime` where it inferred another built-in type. A value meant
    /// as that raw encoding still binds through a `ToSql` that reports the
    /// parameter's own type, and any value binds as text. NULLs carry no
    /// bytes and pass; other mismatches are left to the server.
    fn validate_prepared_bind_types(
        stmt: &PgStatement,
        params: &[&dyn ToSql],
    ) -> Result<(), PgError> {
        const INTEGERS: [u32; 3] = [oid::INT2, oid::INT4, oid::INT8];
        const FLOATS: [u32; 2] = [oid::FLOAT4, oid::FLOAT8];
        // `time without time zone`, microseconds since midnight.
        const TIME: u32 = 1083;
        // `money`, an eight-byte count of cents.
        const MONEY: u32 = 790;
        for (position, (param, &expected)) in params.iter().zip(&stmt.param_oids).enumerate() {
            let sent = param.type_oid();
            let crossed = (INTEGERS.contains(&sent) && FLOATS.contains(&expected))
                || (FLOATS.contains(&sent) && INTEGERS.contains(&expected));
            // A number where the server typed a date, a time or `money` of
            // the same width: the server reads the eight bytes as
            // microseconds since 2000-01-01 (or since midnight) or as cents,
            // or the four bytes as days since 2000-01-01, and stores whatever
            // that is. `execute_params` refuses the same bind (42804).
            let read_raw = (matches!(sent, oid::INT8 | oid::FLOAT8)
                && matches!(expected, oid::TIMESTAMP | oid::TIMESTAMPTZ | TIME))
                || (matches!(sent, oid::INT4 | oid::FLOAT4) && expected == oid::DATE)
                || (sent == oid::FLOAT8 && expected == MONEY);
            // A `SystemTime` where the server typed another built-in type,
            // `timestamp without time zone` above all: the binary value would
            // be stored unconverted, as UTC wall-clock time, while the same
            // value through `execute_params` is converted to the session's
            // zone (br-asupersync-qml5yb). Other `ToSql` types bind as they
            // did in v0.4.3, and a user-defined type (a domain over
            // `timestamptz`, OID 16384 or above) is left to the server.
            let misplaced_instant = param.binds_system_time()
                && expected < FIRST_NORMAL_OBJECT_ID
                && ((sent == oid::TIMESTAMPTZ && expected != oid::TIMESTAMPTZ)
                    || (sent == oid::TIMESTAMPTZ_ARRAY && expected != oid::TIMESTAMPTZ_ARRAY));
            if !(crossed || read_raw || misplaced_instant)
                || param.format() != Format::Binary
                || matches!(param.to_sql(&mut Vec::new())?, IsNull::Yes)
            {
                continue;
            }
            let number = position + 1;
            let consequence = if crossed {
                "the binary value would be stored as a different number".to_string()
            } else if read_raw {
                "the server would read the binary number's bytes as that type, not \
                 convert it; bind a value whose ToSql reports that type, or text"
                    .to_string()
            } else {
                format!("cast it (${number}::timestamptz) so the server converts the instant")
            };
            return Err(PgError::Protocol(format!(
                "prepared statement '{}' parameter ${number} is bound as type OID {sent}, but \
                 the server expects type OID {expected}; {consequence}",
                stmt.name
            )));
        }
        Ok(())
    }

    /// The Bind message for `stmt`. A binary `text[]` value (`Vec<String>`,
    /// `Vec<&str>`) where the server typed the parameter `varchar[]`,
    /// `bpchar[]` or `name[]` (a catalog query's `relname = ANY($1)`) is sent
    /// as that array type: `array_recv` refuses a header whose element type
    /// is not the parameter's (42804), although the element bytes are the
    /// same. A scalar `String` binds to `varchar` here already, and
    /// `execute_params` binds the array (br-asupersync-qml5yb).
    fn bind_prepared(stmt: &PgStatement, params: &[&dyn ToSql]) -> Result<Vec<u8>, PgError> {
        let retyped: Vec<Option<TextArrayAs<'_>>> = params
            .iter()
            .zip(stmt.param_oids.iter().copied().chain(std::iter::repeat(0)))
            .map(|(param, expected)| {
                let element_oid = match expected {
                    oid::VARCHAR_ARRAY => oid::VARCHAR,
                    oid::BPCHAR_ARRAY => oid::BPCHAR,
                    oid::NAME_ARRAY => oid::NAME,
                    _ => return None,
                };
                (param.type_oid() == oid::TEXT_ARRAY && param.format() == Format::Binary).then(
                    || TextArrayAs {
                        inner: *param,
                        array_oid: expected,
                        element_oid,
                    },
                )
            })
            .collect();
        let bound: Vec<&dyn ToSql> = params
            .iter()
            .zip(&retyped)
            .map(|(param, retyped)| retyped.as_ref().map_or(*param, |r| r as &dyn ToSql))
            .collect();
        build_bind_msg("", &stmt.name, &bound, Format::Text)
    }

    /// Execute a prepared statement returning rows.
    ///
    /// A handle from another connection is re-prepared from its retained SQL
    /// on this backend. Its connection-local statement name is never reused.
    pub async fn query_prepared(
        &mut self,
        cx: &Cx,
        stmt: &PgStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<Vec<PgRow>, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
        let rebound_stmt = match self.ensure_open_for_request(cx).await {
            Outcome::Ok(PgOpenState::AlreadyOpen)
                if Arc::ptr_eq(&stmt.connection_origin, &self.statement_origin)
                    && stmt.session_generation == self.inner.session_generation =>
            {
                None
            }
            // A foreign handle, or one from before a reconnect, may name
            // unrelated SQL on this backend. Resolve its retained SQL through
            // this connection's cache and use the local metadata for binding.
            Outcome::Ok(PgOpenState::AlreadyOpen | PgOpenState::Reconnected) => {
                if stmt.sql.is_empty() {
                    return Outcome::Err(PgError::ConnectionClosed);
                }
                match self.prepare(cx, &stmt.sql).await {
                    Outcome::Ok(stmt) => Some(stmt),
                    Outcome::Err(err) => return Outcome::Err(err),
                    Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                    Outcome::Panicked(payload) => return Outcome::Panicked(payload),
                }
            }
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        let stmt = rebound_stmt.as_ref().unwrap_or(stmt);

        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        if let Err(err) = Self::validate_prepared_bind_arity(stmt, params)
            .and_then(|()| Self::validate_prepared_bind_types(stmt, params))
        {
            return Outcome::Err(err);
        }
        let bind = match Self::bind_prepared(stmt, params) {
            Ok(b) => b,
            Err(e) => return Outcome::Err(e),
        };
        let describe = match build_describe_msg(b'P', "") {
            Ok(d) => d,
            Err(e) => return Outcome::Err(e),
        };
        let execute = match build_execute_msg("", 0) {
            Ok(e) => e,
            Err(err) => return Outcome::Err(err),
        };
        let sync = match build_sync_msg() {
            Ok(s) => s,
            Err(e) => return Outcome::Err(e),
        };

        // Calculate total length with overflow protection for message concatenation
        let total = bind
            .len()
            .saturating_add(describe.len())
            .saturating_add(execute.len())
            .saturating_add(sync.len());
        let mut combined = Vec::with_capacity(total);
        combined.extend_from_slice(&bind);
        combined.extend_from_slice(&describe);
        combined.extend_from_slice(&execute);
        combined.extend_from_slice(&sync);

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Mark closed before the protocol exchange to prevent desync on cancel.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &combined).await {
            return self.fail_in_flight(e);
        }

        let result = self.read_extended_query_results(cx).await;
        self.forget_unusable_prepared_statement(&result, &stmt.name);
        result
    }

    /// Execute a prepared statement returning affected row count.
    ///
    /// A handle from another connection is re-prepared from its retained SQL
    /// on this backend. Its connection-local statement name is never reused.
    pub async fn execute_prepared(
        &mut self,
        cx: &Cx,
        stmt: &PgStatement,
        params: &[&dyn ToSql],
    ) -> Outcome<u64, PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
        let rebound_stmt = match self.ensure_open_for_request(cx).await {
            Outcome::Ok(PgOpenState::AlreadyOpen)
                if Arc::ptr_eq(&stmt.connection_origin, &self.statement_origin)
                    && stmt.session_generation == self.inner.session_generation =>
            {
                None
            }
            // A foreign handle, or one from before a reconnect, may name
            // unrelated SQL on this backend. Resolve its retained SQL through
            // this connection's cache and use the local metadata for binding.
            Outcome::Ok(PgOpenState::AlreadyOpen | PgOpenState::Reconnected) => {
                if stmt.sql.is_empty() {
                    return Outcome::Err(PgError::ConnectionClosed);
                }
                match self.prepare(cx, &stmt.sql).await {
                    Outcome::Ok(stmt) => Some(stmt),
                    Outcome::Err(err) => return Outcome::Err(err),
                    Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                    Outcome::Panicked(payload) => return Outcome::Panicked(payload),
                }
            }
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        };
        let stmt = rebound_stmt.as_ref().unwrap_or(stmt);

        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        match self.apply_statement_timeout(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        if let Err(err) = Self::validate_prepared_bind_arity(stmt, params)
            .and_then(|()| Self::validate_prepared_bind_types(stmt, params))
        {
            return Outcome::Err(err);
        }
        let bind = match Self::bind_prepared(stmt, params) {
            Ok(b) => b,
            Err(e) => return Outcome::Err(e),
        };
        let execute = match build_execute_msg("", 0) {
            Ok(e) => e,
            Err(e) => return Outcome::Err(e),
        };
        let sync = match build_sync_msg() {
            Ok(s) => s,
            Err(e) => return Outcome::Err(e),
        };

        // Calculate total length with overflow protection for message concatenation
        let total = bind
            .len()
            .saturating_add(execute.len())
            .saturating_add(sync.len());
        let mut combined = Vec::with_capacity(total);
        combined.extend_from_slice(&bind);
        combined.extend_from_slice(&execute);
        combined.extend_from_slice(&sync);

        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        // Mark closed before the protocol exchange to prevent desync on cancel.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &combined).await {
            return self.fail_in_flight(e);
        }

        let result = self.read_extended_execute_results(cx).await;
        self.forget_unusable_prepared_statement(&result, &stmt.name);
        result
    }

    /// A cached statement the server can no longer run is dropped from the
    /// cache and deallocated, so the next `prepare` of its SQL parses it
    /// again. 0A000 "cached plan must not change result type" follows
    /// another session altering a table the statement reads; 26000 means
    /// the server no longer has it. Before, `prepare` kept returning the
    /// cached handle and every call failed until the connection was
    /// recycled.
    fn forget_unusable_prepared_statement<T>(
        &mut self,
        result: &Outcome<T, PgError>,
        statement_name: &str,
    ) {
        if let Outcome::Err(PgError::Server { code, .. }) = result
            && matches!(code.as_str(), "0A000" | "26000")
            && self
                .inner
                .prepared_cache
                .remove_by_statement_name(statement_name)
        {
            self.enqueue_local_deallocate(statement_name.to_owned());
        }
    }

    /// Close a prepared statement, freeing server-side resources.
    ///
    /// Only the connection that created the handle can close its server-side
    /// name. A foreign handle returns a local protocol error without changing
    /// this connection's session or prepared-statement cache.
    pub async fn close_statement(&mut self, cx: &Cx, stmt: &PgStatement) -> Outcome<(), PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(
                cx.cancel_reason()
                    .unwrap_or_else(|| CancelReason::user("cancelled")),
            );
        }
        if !Arc::ptr_eq(&stmt.connection_origin, &self.statement_origin) {
            return Outcome::Err(PgError::Protocol(
                "prepared statement belongs to a different PostgreSQL connection".to_string(),
            ));
        }
        if self.inner.closed {
            return if self.inner.explicitly_closed {
                Outcome::Err(PgError::ConnectionClosed)
            } else {
                Outcome::Ok(())
            };
        }
        self.close_statement_exchange(cx, stmt).await
    }

    async fn close_statement_exchange(
        &mut self,
        cx: &Cx,
        stmt: &PgStatement,
    ) -> Outcome<(), PgError> {
        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(err) => return Outcome::Err(err),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        let close = match build_close_msg(b'S', &stmt.name) {
            Ok(c) => c,
            Err(e) => return Outcome::Err(e),
        };
        let sync = match build_sync_msg() {
            Ok(s) => s,
            Err(e) => return Outcome::Err(e),
        };

        // Calculate capacity with overflow protection for message concatenation
        let mut combined = Vec::with_capacity(close.len().saturating_add(sync.len()));
        combined.extend_from_slice(&close);
        combined.extend_from_slice(&sync);

        // Mark closed before the protocol exchange to prevent desync on cancel.
        self.inner.closed = true;

        if let Err(e) = self.write_all(cx, &combined).await {
            return self.fail_in_flight(e);
        }

        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.read_message(cx).await {
                Ok(m) => m,
                Err(e) => return self.fail_in_flight(e),
            };
            match msg_type {
                b'3' => { /* CloseComplete */ }
                b'Z' => {
                    // ReadyForQuery — protocol exchange completed cleanly.
                    self.inner.closed = false;
                    if let Err(e) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(e);
                    }
                    let _ = self
                        .inner
                        .prepared_cache
                        .remove_by_statement_name(&stmt.name);
                    break;
                }
                b'E' => {
                    return outcome_from_error(self.parse_error_and_drain(cx, &data).await);
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return self.fail_in_flight(e),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "close statement response",
                        msg_type,
                    ));
                }
            }
        }

        Outcome::Ok(())
    }

    // ========================================================================
    // Internal helpers
    // ========================================================================

    /// Execute one library-owned transaction command (br-asupersync-2oh2u.6.5).
    /// Ordinary SQL keeps its general command semantics; transaction ownership
    /// changes only after the expected command tag and transaction status agree.
    async fn execute_transaction_control(
        &mut self,
        cx: &Cx,
        sql: &str,
        control: PgTransactionControl,
    ) -> Outcome<(), PgError> {
        if cx.checkpoint().is_err() {
            return Outcome::Cancelled(cancelled_reason(cx));
        }
        match self.ensure_open_for_request(cx).await {
            Outcome::Ok(_) => {}
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        match self.flush_pending_deallocates_before_request(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }
        match self.ensure_no_orphaned_transaction(cx).await {
            Outcome::Ok(()) => {}
            Outcome::Err(error) => return Outcome::Err(error),
            Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
            Outcome::Panicked(payload) => return Outcome::Panicked(payload),
        }

        let mut buffer = MessageBuffer::new();
        buffer.write_cstring(sql);
        let message = match buffer.build_message(FrontendMessage::Query as u8) {
            Ok(message) => message,
            Err(error) => return Outcome::Err(error),
        };

        // BEGIN has no transaction guard yet. Mark uncertainty before its
        // first write too, so cancellation or dropping an incomplete response
        // cannot turn an unacknowledged transaction into an idle reconnect.
        self.inner.closed = true;
        self.inner.needs_rollback = true;
        let response = match self.write_all(cx, &message).await {
            Ok(()) => {
                self.read_transaction_control_response(
                    cx,
                    control,
                    PgTransactionErrorPolicy::Resynchronize,
                )
                .await
            }
            Err(error) => Err(error),
        };
        match response {
            Ok(()) => {
                self.inner.needs_rollback = false;
                self.inner.closed = false;
                Outcome::Ok(())
            }
            Err(error) if matches!(&error, PgError::Server { .. }) && !self.inner.closed => {
                // A valid ErrorResponse followed by ReadyForQuery proves
                // synchronization, not successful COMMIT. In particular,
                // serialization failure + idle must remain retryable without
                // poisoning a connection whose transaction already ended.
                self.inner.needs_rollback = self.inner.transaction_status != b'I';
                outcome_from_error(error)
            }
            Err(error) => self.fail_in_flight(error),
        }
    }

    /// Clear an orphaned transaction left by a dropped `PgTransaction`.
    ///
    /// Called when `needs_rollback` is set: require a successful ROLLBACK completion
    /// and an idle `ReadyForQuery` before admitting any caller operation.
    /// A synchronization marker alone does not prove rollback succeeded.
    async fn clear_orphaned_transaction(&mut self, cx: &Cx) -> Result<(), PgError> {
        // Mark the connection closed while we perform the rollback.
        // If this future is dropped mid-flight (e.g. by timeout), the connection
        // will remain closed, preventing protocol desynchronization.
        self.inner.closed = true;

        let mut buf = MessageBuffer::new();
        buf.write_cstring("ROLLBACK");
        let msg = buf.build_message(FrontendMessage::Query as u8)?;

        if let Err(e) = self.write_all(cx, &msg).await {
            self.abort_in_flight_exchange();
            return Err(e);
        }

        if let Err(e) = self
            .read_transaction_control_response(
                cx,
                PgTransactionControl::Rollback,
                PgTransactionErrorPolicy::Close,
            )
            .await
        {
            // Never send queued caller SQL after a refused or unproven
            // rollback, even if the peer sent a ReadyForQuery marker.
            self.abort_in_flight_exchange();
            cx.trace(&format!("Failed to acknowledge orphaned ROLLBACK: {e}"));
            return Err(e);
        }

        // Only this transaction's debt was resolved. Session dirtiness may
        // predate BEGIN and must still prevent returning the connection to a pool.
        self.inner.needs_rollback = false;
        self.inner.closed = false;

        Ok(())
    }

    /// Validate one managed transaction-control exchange. Both CommandComplete
    /// and ReadyForQuery are required; neither proves success independently.
    /// Server-error resynchronization is separate from success, and is disabled
    /// for orphan cleanup, where a refusal must never admit queued caller SQL.
    async fn read_transaction_control_response(
        &mut self,
        cx: &Cx,
        control: PgTransactionControl,
        error_policy: PgTransactionErrorPolicy,
    ) -> Result<(), PgError> {
        let mut completed = false;
        let mut server_error: Option<PgError> = None;
        let expected_tag = control.command_tag();
        loop {
            if cx.checkpoint().is_err() {
                return self.finish_io_result(cx, Err(cancelled_error(cx))).await;
            }
            let (msg_type, data) = match self.read_message(cx).await {
                Ok(message) => message,
                Err(error) => {
                    return Err(match (server_error.take(), error) {
                        (_, PgError::Cancelled(reason)) => PgError::Cancelled(reason),
                        (Some(original), drain_error) => PgError::Protocol(format!(
                            "{original}; additionally failed to drain to ReadyForQuery: {drain_error}"
                        )),
                        (None, error) => error,
                    });
                }
            };
            match msg_type {
                b'C' => {
                    if completed || server_error.is_some() {
                        return Err(PgError::Protocol(format!(
                            "{expected_tag} received CommandComplete after a terminal response"
                        )));
                    }
                    let mut reader = MessageReader::new(&data);
                    let tag = reader.read_cstring()?;
                    reader.ensure_consumed("transaction-control CommandComplete")?;
                    if tag != expected_tag {
                        return Err(PgError::Protocol(format!(
                            "{expected_tag} received unexpected command tag: {tag:?}"
                        )));
                    }
                    completed = true;
                }
                b'Z' => {
                    let status = Self::parse_ready_for_query_transaction_status(&data)?;
                    if let Some(error) = server_error.take() {
                        self.handle_ready_for_query(&data)?;
                        self.inner.closed = false;
                        return Err(error);
                    }
                    if !completed {
                        return Err(PgError::Protocol(format!(
                            "{expected_tag} reached ReadyForQuery without CommandComplete"
                        )));
                    }
                    if status != control.ready_status() {
                        return Err(PgError::Protocol(format!(
                            "{expected_tag} received unexpected ReadyForQuery state: {status:#04X}"
                        )));
                    }
                    self.handle_ready_for_query(&data)?;
                    return Ok(());
                }
                b'E' => {
                    let error = self.parse_error_response(&data)?;
                    if matches!(error_policy, PgTransactionErrorPolicy::Close) {
                        return Err(error);
                    }
                    if completed || server_error.is_some() {
                        return Err(PgError::Protocol(format!(
                            "{expected_tag} received ErrorResponse after a terminal response: {error}"
                        )));
                    }
                    server_error = Some(error);
                }
                _ => {
                    if !self.handle_async_backend_message(msg_type, &data)? {
                        return Err(unexpected_backend_message(
                            "transaction-control response",
                            msg_type,
                        ));
                    }
                }
            }
        }
    }

    /// Write data to the stream using async I/O and flush.
    ///
    /// The flush is necessary for TLS streams which may buffer outgoing
    /// data until explicitly flushed.
    async fn write_all_unchecked(&mut self, data: &[u8]) -> Result<(), PgError> {
        let mut pos = 0;
        while pos < data.len() {
            let written = std::future::poll_fn(|task_cx| {
                Pin::new(&mut self.inner.stream).poll_write(task_cx, &data[pos..])
            })
            .await
            .map_err(PgError::Io)?;

            if written == 0 {
                return Err(PgError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write data",
                )));
            }
            pos += written;
        }
        std::future::poll_fn(|task_cx| Pin::new(&mut self.inner.stream).poll_flush(task_cx))
            .await
            .map_err(PgError::Io)?;
        Ok(())
    }

    /// Write data to the stream using async I/O and flush with explicit
    /// cancellation checks from the caller-provided capability context.
    async fn write_all(&mut self, cx: &Cx, data: &[u8]) -> Result<(), PgError> {
        let result = self.write_all_cancellable(cx, data).await;
        self.finish_io_result(cx, result).await
    }

    async fn write_all_cancellable(&mut self, cx: &Cx, data: &[u8]) -> Result<(), PgError> {
        let mut pos = 0;
        let mut cancel_wake = CancelWakerGuard::new(cx);
        while pos < data.len() {
            let written = std::future::poll_fn(|task_cx| {
                cancel_wake.refresh(task_cx);
                if cancel_wake.is_cancelled() {
                    return Poll::Ready(Err(cancelled_error(cx)));
                }
                match Pin::new(&mut self.inner.stream).poll_write(task_cx, &data[pos..]) {
                    Poll::Ready(Ok(written)) => Poll::Ready(Ok(written)),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(io_or_cancelled(cx, err))),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await?;

            if written == 0 {
                return Err(PgError::Io(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write data",
                )));
            }
            pos += written;
        }
        std::future::poll_fn(|task_cx| {
            cancel_wake.refresh(task_cx);
            if cancel_wake.is_cancelled() {
                return Poll::Ready(Err(cancelled_error(cx)));
            }
            match Pin::new(&mut self.inner.stream).poll_flush(task_cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(io_or_cancelled(cx, err))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        Ok(())
    }

    /// Read exactly `len` bytes from the stream.
    #[cfg(test)]
    async fn read_exact(&mut self, cx: &Cx, buf: &mut [u8]) -> Result<(), PgError> {
        let result = read_exact_from(cx, &mut self.inner.stream, buf).await;
        self.finish_io_result(cx, result).await
    }

    /// Read a complete message from the stream.
    async fn read_message(&mut self, cx: &Cx) -> Result<(u8, Vec<u8>), PgError> {
        self.read_message_with_body_limit(cx, MAX_BACKEND_MESSAGE_LEN as usize - 4, "backend")
            .await
    }

    /// Read one message while enforcing a context-specific body cap before
    /// allocating or reading the body. Authentication uses much smaller caps
    /// than data-bearing backend messages.
    async fn read_message_with_body_limit(
        &mut self,
        cx: &Cx,
        max_body_len: usize,
        context: &str,
    ) -> Result<(u8, Vec<u8>), PgError> {
        let result = self.read_message_buffered(cx, max_body_len, context).await;
        self.finish_io_result(cx, result).await
    }

    /// Frame progress is shared with idle receivers. Only the active-query
    /// wrapper above sends CancelRequest and closes on cancellation.
    async fn read_message_buffered(
        &mut self,
        cx: &Cx,
        max_body_len: usize,
        context: &str,
    ) -> Result<(u8, Vec<u8>), PgError> {
        let mut cancel_wake = CancelWakerGuard::new(cx);
        std::future::poll_fn(|task_cx| {
            let inner = &mut self.inner;
            loop {
                cancel_wake.refresh(task_cx);
                if cancel_wake.is_cancelled() {
                    return Poll::Ready(Err(cancelled_error(cx)));
                }
                let frame = &mut inner.backend_frame;
                let reading_header = frame.header_read < frame.header.len();
                let target = if reading_header {
                    &mut frame.header[frame.header_read..]
                } else {
                    let body_len = match backend_message_body_len(i32::from_be_bytes([
                        frame.header[1],
                        frame.header[2],
                        frame.header[3],
                        frame.header[4],
                    ])) {
                        Ok(len) => len,
                        Err(err) => return Poll::Ready(Err(err)),
                    };
                    if body_len > max_body_len {
                        return Poll::Ready(Err(PgError::Protocol(format!(
                            "{context} message body is {body_len} bytes; maximum is {max_body_len}"
                        ))));
                    }
                    frame.body.resize(body_len, 0);
                    if frame.body_read == body_len {
                        let msg_type = frame.header[0];
                        let body = std::mem::take(&mut frame.body);
                        frame.header_read = 0;
                        frame.body_read = 0;
                        inner.last_exchange_at = cx.now();
                        return Poll::Ready(Ok((msg_type, body)));
                    }
                    &mut frame.body[frame.body_read..]
                };
                let mut read_buf = ReadBuf::new(target);
                match Pin::new(&mut inner.stream).poll_read(task_cx, &mut read_buf) {
                    Poll::Pending => {
                        #[cfg(test)]
                        if let Some(progress) = &frame.pending_progress {
                            progress.store(
                                frame.header_read + frame.body_read,
                                std::sync::atomic::Ordering::Release,
                            );
                        }
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(io_or_cancelled(cx, err))),
                    Poll::Ready(Ok(())) => {
                        let read = read_buf.filled().len();
                        if read == 0 {
                            return Poll::Ready(Err(eof_or_cancelled(cx)));
                        }
                        if reading_header {
                            frame.header_read += read;
                        } else {
                            frame.body_read += read;
                        }
                    }
                }
            }
        })
        .await
    }

    /// Parse RowDescription message.
    fn parse_row_description(
        &self,
        data: &[u8],
    ) -> Result<(Vec<PgColumn>, BTreeMap<String, usize>), PgError> {
        let mut reader = MessageReader::new(data);
        let num_fields_i16 = reader.read_i16()?;
        if num_fields_i16 < 0 {
            return Err(PgError::Protocol(format!(
                "negative field count in RowDescription: {num_fields_i16}"
            )));
        }
        let num_fields = num_fields_i16 as usize;

        let mut columns = Vec::with_capacity(num_fields);
        let mut indices = BTreeMap::new();

        for i in 0..num_fields {
            let name = reader.read_cstring()?.to_string();
            let table_oid = reader.read_i32()? as u32;
            let column_id = reader.read_i16()?;
            let type_oid = reader.read_i32()? as u32;
            let type_size = reader.read_i16()?;
            let type_modifier = reader.read_i32()?;
            let format_code = reader.read_i16()?;

            indices.insert(name.clone(), i);
            columns.push(PgColumn {
                name,
                table_oid,
                column_id,
                type_oid,
                type_size,
                type_modifier,
                format_code,
            });
        }

        reader.ensure_consumed("RowDescription")?;
        Ok((columns, indices))
    }

    /// Parse DataRow message.
    fn parse_data_row(&self, data: &[u8], columns: &[PgColumn]) -> Result<Vec<PgValue>, PgError> {
        let mut reader = MessageReader::new(data);
        let num_values_i16 = reader.read_i16()?;
        if num_values_i16 < 0 {
            return Err(PgError::Protocol(format!(
                "negative value count in DataRow: {num_values_i16}"
            )));
        }
        let num_values = num_values_i16 as usize;

        if num_values != columns.len() {
            return Err(PgError::Protocol(format!(
                "DataRow column count mismatch: expected {}, got {num_values}",
                columns.len()
            )));
        }

        let mut values = Vec::with_capacity(num_values);

        for i in 0..num_values {
            let len = reader.read_i32()?;
            match len.cmp(&-1) {
                std::cmp::Ordering::Equal => {
                    // NULL value
                    values.push(PgValue::Null);
                }
                std::cmp::Ordering::Less => {
                    return Err(PgError::Protocol(format!(
                        "negative column length in DataRow: {len}"
                    )));
                }
                std::cmp::Ordering::Greater => {
                    let data = reader.read_bytes(len as usize)?;
                    let col = columns.get(i);
                    let type_oid = col.map_or(oid::TEXT, |c| c.type_oid);
                    let format = col.map_or(0, |c| c.format_code);

                    let value = match format {
                        0 => {
                            // Text format
                            self.parse_text_value(data, type_oid)?
                        }
                        1 => {
                            // Binary format
                            self.parse_binary_value(data, type_oid)?
                        }
                        _ => {
                            return Err(PgError::Protocol(format!(
                                "invalid format code in DataRow column {i}: {format}"
                            )));
                        }
                    };
                    values.push(value);
                }
            }
        }

        reader.ensure_consumed("DataRow")?;
        Ok(values)
    }

    /// Parse a text-format value.
    fn parse_text_value(&self, data: &[u8], type_oid: u32) -> Result<PgValue, PgError> {
        let s = std::str::from_utf8(data)
            .map_err(|e| PgError::Protocol(format!("invalid UTF-8: {e}")))?;

        Ok(match type_oid {
            oid::BOOL => PgValue::Bool(bool::from_sql(data, type_oid, Format::Text)?),
            oid::INT2 => PgValue::Int2(
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid int2: {e}")))?,
            ),
            oid::INT4 => PgValue::Int4(
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid int4: {e}")))?,
            ),
            // An OID is unsigned; above 2^31 it keeps the bits, as the binary
            // decoder below does.
            oid::OID => PgValue::Int4(
                s.parse::<u32>()
                    .map_err(|e| PgError::Protocol(format!("invalid oid: {e}")))?
                    .cast_signed(),
            ),
            oid::INT8 => PgValue::Int8(
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid int8: {e}")))?,
            ),
            oid::FLOAT4 => PgValue::Float4(
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid float4: {e}")))?,
            ),
            oid::FLOAT8 => PgValue::Float8(
                s.parse()
                    .map_err(|e| PgError::Protocol(format!("invalid float8: {e}")))?,
            ),
            oid::BYTEA => {
                // Hex format: \x...
                if let Some(hex) = s.strip_prefix("\\x") {
                    let bytes = hex::decode(hex)
                        .map_err(|e| PgError::Protocol(format!("invalid bytea: {e}")))?;
                    PgValue::Bytes(bytes)
                } else {
                    // Escape format (bytea_output = 'escape').
                    PgValue::Bytes(decode_bytea_escape(data)?)
                }
            }
            _ => PgValue::Text(s.to_string()),
        })
    }

    /// Parse a binary-format value.
    fn parse_binary_value(&self, data: &[u8], type_oid: u32) -> Result<PgValue, PgError> {
        Ok(match type_oid {
            oid::BOOL => PgValue::Bool(bool::from_sql(data, type_oid, Format::Binary)?),
            oid::INT2 if data.len() == 2 => PgValue::Int2(i16::from_be_bytes([data[0], data[1]])),
            oid::INT2 => {
                return Err(PgError::Protocol(format!(
                    "INT2 requires exactly 2 bytes, got {}",
                    data.len()
                )));
            }
            oid::INT4 | oid::OID if data.len() == 4 => {
                PgValue::Int4(i32::from_be_bytes([data[0], data[1], data[2], data[3]]))
            }
            oid::INT4 | oid::OID => {
                return Err(PgError::Protocol(format!(
                    "INT4/OID requires exactly 4 bytes, got {}",
                    data.len()
                )));
            }
            oid::INT8 if data.len() == 8 => PgValue::Int8(i64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ])),
            oid::INT8 => {
                return Err(PgError::Protocol(format!(
                    "INT8 requires exactly 8 bytes, got {}",
                    data.len()
                )));
            }
            oid::FLOAT4 if data.len() == 4 => {
                PgValue::Float4(f32::from_be_bytes([data[0], data[1], data[2], data[3]]))
            }
            oid::FLOAT4 => {
                return Err(PgError::Protocol(format!(
                    "FLOAT4 requires exactly 4 bytes, got {}",
                    data.len()
                )));
            }
            oid::FLOAT8 if data.len() == 8 => PgValue::Float8(f64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ])),
            oid::FLOAT8 => {
                return Err(PgError::Protocol(format!(
                    "FLOAT8 requires exactly 8 bytes, got {}",
                    data.len()
                )));
            }
            oid::DATE => PgValue::Text(decode_binary_date_to_text(data)?),
            oid::TIMESTAMP => PgValue::Text(decode_binary_timestamp_to_text(data, false)?),
            oid::INTERVAL => PgValue::Text(decode_binary_interval_to_text(data)?),
            oid::NUMERIC => PgValue::Text(decode_binary_numeric_to_text(data)?),
            oid::UUID => PgValue::Text(decode_binary_uuid_to_text(data)?),
            oid::BYTEA => PgValue::Bytes(data.to_vec()),
            oid::JSONB => {
                if data.first() == Some(&1) {
                    std::str::from_utf8(&data[1..]).map_or_else(
                        |_| PgValue::Bytes(data.to_vec()),
                        |s| PgValue::Text(s.to_string()),
                    )
                } else if data.is_empty() {
                    PgValue::Text(String::new())
                } else {
                    std::str::from_utf8(data).map_or_else(
                        |_| PgValue::Bytes(data.to_vec()),
                        |s| PgValue::Text(s.to_string()),
                    )
                }
            }
            _ => {
                // Try to interpret as text
                std::str::from_utf8(data).map_or_else(
                    |_| PgValue::Bytes(data.to_vec()),
                    |s| PgValue::Text(s.to_string()),
                )
            }
        })
    }

    /// Parse ErrorResponse message.
    fn parse_error_response(&self, data: &[u8]) -> Result<PgError, PgError> {
        let mut reader = MessageReader::new(data);
        let mut code = String::new();
        let mut message = String::new();
        let mut detail = None;
        let mut hint = None;
        let mut diagnostic = PgErrorDiagnostic::default();

        loop {
            let field_type = reader.read_byte()?;
            if field_type == 0 {
                break;
            }
            let value = reader.read_cstring()?.to_string();

            match field_type {
                b'C' => code = value,
                b'M' => message = value,
                b'D' => detail = Some(value),
                b'H' => hint = Some(value),
                // Diagnostic fields per PostgreSQL protocol documentation
                b'c' => diagnostic.constraint_name = Some(value),
                b't' => diagnostic.table_name = Some(value),
                b's' => diagnostic.schema_name = Some(value),
                b'n' => diagnostic.column_name = Some(value),
                b'S' => diagnostic.severity = Some(value),
                b'R' => diagnostic.routine_name = Some(value),
                b'P' => diagnostic.position = Some(value),
                b'p' => diagnostic.internal_position = Some(value),
                b'q' => diagnostic.internal_query = Some(value),
                b'W' => diagnostic.where_context = Some(value),
                b'F' => diagnostic.file_name = Some(value),
                b'L' => diagnostic.line_number = Some(value),
                _ => {} // Unknown field types - future PostgreSQL extensions
            }
        }

        reader.ensure_consumed("ErrorResponse")?;
        Ok(PgError::Server {
            code,
            message,
            detail,
            hint,
            diagnostic,
        })
    }

    /// Parse NoticeResponse message.
    ///
    /// Notice responses share the ErrorResponse wire shape, but they are
    /// non-fatal metadata and can carry server-local detail or hint text.
    /// Keep only the SQLSTATE and primary message so COPY-related notices
    /// cannot accidentally disclose file-system paths or operational hints.
    fn parse_notice_response(&self, data: &[u8]) -> Result<PgError, PgError> {
        let mut reader = MessageReader::new(data);
        let mut code = String::new();
        let mut message = String::new();

        loop {
            let field_type = reader.read_byte()?;
            if field_type == 0 {
                break;
            }
            let value = reader.read_cstring()?.to_string();

            match field_type {
                b'C' => code = value,
                b'M' => message = value,
                _ => {}
            }
        }

        reader.ensure_consumed("NoticeResponse")?;
        Ok(PgError::Server {
            code,
            message,
            detail: None,
            hint: None,
            diagnostic: PgErrorDiagnostic::default(), // Notices don't include diagnostic details
        })
    }

    /// Parse an ErrorResponse and drain to ReadyForQuery.
    ///
    /// Returns the parsed server error when draining succeeds. If draining fails,
    /// returns a protocol error that includes both the server error details and
    /// the drain failure so re-synchronization failures are never swallowed.
    async fn parse_error_and_drain(&mut self, cx: &Cx, data: &[u8]) -> PgError {
        self.parse_error_and_drain_with_body_limit(cx, data, MAX_BACKEND_MESSAGE_LEN as usize - 4)
            .await
    }

    async fn parse_error_and_drain_with_body_limit(
        &mut self,
        cx: &Cx,
        data: &[u8],
        max_message_bytes: usize,
    ) -> PgError {
        let server_err = self.parse_error_response(data).unwrap_or_else(|e| e);
        match self
            .drain_to_ready_with_body_limit(cx, max_message_bytes)
            .await
        {
            Ok(()) => server_err,
            Err(PgError::Cancelled(reason)) => {
                self.abort_in_flight_exchange();
                PgError::Cancelled(reason)
            }
            Err(drain_err) => {
                self.abort_in_flight_exchange();
                PgError::Protocol(format!(
                    "{server_err}; additionally failed to drain to ReadyForQuery: {drain_err}"
                ))
            }
        }
    }

    /// Parse a ParameterDescription message into a list of OIDs.
    fn parse_parameter_description(data: &[u8]) -> Result<Vec<u32>, PgError> {
        let mut reader = MessageReader::new(data);
        let num = reader.read_i16()?;
        if num < 0 {
            return Err(PgError::Protocol(format!(
                "negative parameter count: {num}"
            )));
        }
        let num = num as usize;
        let mut oids = Vec::with_capacity(num);
        for _ in 0..num {
            oids.push(reader.read_i32()? as u32);
        }
        reader.ensure_consumed("ParameterDescription")?;
        Ok(oids)
    }

    fn parse_copy_response(context: &str, data: &[u8]) -> Result<(Format, Vec<Format>), PgError> {
        let mut reader = MessageReader::new(data);
        let overall_format =
            Self::parse_copy_format_code(context, "overall", i16::from(reader.read_byte()?))?;
        let field_count = reader.read_i16()?;
        if field_count < 0 {
            return Err(PgError::Protocol(format!(
                "negative field count in {context}: {field_count}"
            )));
        }

        let field_count = field_count as usize;
        let expected_format_bytes = field_count
            .checked_mul(2)
            .ok_or_else(|| PgError::Protocol(format!("{context} field count overflow")))?;
        if reader.remaining() < expected_format_bytes {
            return Err(PgError::Protocol(format!(
                "{context} declares {field_count} column format code(s) but has only {} byte(s)",
                reader.remaining()
            )));
        }

        let mut field_formats = Vec::with_capacity(field_count);
        for column in 0..field_count {
            let code = reader.read_i16()?;
            field_formats.push(Self::parse_copy_column_format_code(context, column, code)?);
        }

        reader.ensure_consumed(context)?;
        Ok((overall_format, field_formats))
    }

    fn parse_copy_format_code(context: &str, role: &str, code: i16) -> Result<Format, PgError> {
        match code {
            0 => Ok(Format::Text),
            1 => Ok(Format::Binary),
            _ => Err(PgError::Protocol(format!(
                "invalid {context} {role} format code: {code}"
            ))),
        }
    }

    fn parse_copy_column_format_code(
        context: &str,
        column: usize,
        code: i16,
    ) -> Result<Format, PgError> {
        match code {
            0 => Ok(Format::Text),
            1 => Ok(Format::Binary),
            _ => Err(PgError::Protocol(format!(
                "invalid {context} column {column} format code: {code}"
            ))),
        }
    }

    /// Read results from Extended Query Protocol (query path).
    ///
    /// Expects: ParseComplete?, BindComplete, RowDescription?, DataRow*,
    /// CommandComplete, ReadyForQuery.
    async fn read_extended_query_results(&mut self, cx: &Cx) -> Outcome<Vec<PgRow>, PgError> {
        let mut columns: Option<Arc<Vec<PgColumn>>> = None;
        let mut column_indices: Option<Arc<BTreeMap<String, usize>>> = None;
        let mut rows = Vec::with_capacity(16);
        let mut discard_on_pool_return = false;

        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.read_message(cx).await {
                Ok(m) => m,
                Err(e) => return self.fail_in_flight(e),
            };

            match msg_type {
                b'1' | b'2' => { /* ParseComplete / BindComplete */ }
                b'T' => match self.parse_row_description(&data) {
                    Ok((cols, indices)) => {
                        columns = Some(Arc::new(cols));
                        column_indices = Some(Arc::new(indices));
                    }
                    Err(e) => return self.fail_in_flight(e),
                },
                b'n' => { /* NoData */ }
                b'D' => {
                    if rows.len() >= self.inner.max_result_rows {
                        return self.fail_in_flight(PgError::Protocol(format!(
                            "result set exceeded {} row limit",
                            self.inner.max_result_rows,
                        )));
                    }
                    let (Some(cols), Some(indices)) = (&columns, &column_indices) else {
                        return self.fail_in_flight(PgError::Protocol(
                            "received DataRow before RowDescription in extended query response"
                                .to_string(),
                        ));
                    };
                    match self.parse_data_row(&data, cols) {
                        Ok(values) => {
                            rows.push(PgRow {
                                columns: Arc::clone(cols),
                                column_indices: Arc::clone(indices),
                                values,
                            });
                        }
                        Err(e) => return self.fail_in_flight(e),
                    }
                }
                b'C' => {
                    if let Some(tag) = Self::parse_command_tag(&data) {
                        discard_on_pool_return |= Self::command_tag_requires_session_discard(tag);
                    }
                }
                b's' => { /* PortalSuspended */ }
                b'Z' => {
                    // ReadyForQuery — protocol exchange completed cleanly.
                    self.inner.closed = false;
                    if let Err(e) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(e);
                    }
                    if discard_on_pool_return {
                        self.inner.needs_discard = true;
                    }
                    break;
                }
                b'E' => {
                    return outcome_from_error(self.parse_error_and_drain(cx, &data).await);
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return self.fail_in_flight(e),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "extended query response",
                        msg_type,
                    ));
                }
            }
        }

        Outcome::Ok(rows)
    }

    /// Read results from Extended Query Protocol (execute/command path).
    async fn read_extended_execute_results(&mut self, cx: &Cx) -> Outcome<u64, PgError> {
        let mut affected_rows = 0u64;
        let mut saw_row_response = false;
        let mut invalidate_prepared_cache = false;
        let mut discard_on_pool_return = false;

        loop {
            if cx.checkpoint().is_err() {
                return self.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.read_message(cx).await {
                Ok(m) => m,
                Err(e) => return self.fail_in_flight(e),
            };

            match msg_type {
                b'1' | b'2' => { /* ParseComplete / BindComplete */ }
                b'C' => {
                    if let Some(tag) = Self::parse_command_tag(&data) {
                        if let Some(num) = Self::affected_rows_from_command_tag(tag) {
                            affected_rows = num;
                        }
                        invalidate_prepared_cache |=
                            Self::command_tag_requires_prepared_cache_invalidation(tag);
                        discard_on_pool_return |= Self::command_tag_requires_session_discard(tag);
                    }
                }
                b'T' | b'D' => {
                    // `execute_params()` / `execute_prepared()` must not
                    // silently drop row sets from `SELECT` or `... RETURNING`.
                    saw_row_response = true;
                }
                b'n' | b's' => { /* NoData / PortalSuspended */ }
                b'Z' => {
                    // ReadyForQuery — protocol exchange completed cleanly.
                    self.inner.closed = false;
                    if let Err(e) = self.handle_ready_for_query(&data) {
                        return self.fail_in_flight(e);
                    }
                    if saw_row_response {
                        return Outcome::Err(row_returning_execute_error(
                            "execute-style APIs",
                            "query-style APIs",
                        ));
                    }
                    if invalidate_prepared_cache {
                        self.invalidate_prepared_cache_after_schema_or_session_change();
                    }
                    if discard_on_pool_return {
                        self.inner.needs_discard = true;
                    }
                    break;
                }
                b'E' => {
                    return outcome_from_error(self.parse_error_and_drain(cx, &data).await);
                }
                _ => {
                    match self.handle_async_backend_message(msg_type, &data) {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(e) => return self.fail_in_flight(e),
                    }
                    return self.fail_in_flight(unexpected_backend_message(
                        "extended execute response",
                        msg_type,
                    ));
                }
            }
        }

        Outcome::Ok(affected_rows)
    }

    /// Drain messages until ReadyForQuery to re-synchronize after an error.
    ///
    /// Returns `Ok(())` when `ReadyForQuery` is received, or `Err` if the
    /// connection hit an I/O error before reaching synchronization.
    async fn drain_to_ready(&mut self, cx: &Cx) -> Result<(), PgError> {
        self.drain_to_ready_with_body_limit(cx, MAX_BACKEND_MESSAGE_LEN as usize - 4)
            .await
    }

    async fn drain_to_ready_with_body_limit(
        &mut self,
        cx: &Cx,
        max_message_bytes: usize,
    ) -> Result<(), PgError> {
        loop {
            if cx.checkpoint().is_err() {
                return self.finish_io_result(cx, Err(cancelled_error(cx))).await;
            }
            let (msg_type, data) = self
                .read_message_with_body_limit(cx, max_message_bytes, "backend")
                .await?;
            if msg_type == b'Z' {
                self.inner.closed = false;
                self.handle_ready_for_query(&data)?;
                return Ok(());
            }
            // A notification or ParameterStatus can still arrive before
            // ReadyForQuery; keep it rather than skipping it with the rest.
            self.handle_async_backend_message(msg_type, &data)?;
        }
    }
}

impl PgCopyOut<'_> {
    /// COPY OUT format metadata announced by the backend.
    #[must_use]
    pub const fn response(&self) -> &PgCopyOutResponse {
        &self.response
    }

    /// Number of `CopyData` messages received so far, including empty messages.
    #[must_use]
    pub const fn chunks_received(&self) -> u64 {
        self.chunks_received
    }

    /// Total payload bytes received so far.
    #[must_use]
    pub const fn bytes_received(&self) -> u64 {
        self.bytes_received
    }

    /// Completion metadata, available only after successful end of stream.
    #[must_use]
    pub fn completion(&self) -> Option<PgCopyOutComplete> {
        if self.state != PgCopyOutState::Completed {
            return None;
        }
        Some(PgCopyOutComplete {
            affected_rows: self.affected_rows?,
            chunks_received: self.chunks_received,
            bytes_received: self.bytes_received,
            response: self.response.clone(),
        })
    }

    /// Receive one opaque COPY payload without reading ahead to the next one.
    ///
    /// An empty payload is returned as `Some(Vec::new())`; `None` means the
    /// backend has completed the export and the connection is synchronized.
    /// The method remains at `None` after successful completion.
    ///
    /// Dropping this method's future is safe to retry while retaining the
    /// stream: partial frame reads and terminal protocol progress are held by
    /// the stream and its connection. Explicit `Cx` cancellation instead sends
    /// a bounded CancelRequest and closes the connection. After any error,
    /// later calls return an error instead of reporting successful EOF.
    pub async fn next_chunk(&mut self, cx: &Cx) -> Outcome<Option<Vec<u8>>, PgError> {
        match self.state {
            PgCopyOutState::Completed => return Outcome::Ok(None),
            PgCopyOutState::Failed => {
                return Outcome::Err(PgError::Protocol("COPY OUT stream has failed".to_string()));
            }
            _ => {}
        }

        loop {
            if cx.checkpoint().is_err() {
                self.state = PgCopyOutState::Failed;
                return self.connection.cancel_in_flight(cx).await;
            }
            let (message_type, data) = match self
                .connection
                .read_message_with_body_limit(cx, self.max_message_bytes, "COPY OUT")
                .await
            {
                Ok(message) => message,
                Err(error) => {
                    // A FATAL server error is followed by EOF, not
                    // ReadyForQuery: when the transport ends, report the
                    // drained diagnostic. Protocol violations stay reported.
                    if self.state == PgCopyOutState::ErrorDrain
                        && matches!(error, PgError::Io(_))
                        && let Some(server_error) = self.pending_error.take()
                    {
                        return self.fail(server_error);
                    }
                    return self.fail(error);
                }
            };

            match message_type {
                b'd' if self.state == PgCopyOutState::Data => {
                    self.chunks_received = self.chunks_received.saturating_add(1);
                    self.bytes_received = self.bytes_received.saturating_add(data.len() as u64);
                    return Outcome::Ok(Some(data));
                }
                b'c' if self.state == PgCopyOutState::Data => {
                    if !data.is_empty() {
                        return self.fail(PgError::Protocol(
                            "CopyDone must have an empty body".to_string(),
                        ));
                    }
                    self.state = PgCopyOutState::CommandComplete;
                }
                b'C' if self.state == PgCopyOutState::CommandComplete => {
                    self.affected_rows = match Self::parse_affected_rows(&data) {
                        Ok(rows) => Some(rows),
                        Err(error) => return self.fail(error),
                    };
                    self.state = PgCopyOutState::ReadyForQuery;
                }
                b'Z' if self.state == PgCopyOutState::ReadyForQuery => {
                    if let Err(error) = self.connection.handle_ready_for_query(&data) {
                        return self.fail(error);
                    }
                    self.connection.inner.closed = false;
                    self.synchronized = true;
                    self.state = PgCopyOutState::Completed;
                    return Outcome::Ok(None);
                }
                b'E' if self.state != PgCopyOutState::ErrorDrain => {
                    self.pending_error = match self.connection.parse_error_response(&data) {
                        Ok(error) => Some(error),
                        Err(error) => return self.fail(error),
                    };
                    // Persist the original diagnostic before the next await:
                    // a dropped next_chunk future must be able to resume the
                    // drain without losing the server's error.
                    self.state = PgCopyOutState::ErrorDrain;
                }
                b'Z' if self.state == PgCopyOutState::ErrorDrain => {
                    if let Err(error) = self.connection.handle_ready_for_query(&data) {
                        return self.fail(error);
                    }
                    self.connection.inner.closed = false;
                    self.synchronized = true;
                    self.state = PgCopyOutState::Failed;
                    return match self.pending_error.take() {
                        Some(error) => outcome_from_error(error),
                        None => self.fail(PgError::Protocol(
                            "COPY OUT error drain lost its server error".to_string(),
                        )),
                    };
                }
                _ => {
                    match self
                        .connection
                        .handle_async_backend_message(message_type, &data)
                    {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(error) => return self.fail(error),
                    }
                    return self.fail(unexpected_backend_message("COPY OUT", message_type));
                }
            }
        }
    }

    /// Drain any unread chunks and return the server's final row count.
    ///
    /// This preserves the same per-message bound as `next_chunk`; it never
    /// collects the unread export in memory. A successful return releases a
    /// connection that has consumed `ReadyForQuery` and can serve new work.
    pub async fn finish(mut self, cx: &Cx) -> Outcome<PgCopyOutComplete, PgError> {
        loop {
            match self.next_chunk(cx).await {
                Outcome::Ok(Some(_)) => {}
                Outcome::Ok(None) => {
                    return match self.completion() {
                        Some(completion) => Outcome::Ok(completion),
                        None => self.fail(PgError::Protocol(
                            "COPY OUT completed without a command tag".to_string(),
                        )),
                    };
                }
                Outcome::Err(error) => return Outcome::Err(error),
                Outcome::Cancelled(reason) => return Outcome::Cancelled(reason),
                Outcome::Panicked(payload) => return Outcome::Panicked(payload),
            }
        }
    }

    fn parse_affected_rows(data: &[u8]) -> Result<u64, PgError> {
        let mut reader = MessageReader::new(data);
        let tag = reader.read_cstring()?;
        reader.ensure_consumed("COPY OUT CommandComplete")?;
        let Some(rows) = tag.strip_prefix("COPY ") else {
            return Err(PgError::Protocol(
                "COPY OUT requires a COPY row-count command tag".to_string(),
            ));
        };
        if rows.is_empty() || !rows.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(PgError::Protocol(
                "COPY OUT command tag has an invalid row count".to_string(),
            ));
        }
        rows.parse::<u64>().map_err(|_| {
            PgError::Protocol("COPY OUT command tag row count overflows u64".to_string())
        })
    }

    fn fail<T>(&mut self, error: PgError) -> Outcome<T, PgError> {
        self.state = PgCopyOutState::Failed;
        self.connection.fail_in_flight(error)
    }
}

impl Drop for PgCopyOut<'_> {
    fn drop(&mut self) {
        if !self.synchronized {
            self.connection.abort_in_flight_exchange();
        }
    }
}

impl PgCopyIn<'_> {
    /// COPY IN format metadata announced by the backend.
    #[must_use]
    pub const fn response(&self) -> &PgCopyInResponse {
        &self.response
    }

    /// Number of `CopyData` frames sent so far.
    #[must_use]
    pub const fn chunks_sent(&self) -> u64 {
        self.chunks_sent
    }

    /// Total payload bytes sent so far.
    #[must_use]
    pub const fn bytes_sent(&self) -> u64 {
        self.bytes_sent
    }

    /// Send one COPY data chunk as one bounded `CopyData` frame.
    pub async fn send_chunk(&mut self, cx: &Cx, data: &[u8]) -> Outcome<(), PgError> {
        if self.finished {
            return Outcome::Err(PgError::Protocol(
                "COPY IN stream is already finished".to_string(),
            ));
        }
        if cx.checkpoint().is_err() {
            return self
                .abort_after_cancel(cx, "COPY FROM cancelled before CopyDone")
                .await;
        }

        let msg = match build_copy_data_msg(data) {
            Ok(msg) => msg,
            Err(err) => return Outcome::Err(err),
        };

        match self.connection.write_all(cx, &msg).await {
            Ok(()) => {
                self.chunks_sent = self.chunks_sent.saturating_add(1);
                self.bytes_sent = self.bytes_sent.saturating_add(data.len() as u64);
                Outcome::Ok(())
            }
            Err(PgError::Cancelled(reason)) => {
                self.connection.abort_in_flight_exchange();
                self.finished = true;
                Outcome::Cancelled(reason)
            }
            Err(err) => self.connection.fail_in_flight(err),
        }
    }

    /// Finish COPY IN with `CopyDone` and read the backend completion tag.
    pub async fn finish(mut self, cx: &Cx) -> Outcome<PgCopyInComplete, PgError> {
        if self.finished {
            return Outcome::Err(PgError::Protocol(
                "COPY IN stream is already finished".to_string(),
            ));
        }

        let msg = match build_copy_done_msg() {
            Ok(msg) => msg,
            Err(err) => return Outcome::Err(err),
        };
        let write_result = crate::combinator::commit_section(
            cx,
            COPY_TERMINAL_MASKED_POLLS,
            self.connection.write_all(cx, &msg),
        )
        .await;

        match write_result {
            Ok(()) => self.read_copy_done_result(cx).await,
            Err(PgError::Cancelled(reason)) => {
                self.connection.abort_in_flight_exchange();
                self.finished = true;
                Outcome::Cancelled(reason)
            }
            Err(err) => self.connection.fail_in_flight(err),
        }
    }

    /// Abort COPY IN with `CopyFail` and drain back to `ReadyForQuery`.
    pub async fn fail(mut self, cx: &Cx, message: &str) -> Outcome<(), PgError> {
        if self.finished {
            return Outcome::Err(PgError::Protocol(
                "COPY IN stream is already finished".to_string(),
            ));
        }
        self.write_copy_fail_and_drain(cx, message).await
    }

    async fn abort_after_cancel(&mut self, cx: &Cx, message: &str) -> Outcome<(), PgError> {
        let reason = cancelled_reason(cx);
        match self.write_copy_fail_and_drain(cx, message).await {
            Outcome::Ok(()) => Outcome::Cancelled(reason),
            Outcome::Err(_) => {
                self.connection.abort_in_flight_exchange();
                self.finished = true;
                Outcome::Cancelled(reason)
            }
            Outcome::Cancelled(_) | Outcome::Panicked(_) => {
                self.connection.abort_in_flight_exchange();
                self.finished = true;
                Outcome::Cancelled(reason)
            }
        }
    }

    async fn write_copy_fail_and_drain(&mut self, cx: &Cx, message: &str) -> Outcome<(), PgError> {
        let msg = match build_copy_fail_msg(message) {
            Ok(msg) => msg,
            Err(err) => {
                self.connection.abort_in_flight_exchange();
                self.finished = true;
                return Outcome::Err(err);
            }
        };

        crate::combinator::commit_section(cx, COPY_TERMINAL_MASKED_POLLS, async {
            if let Err(err) = self.connection.write_all(cx, &msg).await {
                return outcome_from_error(err);
            }
            self.drain_after_copy_fail(cx).await
        })
        .await
    }

    async fn drain_after_copy_fail(&mut self, cx: &Cx) -> Outcome<(), PgError> {
        loop {
            if cx.checkpoint().is_err() {
                self.connection.abort_in_flight_exchange();
                self.finished = true;
                return Outcome::Cancelled(cancelled_reason(cx));
            }

            let (msg_type, data) = match self.connection.read_message(cx).await {
                Ok(msg) => msg,
                Err(err) => return self.connection.fail_in_flight(err),
            };

            match msg_type {
                b'E' => {
                    let err = self.connection.parse_error_and_drain(cx, &data).await;
                    return match err {
                        PgError::Server { .. } => {
                            self.finished = true;
                            Outcome::Ok(())
                        }
                        PgError::Cancelled(reason) => {
                            self.finished = true;
                            Outcome::Cancelled(reason)
                        }
                        other => {
                            self.finished = true;
                            Outcome::Err(other)
                        }
                    };
                }
                b'Z' => {
                    self.connection.inner.closed = false;
                    if let Err(err) = self.connection.handle_ready_for_query(&data) {
                        return self.connection.fail_in_flight(err);
                    }
                    self.finished = true;
                    return Outcome::Ok(());
                }
                _ => {
                    match self
                        .connection
                        .handle_async_backend_message(msg_type, &data)
                    {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(err) => return self.connection.fail_in_flight(err),
                    }
                    return self
                        .connection
                        .fail_in_flight(unexpected_backend_message("COPY IN abort", msg_type));
                }
            }
        }
    }

    async fn read_copy_done_result(&mut self, cx: &Cx) -> Outcome<PgCopyInComplete, PgError> {
        let mut affected_rows = 0u64;

        loop {
            if cx.checkpoint().is_err() {
                return self.connection.cancel_in_flight(cx).await;
            }

            let (msg_type, data) = match self.connection.read_message(cx).await {
                Ok(msg) => msg,
                Err(err) => return self.connection.fail_in_flight(err),
            };

            match msg_type {
                b'C' => {
                    if let Some(tag) = PgConnection::parse_command_tag(&data)
                        && let Some(rows) = PgConnection::affected_rows_from_command_tag(tag)
                    {
                        affected_rows = rows;
                    }
                }
                b'Z' => {
                    self.connection.inner.closed = false;
                    if let Err(err) = self.connection.handle_ready_for_query(&data) {
                        return self.connection.fail_in_flight(err);
                    }
                    self.finished = true;
                    return Outcome::Ok(PgCopyInComplete {
                        affected_rows,
                        chunks_sent: self.chunks_sent,
                        bytes_sent: self.bytes_sent,
                        response: self.response.clone(),
                    });
                }
                b'E' => {
                    let err = self.connection.parse_error_and_drain(cx, &data).await;
                    if !self.connection.inner.closed {
                        self.finished = true;
                    }
                    return outcome_from_error(err);
                }
                _ => {
                    match self
                        .connection
                        .handle_async_backend_message(msg_type, &data)
                    {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(err) => return self.connection.fail_in_flight(err),
                    }
                    return self.connection.fail_in_flight(unexpected_backend_message(
                        "COPY IN completion",
                        msg_type,
                    ));
                }
            }
        }
    }
}

impl Drop for PgCopyIn<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.connection.abort_in_flight_exchange();
        }
    }
}

// ============================================================================
// Typed Query Parameter Inference Audit Tests
// ============================================================================

#[cfg(test)]
#[path = "postgres_typed_query_parameter_audit_tests_inline_tests.rs"]
mod typed_query_parameter_audit_tests;

fn decode_binary_numeric_to_text(data: &[u8]) -> Result<String, PgError> {
    const NUMERIC_POS: u16 = 0x0000;
    const NUMERIC_NEG: u16 = 0x4000;
    const NUMERIC_NAN: u16 = 0xC000;

    let mut reader = MessageReader::new(data);
    let ndigits_i16 = reader.read_i16()?;
    if ndigits_i16 < 0 {
        return Err(PgError::Protocol(format!(
            "negative digit count in NUMERIC: {ndigits_i16}"
        )));
    }
    let weight = reader.read_i16()?;
    let sign = reader.read_i16()? as u16;
    let scale_i16 = reader.read_i16()?;
    if scale_i16 < 0 {
        return Err(PgError::Protocol(format!(
            "negative scale in NUMERIC: {scale_i16}"
        )));
    }
    let scale = scale_i16 as usize;

    let mut digits = Vec::with_capacity(ndigits_i16 as usize);
    for idx in 0..ndigits_i16 as usize {
        let digit = reader.read_i16()?;
        if !(0..10_000).contains(&digit) {
            return Err(PgError::Protocol(format!(
                "NUMERIC digit {idx} out of range: {digit}"
            )));
        }
        digits.push(digit as u16);
    }
    reader.ensure_consumed("NUMERIC")?;

    if sign == NUMERIC_NAN {
        return Err(PgError::Protocol(
            "NUMERIC NaN is not supported".to_string(),
        ));
    }
    if sign != NUMERIC_POS && sign != NUMERIC_NEG {
        return Err(PgError::Protocol(format!(
            "invalid NUMERIC sign: 0x{sign:04X}"
        )));
    }

    let digit_at_exponent = |exp: i16| -> u16 {
        // Widen to i32: `weight` is attacker-controlled and unvalidated, and in
        // the fractional path `exp` is negative, so `weight - exp` can exceed
        // i16::MAX (e.g. weight=0x7FFF) and overflow — a debug-build panic /
        // release wrong-digit on hostile wire input.
        let idx = i32::from(weight) - i32::from(exp);
        if idx < 0 {
            0
        } else {
            digits.get(idx as usize).copied().unwrap_or(0)
        }
    };

    let integer_groups = if weight >= 0 {
        (0..=weight)
            .rev()
            .map(digit_at_exponent)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    let mut integer_parts = integer_groups
        .into_iter()
        .skip_while(|digit| *digit == 0)
        .collect::<Vec<_>>();

    let integer = if integer_parts.is_empty() {
        "0".to_string()
    } else {
        let first = integer_parts.remove(0);
        let mut rendered = first.to_string();
        for digit in integer_parts {
            use std::fmt::Write as _;
            let _ = write!(rendered, "{digit:04}");
        }
        rendered
    };

    let fractional = if scale == 0 {
        String::new()
    } else {
        let fractional_groups = scale.div_ceil(4);
        let mut rendered = String::with_capacity(fractional_groups * 4);
        for group_idx in 0..fractional_groups {
            let exp = -1 - group_idx as i16;
            use std::fmt::Write as _;
            let _ = write!(rendered, "{:04}", digit_at_exponent(exp));
        }
        rendered.truncate(scale);
        rendered
    };

    let is_zero = digits.iter().all(|digit| *digit == 0);
    let sign_prefix = if sign == NUMERIC_NEG && !is_zero {
        "-"
    } else {
        ""
    };

    if scale == 0 {
        Ok(format!("{sign_prefix}{integer}"))
    } else {
        Ok(format!("{sign_prefix}{integer}.{fractional}"))
    }
}

fn decode_binary_uuid_to_text(data: &[u8]) -> Result<String, PgError> {
    if data.len() != 16 {
        return Err(PgError::Protocol(format!(
            "UUID requires exactly 16 bytes, got {}",
            data.len()
        )));
    }

    use std::fmt::Write as _;
    let mut rendered = String::with_capacity(36);
    for (index, byte) in data.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            rendered.push('-');
        }
        let _ = write!(rendered, "{byte:02x}");
    }
    Ok(rendered)
}

const POSTGRES_EPOCH_UNIX_DAYS: i64 = 10_957;
const POSTGRES_DAY_MICROSECONDS: i64 = 86_400_000_000;

fn decode_binary_date_to_text(data: &[u8]) -> Result<String, PgError> {
    if data.len() != 4 {
        return Err(PgError::Protocol(format!(
            "DATE requires exactly 4 bytes, got {}",
            data.len()
        )));
    }

    let days = i32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    match days {
        i32::MIN => return Ok("-infinity".to_string()),
        i32::MAX => return Ok("infinity".to_string()),
        _ => {}
    }
    let (year, month, day) = civil_from_unix_days(POSTGRES_EPOCH_UNIX_DAYS + i64::from(days));
    let (year, era) = postgres_year_and_era(year);
    Ok(format!("{year:04}-{month:02}-{day:02}{era}"))
}

fn decode_binary_timestamp_to_text(data: &[u8], with_timezone: bool) -> Result<String, PgError> {
    if data.len() != 8 {
        return Err(PgError::Protocol(format!(
            "TIMESTAMP requires exactly 8 bytes, got {}",
            data.len()
        )));
    }

    let micros = i64::from_be_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    match micros {
        i64::MIN => return Ok("-infinity".to_string()),
        i64::MAX => return Ok("infinity".to_string()),
        _ => {}
    }
    let days = micros.div_euclid(POSTGRES_DAY_MICROSECONDS);
    let micros_of_day = micros.rem_euclid(POSTGRES_DAY_MICROSECONDS);
    let (year, month, day) = civil_from_unix_days(POSTGRES_EPOCH_UNIX_DAYS + days);
    let (hour, minute, second, fractional_micros) = split_day_microseconds(micros_of_day as u64);
    let (year, era) = postgres_year_and_era(year);
    let timezone = if with_timezone { "+00" } else { "" };

    if fractional_micros == 0 {
        Ok(format!(
            "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}{timezone}{era}"
        ))
    } else {
        let mut fractional = format!("{fractional_micros:06}");
        while fractional.ends_with('0') {
            fractional.pop();
        }
        Ok(format!(
            "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{fractional}{timezone}{era}"
        ))
    }
}

fn decode_binary_interval_to_text(data: &[u8]) -> Result<String, PgError> {
    if data.len() != 16 {
        return Err(PgError::Protocol(format!(
            "INTERVAL requires exactly 16 bytes, got {}",
            data.len()
        )));
    }

    let mut reader = MessageReader::new(data);
    let microseconds = reader.read_i64()?;
    let days = reader.read_i32()?;
    let months = reader.read_i32()?;
    reader.ensure_consumed("INTERVAL")?;

    match (months, days, microseconds) {
        (i32::MIN, i32::MIN, i64::MIN) => Ok("-infinity".to_string()),
        (i32::MAX, i32::MAX, i64::MAX) => Ok("infinity".to_string()),
        _ => Ok(render_interval_text(months, days, microseconds)),
    }
}

fn postgres_year_and_era(year: i32) -> (i64, &'static str) {
    if year <= 0 {
        (1 - i64::from(year), " BC")
    } else {
        (i64::from(year), "")
    }
}

fn civil_from_unix_days(days_since_unix_epoch: i64) -> (i32, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    (year as i32, month as u32, day as u32)
}

fn split_day_microseconds(micros_of_day: u64) -> (u64, u64, u64, u64) {
    let hour = micros_of_day / 3_600_000_000;
    let minute = (micros_of_day % 3_600_000_000) / 60_000_000;
    let second = (micros_of_day % 60_000_000) / 1_000_000;
    let fractional_micros = micros_of_day % 1_000_000;
    (hour, minute, second, fractional_micros)
}

fn render_interval_text(months: i32, days: i32, microseconds: i64) -> String {
    let mut parts = Vec::new();

    if months != 0 {
        parts.push(format!(
            "{months} {}",
            if months.unsigned_abs() == 1 {
                "mon"
            } else {
                "mons"
            }
        ));
    }
    if days != 0 {
        parts.push(format!(
            "{days} {}",
            if days.unsigned_abs() == 1 {
                "day"
            } else {
                "days"
            }
        ));
    }

    if microseconds != 0 || parts.is_empty() {
        let sign = if microseconds < 0 { "-" } else { "" };
        let abs_microseconds = microseconds.unsigned_abs();
        let (hour, minute, second, fractional_micros) = split_day_microseconds(abs_microseconds);
        if fractional_micros == 0 {
            parts.push(format!("{sign}{hour:02}:{minute:02}:{second:02}"));
        } else {
            let mut fractional = format!("{fractional_micros:06}");
            while fractional.ends_with('0') {
                fractional.pop();
            }
            parts.push(format!(
                "{sign}{hour:02}:{minute:02}:{second:02}.{fractional}"
            ));
        }
    }

    parts.join(" ")
}

// ============================================================================
// Extended Query Protocol — message builders
// ============================================================================

/// Build a Parse message (Extended Query Protocol).
fn build_parse_msg(stmt_name: &str, sql: &str, param_oids: &[u32]) -> Result<Vec<u8>, PgError> {
    if param_oids.len() > i16::MAX as usize {
        return Err(PgError::Protocol(format!(
            "too many parameters ({}, max {})",
            param_oids.len(),
            i16::MAX
        )));
    }
    // Calculate capacity with overflow protection (SQL + estimated overhead)
    let mut buf = MessageBuffer::with_capacity(sql.len().saturating_add(64));
    buf.write_cstring(stmt_name);
    buf.write_cstring(sql);
    buf.write_i16(param_oids.len() as i16);
    for &o in param_oids {
        buf.write_i32(o as i32);
    }
    buf.build_message(FrontendMessage::Parse as u8)
}

/// Build a Bind message (Extended Query Protocol).
#[doc(hidden)]
pub fn build_bind_msg(
    portal: &str,
    stmt_name: &str,
    params: &[&dyn ToSql],
    result_format: Format,
) -> Result<Vec<u8>, PgError> {
    if params.len() > i16::MAX as usize {
        return Err(PgError::Protocol(format!(
            "too many parameters ({}, max {})",
            params.len(),
            i16::MAX
        )));
    }
    let mut buf = MessageBuffer::with_capacity(256);
    buf.write_cstring(portal);
    buf.write_cstring(stmt_name);

    // PostgreSQL allows the format-code section to be compressed when all
    // parameters share the same format. psql/libpq emits count=0 for the
    // default all-text case and count=1 for any uniform non-text case.
    let mut param_formats = Vec::with_capacity(params.len());
    let mut all_text = true;
    let mut all_same = true;
    let mut first_format = None;
    for p in params {
        let format = p.format();
        all_text &= format == Format::Text;
        if let Some(first) = first_format {
            all_same &= format == first;
        } else {
            first_format = Some(format);
        }
        param_formats.push(format);
    }

    if param_formats.is_empty() || all_text {
        buf.write_i16(0);
    } else if all_same {
        buf.write_i16(1);
        buf.write_i16(first_format.expect("uniform format code must exist") as i16);
    } else {
        buf.write_i16(param_formats.len() as i16);
        for format in param_formats {
            buf.write_i16(format as i16);
        }
    }

    // Parameter values.
    buf.write_i16(params.len() as i16);
    let mut val_buf = Vec::with_capacity(64);
    for p in params {
        val_buf.clear();
        match p.to_sql(&mut val_buf)? {
            IsNull::Yes => {
                buf.write_i32(-1);
            }
            IsNull::No => {
                let len = i32::try_from(val_buf.len()).map_err(|_| {
                    PgError::Protocol(format!(
                        "parameter value too large: {} bytes exceeds i32::MAX",
                        val_buf.len()
                    ))
                })?;
                buf.write_i32(len);
                buf.write_bytes(&val_buf);
            }
        }
    }

    // Result format codes — single code applied to all result columns.
    buf.write_i16(1);
    buf.write_i16(result_format as i16);

    buf.build_message(FrontendMessage::Bind as u8)
}

/// Build a Describe message.
fn build_describe_msg(target: u8, name: &str) -> Result<Vec<u8>, PgError> {
    let mut buf = MessageBuffer::new();
    buf.write_byte(target); // 'S' for statement, 'P' for portal
    buf.write_cstring(name);
    buf.build_message(FrontendMessage::Describe as u8)
}

/// Build an Execute message.
#[doc(hidden)]
pub fn build_execute_msg(portal: &str, max_rows: i32) -> Result<Vec<u8>, PgError> {
    let mut buf = MessageBuffer::new();
    buf.write_cstring(portal);
    buf.write_i32(max_rows); // 0 = all rows
    buf.build_message(FrontendMessage::Execute as u8)
}

/// Build a Sync message.
#[doc(hidden)]
pub fn build_sync_msg() -> Result<Vec<u8>, PgError> {
    let mut buf = MessageBuffer::new();
    buf.build_message(FrontendMessage::Sync as u8)
}

/// Build a CopyData message for a COPY IN stream.
fn build_copy_data_msg(data: &[u8]) -> Result<Vec<u8>, PgError> {
    let mut buf = MessageBuffer::with_capacity(data.len());
    buf.write_bytes(data);
    buf.build_message(FrontendMessage::CopyData as u8)
}

/// Build a CopyDone message for a COPY IN stream.
fn build_copy_done_msg() -> Result<Vec<u8>, PgError> {
    let mut buf = MessageBuffer::new();
    buf.build_message(FrontendMessage::CopyDone as u8)
}

/// Build a CopyFail message for a COPY IN stream.
fn build_copy_fail_msg(message: &str) -> Result<Vec<u8>, PgError> {
    if message.as_bytes().contains(&0) {
        return Err(PgError::Protocol(
            "CopyFail message contains embedded NUL byte".to_string(),
        ));
    }
    let mut buf = MessageBuffer::with_capacity(message.len() + 1);
    buf.write_bytes(message.as_bytes());
    buf.write_byte(0);
    buf.build_message(FrontendMessage::CopyFail as u8)
}

/// Build a Close message.
fn build_close_msg(target: u8, name: &str) -> Result<Vec<u8>, PgError> {
    let mut buf = MessageBuffer::new();
    buf.write_byte(target); // 'S' for statement, 'P' for portal
    buf.write_cstring(name);
    buf.build_message(FrontendMessage::Close as u8)
}

// ============================================================================
// Transaction
// ============================================================================

/// A PostgreSQL transaction.
///
/// The transaction will be rolled back on drop if not committed.
/// Dropping an unresolved savepoint requires a full rollback: subsequent
/// statements through this handle are refused before any SQL is sent.
/// If caller-issued SQL leaves the server idle, this handle is finished:
/// later statements, commit, and rollback return [`PgError::TransactionFinished`].
/// A raw command that ends and restarts a transaction within one exchange
/// does not expose an idle boundary; callers remain responsible for such SQL.
///
/// Row streams and COPY operations borrow this handle until they finish or are
/// dropped. Successful stream completion leaves an active transaction open;
/// only [`Self::commit`] commits it. The same operations are available inside
/// a savepoint through [`super::transaction::PgSavepoint::transaction`].
pub struct PgTransaction<'a> {
    conn: &'a mut PgConnection,
    finished: bool,
    /// br-asupersync-rsifm3 — isolation level if explicitly set via
    /// [`PgConnection::begin_with_isolation`], else `None` (server default).
    isolation_level: Option<IsolationLevel>,
    /// br-asupersync-rsifm3 — `true` iff opened READ ONLY.
    read_only: bool,
    /// br-asupersync-server-stack-hardening-eeexl1.5 — the open transaction's
    /// obligation. Reserved at `begin` when running inside a non-root region;
    /// `commit` consumes it via `commit()`, while rollback (explicit or on
    /// drop/cancel) consumes it via `abort()`. `None` when begun at the root
    /// region (obligations must be non-root, ASUP-E103) — such a transaction
    /// is still rolled back via poison-on-drop, just not obligation-tracked.
    obligation: Option<ObligationToken<TransactionKind>>,
}

/// Reserve a transaction obligation scoped to the caller's current region.
///
/// Returns `None` at the root region: obligations must be scoped to a
/// structured-concurrency child region (ASUP-E103), so a transaction begun
/// outside any child region is intentionally not obligation-tracked. It still
/// rolls back on drop via the connection poison flags.
fn reserve_transaction_obligation(cx: &Cx) -> Option<ObligationToken<TransactionKind>> {
    let region = cx.region_id();
    if region.as_u64() == 0 {
        None
    } else {
        Some(ObligationToken::reserve("db-transaction:postgres", region))
    }
}

impl PgTransaction<'_> {
    /// Returns the isolation level explicitly requested for this transaction
    /// (via [`PgConnection::begin_with_isolation`]). Returns `None` for
    /// transactions opened with the plain [`PgConnection::begin`], which use
    /// the server default (typically `READ COMMITTED`).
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
    pub(crate) fn requires_rollback_before_commit(&self) -> bool {
        // Session-changing commands also set needs_discard, even when the
        // current transaction is healthy (for example, SET LOCAL). That
        // marker controls pool reuse, not whether this transaction may commit.
        self.conn.inner.needs_rollback || self.conn.inner.transaction_status == b'E'
    }

    pub(crate) fn poison_for_rollback(&mut self) {
        self.conn.inner.needs_rollback = true;
    }

    /// Keep a live transaction handle from entering the connection's orphan
    /// recovery path. A dropped savepoint leaves its changes unresolved and
    /// poisons the whole transaction. Letting a later statement reach the
    /// connection would roll the transaction back and run that statement in
    /// autocommit mode instead of inside this transaction.
    fn check_open(&self) -> Result<(), PgError> {
        if self.finished || self.conn.inner.transaction_status == b'I' {
            return Err(PgError::TransactionFinished);
        }
        if self.conn.inner.needs_rollback {
            return Err(PgError::Protocol(
                "transaction must roll back before executing another statement".to_string(),
            ));
        }
        // A server-side failed block ('E') is still a live transaction:
        // ROLLBACK TO SAVEPOINT must remain usable to recover it. Likewise,
        // needs_discard alone concerns pool reuse, not transaction validity.
        // ReadyForQuery 'I', however, proves caller-issued SQL ended the
        // transaction. A later statement must not escape into autocommit.
        Ok(())
    }

    fn mark_finished_if_server_closed_transaction(&mut self, err: &PgError) {
        if matches!(err, PgError::Server { .. }) && self.conn.inner.transaction_status == b'I' {
            self.finished = true;
        }
    }

    /// Commit the transaction.
    pub async fn commit(mut self, cx: &Cx) -> Outcome<(), PgError> {
        if self.finished || self.conn.inner.transaction_status == b'I' {
            trace_database_transaction(cx, "postgres", "commit", "already_finished");
            return Outcome::Err(PgError::TransactionFinished);
        }
        trace_database_transaction(cx, "postgres", "commit", "start");
        // A failed transaction block (status 'E'), or one poisoned by a
        // cancelled operation, cannot commit. PostgreSQL answers COMMIT in
        // such a block with the command tag ROLLBACK and no error, so Ok here
        // told a caller that had swallowed a statement error that its writes
        // were saved. Refuse, as `with_pg_transaction` does; Drop rolls back.
        // needs_discard alone (set by any session-changing statement, such as
        // SET LOCAL) keeps the connection out of the pool but does not stop a
        // commit.
        if self.requires_rollback_before_commit() {
            trace_database_transaction(cx, "postgres", "commit", "err");
            return Outcome::Err(PgError::Protocol(
                "transaction must roll back before commit".to_string(),
            ));
        }
        match self
            .conn
            .execute_transaction_control(cx, "COMMIT", PgTransactionControl::Commit)
            .await
        {
            Outcome::Ok(_) => {
                self.finished = true;
                // The transaction truly committed: discharge the obligation
                // with commit(). On any non-Ok arm we leave the token in place
                // so Drop aborts it, matching the rollback the connection
                // poison will perform.
                if let Some(token) = self.obligation.take() {
                    let _ = token.commit();
                }
                trace_database_transaction(cx, "postgres", "commit", "ok");
                Outcome::Ok(())
            }
            Outcome::Err(e) => {
                self.mark_finished_if_server_closed_transaction(&e);
                trace_database_transaction(cx, "postgres", "commit", "err");
                Outcome::Err(e)
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "postgres", "commit", "cancelled");
                Outcome::Cancelled(r)
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "postgres", "commit", "panicked");
                Outcome::Panicked(p)
            }
        }
    }

    /// Rollback the transaction.
    ///
    /// Cancellation is masked while cleanup awaits the idle acknowledgement.
    /// After cancellation, cleanup has at most 500ms (or the configured connect
    /// timeout, when smaller) and a 32-poll masking budget. An unresponsive
    /// connection is closed with its rollback debt retained. Without
    /// cancellation, this method does not impose an additional timeout.
    pub async fn rollback(mut self, cx: &Cx) -> Outcome<(), PgError> {
        if self.finished || self.conn.inner.transaction_status == b'I' {
            trace_database_transaction(cx, "postgres", "rollback", "already_finished");
            return Outcome::Err(PgError::TransactionFinished);
        }
        trace_database_transaction(cx, "postgres", "rollback", "start");
        let cleanup_grace = self.conn.transaction_cleanup_grace();
        let result = super::transaction::run_transaction_cleanup(
            cx,
            cleanup_grace,
            self.conn
                .execute_transaction_control(cx, "ROLLBACK", PgTransactionControl::Rollback),
        )
        .await;
        // The cleanup future no longer borrows the connection. Expiry cannot
        // make an unanswered rollback safe to reuse; close the data socket
        // now, even when the caller retains the connection after cancellation.
        let result = result.unwrap_or_else(|| {
            self.conn.inner.needs_rollback = true;
            self.conn.abort_in_flight_exchange();
            let _ = cx.checkpoint();
            Outcome::Cancelled(cancelled_reason(cx))
        });
        match result {
            Outcome::Ok(_) => {
                self.finished = true;
                // Explicit rollback: abort the obligation.
                if let Some(token) = self.obligation.take() {
                    let _ = token.abort();
                }
                // Preserve the acknowledged rollback through the ordinary
                // task result boundary after cleanup's mask has ended.
                if cx.is_cancel_requested() {
                    let _ = cx.checkpoint();
                }
                trace_database_transaction(cx, "postgres", "rollback", "ok");
                Outcome::Ok(())
            }
            Outcome::Err(e) => {
                self.mark_finished_if_server_closed_transaction(&e);
                // Under a cancelled Cx the masked ROLLBACK is best effort.
                // When it fails, the caller still sees its own cancellation,
                // as before the masking, and Drop marks the connection.
                if cx.cancel_reason().is_some() {
                    let _ = cx.checkpoint();
                    trace_database_transaction(cx, "postgres", "rollback", "cancelled");
                    return Outcome::Cancelled(cancelled_reason(cx));
                }
                trace_database_transaction(cx, "postgres", "rollback", "err");
                Outcome::Err(e)
            }
            Outcome::Cancelled(r) => {
                trace_database_transaction(cx, "postgres", "rollback", "cancelled");
                Outcome::Cancelled(r)
            }
            Outcome::Panicked(p) => {
                trace_database_transaction(cx, "postgres", "rollback", "panicked");
                Outcome::Panicked(p)
            }
        }
    }

    /// Execute a simple query within this transaction (DEPRECATED — see
    /// [`Self::query_unchecked`]).
    #[deprecated(
        since = "0.3.2",
        note = "use query_unchecked for trusted-literal SQL or query_params for parameterized queries (br-asupersync-0fxbp6)"
    )]
    pub async fn query(&mut self, cx: &Cx, sql: &str) -> Outcome<Vec<PgRow>, PgError> {
        self.query_unchecked(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) query within
    /// this transaction.
    ///
    /// **Security:** see [`PgConnection::query_unchecked`]. `sql` must be a
    /// trusted literal or fully caller-controlled. Use
    /// [`Self::query_params`] for any value derived from external input.
    pub async fn query_unchecked(&mut self, cx: &Cx, sql: &str) -> Outcome<Vec<PgRow>, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.query_unchecked(cx, sql).await
    }

    /// Execute a simple command within this transaction (DEPRECATED — see
    /// [`Self::execute_unchecked`]).
    #[deprecated(
        since = "0.3.2",
        note = "use execute_unchecked for trusted-literal SQL or execute_params for parameterized commands (br-asupersync-0fxbp6)"
    )]
    pub async fn execute(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, PgError> {
        self.execute_unchecked(cx, sql).await
    }

    /// br-asupersync-0fxbp6 — Execute a simple (unparameterized) command
    /// within this transaction.
    ///
    /// **Security:** see [`PgConnection::execute_unchecked`]. `sql` must be a
    /// trusted literal or fully caller-controlled.
    pub async fn execute_unchecked(&mut self, cx: &Cx, sql: &str) -> Outcome<u64, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.execute_unchecked(cx, sql).await
    }

    /// Execute a parameterized query within this transaction.
    pub async fn query_params(
        &mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<Vec<PgRow>, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.query_params(cx, sql, params).await
    }

    /// Execute a parameterized command within this transaction.
    pub async fn execute_params(
        &mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<u64, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.execute_params(cx, sql, params).await
    }

    /// Borrow a demand-driven row stream within this transaction.
    ///
    /// `sql` must be trusted, as for [`PgConnection::query_stream`]. Prefer
    /// [`Self::query_stream_params`] for values derived from external input.
    /// The mutable borrow prevents other transaction operations while the
    /// stream is live. Exhaust it through `Outcome::Ok(None)` to acknowledge
    /// `ReadyForQuery` before reusing the transaction. Abandoning an unfinished
    /// stream leaves the connection unavailable for further transaction work.
    ///
    /// A dropped savepoint or an already-ended transaction is refused before
    /// sending SQL. If this query itself ends the transaction, subsequent
    /// operations return [`PgError::TransactionFinished`].
    pub async fn query_stream<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
    ) -> Outcome<PgRowStream<'a>, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.query_stream(cx, sql).await
    }

    /// Borrow a parameterized row stream within this transaction.
    ///
    /// This retains [`PgConnection::query_stream_params`]'s parameter encoding,
    /// statement timeout and cancellation behavior, with the transaction guard
    /// and exclusive borrow described by [`Self::query_stream`].
    pub async fn query_stream_params<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        params: &[&dyn ToSql],
    ) -> Outcome<PgRowStream<'a>, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.query_stream_params(cx, sql, params).await
    }

    /// Start a bounded `COPY ... FROM STDIN` import in this transaction.
    ///
    /// The SQL must be trusted. The returned stream exclusively borrows this
    /// handle until [`PgCopyIn::finish`], [`PgCopyIn::fail`] or drop. Completing
    /// the COPY does not commit the transaction. An unfinished drop closes the
    /// data connection; cancellation retains the connection API's cleanup.
    ///
    /// A synchronized backend error can leave PostgreSQL in its failed-block
    /// state. An enclosing savepoint remains usable for rollback and recovery;
    /// the transaction cannot commit until that failure has been resolved.
    pub async fn copy_in<'a>(&'a mut self, cx: &Cx, sql: &str) -> Outcome<PgCopyIn<'a>, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.copy_in(cx, sql).await
    }

    /// Start a demand-driven `COPY ... TO STDOUT` export in this transaction.
    ///
    /// The SQL must be trusted. Data remains bounded per backend message by
    /// [`DEFAULT_MAX_COPY_OUT_MESSAGE_BYTES`], with no accumulated export
    /// buffer. Exhaust the stream or call [`PgCopyOut::finish`] before reusing
    /// this transaction. An unfinished drop closes the data connection.
    /// Successful COPY completion leaves the transaction open for its caller
    /// to commit or roll back.
    pub async fn copy_out<'a>(&'a mut self, cx: &Cx, sql: &str) -> Outcome<PgCopyOut<'a>, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.copy_out(cx, sql).await
    }

    /// Start a transaction-scoped COPY export with an explicit per-message cap.
    ///
    /// The cap is checked before allocating backend message bodies and has the
    /// same range and control-message coverage as
    /// [`PgConnection::copy_out_with_buffer_limit`]. Transaction admission is
    /// checked before starting the exchange, including when called through a
    /// savepoint. All completion and abandonment rules follow [`Self::copy_out`].
    pub async fn copy_out_with_buffer_limit<'a>(
        &'a mut self,
        cx: &Cx,
        sql: &str,
        max_message_bytes: usize,
    ) -> Outcome<PgCopyOut<'a>, PgError> {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn
            .copy_out_with_buffer_limit(cx, sql, max_message_bytes)
            .await
    }

    /// Import bounded chunks and finish COPY without committing this transaction.
    ///
    /// This uses [`PgConnection::copy_from_chunks`]'s incremental source,
    /// `CopyFail` recovery and cancellation protocol. A stale or poisoned
    /// transaction is refused before sending SQL or converting `chunks` into
    /// its iterator. A synchronized source or backend error remains recoverable
    /// through an enclosing savepoint; other unfinished exchanges retain the
    /// connection's fail-closed behavior.
    pub async fn copy_from_chunks<I, B>(
        &mut self,
        cx: &Cx,
        sql: &str,
        chunks: I,
    ) -> Outcome<PgCopyInComplete, PgError>
    where
        I: IntoIterator<Item = Result<B, PgError>>,
        B: AsRef<[u8]>,
    {
        if let Err(error) = self.check_open() {
            return Outcome::Err(error);
        }
        self.conn.copy_from_chunks(cx, sql, chunks).await
    }
}

impl Drop for PgTransaction<'_> {
    /// br-asupersync-yl4gu1: a `PgTransaction` dropped without commit
    /// MUST mark the connection for both (a) inline ROLLBACK on the
    /// next operation AND (b) discard-on-pool-return. Pre-fix only
    /// (a) was set; if the caller dropped both PgTransaction AND
    /// PgConnection without issuing another query, the BEGIN stayed
    /// open on the server — the pool's next tenant inherited an
    /// `idle_in_transaction` backend with locks held.
    ///
    /// `PgConnection::needs_discard()` includes outstanding rollback debt,
    /// so the pool's return path closes the connection instead. Direct
    /// callers can still recover with the inline ROLLBACK fast path without
    /// losing any independent session-discard reason.
    fn drop(&mut self) {
        // Resolve an unconsumed local obligation without manufacturing a
        // managed-commit proof. Caller-issued SQL may already have ended
        // the physical transaction; aborting this token does not claim that
        // those effects were rolled back.
        if let Some(token) = self.obligation.take() {
            let _ = token.abort();
        }
        // An acknowledged idle session owes no new rollback. Preserve any
        // existing debt and independent discard reason, and keep uncertain
        // exchanges quarantined even when their last known status was idle.
        if !self.finished && (self.conn.inner.closed || self.conn.inner.transaction_status != b'I')
        {
            self.poison_for_rollback();
        }
    }
}

// ============================================================================
// Prepared Statement
// ============================================================================

/// A prepared PostgreSQL statement.
///
/// Created by [`PgConnection::prepare`] and executed with
/// [`PgConnection::query_prepared`] or [`PgConnection::execute_prepared`].
/// Call [`PgConnection::close_statement`] on the originating connection to
/// release server-side resources. Executing this handle on another connection
/// prepares its retained SQL there instead of trusting its original name.
/// Clones preserve the origin, and transparent reconnects of the originating
/// connection retain the existing automatic re-prepare behavior.
#[derive(Debug, Clone)]
pub struct PgStatement {
    /// Server-side statement name.
    name: String,
    /// SQL text used to prepare this statement. Retained so a direct
    /// connection can transparently re-prepare on a fresh backend after an
    /// idle disconnect.
    sql: String,
    /// Parameter type OIDs from ParameterDescription.
    param_oids: Vec<u32>,
    /// Result column metadata from RowDescription (empty for non-SELECT).
    columns: Vec<PgColumn>,
    /// The connection session this statement was prepared on.
    session_generation: u64,
    /// Private identity of the logical connection that issued this name.
    connection_origin: Arc<()>,
}

impl PgStatement {
    /// Parameter type OIDs reported by the server.
    #[must_use]
    pub fn param_types(&self) -> &[u32] {
        &self.param_oids
    }

    /// Result column metadata. Empty for non-SELECT statements.
    #[must_use]
    pub fn columns(&self) -> &[PgColumn] {
        &self.columns
    }

    /// SQL text used when preparing this statement.
    #[must_use]
    pub fn sql(&self) -> &str {
        &self.sql
    }
}

// ============================================================================
// Hex Decoding (minimal implementation)
// ============================================================================

mod hex {
    pub fn decode(s: &str) -> Result<Vec<u8>, String> {
        if !s.len().is_multiple_of(2) {
            return Err("odd length".to_string());
        }

        let mut result = Vec::with_capacity(s.len() / 2);
        let mut chars = s.chars();

        while let (Some(h), Some(l)) = (chars.next(), chars.next()) {
            let high = h.to_digit(16).ok_or("invalid hex digit")?;
            let low = l.to_digit(16).ok_or("invalid hex digit")?;
            result.push((high * 16 + low) as u8);
        }

        Ok(result)
    }

    pub fn encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(char::from(HEX[(byte >> 4) as usize]));
            out.push(char::from(HEX[(byte & 0x0f) as usize]));
        }
        out
    }
}

/// Reference [`crate::database::pool::AsyncConnectionManager`] implementation
/// for [`PgConnection`].
///
/// Wraps a [`PgConnectOptions`] used to mint new connections; the pool calls
/// [`crate::database::pool::AsyncConnectionManager::connect`] to add a connection and
/// [`crate::database::pool::AsyncConnectionManager::release_check`] on every
/// return-to-pool to decide whether the connection is safe to reuse.
///
/// br-asupersync-a1x452 + br-asupersync-t4wfzb: pre-fix, no
/// PgConnection-specific manager existed. Pool consumers either rolled
/// their own (e.g. test harnesses at tests/database_e2e.rs:317) and
/// inherited the default `release_check` that returns `true`
/// unconditionally — meaning a connection flagged with
/// `needs_discard()=true` (PgTransaction dropped without commit, leaving
/// the backend in idle_in_transaction with locks held) OR
/// `is_unhealthy()=true` (consecutive DEALLOCATE failures from
/// br-asupersync-7v80ju) was returned to the pool and handed to the
/// next caller. The next caller observed:
///   - **a1x452**: poisoned `idle_in_transaction` connection with the
///     prior tenant's locks still held. Subsequent queries either
///     blocked on the locks or executed inside the dangling
///     transaction.
///   - **t4wfzb**: a connection that had failed to deallocate prepared
///     statements, leaking server-side prepared statement names and
///     potentially returning stale results from cached statement
///     handles.
///
/// This manager's [`crate::database::pool::AsyncConnectionManager::release_check`]
/// returns `false` if EITHER flag is set, signalling the pool to drop rather than reuse the
/// connection. The pool then closes the connection (via
/// [`crate::database::pool::AsyncConnectionManager::disconnect`]) and
/// constructs a fresh one on next demand —
/// the structurally-correct shape per the documented contract at
/// `pool.rs::ConnectionManager::release_check` and the asupersync
/// "no obligation leaks" invariant.
const DEFAULT_PG_IDLE_PING_THRESHOLD: std::time::Duration = std::time::Duration::from_secs(30);
const DEFAULT_PG_IDLE_PING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

impl PgConnection {
    /// Non-blocking check of an idle PostgreSQL socket for EOF, socket error,
    /// or unsolicited fatal server `ErrorResponse`. Preserves asynchronous
    /// notices (`N`), notifications (`A`), and `ParameterStatus` (`S`).
    async fn probe_idle_socket(&mut self, cx: &Cx) -> bool {
        const MAX_IDLE_FRAMES: usize = 64;
        std::future::poll_fn(|task_cx| {
            if cx.checkpoint().is_err() {
                return Poll::Ready(false);
            }
            for _ in 0..MAX_IDLE_FRAMES {
                let maybe_frame = {
                    let inner = &mut self.inner;
                    let frame = &mut inner.backend_frame;
                    let reading_header = frame.header_read < frame.header.len();
                    let target = if reading_header {
                        &mut frame.header[frame.header_read..]
                    } else {
                        let body_len = match backend_message_body_len(i32::from_be_bytes([
                            frame.header[1],
                            frame.header[2],
                            frame.header[3],
                            frame.header[4],
                        ])) {
                            Ok(len) => len,
                            Err(_) => return Poll::Ready(false),
                        };
                        if body_len > MAX_BACKEND_MESSAGE_LEN as usize - 4 {
                            return Poll::Ready(false);
                        }
                        frame.body.resize(body_len, 0);
                        if frame.body_read == body_len {
                            let msg_type = frame.header[0];
                            let body = std::mem::take(&mut frame.body);
                            frame.header_read = 0;
                            frame.body_read = 0;
                            inner.last_exchange_at = cx.now();
                            return Poll::Ready(
                                // Will be handled via loop below — unreachable here
                                // because we only reach resize when header just finished
                                // or body_read < body_len.
                                self.handle_idle_frame(msg_type, &body),
                            );
                        }
                        &mut frame.body[frame.body_read..]
                    };
                    let mut read_buf = ReadBuf::new(target);
                    match Pin::new(&mut inner.stream).poll_read(task_cx, &mut read_buf) {
                        Poll::Pending => {
                            // If a fatal ErrorResponse header is already buffered, discard now.
                            if frame.header_read > 0 && frame.header[0] == b'E' {
                                inner.closed = true;
                                let _ = inner.stream.shutdown(std::net::Shutdown::Both);
                                return Poll::Ready(false);
                            }
                            return Poll::Ready(true);
                        }
                        Poll::Ready(Err(_)) => {
                            inner.closed = true;
                            let _ = inner.stream.shutdown(std::net::Shutdown::Both);
                            return Poll::Ready(false);
                        }
                        Poll::Ready(Ok(())) => {
                            let read = read_buf.filled().len();
                            if read == 0 {
                                inner.closed = true;
                                let _ = inner.stream.shutdown(std::net::Shutdown::Both);
                                return Poll::Ready(false);
                            }
                            if reading_header {
                                frame.header_read += read;
                                if frame.header_read == frame.header.len() {
                                    let body_len =
                                        match backend_message_body_len(i32::from_be_bytes([
                                            frame.header[1],
                                            frame.header[2],
                                            frame.header[3],
                                            frame.header[4],
                                        ])) {
                                            Ok(len) => len,
                                            Err(_) => {
                                                inner.closed = true;
                                                let _ =
                                                    inner.stream.shutdown(std::net::Shutdown::Both);
                                                return Poll::Ready(false);
                                            }
                                        };
                                    if body_len == 0 {
                                        let msg_type = frame.header[0];
                                        frame.header_read = 0;
                                        frame.body_read = 0;
                                        inner.last_exchange_at = cx.now();
                                        Some((msg_type, Vec::new()))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                frame.body_read += read;
                                if frame.body_read == frame.body.len() {
                                    let msg_type = frame.header[0];
                                    let body = std::mem::take(&mut frame.body);
                                    frame.header_read = 0;
                                    frame.body_read = 0;
                                    inner.last_exchange_at = cx.now();
                                    Some((msg_type, body))
                                } else {
                                    None
                                }
                            }
                        }
                    }
                };
                if let Some((msg_type, body)) = maybe_frame {
                    if !self.handle_idle_frame(msg_type, &body) {
                        return Poll::Ready(false);
                    }
                }
            }
            Poll::Ready(true)
        })
        .await
    }

    fn handle_idle_frame(&mut self, msg_type: u8, body: &[u8]) -> bool {
        if msg_type == b'E' {
            self.inner.closed = true;
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
            return false;
        }
        match self.handle_async_backend_message(msg_type, body) {
            Ok(true) => true,
            Ok(false) | Err(_) => {
                self.inner.closed = true;
                let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
                false
            }
        }
    }

    /// Sends a PostgreSQL `Sync` (`['S', 0, 0, 0, 4]`) and waits for
    /// `ReadyForQuery` (`'Z'`) under `timeout`. Any error, timeout, or
    /// mid-ping cancellation poisons and shuts down the connection so the
    /// pool discards it.
    async fn sync_ping(&mut self, cx: &Cx, timeout: std::time::Duration) -> bool {
        if cx.checkpoint().is_err() {
            return false;
        }
        let deadline = cx.now() + timeout;
        let mut sleeper = std::pin::pin!(cx.sleep_until_on_clock(deadline));
        self.inner.closed = true;

        let outcome: Result<(), PgError> = {
            let mut ping_fut = std::pin::pin!(async {
                const SYNC_MSG: [u8; 5] = [b'S', 0, 0, 0, 4];
                self.write_all_cancellable(cx, &SYNC_MSG).await?;
                loop {
                    let (msg_type, data) = self
                        .read_message_buffered(
                            cx,
                            MAX_BACKEND_MESSAGE_LEN as usize - 4,
                            "sync ping",
                        )
                        .await?;
                    match msg_type {
                        b'Z' => {
                            if data.len() != 1 {
                                return Err(PgError::Protocol(
                                    "invalid ReadyForQuery length".to_string(),
                                ));
                            }
                            self.inner.transaction_status = data[0];
                            if data[0] != b'I' {
                                return Err(PgError::Protocol(format!(
                                    "idle connection reported non-idle transaction status: {}",
                                    data[0] as char
                                )));
                            }
                            self.inner.closed = false;
                            self.inner.last_exchange_at = cx.now();
                            return Ok(());
                        }
                        b'E' => {
                            return match self.parse_error_response(&data) {
                                Ok(err) | Err(err) => Err(err),
                            };
                        }
                        _ => match self.handle_async_backend_message(msg_type, &data) {
                            Ok(true) => {}
                            Ok(false) => {
                                return Err(unexpected_backend_message("sync ping", msg_type));
                            }
                            Err(err) => return Err(err),
                        },
                    }
                }
            });

            std::future::poll_fn(|task_cx| {
                if cx.checkpoint().is_err() {
                    return Poll::Ready(Err(cancelled_error(cx)));
                }
                if let Poll::Ready(res) = ping_fut.as_mut().poll(task_cx) {
                    return Poll::Ready(res);
                }
                if sleeper.as_mut().poll_deadline(task_cx).is_ready() {
                    return Poll::Ready(Err(PgError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "idle connection sync ping timed out",
                    ))));
                }
                Poll::Pending
            })
            .await
        };

        if outcome.is_err() {
            self.inner.closed = true;
            let _ = self.inner.stream.shutdown(std::net::Shutdown::Both);
            false
        } else {
            true
        }
    }
}

pub struct PgConnectionManager {
    /// Options used to mint each new connection.
    options: PgConnectOptions,
    tls_options: PgTlsOptions,
    /// Whether a returned connection runs `DISCARD ALL` before its next use.
    reset_session_on_return: bool,
    /// Idle age after which `is_valid` issues a PostgreSQL `Sync` round trip.
    idle_ping_threshold: std::time::Duration,
    /// Upper bound on an idle `Sync` ping before discarding the connection.
    ping_timeout: std::time::Duration,
}

impl fmt::Debug for PgConnectionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgConnectionManager")
            .field("options", &self.options)
            .field("tls_options", &self.tls_options)
            .field("reset_session_on_return", &self.reset_session_on_return)
            .field("idle_ping_threshold", &self.idle_ping_threshold)
            .field("ping_timeout", &self.ping_timeout)
            .finish()
    }
}

impl PgConnectionManager {
    /// Create a new manager that mints connections using `options`.
    #[must_use]
    pub fn new(options: PgConnectOptions) -> Self {
        Self {
            options,
            tls_options: PgTlsOptions::default(),
            reset_session_on_return: false,
            idle_ping_threshold: DEFAULT_PG_IDLE_PING_THRESHOLD,
            ping_timeout: DEFAULT_PG_IDLE_PING_TIMEOUT,
        }
    }

    /// Set the idle duration after which checkout validation sends a
    /// PostgreSQL `Sync` ping (default: 30 seconds).
    ///
    /// At every idle age, validation still performs a zero-round-trip
    /// non-blocking socket check for EOF, errors, or unsolicited fatal
    /// `ErrorResponse` frames while keeping notices and notifications.
    #[must_use]
    pub fn idle_ping_threshold(mut self, threshold: std::time::Duration) -> Self {
        self.idle_ping_threshold = threshold;
        self
    }

    /// Set the timeout applied to idle `Sync` validation pings (default: 5 seconds).
    #[must_use]
    pub fn ping_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.ping_timeout = timeout;
        self
    }

    /// Reset each connection's server session between pool borrowers.
    ///
    /// When enabled, a connection returned to the pool runs `DISCARD ALL`
    /// before the next borrower's first request (one extra round trip per
    /// checkout that is used), the way PgBouncer's `server_reset_query` does.
    /// Without it, which is the default, session state a borrower creates
    /// survives into the next borrower of the same connection: `set_config`
    /// values (the usual row-level-security tenant setting), session
    /// `SET`s made outside this client's tracking, temporary tables, `LISTEN`
    /// registrations, session advisory locks, `DECLARE ... WITH HOLD`
    /// cursors and SQL-level `PREPARE`d statements. Enable it when borrowers
    /// must not observe one another's session. A reset also clears the
    /// returning borrower's
    /// [`PgConnection::set_statement_timeout_override`].
    ///
    /// A connection dropped back into the pool keeps that session state,
    /// including its advisory locks and `LISTEN` registrations, while it sits
    /// idle. Return it with
    /// [`AsyncPooledConnection::reset_and_return`](crate::database::pool::AsyncPooledConnection::reset_and_return)
    /// to run the reset before it goes idle. A checkout that validates
    /// connections runs a reset still pending, and discards a connection
    /// whose reset fails.
    ///
    /// Each pending reset uses the same whole-connect timeout as connection
    /// setup: [`PgConnectOptions::connect_timeout`] takes precedence over
    /// [`PgTlsOptions::connect_timeout`], whose default is thirty seconds.
    /// Expiry closes and discards the session, releasing the pool slot even
    /// when the caller's context has no deadline.
    #[must_use]
    pub fn reset_session_on_return(mut self, enabled: bool) -> Self {
        self.reset_session_on_return = enabled;
        self
    }

    /// A pooled connection's pending session reset, run now: `true` once it
    /// completed.
    async fn reset_now(cx: &Cx, conn: &mut PgConnection) -> bool {
        matches!(conn.reset_pooled_session(cx).await, Outcome::Ok(()))
    }

    /// Configure the trust policy retained by every pooled connection and reconnect.
    #[must_use]
    pub fn with_tls_options(mut self, tls_options: PgTlsOptions) -> Self {
        if tls_options.requires_tls() {
            self.options.ssl_mode = SslMode::Require;
        }
        self.tls_options = tls_options;
        self
    }

    /// Create a manager from a URL including `sslrootcert` and verified SSL modes.
    pub fn from_url(url: &str) -> Result<Self, PgError> {
        let (options, tls_options) = PgConnectOptions::parse_with_tls(url)?;
        Ok(Self::new(options).with_tls_options(tls_options))
    }

    /// Returns the options the manager uses to mint connections.
    #[must_use]
    pub fn options(&self) -> &PgConnectOptions {
        &self.options
    }
}

impl crate::database::pool::AsyncConnectionManager for PgConnectionManager {
    type Connection = PgConnection;
    type Error = PgError;

    async fn connect(&self, cx: &Cx) -> crate::types::Outcome<Self::Connection, Self::Error> {
        // Pass through verbatim — the underlying constructor already
        // returns Outcome<PgConnection, PgError>; the explicit match
        // would only round-trip the data through itself.
        PgConnection::connect_with_tls_options(cx, self.options.clone(), self.tls_options.clone())
            .await
    }

    async fn is_valid(&self, cx: &Cx, conn: &mut Self::Connection) -> bool {
        let idle_age = std::time::Duration::from_nanos(
            cx.now()
                .as_nanos()
                .saturating_sub(conn.inner.last_exchange_at.as_nanos()),
        );
        let idle_age_ms = idle_age.as_millis().to_string();

        let usable = cx.checkpoint().is_ok()
            && !conn.inner.closed
            && !conn.in_transaction()
            && !conn.needs_discard()
            && !conn.is_unhealthy()
            && conn.transport_matches_ssl_mode(self.options.ssl_mode);
        if !usable {
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "postgres"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", "local_unusable"),
                ],
            );
            return false;
        }

        // Check (a): zero-wait non-blocking socket read to catch server
        // restarts (EOF), resets, or unsolicited fatal ErrorResponse frames
        // at any idle age while keeping notices and notifications.
        if !conn.probe_idle_socket(cx).await {
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "postgres"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", "socket_dead"),
                ],
            );
            return false;
        }

        // A connection returned without reset_and_return still owes its
        // session reset (which already performs a server round trip).
        if conn.inner.pending_session_reset {
            let ok = Self::reset_now(cx, conn).await;
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "postgres"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", if ok { "reset_ok" } else { "reset_failed" }),
                ],
            );
            return ok;
        }

        // Check (b): for connections idle past the threshold, run a bounded
        // protocol-level `Sync` ping to detect silent firewall blackholes.
        if idle_age >= self.idle_ping_threshold {
            let ok = conn.sync_ping(cx, self.ping_timeout).await;
            cx.trace_with_fields(
                "database.pool.is_valid",
                &[
                    ("backend", "postgres"),
                    ("idle_age_ms", &idle_age_ms),
                    ("probe_result", if ok { "ping_ok" } else { "ping_failed" }),
                ],
            );
            return ok;
        }

        cx.trace_with_fields(
            "database.pool.is_valid",
            &[
                ("backend", "postgres"),
                ("idle_age_ms", &idle_age_ms),
                ("probe_result", "alive_fast"),
            ],
        );
        true
    }

    /// Runs the `DISCARD ALL` that `release_check` scheduled, before the
    /// connection goes idle (`AsyncPooledConnection::reset_and_return`).
    async fn reset_on_return(&self, cx: &Cx, conn: &mut Self::Connection) -> bool {
        !conn.inner.pending_session_reset || Self::reset_now(cx, conn).await
    }

    /// br-asupersync-a1x452 + br-asupersync-t4wfzb: refuse to recycle
    /// a connection that is in any of these states:
    ///   * `needs_discard()=true` — PgTransaction dropped without
    ///     commit; backend is in `idle_in_transaction` with locks
    ///     held. Recycling would expose the next tenant to the prior
    ///     tenant's transaction state.
    ///   * `is_unhealthy()=true` — consecutive DEALLOCATE failures
    ///     marked the connection as untrusted (br-asupersync-7v80ju).
    ///     Recycling would let the next tenant inherit the broken
    ///     prepared-statement state.
    ///   * `in_transaction()=true` — defensive check: even without
    ///     the explicit needs_discard flag, a connection still inside
    ///     a transaction must not be returned to the pool.
    ///   * inner stream already closed — defensive check.
    ///
    /// Returning `false` signals the pool to drop the connection via
    /// [`crate::database::pool::AsyncConnectionManager::disconnect`] rather
    /// than enqueue it for reuse.
    fn release_check(&self, conn: &mut Self::Connection) -> bool {
        if conn.inner.closed {
            return false;
        }
        if conn.needs_discard() {
            return false;
        }
        if conn.is_unhealthy() {
            return false;
        }
        if conn.in_transaction() {
            return false;
        }
        if !conn.transport_matches_ssl_mode(self.options.ssl_mode) {
            return false;
        }
        if self.reset_session_on_return {
            // The next borrower also starts from the manager's statement
            // timeout, not this borrower's override (mysql audit r10 M3 notes
            // the same gap); the next query's reconciliation sends it.
            conn.inner.statement_timeout_override = None;
            conn.inner.pending_session_reset = true;
        }
        true
    }

    fn disconnect(&self, _conn: Self::Connection) {
        // PgConnectionInner::Drop handles the wire-level close
        // (br-asupersync-1wygbs sends Terminate before TCP shutdown).
        // Dropping here triggers that path.
    }
}

#[cfg(feature = "test-internals")]
fn fuzz_test_connection_with_peer() -> (PgConnection, std::net::TcpStream) {
    let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(err) => panic!("bind fuzz test listener: {err}"),
    };
    let addr = match listener.local_addr() {
        Ok(addr) => addr,
        Err(err) => panic!("read fuzz test listener addr: {err}"),
    };
    let std_stream = match std::net::TcpStream::connect(addr) {
        Ok(stream) => stream,
        Err(err) => panic!("connect fuzz test stream: {err}"),
    };
    let (peer_stream, _) = match listener.accept() {
        Ok(pair) => pair,
        Err(err) => panic!("accept fuzz test stream: {err}"),
    };
    let stream = match crate::net::TcpStream::from_std(std_stream) {
        Ok(stream) => stream,
        Err(err) => panic!("convert fuzz test stream: {err}"),
    };
    (
        PgConnection {
            statement_origin: Arc::new(()),
            inner: PgConnectionInner {
                stream: PgStream::Plain(stream),
                options: test_pg_connect_options(),
                tls_options: PgTlsOptions::default(),
                process_id: 0,
                secret_key: 0,
                cancel_target: test_cancel_target(),
                parameters: BTreeMap::new(),
                transaction_status: b'I',
                closed: false,
                explicitly_closed: false,
                needs_rollback: false,
                needs_discard: false,
                next_stmt_id: 0,
                session_generation: 0,
                max_result_rows: DEFAULT_MAX_RESULT_ROWS,
                prepared_cache: PreparedStatementCache::new(DEFAULT_MAX_PREPARED_STATEMENTS),
                deallocate_retry_queue: VecDeque::new(),
                consecutive_deallocate_failures: 0,
                unhealthy: false,
                subscribed_channels: BTreeSet::new(),
                notifications: NotificationBuffer::default(),
                backend_frame: BackendFrame::default(),
                statement_timeout_override: None,
                applied_statement_timeout_ms: None,
                statement_timeout_uncertain: false,
                statement_timeout_set_in_block: false,
                pending_session_reset: false,
                last_exchange_at: crate::time::wall_now(),
            },
        },
        peer_stream,
    )
}

/// br-asupersync-eoixvy — fuzz-target re-exporter for PostgreSQL backend
/// message framing. Uses the same length-validation helper as the production
/// `read_message()` path, but parses from memory so libFuzzer cannot block on
/// a synchronous socket write before the async reader is polled.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub async fn fuzz_read_backend_message(cx: &Cx, frame: &[u8]) -> Result<(u8, Vec<u8>), PgError> {
    if cx.checkpoint().is_err() {
        return Err(cancelled_error(cx));
    }
    if frame.len() < 5 {
        return Err(PgError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected end of stream",
        )));
    }

    let msg_type = frame[0];
    let len_i32 = i32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
    let body_len = backend_message_body_len(len_i32)?;
    let body_start = 5usize;
    let body_end = body_start
        .checked_add(body_len)
        .ok_or_else(|| PgError::Protocol("message length overflow".into()))?;
    if frame.len() < body_end {
        return Err(PgError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected end of stream",
        )));
    }
    if cx.checkpoint().is_err() {
        return Err(cancelled_error(cx));
    }

    Ok((msg_type, frame[body_start..body_end].to_vec()))
}

/// br-asupersync-eoixvy — fuzz-target re-exporter for the RowDescription
/// parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_row_description(
    data: &[u8],
) -> Result<(Vec<PgColumn>, BTreeMap<String, usize>), PgError> {
    let (conn, _peer) = fuzz_test_connection_with_peer();
    conn.parse_row_description(data)
}

/// br-asupersync-eoixvy — fuzz-target re-exporter for the DataRow parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_data_row(data: &[u8], columns: &[PgColumn]) -> Result<Vec<PgValue>, PgError> {
    let (conn, _peer) = fuzz_test_connection_with_peer();
    conn.parse_data_row(data, columns)
}

/// br-asupersync-eoixvy — fuzz-target re-exporter for the ErrorResponse
/// parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_error_response(data: &[u8]) -> Result<PgError, PgError> {
    let (conn, _peer) = fuzz_test_connection_with_peer();
    conn.parse_error_response(data)
}

/// br-asupersync-eoixvy — fuzz-target re-exporter for the
/// ParameterDescription parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_parameter_description(data: &[u8]) -> Result<Vec<u32>, PgError> {
    PgConnection::parse_parameter_description(data)
}

/// Fuzz-target re-exporter for CopyOutResponse body parsing.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_copy_out_response(data: &[u8]) -> Result<(Format, Vec<Format>), PgError> {
    PgConnection::parse_copy_response("CopyOutResponse", data)
}

/// Fuzz-target re-exporter for the ParameterStatus message parser.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_parameter_status(data: &[u8]) -> Result<(), PgError> {
    let (mut conn, _peer) = fuzz_test_connection_with_peer();
    conn.handle_parameter_status(data)
}

/// Fuzz-target re-exporter for the NoticeResponse message parser.
/// NoticeResponse has the same structure as ErrorResponse but is non-fatal.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_notice_response(data: &[u8]) -> Result<PgError, PgError> {
    let (conn, _peer) = fuzz_test_connection_with_peer();
    conn.parse_notice_response(data)
}

/// Fuzz-target re-exporter for LISTEN SQL construction.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_build_listen_sql(channel: &str) -> Result<String, PgError> {
    build_listen_sql(channel)
}

/// Fuzz-target re-exporter for UNLISTEN SQL construction.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_build_unlisten_sql(channel: &str) -> Result<String, PgError> {
    build_unlisten_sql(channel)
}

/// Fuzz-target re-exporter for NotificationResponse parsing.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_notification_response(data: &[u8]) -> Result<FuzzNotificationResponse, PgError> {
    PgConnection::parse_notification_response_fields(data).map(Into::into)
}

/// Fuzz-target re-exporter for strict CommandComplete tag parsing.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_command_complete_tag(data: &[u8]) -> Result<u64, PgError> {
    let tag = PgConnection::parse_command_tag(data)
        .ok_or_else(|| PgError::Protocol("CommandComplete tag must be valid UTF-8".to_string()))?;
    PgConnection::affected_rows_from_command_tag(tag).ok_or_else(|| {
        PgError::Protocol(format!(
            "CommandComplete tag missing numeric row count: {tag:?}"
        ))
    })
}

/// Fuzz-target re-exporter for frontend StartupMessage parsing.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_startup_message(data: &[u8]) -> Result<FuzzStartupMessage, PgError> {
    parse_startup_message(data).map(|message| FuzzStartupMessage {
        protocol_version: message.protocol_version,
        parameters: message.parameters,
    })
}

/// Fuzz-target re-exporter for ReadyForQuery transaction-state parsing.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_apply_ready_for_query(data: &[u8], initial_status: u8) -> (Result<u8, PgError>, u8) {
    let (mut conn, _peer) = fuzz_test_connection_with_peer();
    conn.inner.transaction_status = initial_status;
    let result = conn
        .handle_ready_for_query(data)
        .map(|()| conn.inner.transaction_status);
    let final_status = conn.inner.transaction_status;
    (result, final_status)
}

/// Fuzz-target re-exporter for Sync-driven recovery back to ReadyForQuery.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_apply_sync_recovery(stream: &[u8], initial_status: u8) -> (Result<u8, PgError>, u8) {
    let (mut conn, _peer) = fuzz_test_connection_with_peer();
    conn.inner.transaction_status = initial_status;

    let result = (|| {
        let mut cursor = 0usize;
        while cursor < stream.len() {
            if stream.len() - cursor < 5 {
                return Err(PgError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected end of stream",
                )));
            }

            let msg_type = stream[cursor];
            let len_i32 = i32::from_be_bytes([
                stream[cursor + 1],
                stream[cursor + 2],
                stream[cursor + 3],
                stream[cursor + 4],
            ]);
            let body_len = backend_message_body_len(len_i32)?;
            let body_start = cursor + 5;
            let body_end = body_start
                .checked_add(body_len)
                .ok_or_else(|| PgError::Protocol("message length overflow".into()))?;
            if stream.len() < body_end {
                return Err(PgError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected end of stream",
                )));
            }

            let data = &stream[body_start..body_end];
            cursor = body_end;

            match msg_type {
                b'1' | b'2' | b'3' | b'C' | b'D' | b'E' | b'N' | b'S' | b'A' | b'T' | b't'
                | b'n' | b's' => {}
                b'Z' => {
                    conn.inner.closed = false;
                    conn.handle_ready_for_query(data)?;
                    return Ok(conn.inner.transaction_status);
                }
                _ => return Err(unexpected_backend_message("sync recovery", msg_type)),
            }
        }

        Err(PgError::Protocol(
            "sync recovery stream ended before ReadyForQuery".into(),
        ))
    })();

    let final_status = conn.inner.transaction_status;
    (result, final_status)
}

/// Fuzz-target summary for a frontend Parse message.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzParseMessage {
    pub statement_name: String,
    pub sql: String,
    pub param_oids: Vec<u32>,
}

/// Fuzz-target summary for a frontend Bind message.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzBindMessage {
    pub portal: String,
    pub statement_name: String,
    pub param_format_codes: Vec<i16>,
    pub parameter_values: Vec<Option<Vec<u8>>>,
    pub result_format_codes: Vec<i16>,
}

/// Terminal message for a frontend COPY IN stream.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum FuzzCopyInEnd {
    Done,
    Fail(String),
}

/// Fuzz-target summary for frontend COPY IN message decoding.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzCopyInSequence {
    pub copy_data_chunks: Vec<Vec<u8>>,
    pub end: FuzzCopyInEnd,
}

#[cfg(feature = "test-internals")]
fn fuzz_push_copy_in_frame(
    msg_type: u8,
    body: &[u8],
    copy_data_chunks: &mut Vec<Vec<u8>>,
) -> Result<Option<FuzzCopyInEnd>, PgError> {
    match msg_type {
        value if value == FrontendMessage::CopyData as u8 => {
            copy_data_chunks.push(body.to_vec());
            Ok(None)
        }
        value if value == FrontendMessage::CopyDone as u8 => {
            MessageReader::new(body).ensure_consumed("CopyDone")?;
            Ok(Some(FuzzCopyInEnd::Done))
        }
        value if value == FrontendMessage::CopyFail as u8 => {
            let mut reader = MessageReader::new(body);
            let message = reader.read_cstring()?.to_string();
            reader.ensure_consumed("CopyFail")?;
            Ok(Some(FuzzCopyInEnd::Fail(message)))
        }
        other => Err(PgError::Protocol(format!(
            "unexpected COPY IN frontend message: {}",
            other as char
        ))),
    }
}

/// Fuzz-target summary for a frontend StartupMessage.
#[cfg(feature = "test-internals")]
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FuzzStartupMessage {
    pub protocol_version: i32,
    pub parameters: BTreeMap<String, String>,
}

#[cfg(feature = "test-internals")]
fn fuzz_frontend_message_body(frame: &[u8], expected_type: u8) -> Result<&[u8], PgError> {
    if frame.len() < 5 {
        return Err(PgError::Protocol("frontend message too short".to_string()));
    }
    if frame[0] != expected_type {
        return Err(PgError::Protocol(format!(
            "expected frontend message type {}, got {}",
            expected_type as char, frame[0] as char
        )));
    }

    let len_i32 = i32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
    let body_len = backend_message_body_len(len_i32)?;
    let body_end = 5usize
        .checked_add(body_len)
        .ok_or_else(|| PgError::Protocol("message length overflow".to_string()))?;

    if frame.len() < body_end {
        return Err(PgError::Protocol("unexpected end of message".to_string()));
    }
    if frame.len() > body_end {
        return Err(PgError::Protocol(format!(
            "frontend message has {} trailing byte(s)",
            frame.len() - body_end
        )));
    }

    Ok(&frame[5..body_end])
}

/// Fuzz-target re-exporter for frontend COPY IN stream decoding.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_copy_in_sequence(stream: &[u8]) -> Result<FuzzCopyInSequence, PgError> {
    let mut cursor = 0usize;
    let mut copy_data_chunks = Vec::new();

    loop {
        if cursor == stream.len() {
            return Err(PgError::Protocol(
                "COPY IN stream ended before CopyDone or CopyFail".to_string(),
            ));
        }
        if stream.len().saturating_sub(cursor) < 5 {
            return Err(PgError::Protocol(
                "unexpected end of COPY IN message".to_string(),
            ));
        }

        let msg_type = stream[cursor];
        let len_i32 = i32::from_be_bytes([
            stream[cursor + 1],
            stream[cursor + 2],
            stream[cursor + 3],
            stream[cursor + 4],
        ]);
        let body_len = backend_message_body_len(len_i32)?;
        let body_start = cursor + 5;
        let body_end = body_start
            .checked_add(body_len)
            .ok_or_else(|| PgError::Protocol("message length overflow".to_string()))?;

        if stream.len() < body_end {
            return Err(PgError::Protocol(
                "unexpected end of COPY IN message".to_string(),
            ));
        }

        let body = &stream[body_start..body_end];
        cursor = body_end;

        let Some(end) = fuzz_push_copy_in_frame(msg_type, body, &mut copy_data_chunks)? else {
            continue;
        };

        if cursor != stream.len() {
            return Err(PgError::Protocol(format!(
                "COPY IN stream has {} trailing byte(s) after terminal message",
                stream.len() - cursor
            )));
        }

        return Ok(FuzzCopyInSequence {
            copy_data_chunks,
            end,
        });
    }
}

/// Fuzz-target re-exporter for segmented frontend COPY IN stream decoding.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_copy_in_segments(segments: &[&[u8]]) -> Result<FuzzCopyInSequence, PgError> {
    let mut pending = Vec::new();
    let mut copy_data_chunks = Vec::new();
    let mut terminal = None;

    for segment in segments {
        if terminal.is_some() {
            if segment.is_empty() {
                continue;
            }
            return Err(PgError::Protocol(format!(
                "COPY IN stream has {} trailing byte(s) after terminal message",
                segment.len()
            )));
        }

        pending.extend_from_slice(segment);

        loop {
            if pending.is_empty() || pending.len() < 5 {
                break;
            }

            let msg_type = pending[0];
            let len_i32 = i32::from_be_bytes([pending[1], pending[2], pending[3], pending[4]]);
            let body_len = backend_message_body_len(len_i32)?;
            let body_end = 5usize
                .checked_add(body_len)
                .ok_or_else(|| PgError::Protocol("message length overflow".to_string()))?;

            if pending.len() < body_end {
                break;
            }

            let body = &pending[5..body_end];
            if let Some(end) = fuzz_push_copy_in_frame(msg_type, body, &mut copy_data_chunks)? {
                terminal = Some(end);
            }
            pending.drain(..body_end);

            if terminal.is_some() {
                if !pending.is_empty() {
                    return Err(PgError::Protocol(format!(
                        "COPY IN stream has {} trailing byte(s) after terminal message",
                        pending.len()
                    )));
                }
                break;
            }
        }
    }

    if let Some(end) = terminal {
        return Ok(FuzzCopyInSequence {
            copy_data_chunks,
            end,
        });
    }

    if pending.is_empty() {
        return Err(PgError::Protocol(
            "COPY IN stream ended before CopyDone or CopyFail".to_string(),
        ));
    }

    Err(PgError::Protocol(
        "unexpected end of COPY IN message".to_string(),
    ))
}

/// Fuzz-target re-exporter for frontend Parse message decoding.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_build_parse_msg(
    stmt_name: &str,
    sql: &str,
    param_oids: &[u32],
) -> Result<Vec<u8>, PgError> {
    build_parse_msg(stmt_name, sql, param_oids)
}

/// Fuzz-target re-exporter for frontend Parse message decoding.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_parse_message(frame: &[u8]) -> Result<FuzzParseMessage, PgError> {
    let body = fuzz_frontend_message_body(frame, FrontendMessage::Parse as u8)?;
    let mut reader = MessageReader::new(body);
    let statement_name = reader.read_cstring()?.to_string();
    let sql = reader.read_cstring()?.to_string();
    let param_count = reader.read_i16()?;
    if param_count < 0 {
        return Err(PgError::Protocol(format!(
            "invalid parse parameter count: {param_count}"
        )));
    }
    let mut param_oids = Vec::with_capacity(param_count as usize);
    for _ in 0..param_count {
        param_oids.push(reader.read_i32()? as u32);
    }
    reader.ensure_consumed("Parse")?;

    Ok(FuzzParseMessage {
        statement_name,
        sql,
        param_oids,
    })
}

/// Fuzz-target re-exporter for frontend Bind message decoding.
#[cfg(feature = "test-internals")]
#[doc(hidden)]
pub fn fuzz_parse_bind_message(frame: &[u8]) -> Result<FuzzBindMessage, PgError> {
    let body = fuzz_frontend_message_body(frame, FrontendMessage::Bind as u8)?;
    let mut reader = MessageReader::new(body);
    let portal = reader.read_cstring()?.to_string();
    let statement_name = reader.read_cstring()?.to_string();

    let format_count = reader.read_i16()?;
    if format_count < 0 {
        return Err(PgError::Protocol(format!(
            "invalid bind format count: {format_count}"
        )));
    }
    let mut param_format_codes = Vec::with_capacity(format_count as usize);
    for index in 0..format_count as usize {
        let code = reader.read_i16()?;
        validate_bind_format_code("parameter", index, code)?;
        param_format_codes.push(code);
    }

    let value_count = reader.read_i16()?;
    if value_count < 0 {
        return Err(PgError::Protocol(format!(
            "invalid bind value count: {value_count}"
        )));
    }
    if format_count != 0 && format_count != 1 && format_count != value_count {
        return Err(PgError::Protocol(format!(
            "bind format count {format_count} must be 0, 1, or match bind value count {value_count}"
        )));
    }
    let mut parameter_values = Vec::with_capacity(value_count as usize);
    for _ in 0..value_count {
        let len = reader.read_i32()?;
        if len == -1 {
            parameter_values.push(None);
            continue;
        }
        if len < -1 {
            return Err(PgError::Protocol(format!(
                "invalid bind value length: {len}"
            )));
        }
        parameter_values.push(Some(reader.read_bytes(len as usize)?.to_vec()));
    }

    let result_count = reader.read_i16()?;
    if result_count < 0 {
        return Err(PgError::Protocol(format!(
            "invalid bind result format count: {result_count}"
        )));
    }
    let mut result_format_codes = Vec::with_capacity(result_count as usize);
    for index in 0..result_count as usize {
        let code = reader.read_i16()?;
        validate_bind_format_code("result", index, code)?;
        result_format_codes.push(code);
    }
    reader.ensure_consumed("Bind")?;

    Ok(FuzzBindMessage {
        portal,
        statement_name,
        param_format_codes,
        parameter_values,
        result_format_codes,
    })
}

#[cfg(feature = "test-internals")]
fn validate_bind_format_code(role: &str, index: usize, code: i16) -> Result<(), PgError> {
    match code {
        0 | 1 => Ok(()),
        _ => Err(PgError::Protocol(format!(
            "invalid bind {role} format code at index {index}: {code} (expected 0 text or 1 binary)"
        ))),
    }
}

#[cfg(test)]
fn init_test(name: &str) {
    crate::test_utils::init_test_logging();
    tracing::info!(test = %name, "starting postgres test");
}

#[cfg(test)]
include!("postgres_tests.rs");

#[cfg(test)]
#[path = "postgres_auth_downgrade_audit.rs"]
mod postgres_auth_downgrade_audit;
#[cfg(test)]
#[path = "postgres_copy_from_error_audit.rs"]
mod postgres_copy_from_error_audit;
