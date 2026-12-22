//! Request extractors.
//!
//! Extractors pull typed data from incoming HTTP requests. Each extractor
//! implements [`FromRequest`] or [`FromRequestParts`] and can be used as a
//! handler parameter.
//!
//! # Built-in Extractors
//!
//! - [`Path<T>`]: URL path parameters
//! - [`Query<T>`]: Query string parameters
//! - [`Json<T>`]: JSON request body
//! - [`Form<T>`]: URL-encoded form body
//! - [`Header<T>`] / [`TypedHeader<T>`]: Typed request headers
//! - [`Cookie`]: Raw `Cookie` request header
//! - [`CookieJar`]: Parsed request cookies
//! - [`State<T>`]: Shared application state
//! - [`RawBody`]: Raw request body bytes

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::pin::Pin;
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::task::{Context, Poll};

use crate::Cx;
use crate::bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use crate::bytes::{Buf, BytesCursor};
#[cfg(not(target_arch = "wasm32"))]
use crate::http::body::{Body, Frame, HeaderMap, Limited, LimitedError, SizeHint};
#[cfg(not(target_arch = "wasm32"))]
use crate::http::h1::stream::{BodyKind, IncomingBodyError, IncomingRequestBody};
#[cfg(not(target_arch = "wasm32"))]
use crate::types::CancelKind;
#[cfg(not(target_arch = "wasm32"))]
use parking_lot::Mutex;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, IntoDeserializer, SeqAccess, Unexpected, Visitor,
};
use serde::forward_to_deserialize_any;

const MALFORMED_HEADER_CODE: &str = "[ASUP-E503]";

#[cfg(not(target_arch = "wasm32"))]
mod decoded_body;
#[cfg(not(target_arch = "wasm32"))]
pub use decoded_body::DecodedStreamingBody;

// ─── Request Type ────────────────────────────────────────────────────────────

/// An incoming HTTP request.
#[derive(Debug, Clone)]
pub struct Request {
    /// HTTP method (GET, POST, etc.).
    pub method: String,
    /// Request path (e.g., "/users/42").
    pub path: String,
    /// Query string (everything after '?'), if present.
    pub query: Option<String>,
    /// Request headers.
    pub headers: HashMap<String, String>,
    /// Request body bytes.
    pub body: Bytes,
    /// Path parameters extracted by the router (e.g., `{ "id": "42" }`).
    pub path_params: HashMap<String, String>,
    /// Extensions for middleware-injected state.
    pub extensions: Extensions,
}

impl Request {
    /// Create a new request (primarily for testing).
    #[must_use]
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            query: None,
            headers: HashMap::with_capacity(8),
            body: Bytes::new(),
            path_params: HashMap::with_capacity(2),
            extensions: Extensions::new(),
        }
    }

    /// Set the query string.
    #[must_use]
    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = Some(query.into());
        self
    }

    /// Set the request body.
    #[must_use]
    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// Set a header.
    ///
    /// Header names are normalized to lowercase so the lightweight web stack
    /// can treat them case-insensitively.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers
            .insert(name.into().to_ascii_lowercase(), value.into());
        self
    }

    /// Returns a header value using HTTP's case-insensitive matching rules.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        if let Some(value) = self.headers.get(name) {
            return Some(value.as_str());
        }

        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Return the effective request-body policy currently enforced by the
    /// router and body extractors.
    ///
    /// This meets backwards-compatible public projection updates with the
    /// router's protected snapshot, so replacing a typed `RequestBodyPolicy`
    /// extension cannot report a value looser than the enforced policy.
    /// Middleware that replaces the entire public [`Self::extensions`] map
    /// also discards the router snapshot and is outside this guarantee.
    #[must_use]
    pub fn body_policy(&self) -> Option<super::RequestBodyPolicy> {
        effective_request_body_policy(self)
    }

    /// Set path parameters (used internally by the router).
    #[must_use]
    pub fn with_path_params(mut self, params: HashMap<String, String>) -> Self {
        self.path_params = params;
        self
    }
}

// ─── Extensions ──────────────────────────────────────────────────────────────

/// Type-erased extension map for middleware-injected data.
///
/// Allows middleware to inject arbitrary typed state into requests.
#[derive(Clone, Default)]
pub struct Extensions {
    string_data: HashMap<String, String>,
    typed_data: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl fmt::Debug for Extensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extensions")
            .field("string_keys", &self.string_data.keys().collect::<Vec<_>>())
            .field("typed_count", &self.typed_data.len())
            .finish()
    }
}

impl Extensions {
    /// Create an empty extensions map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert a value by key.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.string_data.insert(key.into(), value.into());
    }

    /// Get a value by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.string_data.get(key).map(String::as_str)
    }

    /// Insert a typed value.
    pub fn insert_typed<T>(&mut self, value: T)
    where
        T: Send + Sync + 'static,
    {
        self.typed_data.insert(TypeId::of::<T>(), Arc::new(value));
    }

    /// Get a typed value.
    #[must_use]
    pub fn get_typed<T>(&self) -> Option<&T>
    where
        T: Send + Sync + 'static,
    {
        self.typed_data
            .get(&TypeId::of::<T>())
            .and_then(|value| value.as_ref().downcast_ref::<T>())
    }

    /// Get a cloned typed value.
    #[must_use]
    pub fn get_typed_cloned<T>(&self) -> Option<T>
    where
        T: Clone + Send + Sync + 'static,
    {
        self.get_typed::<T>().cloned()
    }

    /// Release internal request metadata after its consuming middleware runs.
    pub(crate) fn remove_typed<T>(&mut self)
    where
        T: Send + Sync + 'static,
    {
        self.typed_data.remove(&TypeId::of::<T>());
    }

    /// Merge data from another extension map.
    pub(crate) fn extend_from(&mut self, other: &Self) {
        self.string_data.extend(other.string_data.clone());
        self.typed_data.extend(
            other
                .typed_data
                .iter()
                .map(|(type_id, value)| (*type_id, Arc::clone(value))),
        );
    }
}

// ─── Extraction Error ────────────────────────────────────────────────────────

/// Error returned when extraction fails.
#[derive(Debug, Clone)]
pub struct ExtractionError {
    /// Human-readable description.
    pub message: String,
    /// Suggested HTTP status code for the error response.
    pub status: super::response::StatusCode,
}

impl ExtractionError {
    /// Create a new extraction error.
    #[must_use]
    pub fn new(status: super::response::StatusCode, message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status,
        }
    }

    /// Create an extraction error whose bounded client text begins with a
    /// stable body/stream diagnostic token.
    ///
    /// This constructor is additive so the public two-field struct layout and
    /// downstream struct literals remain source-compatible. Callers must pass
    /// fixed text or bounded numeric context; request bytes and raw header
    /// values must remain in operator-side diagnostics.
    #[must_use]
    pub fn coded(
        status: super::response::StatusCode,
        diagnostic: super::WebBodyDiagnostic,
        safe_text: impl fmt::Display,
    ) -> Self {
        Self::new(status, format!("[{}] {safe_text}", diagnostic.code()))
    }

    /// Create a 400 Bad Request extraction error.
    #[must_use]
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(super::response::StatusCode::BAD_REQUEST, message)
    }

    /// Create a 422 Unprocessable Entity extraction error.
    #[must_use]
    pub fn unprocessable(message: impl Into<String>) -> Self {
        Self::new(super::response::StatusCode::UNPROCESSABLE_ENTITY, message)
    }
}

impl fmt::Display for ExtractionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.status, self.message)
    }
}

impl std::error::Error for ExtractionError {}

impl super::response::IntoResponse for ExtractionError {
    fn into_response(self) -> super::response::Response {
        super::response::Response::new(self.status, Bytes::copy_from_slice(self.message.as_bytes()))
            .header("content-type", "text/plain; charset=utf-8")
    }
}

// ─── FromRequest / FromRequestParts ──────────────────────────────────────────

/// Extract a value from request parts (headers, path, query).
///
/// Extractors implementing this trait can be used without consuming the body.
pub trait FromRequestParts: Sized {
    /// Attempt to extract from request parts.
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError>;
}

/// Extract a value from the full request (may consume the body).
///
/// Only one body-consuming extractor can be used per handler.
pub trait FromRequest: Sized {
    /// Attempt to extract from the request.
    fn from_request(req: Request) -> Result<Self, ExtractionError>;

    /// Extract from the request while borrowing its structured-concurrency
    /// context.
    ///
    /// The default preserves the synchronous [`Self::from_request`] contract
    /// exactly. Body extractors that must wait for streamed ingress may
    /// override this hook without breaking existing implementations.
    fn from_request_with_cx<'a>(
        _cx: &'a Cx,
        req: Request,
    ) -> impl std::future::Future<Output = Result<Self, ExtractionError>> + Send + 'a
    where
        Self: Send + 'a,
    {
        std::future::ready(Self::from_request(req))
    }
}

// Blanket: anything that implements FromRequestParts also implements FromRequest.
impl<T: FromRequestParts> FromRequest for T {
    fn from_request(req: Request) -> Result<Self, ExtractionError> {
        Self::from_request_parts(&req)
    }
}

/// The transport-validated destination of an ordinary HTTP/2 CONNECT tunnel.
///
/// Only the native HTTP/2 streaming listener can supply this metadata, after
/// ordinary CONNECT has been explicitly enabled. Request headers, a manually
/// constructed [`Request`], and RFC 8441 extended CONNECT cannot create it.
/// The authority is a destination, not the service's Host identity: callers
/// must authorize it before dialing or accepting the tunnel.
///
/// Extract this alongside [`super::Http2StreamResponder`] and
/// [`StreamingRawBody`] in a [`super::Router::connect_tunnel`] handler.
#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2ConnectTarget {
    authority: String,
}

#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
impl Http2ConnectTarget {
    pub(crate) fn from_transport(authority: String) -> Self {
        Self { authority }
    }

    /// Return the validated authority, including its explicit nonzero port.
    ///
    /// IPv6 addresses retain brackets, for example `[::1]:443`. No URL scheme,
    /// user information, path, or query is present. Validation establishes
    /// syntax only; it does not authorize access to the destination.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    pub(crate) fn matches_request(&self, request: &Request) -> bool {
        request.method == "CONNECT"
            && request.path == self.authority
            && request.query.is_none()
    }
}

#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
impl FromRequestParts for Http2ConnectTarget {
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        req.extensions
            .get_typed_cloned::<Self>()
            .filter(|target| target.matches_request(req))
            .ok_or_else(|| {
                ExtractionError::new(
                    super::response::StatusCode::BAD_REQUEST,
                    "validated ordinary HTTP/2 CONNECT target unavailable",
                )
            })
    }
}

// ─── Path<T> ─────────────────────────────────────────────────────────────────

/// Extract path parameters.
///
/// For a single parameter, primitive/owned types can be extracted directly
/// (for example `Path<u64>` or `Path<String>`). For named parameters, extract
/// into a `Deserialize` type (for example a struct or `HashMap<String, String>`).
///
/// ```no_run
/// use asupersync::web::extract::Path;
///
/// async fn get_user(Path(id): Path<String>) -> String {
///     format!("User {id}")
/// }
/// ```
#[derive(Debug, Clone)]
pub struct Path<T>(pub T);

impl<T> FromRequestParts for Path<T>
where
    T: DeserializeOwned,
{
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        if req.path_params.is_empty() {
            return Err(ExtractionError::bad_request("no path parameters found"));
        }

        if req.path_params.len() == 1
            && let Some(first) = req.path_params.values().next()
            && let Some(value) = deserialize_single_value::<T>(first)
        {
            return Ok(Self(value));
        }

        deserialize_from_string_map(&req.path_params, "path parameters").map(Self)
    }
}

// ─── Query<T> ────────────────────────────────────────────────────────────────

/// Extract query string parameters.
///
/// Deserializes query pairs into typed values.
///
/// ```no_run
/// use asupersync::web::extract::Query;
/// use serde::Deserialize;
///
/// #[derive(Deserialize)]
/// struct Pagination { page: u32, per_page: u32 }
///
/// async fn list(Query(p): Query<Pagination>) -> String {
///     format!("Page {} ({} per page)", p.page, p.per_page)
/// }
/// ```
#[derive(Debug, Clone)]
pub struct Query<T>(pub T);

impl<T> FromRequestParts for Query<T>
where
    T: DeserializeOwned,
{
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        let qs = req.query.as_deref().unwrap_or("");
        let parsed = parse_urlencoded(qs, "query parameter")?;

        if parsed.len() == 1
            && let Some(first) = parsed.values().next()
            && let Some(value) = deserialize_single_value::<T>(first)
        {
            return Ok(Self(value));
        }

        deserialize_from_string_map(&parsed, "query parameters").map(Self)
    }
}

fn deserialize_single_value<T>(raw: &str) -> Option<T>
where
    T: DeserializeOwned,
{
    if let Ok(parsed) = serde_json::from_value::<T>(serde_json::Value::String(raw.to_string())) {
        return Some(parsed);
    }

    serde_json::from_value::<T>(coerce_json_scalar(raw)).ok()
}

#[allow(clippy::implicit_hasher)]
fn deserialize_from_string_map<T>(
    values: &HashMap<String, String>,
    context: &str,
) -> Result<T, ExtractionError>
where
    T: DeserializeOwned,
{
    // Use the same type-directed deserializer as `Form`: it coerces each value
    // based on the *target field's* requested type (string fields stay strings
    // via `deserialize_str`/`deserialize_any`; numeric/bool fields parse),
    // rather than the previous per-value guessing. The old two-pass approach
    // (all-strings, then coerce-every-value-to-its-looks-like type) broke any
    // struct mixing a `String` field with a numeric field: a string field
    // holding a numeric-looking value (an all-digit username, a numeric id or
    // ZIP passed as text, "true"/"false" strings) was coerced to a JSON
    // number/bool in the fallback pass and then failed to deserialize into
    // `String`, returning a confusing 400 to legitimate clients.
    //
    // Query and Path are always single-valued here (duplicate query keys are
    // rejected upstream in `parse_urlencoded`, and path params are a
    // single-value map), so each value becomes a one-element slice.
    let multi: HashMap<String, Vec<String>> = values
        .iter()
        .map(|(key, value)| (key.clone(), vec![value.clone()]))
        .collect();
    deserialize_from_multi_value_map(&multi, context)
}

fn coerce_json_scalar(raw: &str) -> serde_json::Value {
    if let Ok(boolean) = raw.parse::<bool>() {
        return serde_json::Value::Bool(boolean);
    }
    if let Ok(integer) = raw.parse::<i64>() {
        return serde_json::Value::Number(integer.into());
    }
    if let Ok(unsigned) = raw.parse::<u64>() {
        return serde_json::Value::Number(unsigned.into());
    }
    if let Ok(float) = raw.parse::<f64>()
        && let Some(number) = serde_json::Number::from_f64(float)
    {
        return serde_json::Value::Number(number);
    }
    serde_json::Value::String(raw.to_string())
}

/// Deserialize from multi-value map (for forms with duplicate keys).
///
/// Handles both single values and Vec<String> according to target type.
/// For single-value fields, uses the first value. For Vec fields, preserves all values.
fn deserialize_from_multi_value_map<T>(
    parsed: &HashMap<String, Vec<String>>,
    context: &str,
) -> Result<T, ExtractionError>
where
    T: DeserializeOwned,
{
    let fields = parsed
        .iter()
        .map(|(key, values)| (key.as_str(), FormValueDeserializer { values }));
    let deserializer = de::value::MapDeserializer::new(fields);
    T::deserialize(deserializer)
        .map_err(|e| ExtractionError::bad_request(format!("invalid {context}: {e}")))
}

#[derive(Clone, Copy)]
struct FormValueDeserializer<'a> {
    values: &'a [String],
}

impl<'a> FormValueDeserializer<'a> {
    fn first<E>(self) -> Result<&'a str, E>
    where
        E: de::Error,
    {
        self.values
            .first()
            .map(String::as_str)
            .ok_or_else(|| E::invalid_value(Unexpected::Seq, &"at least one form value"))
    }

    fn parse<T, E>(self, expected: &'static str) -> Result<T, E>
    where
        T: std::str::FromStr,
        E: de::Error,
    {
        let raw = self.first::<E>()?;
        raw.parse::<T>()
            .map_err(|_| E::invalid_value(Unexpected::Str(raw), &expected))
    }
}

impl<'de> IntoDeserializer<'de, de::value::Error> for FormValueDeserializer<'de> {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self::Deserializer {
        self
    }
}

impl<'de> de::Deserializer<'de> for FormValueDeserializer<'de> {
    type Error = de::value::Error;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_str(self.first::<Self::Error>()?)
    }

    fn deserialize_bool<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_bool(self.parse("a boolean")?)
    }

    fn deserialize_i8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_i8(self.parse("an i8")?)
    }

    fn deserialize_i16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_i16(self.parse("an i16")?)
    }

    fn deserialize_i32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_i32(self.parse("an i32")?)
    }

    fn deserialize_i64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_i64(self.parse("an i64")?)
    }

    fn deserialize_u8<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_u8(self.parse("a u8")?)
    }

    fn deserialize_u16<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_u16(self.parse("a u16")?)
    }

    fn deserialize_u32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_u32(self.parse("a u32")?)
    }

    fn deserialize_u64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_u64(self.parse("a u64")?)
    }

    fn deserialize_f32<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_f32(self.parse("an f32")?)
    }

    fn deserialize_f64<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_f64(self.parse("an f64")?)
    }

    fn deserialize_char<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        let raw = self.first::<Self::Error>()?;
        let mut chars = raw.chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => visitor.visit_char(c),
            _ => Err(de::Error::invalid_value(Unexpected::Str(raw), &"a char")),
        }
    }

    fn deserialize_str<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_str(self.first::<Self::Error>()?)
    }

    fn deserialize_string<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_string(self.first::<Self::Error>()?.to_string())
    }

    fn deserialize_bytes<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_bytes(self.first::<Self::Error>()?.as_bytes())
    }

    fn deserialize_byte_buf<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_byte_buf(self.first::<Self::Error>()?.as_bytes().to_vec())
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        if self.values.is_empty() {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        if self.first::<Self::Error>()?.is_empty() {
            visitor.visit_unit()
        } else {
            Err(de::Error::invalid_value(
                Unexpected::Str(self.first::<Self::Error>()?),
                &"an empty form value",
            ))
        }
    }

    fn deserialize_newtype_struct<V>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_seq(FormSeqDeserializer {
            values: self.values.iter(),
        })
    }

    fn deserialize_tuple<V>(self, _len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.deserialize_seq(visitor)
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        visitor.visit_enum(self.first::<Self::Error>()?.into_deserializer())
    }

    forward_to_deserialize_any! {
        unit_struct map struct identifier ignored_any
    }
}

struct FormSeqDeserializer<'a> {
    values: std::slice::Iter<'a, String>,
}

impl<'de> SeqAccess<'de> for FormSeqDeserializer<'de> {
    type Error = de::value::Error;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        self.values
            .next()
            .map(|value| {
                seed.deserialize(FormValueDeserializer {
                    values: std::slice::from_ref(value),
                })
            })
            .transpose()
    }
}

/// Parse a URL-encoded string into key-value pairs.
///
/// Per HTML form specification, duplicate keys should preserve all values
/// as Vec<String> rather than rejecting or overwriting. This correctly
/// handles forms like `a=1&a=2` -> `{"a": ["1", "2"]}`.
fn parse_urlencoded_multi(
    input: &str,
    _field_kind: &str,
) -> Result<HashMap<String, Vec<String>>, ExtractionError> {
    let mut parsed: HashMap<String, Vec<String>> = HashMap::new();
    for pair in input.split('&').filter(|s| !s.is_empty()) {
        let mut parts = pair.splitn(2, '=');
        let Some(key) = parts.next() else {
            continue;
        };
        let key = percent_decode(key);
        let value = percent_decode(parts.next().unwrap_or(""));
        parsed.entry(key).or_default().push(value);
    }
    Ok(parsed)
}

/// Legacy parse function for backward compatibility with single values.
/// Used by Query extractor which may want different duplicate key behavior.
fn parse_urlencoded(
    input: &str,
    field_kind: &str,
) -> Result<HashMap<String, String>, ExtractionError> {
    let multi_values = parse_urlencoded_multi(input, field_kind)?;
    let mut single_values = HashMap::new();

    for (key, values) in multi_values {
        if values.len() == 1 {
            // Safe: length check ensures exactly one element exists
            if let Some(value) = values.into_iter().next() {
                single_values.insert(key, value);
            } else {
                // Should never happen given length check, but handle gracefully
                return Err(ExtractionError::bad_request(format!(
                    "internal error: expected value for {field_kind} `{key}`"
                )));
            }
        } else {
            return Err(ExtractionError::bad_request(format!(
                "duplicate {field_kind} `{key}` (use multi-value extractor for forms)"
            )));
        }
    }
    Ok(single_values)
}

/// Simple percent-decoding (handles %XX and + as space).
fn percent_decode(input: &str) -> String {
    let input = input.as_bytes();
    let mut output = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => {
                output.push(b' ');
                i += 1;
            }
            b'%' => {
                if i.saturating_add(2) < input.len() {
                    let hi = hex_val(input[i.saturating_add(1)]);
                    let lo = hex_val(input[i.saturating_add(2)]);
                    if let (Some(h), Some(l)) = (hi, lo) {
                        output.push(h << 4 | l);
                        i += 3;
                    } else {
                        output.push(b'%');
                        i += 1;
                    }
                } else {
                    output.push(b'%');
                    i += 1;
                }
            }
            b => {
                output.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(output).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ─── Header<T> / TypedHeader<T> ─────────────────────────────────────────────

/// Error returned by a typed header parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderParseError {
    message: String,
}

impl HeaderParseError {
    /// Create a typed header parse error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Human-readable parse failure.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for HeaderParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HeaderParseError {}

/// Convert one request header value into a typed extractor value.
pub trait FromHeaderValue: Sized {
    /// Canonical header name used by the extractor.
    const NAME: &'static str;

    /// Parse a header value.
    fn from_header_value(value: &str) -> Result<Self, HeaderParseError>;
}

/// Extract a typed request header.
///
/// ```
/// use asupersync::web::extract::{
///     ContentType, FromRequestParts, Header, Request,
/// };
///
/// let req = Request::new("POST", "/items")
///     .with_header("Content-Type", "application/json; charset=utf-8");
///
/// let Header(content_type) =
///     Header::<ContentType>::from_request_parts(&req).expect("content type");
/// assert_eq!(content_type.media_type(), "application/json");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header<T>(pub T);

impl<T> FromRequestParts for Header<T>
where
    T: FromHeaderValue,
{
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        extract_typed_header::<T>(req).map(Self)
    }
}

/// Extract a typed request header.
///
/// This is a naming alias in behavior, not a global header map. It extracts
/// exactly one typed header through [`FromHeaderValue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedHeader<T>(pub T);

impl<T> FromRequestParts for TypedHeader<T>
where
    T: FromHeaderValue,
{
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        extract_typed_header::<T>(req).map(Self)
    }
}

/// `Content-Type` request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentType(pub String);

impl ContentType {
    /// Full header value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Media type without parameters.
    #[must_use]
    pub fn media_type(&self) -> &str {
        self.0.split(';').next().unwrap_or("").trim()
    }
}

impl FromHeaderValue for ContentType {
    const NAME: &'static str = "content-type";

    fn from_header_value(value: &str) -> Result<Self, HeaderParseError> {
        let trimmed = checked_header_value(Self::NAME, value)?;
        let media_type = trimmed.split(';').next().unwrap_or("").trim();
        validate_media_range(media_type, false)?;
        Ok(Self(trimmed.to_string()))
    }
}

/// `Authorization` request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    /// Authorization scheme, e.g. `Bearer`.
    pub scheme: String,
    /// Scheme credentials.
    pub credentials: String,
}

impl Authorization {
    /// Reconstruct the header value.
    #[must_use]
    pub fn as_str(&self) -> String {
        format!("{} {}", self.scheme, self.credentials)
    }
}

impl FromHeaderValue for Authorization {
    const NAME: &'static str = "authorization";

    fn from_header_value(value: &str) -> Result<Self, HeaderParseError> {
        let trimmed = checked_header_value(Self::NAME, value)?;
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let scheme = parts.next().unwrap_or("");
        let credentials = parts.next().unwrap_or("").trim();

        if scheme.is_empty() || !scheme.bytes().all(is_http_token_char) {
            return Err(HeaderParseError::new(
                "Authorization scheme must be a non-empty HTTP token",
            ));
        }
        if credentials.is_empty() {
            return Err(HeaderParseError::new(
                "Authorization credentials must be present",
            ));
        }

        Ok(Self {
            scheme: scheme.to_string(),
            credentials: credentials.to_string(),
        })
    }
}

/// `User-Agent` request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAgent(pub String);

impl UserAgent {
    /// Full header value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromHeaderValue for UserAgent {
    const NAME: &'static str = "user-agent";

    fn from_header_value(value: &str) -> Result<Self, HeaderParseError> {
        Ok(Self(checked_header_value(Self::NAME, value)?.to_string()))
    }
}

/// `Accept` request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accept(pub String);

impl Accept {
    /// Full header value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromHeaderValue for Accept {
    const NAME: &'static str = "accept";

    fn from_header_value(value: &str) -> Result<Self, HeaderParseError> {
        let trimmed = checked_header_value(Self::NAME, value)?;
        for raw_range in trimmed.split(',') {
            let media_range = raw_range.split(';').next().unwrap_or("").trim();
            validate_media_range(media_range, true)?;
        }
        Ok(Self(trimmed.to_string()))
    }
}

fn extract_typed_header<T>(req: &Request) -> Result<T, ExtractionError>
where
    T: FromHeaderValue,
{
    let value = header_value_ci(req, T::NAME)
        .ok_or_else(|| malformed_header_rejection(T::NAME, "missing header"))?;
    T::from_header_value(value).map_err(|err| malformed_header_rejection(T::NAME, err.message()))
}

fn malformed_header_rejection(header_name: &str, reason: impl fmt::Display) -> ExtractionError {
    ExtractionError::new(
        super::response::StatusCode::BAD_REQUEST,
        format!("{MALFORMED_HEADER_CODE} malformed request header `{header_name}`: {reason}"),
    )
}

fn checked_header_value<'a>(
    header_name: &str,
    value: &'a str,
) -> Result<&'a str, HeaderParseError> {
    if value
        .as_bytes()
        .iter()
        .any(|byte| matches!(*byte, b'\r' | b'\n' | 0))
    {
        return Err(HeaderParseError::new(format!(
            "{header_name} contains a forbidden control character"
        )));
    }

    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(HeaderParseError::new(format!(
            "{header_name} must not be empty"
        )));
    }
    Ok(trimmed)
}

fn validate_media_range(media_range: &str, allow_wildcards: bool) -> Result<(), HeaderParseError> {
    let Some((ty, subtype)) = media_range.split_once('/') else {
        return Err(HeaderParseError::new(
            "media range must contain type and subtype",
        ));
    };
    let ty = ty.trim();
    let subtype = subtype.trim();

    let type_ok =
        (ty == "*" && allow_wildcards) || (!ty.is_empty() && ty.bytes().all(is_http_token_char));
    let subtype_ok = subtype == "*" && allow_wildcards
        || !subtype.is_empty() && subtype.bytes().all(is_http_token_char);
    if !type_ok || !subtype_ok {
        return Err(HeaderParseError::new(
            "media range type and subtype must be HTTP tokens",
        ));
    }
    Ok(())
}

fn is_http_token_char(byte: u8) -> bool {
    matches!(
        byte,
        b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
            | b'!'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
    )
}

// ─── Cookie / CookieJar ─────────────────────────────────────────────────────

/// Extract the raw `Cookie` request header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cookie(pub String);

impl FromRequestParts for Cookie {
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        header_value_ci(req, "cookie")
            .map(|value| Self(value.to_string()))
            .ok_or_else(|| ExtractionError::bad_request("missing Cookie header"))
    }
}

/// Parsed request cookies.
///
/// `CookieJar` is extracted from the `Cookie` header and provides convenient
/// accessors for cookie lookup.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CookieJar {
    cookies: HashMap<String, String>,
}

impl CookieJar {
    /// Returns the cookie value for `name`, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }

    /// Returns true when a cookie with `name` exists.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        self.cookies.contains_key(name)
    }

    /// Returns the number of cookies in the jar.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// Returns true when no cookies are present.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// Iterates over cookie key/value pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> + '_ {
        self.cookies
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

impl FromRequestParts for CookieJar {
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        let cookies = header_value_ci(req, "cookie")
            .map(parse_cookie_header)
            .unwrap_or_default();
        Ok(Self { cookies })
    }
}

pub(super) fn header_value_ci<'a>(req: &'a Request, header_name: &str) -> Option<&'a str> {
    req.headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(header_name))
        .map(|(_, value)| value.as_str())
}

fn matches_content_type_media_type(content_type: &str, expected: &str) -> bool {
    content_type
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(expected))
}

fn matches_json_content_type(content_type: &str) -> bool {
    let Some(media_type) = content_type.split(';').next() else {
        return false;
    };
    let Some((ty, subtype)) = media_type.trim().split_once('/') else {
        return false;
    };
    if !ty.trim().eq_ignore_ascii_case("application") {
        return false;
    }

    let subtype = subtype.trim();
    subtype.eq_ignore_ascii_case("json")
        || subtype.rsplit_once('+').is_some_and(|(prefix, suffix)| {
            !prefix.trim().is_empty() && suffix.eq_ignore_ascii_case("json")
        })
}

#[allow(clippy::implicit_hasher)]
fn parse_cookie_header(raw: &str) -> HashMap<String, String> {
    let mut parsed = HashMap::new();
    for segment in raw.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let value = value.trim().trim_matches('"').to_string();
        parsed.insert(name.to_string(), value);
    }
    parsed
}

fn invalid_content_length() -> ExtractionError {
    ExtractionError::new(
        super::response::StatusCode::BAD_REQUEST,
        "invalid Content-Length header",
    )
}

pub(super) fn parse_content_length(value: &str) -> Result<usize, ExtractionError> {
    let mut parsed = None;

    for raw_part in value.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            return Err(invalid_content_length());
        }

        // RFC 9110 §8.6: Content-Length = 1*DIGIT. Rust's `usize` parser also
        // accepts a leading '+' (e.g. "+5" -> 5); reject any non-digit byte so
        // a fronting proxy cannot frame such a value differently than we do
        // (the classic request-smuggling / framing-desync precondition).
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalid_content_length());
        }
        let declared = part
            .parse::<usize>()
            .map_err(|_| invalid_content_length())?;
        if let Some(previous) = parsed {
            if previous != declared {
                return Err(ExtractionError::new(
                    super::response::StatusCode::BAD_REQUEST,
                    "conflicting Content-Length header values",
                ));
            }
        } else {
            parsed = Some(declared);
        }
    }

    parsed.ok_or_else(invalid_content_length)
}

/// Validates that request body length matches Content-Length, when present.
fn validate_content_length(req: &Request) -> Result<(), ExtractionError> {
    if let Some(cl_value) = header_value_ci(req, "content-length") {
        let declared_length = parse_content_length(cl_value)?;
        let actual_length = req.body.len();
        if actual_length != declared_length {
            return Err(ExtractionError::new(
                super::response::StatusCode::BAD_REQUEST,
                format!(
                    "Content-Length mismatch: declared {} bytes, received {} bytes",
                    declared_length, actual_length
                ),
            ));
        }
    }
    Ok(())
}

/// Check Content-Length header against size limit before reading body.
///
/// This prevents DoS attacks where large bodies are fully buffered into memory
/// before size checking occurs. Per RFC 9110, we should return 413 Payload Too Large
/// based on Content-Length header before body processing.
fn check_content_length_limit(req: &Request, limit: usize) -> Result<(), ExtractionError> {
    if let Some(cl_value) = header_value_ci(req, "content-length") {
        let declared_length = parse_content_length(cl_value)?;
        if declared_length > limit {
            return Err(total_body_limit_error(format!(
                "Content-Length {} bytes exceeds limit {} bytes",
                declared_length, limit
            )));
        }
    }
    Ok(())
}

fn total_body_limit_error(message: impl fmt::Display) -> ExtractionError {
    ExtractionError::coded(
        super::response::StatusCode::PAYLOAD_TOO_LARGE,
        super::WebBodyDiagnostic::TotalBodyLimit,
        message,
    )
}

// ─── BodyLimits ──────────────────────────────────────────────────────────────

/// Default maximum JSON body size (10 MiB).
const DEFAULT_MAX_JSON_BODY_SIZE: usize = 10 * 1024 * 1024;

/// Default maximum form body size (2 MiB).
const DEFAULT_MAX_FORM_BODY_SIZE: usize = 2 * 1024 * 1024;

/// Default maximum raw body size (10 MiB).
const DEFAULT_MAX_RAW_BODY_SIZE: usize = 10 * 1024 * 1024;

/// Configurable body size limits for request extractors.
///
/// Middleware can inject this into request extensions to override the default
/// limits on a per-route or per-server basis. Extractors (`Json`, `Form`,
/// `RawBody`)
/// check for this type in extensions and fall back to defaults if absent.
///
/// # Example
///
/// ```no_run
/// use asupersync::web::extract::BodyLimits;
/// use asupersync::web::handler::FnHandler;
/// use asupersync::web::{RequestBodyPolicy, Router, post};
///
/// // The outer boundary explicitly raises both the aggregate and JSON caps.
/// let limits = BodyLimits::new()
///     .max_json_body_size(50 * 1024 * 1024);
/// let server = RequestBodyPolicy::new()
///     .max_total_body_size(50 * 1024 * 1024)
///     .body_limits(limits);
/// let router = RequestBodyPolicy::new().max_total_body_size(32 * 1024 * 1024);
/// let route = RequestBodyPolicy::new().max_total_body_size(8 * 1024 * 1024);
///
/// // Each lower boundary can tighten, but cannot loosen, the outer policy.
/// let app = Router::new()
///     .with_server_body_policy(server)
///     .with_body_policy(router)
///     .route(
///         "/upload",
///         post(FnHandler::new(|| "accepted")).with_body_policy(route),
///     );
/// assert_eq!(app.server_body_policy(), Some(server));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// Maximum JSON body size in bytes.
    pub max_json_body_size: usize,
    /// Maximum form body size in bytes.
    pub max_form_body_size: usize,
    /// Maximum raw body size in bytes.
    pub max_raw_body_size: usize,
}

impl Default for BodyLimits {
    fn default() -> Self {
        Self {
            max_json_body_size: DEFAULT_MAX_JSON_BODY_SIZE,
            max_form_body_size: DEFAULT_MAX_FORM_BODY_SIZE,
            max_raw_body_size: DEFAULT_MAX_RAW_BODY_SIZE,
        }
    }
}

impl BodyLimits {
    /// Create body limits with defaults (10 MiB JSON, 2 MiB form, 10 MiB raw).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the maximum JSON body size.
    #[must_use]
    pub fn max_json_body_size(mut self, bytes: usize) -> Self {
        self.max_json_body_size = bytes;
        self
    }

    /// Set the maximum form body size.
    #[must_use]
    pub fn max_form_body_size(mut self, bytes: usize) -> Self {
        self.max_form_body_size = bytes;
        self
    }

    /// Set the maximum raw body size.
    #[must_use]
    pub fn max_raw_body_size(mut self, bytes: usize) -> Self {
        self.max_raw_body_size = bytes;
        self
    }

    /// Meet these limits with another boundary's limits.
    #[must_use]
    pub fn tightened_with(self, other: Self) -> Self {
        Self {
            max_json_body_size: self.max_json_body_size.min(other.max_json_body_size),
            max_form_body_size: self.max_form_body_size.min(other.max_form_body_size),
            max_raw_body_size: self.max_raw_body_size.min(other.max_raw_body_size),
        }
    }

    /// Apply a format-independent total request-body ceiling.
    #[must_use]
    pub fn max_total_body_size(self, bytes: usize) -> Self {
        self.tightened_with(Self {
            max_json_body_size: bytes,
            max_form_body_size: bytes,
            max_raw_body_size: bytes,
        })
    }
}

pub(super) fn effective_request_body_policy(req: &Request) -> Option<super::RequestBodyPolicy> {
    let enforced = req
        .extensions
        .get_typed::<super::EnforcedRequestBodyPolicy>()
        .map(|snapshot| snapshot.policy);
    let projected = req
        .extensions
        .get_typed::<super::RequestBodyPolicy>()
        .copied();
    let mut effective = match (enforced, projected) {
        (Some(enforced), Some(projected)) => Some(enforced.tightened_with(projected)),
        (Some(policy), None) | (None, Some(policy)) => Some(policy.resolved()),
        (None, None) => None,
    }?;

    if let Some(body_limits) = req.extensions.get_typed::<BodyLimits>().copied() {
        effective.body_limits = effective.body_limits.tightened_with(body_limits);
    }
    if let Some(multipart_limits) = req
        .extensions
        .get_typed::<super::multipart::MultipartLimits>()
        .copied()
    {
        effective.multipart_limits = effective.multipart_limits.tightened_with(multipart_limits);
    }

    Some(effective.resolved())
}

fn effective_body_limits(req: &Request) -> BodyLimits {
    let projected = req.extensions.get_typed::<BodyLimits>().copied();
    let enforced = effective_request_body_policy(req).map(|policy| policy.body_limits);
    match (enforced, projected) {
        (Some(enforced), Some(projected)) => enforced.tightened_with(projected),
        (Some(limits), None) | (None, Some(limits)) => limits,
        (None, None) => BodyLimits::default(),
    }
}

// ─── Json<T> ─────────────────────────────────────────────────────────────────

/// Extract JSON request body.
///
/// Deserializes the request body as JSON.
///
/// The body size limit defaults to 10 MiB but can be overridden by injecting
/// [`BodyLimits`] into the request extensions via middleware.
///
/// ```no_run
/// use asupersync::bytes::Bytes;
/// use asupersync::web::extract::{BodyLimits, FromRequest, Json, Request};
///
/// let mut request = Request::new("POST", "/users")
///     .with_header("content-type", "application/json")
///     .with_body(Bytes::from_static(br#"{"name":"alice"}"#));
/// request.extensions.insert_typed(
///     BodyLimits::new().max_json_body_size(1024),
/// );
/// let Json(value) = Json::<serde_json::Value>::from_request(request)?;
/// # Ok::<(), asupersync::web::extract::ExtractionError>(())
/// ```
#[derive(Debug, Clone)]
pub struct Json<T>(pub T);

fn json_body_limit(req: &Request) -> usize {
    effective_body_limits(req).max_json_body_size
}

fn validate_json_content_type(req: &Request) -> Result<(), ExtractionError> {
    let Some(content_type) = header_value_ci(req, "content-type") else {
        return Err(ExtractionError::new(
            super::response::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Json requires Content-Type: application/json",
        ));
    };
    if !matches_json_content_type(content_type) {
        return Err(ExtractionError::new(
            super::response::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("expected application/json, got {content_type}"),
        ));
    }
    Ok(())
}

fn deserialize_json_body<T: serde::de::DeserializeOwned>(
    body: &[u8],
) -> Result<Json<T>, ExtractionError> {
    // br-asupersync-y4mc96: keep serde error in server-side log only;
    // return a generic message to the client so byte offsets, expected
    // type names, and partial-parse context don't reach an attacker.
    // The detailed `e` is recorded via tracing for operator forensics.
    serde_json::from_slice(body).map(Json).map_err(|_err| {
        crate::tracing_compat::warn!(
            error = %_err,
            "web/extract: Json deserialization failed"
        );
        ExtractionError::unprocessable("invalid JSON body")
    })
}

impl<T: serde::de::DeserializeOwned> FromRequest for Json<T> {
    fn from_request(req: Request) -> Result<Self, ExtractionError> {
        #[cfg(not(target_arch = "wasm32"))]
        reject_buffered_extractor_on_streaming_request(&req, "Json")?;

        let limit = json_body_limit(&req);

        // SECURITY: Check Content-Length header BEFORE reading body to prevent DoS
        check_content_length_limit(&req, limit)?;

        if req.body.len() > limit {
            return Err(total_body_limit_error(format!(
                "JSON body too large: {} bytes (limit {})",
                req.body.len(),
                limit
            )));
        }

        // Reject invalid or mismatched framing metadata before parsing body bytes.
        validate_content_length(&req)?;

        validate_json_content_type(&req)?;
        deserialize_json_body(req.body.as_ref())
    }

    async fn from_request_with_cx<'a>(cx: &'a Cx, req: Request) -> Result<Self, ExtractionError>
    where
        Self: Send + 'a,
    {
        #[cfg(target_arch = "wasm32")]
        let _ = cx;
        #[cfg(not(target_arch = "wasm32"))]
        if req.extensions.get_typed::<StreamingRawBodySlot>().is_some() {
            let limit = json_body_limit(&req);
            check_content_length_limit(&req, limit)?;
            validate_json_content_type(&req)?;
            let body = StreamingRawBody::take_from_request(&req)?;
            let collected = body
                .collect_bounded_with_cx(cx, limit)
                .await
                .map_err(|error| streaming_extraction_error("JSON", error))?;
            return deserialize_json_body(collected.data().as_ref());
        }

        Self::from_request(req)
    }
}

// ─── Form<T> ─────────────────────────────────────────────────────────────────

/// Extract URL-encoded form data from the request body.
///
/// ```no_run
/// use asupersync::bytes::Bytes;
/// use asupersync::web::extract::{BodyLimits, Form, FromRequest, Request};
/// use std::collections::HashMap;
///
/// let mut request = Request::new("POST", "/login")
///     .with_header("content-type", "application/x-www-form-urlencoded")
///     .with_body(Bytes::from_static(b"username=alice"));
/// request.extensions.insert_typed(
///     BodyLimits::new().max_form_body_size(1024),
/// );
/// let Form(fields) = Form::<HashMap<String, String>>::from_request(request)?;
/// # Ok::<(), asupersync::web::extract::ExtractionError>(())
/// ```
#[derive(Debug, Clone)]
pub struct Form<T>(pub T);

fn form_body_limit(req: &Request) -> usize {
    effective_body_limits(req).max_form_body_size
}

fn validate_form_content_type(req: &Request) -> Result<(), ExtractionError> {
    // br-asupersync-mxqraw: Content-Type MUST be present AND must be
    // application/x-www-form-urlencoded. Missing Content-Type remains 415.
    let Some(content_type) = header_value_ci(req, "content-type") else {
        return Err(ExtractionError::new(
            super::response::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Form requires Content-Type: application/x-www-form-urlencoded",
        ));
    };
    if !matches_content_type_media_type(content_type, "application/x-www-form-urlencoded") {
        return Err(ExtractionError::new(
            super::response::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("expected application/x-www-form-urlencoded, got {content_type}"),
        ));
    }
    Ok(())
}

#[allow(clippy::implicit_hasher)]
fn deserialize_form_body<T: DeserializeOwned>(body: &[u8]) -> Result<Form<T>, ExtractionError> {
    let body_str = std::str::from_utf8(body)
        .map_err(|error| ExtractionError::bad_request(format!("invalid UTF-8 body: {error}")))?;
    let parsed = parse_urlencoded_multi(body_str, "form field")?;
    deserialize_from_multi_value_map(&parsed, "form data").map(Form)
}

#[allow(clippy::implicit_hasher)]
impl<T: DeserializeOwned> FromRequest for Form<T> {
    fn from_request(req: Request) -> Result<Self, ExtractionError> {
        #[cfg(not(target_arch = "wasm32"))]
        reject_buffered_extractor_on_streaming_request(&req, "Form")?;

        let limit = form_body_limit(&req);

        // SECURITY: Check Content-Length header BEFORE reading body to prevent DoS
        check_content_length_limit(&req, limit)?;

        if req.body.len() > limit {
            return Err(total_body_limit_error(format!(
                "form body too large: {} bytes (limit {})",
                req.body.len(),
                limit
            )));
        }

        // Reject invalid or mismatched framing metadata before parsing body bytes.
        validate_content_length(&req)?;

        validate_form_content_type(&req)?;
        deserialize_form_body(req.body.as_ref())
    }

    async fn from_request_with_cx<'a>(cx: &'a Cx, req: Request) -> Result<Self, ExtractionError>
    where
        Self: Send + 'a,
    {
        #[cfg(target_arch = "wasm32")]
        let _ = cx;
        #[cfg(not(target_arch = "wasm32"))]
        if req.extensions.get_typed::<StreamingRawBodySlot>().is_some() {
            let limit = form_body_limit(&req);
            check_content_length_limit(&req, limit)?;
            validate_form_content_type(&req)?;
            let body = StreamingRawBody::take_from_request(&req)?;
            let collected = body
                .collect_bounded_with_cx(cx, limit)
                .await
                .map_err(|error| streaming_extraction_error("form", error))?;
            return deserialize_form_body(collected.data().as_ref());
        }

        Self::from_request(req)
    }
}

// ─── State<T> ────────────────────────────────────────────────────────────────

/// Extract shared application state.
///
/// State must be injected via `Router::with_state()`. The state is stored
/// in the request extensions by the router.
///
/// ```ignore
/// use asupersync::web::{FnHandler1, Router, State, get};
///
/// #[derive(Clone)]
/// struct AppState { db: DbPool }
///
/// fn handler(State(state): State<AppState>) -> String {
///     // use state.db
///     "ok".into()
/// }
///
/// let handler = FnHandler1::<_, State<AppState>>::new(handler);
/// let app = Router::new()
///     .route("/", get(handler))
///     .with_state(AppState { db });
/// ```
#[derive(Debug, Clone)]
pub struct State<T>(pub T);

impl<T> FromRequestParts for State<T>
where
    T: Clone + Send + Sync + 'static,
{
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        req.extensions
            .get_typed_cloned::<T>()
            .map(Self)
            .ok_or_else(|| {
                ExtractionError::new(
                    super::response::StatusCode::INTERNAL_SERVER_ERROR,
                    format!("state not configured for {}", std::any::type_name::<T>()),
                )
            })
    }
}

// ─── Extension<T> ────────────────────────────────────────────────────────────

/// Extract a typed value injected by middleware.
///
/// Middleware inserts values into the request's [`Extensions`] store with
/// [`Extensions::insert_typed`]; handlers extract them with `Extension<T>`.
/// The value lives on the [`Request`] itself, so it is request-scoped: each
/// request carries its own extensions map, with no bleed between requests,
/// and the map is dropped with the request when handling completes (inside
/// the request region when the server dispatches through one).
///
/// Difference from [`State<T>`]: `State` carries application-lifetime shared
/// state injected once via `Router::with_state`; `Extension` carries
/// per-request values injected by middleware (auth principals, request
/// metadata, trace context, ...). Both read the same typed store.
///
/// Missing extensions are a server-side wiring bug, so extraction failure
/// maps to `500 Internal Server Error` (matching [`State<T>`]).
///
/// ```
/// use asupersync::web::extract::{Extension, FromRequestParts, Request};
///
/// #[derive(Clone, Debug, PartialEq)]
/// struct CurrentUser {
///     id: u64,
/// }
///
/// // Middleware inserts:
/// let mut req = Request::new("GET", "/me");
/// req.extensions.insert_typed(CurrentUser { id: 42 });
///
/// // Handler extracts:
/// let Extension(user) =
///     Extension::<CurrentUser>::from_request_parts(&req).expect("extension present");
/// assert_eq!(user, CurrentUser { id: 42 });
/// ```
#[derive(Debug, Clone)]
pub struct Extension<T>(pub T);

impl<T> FromRequestParts for Extension<T>
where
    T: Clone + Send + Sync + 'static,
{
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        req.extensions
            .get_typed_cloned::<T>()
            .map(Self)
            .ok_or_else(|| {
                ExtractionError::new(
                    super::response::StatusCode::INTERNAL_SERVER_ERROR,
                    format!("missing request extension {}", std::any::type_name::<T>()),
                )
            })
    }
}

// ─── RawBody ─────────────────────────────────────────────────────────────────

/// Extract the raw request body as bytes.
#[derive(Debug, Clone)]
pub struct RawBody(pub Bytes);

impl FromRequest for RawBody {
    fn from_request(req: Request) -> Result<Self, ExtractionError> {
        #[cfg(not(target_arch = "wasm32"))]
        reject_buffered_extractor_on_streaming_request(&req, "RawBody")?;

        let limit = effective_body_limits(&req).max_raw_body_size;

        // SECURITY: Check Content-Length header BEFORE reading body to prevent DoS
        check_content_length_limit(&req, limit)?;

        if req.body.len() > limit {
            return Err(total_body_limit_error(format!(
                "raw body too large: {} bytes (limit {})",
                req.body.len(),
                limit
            )));
        }

        // Reject invalid or mismatched framing metadata before exposing body bytes.
        validate_content_length(&req)?;

        Ok(Self(req.body))
    }
}

// ─── StreamingRawBody ───────────────────────────────────────────────────────

/// Extract the live HTTP/1 request body without implicitly collecting it.
///
/// This additive extractor is available only on the HTTP/1 streaming Router
/// path. Existing [`RawBody`] handlers retain their buffered byte contract.
/// The body remains single-consumer and cancel-correct: dropping it before EOF
/// tells the protocol driver to apply its bounded drain-or-close policy.
///
/// # Progressive consumption
///
/// ```no_run
/// use asupersync::bytes::Buf;
/// use asupersync::http::body::Body;
/// use asupersync::http::h1::stream::IncomingBodyError;
/// use asupersync::web::StreamingRawBody;
/// use std::future::poll_fn;
/// use std::pin::Pin;
///
/// async fn count_bytes(mut body: StreamingRawBody) -> Result<usize, IncomingBodyError> {
///     let mut total = 0;
///     while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
///         if let Some(data) = frame?.data_ref() {
///             total += data.remaining();
///         }
///     }
///     Ok(total)
/// }
/// ```
#[cfg(not(target_arch = "wasm32"))]
#[pin_project::pin_project]
#[derive(Debug)]
pub struct StreamingRawBody {
    #[pin]
    inner: IncomingRequestBody,
}

/// Observe the explicit extractor owner while a different body owner is
/// parked. Checking only before awaiting a frame misses cancellation of a
/// non-current context; the frame future may never become ready again.
#[cfg(not(target_arch = "wasm32"))]
pub(super) struct StreamingBodyCancellation<'a> {
    cx: &'a Cx,
    token: Option<crate::cx::CancelWakerToken>,
    deadline: Option<crate::time::Sleep>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<'a> StreamingBodyCancellation<'a> {
    pub(super) fn new(cx: &'a Cx) -> Self {
        Self {
            cx,
            token: None,
            deadline: cx.budget_deadline_sleep(),
        }
    }

    pub(super) fn poll_cancelled(&mut self, task: &mut Context<'_>) -> Option<IncomingBodyError> {
        // Enroll before the checkpoint so a cancellation racing a quiet body
        // read always has a wake target. Keep the deadline on this owner's
        // clock even when the polling task uses another timer driver.
        self.token = Some(self.cx.refresh_cancel_waker(self.token, task.waker()));
        // A driverless owner's checkpoint falls back to wall_now. Installing
        // that owner prevents the fallback from borrowing a foreign task's
        // logical clock; this guard ends before polling the body itself.
        let _owner = Cx::set_current(Some(self.cx.clone()));
        if let Some(deadline) = self.deadline.as_mut()
            && Pin::new(deadline).poll_deadline(task).is_ready()
        {
            self.deadline = None;
        }
        self.cx.checkpoint().err().map(|_| IncomingBodyError::Cancelled {
            kind: self
                .cx
                .cancel_reason()
                .map_or(CancelKind::User, |reason| reason.kind()),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for StreamingBodyCancellation<'_> {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            self.cx.clear_cancel_waker(token);
        }
    }
}

/// Contiguous collection storage whose retained capacity is within the
/// caller's byte budget after each successful append.
///
/// `Vec::extend_from_slice` normally grows geometrically, so checking only the
/// resulting length can retain more allocation than the configured body
/// limit. Reserve each required length exactly, shrink an allocator-granted
/// excess back to the budget, and fail closed before copying if the reported
/// capacity still exceeds it.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
struct BoundedCollectionBuffer {
    data: Vec<u8>,
    max_bytes: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl BoundedCollectionBuffer {
    fn new(max_bytes: usize) -> Self {
        Self {
            data: Vec::new(),
            max_bytes,
        }
    }

    fn extend_from_slice(&mut self, chunk: &[u8]) -> Result<(), StreamingRawBodyCollectError> {
        let Some(next_len) = self.data.len().checked_add(chunk.len()) else {
            return Err(StreamingRawBodyCollectError::LengthLimitExceeded {
                actual: None,
                limit: self.max_bytes,
            });
        };
        if next_len > self.max_bytes {
            return Err(StreamingRawBodyCollectError::LengthLimitExceeded {
                actual: u64::try_from(next_len).ok(),
                limit: self.max_bytes,
            });
        }

        if next_len > self.data.capacity() {
            self.data
                .try_reserve_exact(next_len - self.data.len())
                .map_err(|_| {
                    StreamingRawBodyCollectError::Body(IncomingBodyError::AccountingOverflow)
                })?;
            if self.data.capacity() > self.max_bytes {
                self.data.shrink_to(self.max_bytes);
            }
            if self.data.capacity() > self.max_bytes {
                return Err(StreamingRawBodyCollectError::Body(
                    IncomingBodyError::AccountingOverflow,
                ));
            }
        }

        self.data.extend_from_slice(chunk);
        debug_assert!(self.data.len() <= self.max_bytes);
        debug_assert!(self.data.capacity() <= self.max_bytes);
        Ok(())
    }

    fn into_bytes(self) -> Bytes {
        self.data.into()
    }

    #[cfg(test)]
    fn retained_capacity(&self) -> usize {
        self.data.capacity()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl StreamingRawBody {
    fn take_from_request(req: &Request) -> Result<Self, ExtractionError> {
        let slot = req
            .extensions
            .get_typed::<StreamingRawBodySlot>()
            .ok_or_else(|| {
                ExtractionError::new(
                    super::response::StatusCode::INTERNAL_SERVER_ERROR,
                    "streaming request body unavailable on this transport",
                )
            })?;
        let max_bytes = effective_request_body_policy(req).map(|policy| policy.max_total_body_size);
        if let Some(max_bytes) = max_bytes {
            check_content_length_limit(req, max_bytes)?;
        }
        slot.take()
            .map(|inner| {
                if let Some(max_bytes) = max_bytes {
                    inner.tighten_max_body_size(u64::try_from(max_bytes).unwrap_or(u64::MAX));
                }
                Self { inner }
            })
            .map_err(|message| {
                ExtractionError::new(super::response::StatusCode::INTERNAL_SERVER_ERROR, message)
            })
    }

    /// Return the framing mode declared by the validated request head.
    #[must_use]
    pub fn kind(&self) -> BodyKind {
        self.inner.kind()
    }

    /// Return bytes currently retained by the bounded incoming-frame queue.
    #[must_use]
    pub fn queued_bytes(&self) -> usize {
        self.inner.queued_bytes()
    }

    /// Return the producer-observed high-water mark for queued body bytes.
    ///
    /// Unlike sampling [`Self::queued_bytes`] before a consumer poll, this
    /// value is updated at byte-permit admission and cannot miss a frame that
    /// is dequeued by that poll.
    #[must_use]
    pub fn queued_bytes_peak(&self) -> usize {
        self.inner.queued_bytes_peak()
    }

    /// Return the producer-observed high-water mark for admitted body frames.
    ///
    /// This includes one frame whose send is waiting behind a full bounded
    /// frame queue, so a capacity-`N` queue can report `N + 1`.
    #[must_use]
    pub fn queued_frames_peak(&self) -> usize {
        self.inner.queued_frames_peak()
    }

    /// Consume this wrapper and return the hardened HTTP/1 body.
    #[must_use]
    pub fn into_inner(self) -> IncomingRequestBody {
        self.inner
    }

    /// Record cancellation of the underlying request body's own `Cx` before
    /// an extractor returns early on cancellation, leaving caller-only
    /// cancellations on the existing `ConsumerDropped` path.
    pub(super) fn record_request_cancellation_if_active(&mut self) -> Option<IncomingBodyError> {
        self.inner.record_request_cancellation_if_active()
    }

    /// Explicitly collect the stream under a caller-selected byte limit.
    ///
    /// Data-frame order and the terminal trailer map are preserved. Exceeding
    /// the limit drops the live consumer; the HTTP/1 driver then performs its
    /// existing bounded unread-body drain before considering connection reuse.
    ///
    /// ```no_run
    /// use asupersync::Cx;
    /// use asupersync::web::{StreamingRawBody, StreamingRawBodyCollectError};
    ///
    /// async fn bounded(
    ///     cx: &Cx,
    ///     body: StreamingRawBody,
    /// ) -> Result<usize, StreamingRawBodyCollectError> {
    ///     let collected = body.collect_bounded_with_cx(cx, 1024 * 1024).await?;
    ///     Ok(collected.data().len())
    /// }
    /// ```
    pub async fn collect_bounded(
        self,
        max_bytes: usize,
    ) -> Result<CollectedStreamingRawBody, StreamingRawBodyCollectError> {
        self.collect_bounded_inner(None, max_bytes).await
    }

    /// Collect the stream while also checkpointing an explicit caller context.
    ///
    /// This is the preferred Router-handler form because it observes both the
    /// body driver's request context and the handler's authoritative context.
    pub async fn collect_bounded_with_cx(
        self,
        cx: &Cx,
        max_bytes: usize,
    ) -> Result<CollectedStreamingRawBody, StreamingRawBodyCollectError> {
        self.collect_bounded_inner(Some(cx), max_bytes).await
    }

    async fn collect_bounded_inner(
        self,
        cx: Option<&Cx>,
        max_bytes: usize,
    ) -> Result<CollectedStreamingRawBody, StreamingRawBodyCollectError> {
        let max_bytes_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        if let Some(upper) = self.size_hint().upper()
            && upper > max_bytes_u64
        {
            return Err(StreamingRawBodyCollectError::LengthLimitExceeded {
                actual: Some(upper),
                limit: max_bytes,
            });
        }

        let mut body = Limited::new(self, max_bytes_u64);
        let mut data = BoundedCollectionBuffer::new(max_bytes);
        let mut trailers = None;
        let mut cancellation = cx.map(StreamingBodyCancellation::new);
        loop {
            let frame =
                match std::future::poll_fn(|poll_cx| {
                    if let Some(observer) = cancellation.as_mut()
                        && let Some(caller_error) = observer.poll_cancelled(poll_cx)
                    {
                        let error = body
                            .inner_mut()
                            .record_request_cancellation_if_active()
                            .unwrap_or(caller_error);
                        return Poll::Ready(Some(Err(LimitedError::Inner(error))));
                    }
                    Pin::new(&mut body).poll_frame(poll_cx)
                })
                .await
                {
                    Some(Ok(frame)) => frame,
                    Some(Err(LimitedError::LengthLimit)) => {
                        return Err(StreamingRawBodyCollectError::LengthLimitExceeded {
                            actual: body.length_limit_actual(),
                            limit: max_bytes,
                        });
                    }
                    Some(Err(LimitedError::Inner(error))) => {
                        return Err(StreamingRawBodyCollectError::Body(error));
                    }
                    Some(Err(LimitedError::PolledAfterCompletion)) => {
                        return Err(StreamingRawBodyCollectError::Body(
                            IncomingBodyError::AlreadyTerminal,
                        ));
                    }
                    None => break,
                };
            match frame {
                Frame::Data(chunk) => {
                    data.extend_from_slice(chunk.chunk())?;
                }
                Frame::Trailers(frame_trailers) => trailers = Some(frame_trailers),
            }
        }

        Ok(CollectedStreamingRawBody {
            data: data.into_bytes(),
            trailers,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Body for StreamingRawBody {
    type Data = BytesCursor;
    type Error = IncomingBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        poll_cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.project().inner.poll_frame(poll_cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Bytes and trailers returned by [`StreamingRawBody::collect_bounded`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub struct CollectedStreamingRawBody {
    data: Bytes,
    trailers: Option<HeaderMap>,
}

#[cfg(not(target_arch = "wasm32"))]
impl CollectedStreamingRawBody {
    /// Return the collected data bytes.
    #[must_use]
    pub fn data(&self) -> &Bytes {
        &self.data
    }

    /// Return the terminal trailer map, when the request carried trailers.
    #[must_use]
    pub fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    /// Consume the collection and return its data plus terminal trailers.
    #[must_use]
    pub fn into_parts(self) -> (Bytes, Option<HeaderMap>) {
        (self.data, self.trailers)
    }
}

/// Failure from [`StreamingRawBody::collect_bounded`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug)]
pub enum StreamingRawBodyCollectError {
    /// The declared or observed data length exceeded the caller's limit.
    LengthLimitExceeded {
        /// Declared or observed length, when representable.
        actual: Option<u64>,
        /// Caller-selected maximum number of bytes.
        limit: usize,
    },
    /// The HTTP/1 request-body protocol terminated with an error.
    Body(IncomingBodyError),
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn streaming_extraction_error(
    extractor: &str,
    error: StreamingRawBodyCollectError,
) -> ExtractionError {
    use super::response::StatusCode;

    let too_large = |actual: Option<u64>, limit: u64| {
        let message = actual.map_or_else(
            || format!("{extractor} body too large (limit {limit})"),
            |actual| format!("{extractor} body too large: {actual} bytes (limit {limit})"),
        );
        total_body_limit_error(message)
    };

    match error {
        StreamingRawBodyCollectError::LengthLimitExceeded { actual, limit } => {
            too_large(actual, u64::try_from(limit).unwrap_or(u64::MAX))
        }
        StreamingRawBodyCollectError::Body(IncomingBodyError::BodyTooLarge { actual, limit }) => {
            too_large(actual, limit)
        }
        StreamingRawBodyCollectError::Body(IncomingBodyError::QueueFrameTooLarge {
            actual,
            limit,
        }) => too_large(
            u64::try_from(actual).ok(),
            u64::try_from(limit).unwrap_or(u64::MAX),
        ),
        StreamingRawBodyCollectError::Body(IncomingBodyError::AccountingOverflow) => {
            ExtractionError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to account for {extractor} request body"),
            )
        }
        StreamingRawBodyCollectError::Body(IncomingBodyError::Cancelled {
            kind: CancelKind::Timeout | CancelKind::Deadline,
        }) => ExtractionError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "{}: {extractor} request body unavailable",
                super::request_region::HTTP_DEADLINE_EXHAUSTED_DIAGNOSTIC
            ),
        ),
        StreamingRawBodyCollectError::Body(IncomingBodyError::Cancelled {
            kind: CancelKind::PollQuota | CancelKind::CostBudget | CancelKind::ResourceUnavailable,
        }) => ExtractionError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            format!("{extractor} request body unavailable"),
        ),
        // `ExtractionError` is converted directly into a web `Response`, so it
        // cannot yet carry the protocol-level "record cancellation without a
        // response" disposition. Retain the pre-existing web 499
        // representation for these residual kinds until the Handler boundary
        // can propagate `ServerHopOutcome::Cancelled`.
        StreamingRawBodyCollectError::Body(IncomingBodyError::Cancelled { .. }) => {
            ExtractionError::new(
                StatusCode::CLIENT_CLOSED_REQUEST,
                format!("{extractor} request body cancelled"),
            )
        }
        StreamingRawBodyCollectError::Body(
            IncomingBodyError::BadContentLength
            | IncomingBodyError::BadChunkedEncoding
            | IncomingBodyError::TrailersTooLarge
            | IncomingBodyError::BadHeader
            | IncomingBodyError::InvalidHeaderName
            | IncomingBodyError::InvalidHeaderValue,
        ) => ExtractionError::bad_request(format!("invalid {extractor} request body")),
        StreamingRawBodyCollectError::Body(IncomingBodyError::ClientAborted) => {
            ExtractionError::coded(
                StatusCode::CLIENT_CLOSED_REQUEST,
                super::WebBodyDiagnostic::ClientAbort,
                format!("{extractor} request body transport aborted"),
            )
        }
        StreamingRawBodyCollectError::Body(IncomingBodyError::SourceDisconnected) => {
            ExtractionError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("{extractor} request body producer disconnected"),
            )
        }
        StreamingRawBodyCollectError::Body(IncomingBodyError::DrainTimeout) => {
            ExtractionError::coded(
                StatusCode::REQUEST_TIMEOUT,
                super::WebBodyDiagnostic::Timeout,
                format!("{extractor} request body drain timed out"),
            )
        }
        StreamingRawBodyCollectError::Body(
            IncomingBodyError::ConsumerDropped
            | IncomingBodyError::DrainLimitExceeded { .. }
            | IncomingBodyError::AlreadyTerminal,
        ) => ExtractionError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to read {extractor} request body"),
        ),
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl fmt::Display for StreamingRawBodyCollectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthLimitExceeded {
                actual: Some(actual),
                limit,
            } => write!(
                f,
                "streaming raw body too large: {actual} bytes (limit {limit})"
            ),
            Self::LengthLimitExceeded {
                actual: None,
                limit,
            } => write!(f, "streaming raw body length overflowed (limit {limit})"),
            Self::Body(error) => write!(f, "streaming raw body failed: {error}"),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl std::error::Error for StreamingRawBodyCollectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Body(error) => Some(error),
            Self::LengthLimitExceeded { .. } => None,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub(crate) struct StreamingRawBodySlot {
    state: Arc<Mutex<StreamingRawBodySlotState>>,
}

#[cfg(not(target_arch = "wasm32"))]
enum StreamingRawBodySlotState {
    Available(IncomingRequestBody),
    Taken,
    Closed,
}

#[cfg(not(target_arch = "wasm32"))]
impl StreamingRawBodySlot {
    fn new(body: IncomingRequestBody) -> Self {
        Self {
            state: Arc::new(Mutex::new(StreamingRawBodySlotState::Available(body))),
        }
    }

    fn take(&self) -> Result<IncomingRequestBody, &'static str> {
        let mut state = self.state.lock();
        match std::mem::replace(&mut *state, StreamingRawBodySlotState::Closed) {
            StreamingRawBodySlotState::Available(body) => {
                *state = StreamingRawBodySlotState::Taken;
                Ok(body)
            }
            StreamingRawBodySlotState::Taken => {
                *state = StreamingRawBodySlotState::Taken;
                Err("streaming request body was already extracted")
            }
            StreamingRawBodySlotState::Closed => {
                Err("streaming request body is no longer available")
            }
        }
    }

    fn tighten_max_body_size(&self, bytes: u64) {
        if let StreamingRawBodySlotState::Available(body) = &*self.state.lock() {
            body.tighten_max_body_size(bytes);
        }
    }

    /// Drop an unclaimed body outside the state lock so producer wakeups
    /// cannot re-enter while the one-shot ownership guard is held.
    pub(crate) fn drop_unclaimed(&self) {
        let body = {
            let mut state = self.state.lock();
            match std::mem::replace(&mut *state, StreamingRawBodySlotState::Closed) {
                StreamingRawBodySlotState::Available(body) => Some(body),
                StreamingRawBodySlotState::Taken => {
                    *state = StreamingRawBodySlotState::Taken;
                    None
                }
                StreamingRawBodySlotState::Closed => None,
            }
        };
        drop(body);
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn insert_streaming_raw_body(
    req: &mut Request,
    body: IncomingRequestBody,
) -> Result<StreamingRawBodyControl, IncomingRequestBody> {
    if req.extensions.get_typed::<StreamingRawBodySlot>().is_some() {
        return Err(body);
    }
    let slot = StreamingRawBodySlot::new(body);
    req.extensions.insert_typed(slot.clone());
    Ok(StreamingRawBodyControl(slot))
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn tighten_streaming_raw_body(req: &Request, max_bytes: usize) {
    if let Some(slot) = req.extensions.get_typed::<StreamingRawBodySlot>() {
        slot.tighten_max_body_size(u64::try_from(max_bytes).unwrap_or(u64::MAX));
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct StreamingRawBodyControl(StreamingRawBodySlot);

#[cfg(not(target_arch = "wasm32"))]
impl Drop for StreamingRawBodyControl {
    fn drop(&mut self) {
        self.0.drop_unclaimed();
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn reject_buffered_extractor_on_streaming_request(
    req: &Request,
    extractor: &str,
) -> Result<(), ExtractionError> {
    if req.extensions.get_typed::<StreamingRawBodySlot>().is_none() {
        return Ok(());
    }
    Err(ExtractionError::new(
        super::response::StatusCode::INTERNAL_SERVER_ERROR,
        format!("{extractor} cannot consume a streaming request; use StreamingRawBody"),
    ))
}

#[cfg(not(target_arch = "wasm32"))]
impl FromRequest for StreamingRawBody {
    fn from_request(req: Request) -> Result<Self, ExtractionError> {
        Self::take_from_request(&req)
    }
}

// ─── HeaderMap Extractor ─────────────────────────────────────────────────────

#[allow(clippy::implicit_hasher)]
impl FromRequestParts for HashMap<String, String> {
    fn from_request_parts(req: &Request) -> Result<Self, ExtractionError> {
        Ok(req.headers.clone())
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "extract_inline_tests.rs"]
mod tests;
