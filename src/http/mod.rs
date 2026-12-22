//! HTTP protocol support for Asupersync.
//!
//! This module provides HTTP/1.1 and HTTP/2 protocol implementations
//! with cancel-safe body handling and connection pooling.
//!
//! # Body Types
//!
//! The [`body`] module provides the [`Body`] trait and common
//! implementations for streaming HTTP message bodies.
//!
//! # HTTP/2
//!
//! The [`h2`] module provides HTTP/2 protocol support including frame
//! parsing, HPACK compression, and flow control.
//!
//! # Connection Pooling
//!
//! The [`pool`] module provides connection pool management for HTTP clients,
//! enabling connection reuse for improved performance.

#[cfg(not(target_arch = "wasm32"))]
pub mod auto;
pub mod body;
pub mod compress;
pub(crate) mod decode;
pub(crate) mod encode;
pub mod h1;
pub mod h2;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod handoff;
#[cfg(not(target_arch = "wasm32"))]
mod listener_cancel;
#[cfg(not(target_arch = "wasm32"))]
pub(crate) mod write_progress;

// Conformance tests for H1 vs H2 header decoder equivalence
#[cfg(test)]
mod h1_h2_header_conformance_test;

/// Native HTTP/3 API surface (T4.1).
///
/// This module intentionally exports Tokio-free HTTP/3 primitives from
/// `h3_native` under a feature boundary (`http3`) so users can adopt HTTP/3
/// contracts without enabling parked compatibility wrappers.
#[cfg(feature = "http3")]
pub mod h3 {
    #[cfg(feature = "tls")]
    pub use super::h3_client::{
        NativeH3Client, NativeH3ClientConfig, NativeH3ClientError, NativeH3ClientResponse,
        NativeH3ClientResponseSummary, NativeH3Tunnel, NativeH3TunnelError, NativeH3TunnelEvent,
    };
    pub use super::h3_native::{
        H3ConnectionConfig, H3ConnectionState, H3ControlState, H3EndpointRole, H3Frame,
        H3NativeError as H3Error, H3PseudoHeaders, H3QpackMode, H3RequestHead,
        H3RequestStreamState, H3ResponseHead, H3Settings, H3UniStreamType, QpackFieldPlan,
        UnknownSetting, qpack_decode_field_section,
        qpack_decode_request_field_section_with_settings, qpack_encode_field_section,
        qpack_encode_request_field_section, qpack_encode_response_field_section,
        qpack_encode_trailer_field_section, qpack_plan_to_header_fields,
        qpack_static_plan_for_request, qpack_static_plan_for_response,
        validate_request_pseudo_headers, validate_response_pseudo_headers,
    };
    pub use super::h3_quic::{
        H3_REQUEST_CANCELLED, NATIVE_H3_MAX_QPACK_BLOCKED_SECTION_BYTES,
        NATIVE_H3_MAX_QPACK_BLOCKED_STREAMS, NATIVE_H3_MAX_QPACK_DECODER_CAPACITY,
        NATIVE_H3_MAX_QPACK_ENCODER_CAPACITY, NATIVE_H3_MAX_QPACK_FIELD_SECTION_SIZE,
        NativeH3Event, NativeH3RequestWriteEvent, NativeH3RequestWriter,
        NativeH3ResponseBodyWriter, NativeH3ResponseWriteEvent, NativeH3Session,
        NativeH3SessionError,
    };
    pub(crate) use super::h3_quic::{
        NativeH3ResponseWriter, NativeH3WriteEvent, h3_data_frame_wire_len,
    };
}
#[cfg(all(feature = "http3", feature = "tls"))]
mod h3_client;
pub mod h3_native;
#[cfg(feature = "http3")]
pub mod h3_quic;
pub mod pool;

/// Bounded incremental Server-Sent Events decoding and client streams.
pub mod sse;

/// High-level pooled [`Client`] facade.
///
/// Home of the capability-gated `Client::default_for_runtime` accessor — the
/// no-ambient-global entry point to the runtime's default client.
pub mod client;

/// Explicit outbound W3C propagation with same-origin redirect boundaries.
pub mod trace_client;

#[cfg(not(target_arch = "wasm32"))]
pub use auto::{
    HttpAutoListener, HttpAutoListenerConfig, HttpAutoListenerStats, HttpAutoShutdownStats,
};
#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
pub use auto::{HttpAutoStreamingListener, HttpAutoStreamingListenerStats};
pub use body::{
    Body, BodyReader, Empty, Frame, Full, HeaderMap, HeaderName, HeaderValue, ReaderBody, SizeHint,
};
pub use h1::{
    ClientError, ClientRequestBuilder, HttpClient, HttpClientBuilder, HttpClientConfig, Method,
    MultipartBody, MultipartBodyError, MultipartBodyPart, MultipartChunk, MultipartError,
    MultipartForm, ParsedUrl, RedirectPolicy, Request, RequestBuilder, Response, ResponseBuilder,
    RetryPolicy, Scheme, StatusCode, Version,
};

/// Ergonomic, capability-gated handle for the high-level pooled HTTP client.
///
/// See [`client`] for the no-ambient-global philosophy and
/// [`Client::default_for_runtime`](client::Client::default_for_runtime).
pub use client::Client;

// br-asupersync-um5wbj: H3Error is the public-facing alias for
// H3NativeError; expose it unconditionally (was previously gated behind
// `feature = "http3"` while H3NativeError was unconditional, producing
// surface inconsistency under non-default feature configs where one
// name was reachable and the other was not). Both names now resolve to
// the same type regardless of feature flags.
pub use h3_native::H3NativeError as H3Error;
pub use h3_native::{
    H3ConnectionConfig, H3ConnectionState, H3ControlState, H3EndpointRole,
    H3Frame as NativeH3Frame, H3NativeError, H3PseudoHeaders, H3QpackMode, H3RequestHead,
    H3RequestStreamState, H3ResponseHead, H3Settings as NativeH3Settings, H3UniStreamType,
    QpackFieldPlan, UnknownSetting, qpack_decode_field_section,
    qpack_decode_request_field_section_with_settings, qpack_encode_field_section,
    qpack_encode_request_field_section, qpack_encode_response_field_section,
    qpack_encode_trailer_field_section, qpack_plan_to_header_fields, qpack_static_plan_for_request,
    qpack_static_plan_for_response, validate_request_pseudo_headers,
    validate_response_pseudo_headers,
};
pub use pool::{Pool, PoolConfig, PoolKey, PoolStats, PooledConnectionMeta, PooledConnectionState};
pub use trace_client::{
    TracedClientError, TracedClientRequestBuilder, TracedHttpClient, TracedResponse,
    TracedStreamingRequestBuilder, TracedStreamingResponse,
};
