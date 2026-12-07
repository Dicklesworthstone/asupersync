//! gRPC protocol implementation.
//!
//! This module provides gRPC protocol building blocks plus client/server
//! surface for unary, server streaming, client streaming, and bidirectional
//! streaming flows.
//!
//! # Overview
//!
//! gRPC is a high-performance RPC framework that uses Protocol Buffers for
//! serialization and typically runs over HTTP/2 transport. This implementation
//! provides both deterministic in-memory loopback client behavior and real
//! HTTP/2 connections to localhost, including HTTPS unary calls through an
//! explicit caller-supplied [`crate::tls::TlsConnector`], plus the surrounding
//! framing, status, service, and interceptor surfaces:
//!
//! - Message framing codec for gRPC over HTTP/2
//! - All streaming patterns
//! - Status codes and error handling
//! - Service definition traits
//! - Server and client infrastructure
//!
//! # Example
//!
//! ```ignore
//! use asupersync::grpc::{Channel, Request, Response, Status};
//!
//! // Connect to loopback transport for deterministic testing
//! let channel = Channel::connect("http://loopback:50051").await?;
//!
//! // Or connect to real HTTP/2 service on localhost
//! let channel = Channel::connect("http://localhost:8080").await?;
//!
//! // HTTPS is explicit-authority: configure roots and mandatory gRPC ALPN,
//! // then pass that connector to the channel builder.
//! let connector = asupersync::tls::TlsConnector::builder()
//!     .with_webpki_roots()
//!     .alpn_grpc()
//!     .build()?;
//! let secure = Channel::builder("https://localhost:8443")
//!     .tls_connector(connector)
//!     .connect()
//!     .await?;
//!
//! // Create a client and make a call
//! let mut client = GrpcClient::new(channel);
//! let response = client.unary("/service/Method", Request::new(message)).await?;
//! ```
//!
//! # Modules
//!
//! - [`codec`]: Message framing and serialization
//! - [`streaming`]: Request/response types and streaming patterns
//! - [`status`]: gRPC status codes and errors
//! - [`service`]: Service definition traits
//! - [`server`]: Server infrastructure
//! - [`client`]: Client infrastructure
//! - [`health`]: gRPC Health Checking Protocol
//! - [`health_rpc`]: Authenticated, bounded Check/Watch registered RPC adapter
//! - [`reflection_descriptor`]: Exact protobuf descriptor catalogs and dependency lookup
//! - `reflection_rpc`: Native v1/v1alpha reflection (`http2-streaming` feature)
//! - [`interceptor`]: Interceptor middleware and layers
//! - [`web`]: gRPC-Web protocol support (HTTP/1.1, base64 text mode)
//! - `web_client`: Native bounded unary/server-streaming gRPC-Web client (non-Wasm)
//! - `web_handler`: Native registered unary and server-streaming gRPC-Web (non-Wasm)

pub mod client;
pub mod codec;
pub mod health;
pub mod health_rpc;
pub mod interceptor;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_stream;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_streaming;
#[cfg(not(target_arch = "wasm32"))]
pub mod native_upload;
pub mod protobuf;
pub mod reflection;
pub mod reflection_descriptor;
#[cfg(test)]
pub mod reflection_method_list_audit;
#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
pub mod reflection_rpc;
pub mod server;
pub mod service;
pub mod status;
pub mod streaming;
pub mod web;
#[cfg(not(target_arch = "wasm32"))]
pub mod web_client;
#[cfg(not(target_arch = "wasm32"))]
pub mod web_handler;

/// Default maximum gRPC message size (4 MiB).
///
/// This is the single source of truth for the default message size limit,
/// used by [`codec::GrpcCodec`] and sibling codecs that opt into the same
/// convention. Override via codec builders or via [`ServerConfig`] /
/// [`ChannelConfig`].
///
/// Matches the gRPC ecosystem convention (gRPC-Go, Tonic both default to 4 MiB).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;

// Re-export commonly used types
#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
pub use client::GrpcSessionResponseStream;
#[cfg(not(target_arch = "wasm32"))]
pub use client::{
    BalancedChannel, BalancedGrpcClient, DiscoveredChannel, DiscoveredGrpcClient,
    GrpcDiscoveryError, GrpcDiscoveryUpdate, HttpConnectProxy, MAX_BALANCED_ENDPOINTS,
    UnaryAdmissionLimits,
};
pub use client::{
    Channel, ChannelBuilder, ChannelConfig, ClientInterceptor, CompressionEncoding, ConnectPolicy,
    GrpcClient, MetadataInterceptor, ResponseStream,
};
pub use codec::{
    Codec, FrameCompressor, FrameDecompressor, FramedCodec, GrpcCodec, GrpcMessage, IdentityCodec,
};
#[cfg(feature = "compression")]
pub use codec::{gzip_frame_compress, gzip_frame_decompress};
pub use health::{
    HealthCheckRequest, HealthCheckResponse, HealthReporter, HealthService, HealthServiceBuilder,
    HealthWatchStream, HealthWatcher, ServingStatus,
};
pub use health_rpc::HealthRpcService;
pub use interceptor::{
    BearerAuthInterceptor, BearerAuthValidator, FnInterceptor, InterceptorLayer,
    LoggingInterceptor, MetadataPropagator, RateLimitInterceptor, TimeoutInterceptor,
    TracingInterceptor, W3CTraceContextInterceptor, auth_bearer_interceptor, auth_validator,
    fn_interceptor, logging_interceptor, metadata_propagator, rate_limiter, timeout_interceptor,
    trace_interceptor, w3c_trace_context_interceptor,
};
#[cfg(not(target_arch = "wasm32"))]
pub use native_stream::{
    NativeDuplexEvent, NativeDuplexStream, NativeStreamConfig, NativeStreamKeepalive,
};
#[cfg(not(target_arch = "wasm32"))]
pub use native_streaming::NativeServerStream;
#[cfg(not(target_arch = "wasm32"))]
pub use native_upload::NativeBidiStream;
pub use protobuf::{
    ProstCodec, ProtoCodec, ProtoCodecError, ProtoMessage, ProtobufError, SymmetricProstCodec,
    SymmetricProtoCodec, UnknownFields,
};
pub use reflection::{
    ReflectedMethod, ReflectedService, ReflectionDescribeServiceRequest,
    ReflectionDescribeServiceResponse, ReflectionListServicesRequest,
    ReflectionListServicesResponse, ReflectionService,
};
pub use reflection_descriptor::ReflectionDescriptorSet;
#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
pub use reflection_rpc::{
    ReflectionRequestAuthCallback, ReflectionRpcAction, ReflectionRpcConfig, ReflectionRpcService,
    ReflectionRpcV1AlphaService,
};
pub use server::{
    CallContext, CallContextWithCx, Interceptor, Server, ServerBuilder, ServerConfig,
    format_grpc_timeout, parse_grpc_timeout,
};
#[cfg(not(target_arch = "wasm32"))]
pub use server::{GrpcTransportRequest, is_grpc_request};
#[cfg(all(feature = "http2-streaming", not(target_arch = "wasm32")))]
pub use server::{RegisteredRequestStream, ServerDuplexConfig};
pub use service::{
    BidiStreamingMethod, ClientStreamingMethod, MethodDescriptor, NamedService,
    ServerStreamingMethod, ServiceDescriptor, ServiceHandler, ServiceHandlerFuture, UnaryMethod,
};
pub use status::{Code, GrpcError, Status};
// br-asupersync-iuoayq: the `Bidirectional<Req, Resp>` marker-only type
// was removed from `streaming::`; the production bidirectional surface
// is reached via `Channel::client_bidirectional` →
// `(client::RequestSink, client::ResponseStream)`. Do not re-add a
// `Bidirectional` re-export here without first wiring a real stateful type.
pub use streaming::{
    CallCancellation, ClientStreaming, MAX_STREAM_BUFFERED, Metadata, MetadataValue, Request,
    Response, ServerStreaming, Streaming, StreamingRequest,
};
pub use web::{
    Base64StreamDecoder, ContentType as WebContentType, TrailerFrame, WebFrame, WebFrameCodec,
    base64_decode, base64_encode, decode_trailers, encode_trailers, is_grpc_web_request,
    is_text_mode,
};
#[cfg(not(target_arch = "wasm32"))]
pub use web_client::{
    GrpcWebClient, GrpcWebClientConfig, GrpcWebCompression, GrpcWebCompressionConfig,
    GrpcWebResponseStream, GrpcWebUnaryResponse,
};
#[cfg(not(target_arch = "wasm32"))]
pub use web_handler::{GrpcWebConfig, GrpcWebHandlerFuture, GrpcWebStreamingHandlerFuture};
