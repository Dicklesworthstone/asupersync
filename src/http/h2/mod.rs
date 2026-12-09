//! HTTP/2 protocol implementation.
//!
//! This module provides an HTTP/2 implementation following RFC 7540 and RFC 7541 (HPACK).
//!
//! # Components
//!
//! - [`frame`]: HTTP/2 frame types and encoding/decoding (RFC 7540 Section 4)
//! - [`hpack`]: HPACK header compression (RFC 7541)
//! - [`settings`]: HTTP/2 connection settings (RFC 7540 Section 6.5)
//! - [`stream`]: Stream state management (RFC 7540 Section 5)
//! - [`connection`]: Connection management
//! - `client` (native): Bounded requests with caller-owned connection driving
//! - [`error`]: HTTP/2 error types (RFC 7540 Section 7)

#[cfg(not(target_arch = "wasm32"))]
pub mod client;
pub mod connection;
pub mod error;
pub mod frame;
#[cfg(test)]
pub mod frame_golden_tests;
pub mod hpack;
#[cfg(not(target_arch = "wasm32"))]
pub mod listener;
pub mod settings;
pub mod stream;

// Re-export commonly used types
#[cfg(not(target_arch = "wasm32"))]
pub use client::{
    Http2Client, Http2ClientError, Http2ClientIo, Http2RequestBuilder, Http2Response,
    Http2Session, Http2SessionConfig, Http2SessionDriver, Http2SessionRequestBuilder,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "http2-streaming"))]
pub use client::{
    Http2IncomingBody, Http2StreamingResponse, Http2Tunnel, Http2TunnelConfig, Http2TunnelError,
    Http2SessionBody, Http2SessionStreamingResponse,
};
pub use connection::{Connection, ConnectionState, FrameCodec};
pub use error::{ErrorCode, H2Error};
pub use frame::{Frame, FrameHeader, FrameType, Setting};
pub use hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder, Header};
pub use settings::{Settings, SettingsBuilder};
pub use stream::{Stream, StreamState, StreamStore};

/// Validate an ordinary CONNECT destination before retaining or publishing it.
/// Both tunnel endpoints use the same unambiguous host-and-port profile.
#[cfg(all(not(target_arch = "wasm32"), feature = "http2-streaming"))]
pub(crate) fn validate_connect_authority(authority: &str) -> Result<(), &'static str> {
    // DNS names need at most 253 bytes, an optional final dot, a colon, and
    // five port digits. Bound the input before allocating a destination copy.
    if authority.len() > 260 || !authority.is_ascii() {
        return Err("invalid CONNECT target authority");
    }
    let port = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, suffix) = bracketed
            .split_once(']')
            .ok_or("CONNECT IPv6 target requires closing bracket")?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid CONNECT IPv6 target");
        }
        suffix
            .strip_prefix(':')
            .ok_or("CONNECT target requires an explicit port")?
    } else {
        let (host, port) = authority
            .split_once(':')
            .ok_or("CONNECT target requires an explicit port")?;
        let host = host.strip_suffix('.').unwrap_or(host);
        if host.is_empty()
            || host.len() > 253
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || !label.as_bytes()[0].is_ascii_alphanumeric()
                    || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err("invalid CONNECT target hostname");
        }
        // Numeric spellings must be canonical IPv4, never abbreviated,
        // octal, or hexadecimal addresses interpreted differently by a proxy.
        let numeric = host.split('.').all(|label| {
            label.bytes().all(|byte| byte.is_ascii_digit())
                || label
                    .strip_prefix("0x")
                    .or_else(|| label.strip_prefix("0X"))
                    .is_some_and(|digits| {
                        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
        });
        if numeric && host.parse::<std::net::Ipv4Addr>().is_err() {
            return Err("ambiguous CONNECT IPv4 target");
        }
        port
    };
    if port.is_empty()
        || port.len() > 5
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|port| port != 0)
    {
        return Err("CONNECT target port must be in 1..=65535");
    }
    Ok(())
}
