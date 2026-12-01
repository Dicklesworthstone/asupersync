//! Native HTTP readiness probes for already resolved discovery endpoints.

use super::async_health::RefreshOwner;
use super::{AsyncHealthProbe, HealthProbeFuture, HealthProbeKind, ProbeOutcome};
use crate::cx::Cx;
use crate::http::h1::{Http1Client, Request};
use crate::net::tcp::TcpStream;
use std::convert::Infallible;
use std::fmt;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::task::Poll;

const MAX_AUTHORITY_BYTES: usize = 1024;
const MAX_PATH_BYTES: usize = 8192;
const MAX_EXTRA_HEADERS: usize = 32;
const MAX_EXTRA_HEADER_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Invalid local HTTP readiness-probe configuration.
///
/// Errors never include header values, which may contain authentication data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpHealthProbeError {
    /// The logical authority must be a bounded host with an optional valid port.
    InvalidAuthority,
    /// A header is malformed, reserved for request framing, or exceeds the bounds.
    InvalidHeader,
    /// The response-body bound exceeds one MiB.
    InvalidBodyLimit,
    /// The TLS name is invalid or the connector advertises a non-HTTP/1.1 ALPN.
    #[cfg(feature = "tls")]
    InvalidTls,
}

impl fmt::Display for HttpHealthProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidAuthority => "invalid HTTP health-probe authority",
            Self::InvalidHeader => "invalid or excessive HTTP health-probe headers",
            Self::InvalidBodyLimit => "HTTP health-probe body limit exceeds one MiB",
            #[cfg(feature = "tls")]
            Self::InvalidTls => "HTTP health-probe TLS requires a valid name and HTTP/1.1 ALPN",
        })
    }
}

impl std::error::Error for HttpHealthProbeError {}

/// Caller-owned native HTTP/1.1 application-readiness probe.
///
/// The discovered [`SocketAddr`] is the actual dial target. The separately
/// configured logical authority is sent as `Host` and supplies the TLS server
/// name, so HTTPS checks preserve virtual hosting and certificate validation
/// when discovery returns numeric addresses. No DNS lookup, redirect, retry,
/// connection pooling, or background task is performed.
///
/// A complete, correctly framed 2xx response is healthy. Other statuses,
/// incomplete or malformed responses, excess response bytes, and I/O failures
/// are unhealthy. The default body bound is 16 KiB; response headers retain the
/// native HTTP client's bounds. Each check owns one fresh connection and drops
/// it on completion, cancellation, timeout, or future drop.
///
/// Use with [`super::AsyncHealthDiscovery`] and [`HealthProbeKind::http`] to
/// apply the configured per-probe timeout and publish cached healthy endpoints.
/// Direct trait calls observe caller/ambient cancellation and deadlines, but
/// have no additional timeout of their own. HTTP paths must be origin-form,
/// ASCII, fragment-free, and at most 8192 bytes (percent-encode other bytes).
///
/// ```ignore
/// let probe = HttpHealthProbe::new("api.internal:8080")?
///     .with_header("authorization", "Bearer readiness-token")?;
/// let health = AsyncHealthDiscovery::new(
///     &cx, endpoints, AsyncHealthConfig::new(HealthProbeKind::http("/ready")), probe,
/// )?;
/// health.refresh(&cx).await?;
/// ```
#[derive(Clone)]
pub struct HttpHealthProbe {
    authority: http::uri::Authority,
    headers: Vec<(String, String)>,
    header_bytes: usize,
    max_body_bytes: usize,
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::TlsConnector>,
}

impl HttpHealthProbe {
    /// Configure an explicit HTTP `Host`, independent of the discovered address.
    ///
    /// User information, schemes, paths, fragments, invalid ports, and an empty
    /// host are rejected before any connection can be opened. IPv6 authorities
    /// use brackets, for example `[::1]:8080`.
    pub fn new(authority: impl AsRef<str>) -> Result<Self, HttpHealthProbeError> {
        let authority = authority.as_ref();
        if authority.is_empty()
            || authority.len() > MAX_AUTHORITY_BYTES
            || !authority.is_ascii()
            || authority.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
            || authority.contains(['@', '/', '?', '#', '\\', '%'])
        {
            return Err(HttpHealthProbeError::InvalidAuthority);
        }
        let authority: http::uri::Authority = authority
            .parse()
            .map_err(|_| HttpHealthProbeError::InvalidAuthority)?;
        let host = authority.host();
        let suffix = &authority.as_str()[host.len()..];
        let valid_port = suffix.is_empty() || suffix.strip_prefix(':').is_some_and(|port| {
            !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
                && port.parse::<u16>().is_ok()
        });
        let valid_literal = !host.starts_with('[') || host.strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .is_some_and(|host| host.parse::<std::net::Ipv6Addr>().is_ok());
        if host.is_empty() || !valid_port || !valid_literal {
            return Err(HttpHealthProbeError::InvalidAuthority);
        }
        Ok(Self {
            authority,
            headers: Vec::new(),
            header_bytes: 0,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            #[cfg(feature = "tls")]
            tls: None,
        })
    }

    /// Add an application header, including authentication metadata.
    ///
    /// At most 32 extra headers and 16 KiB of name/value bytes are retained.
    /// Host, framing, connection, expectation, and content-coding headers are
    /// reserved so a probe cannot become an upgrade, upload, or proxy request.
    pub fn with_header(
        mut self,
        name: impl AsRef<str>,
        value: impl AsRef<str>,
    ) -> Result<Self, HttpHealthProbeError> {
        let name = name.as_ref();
        let value = value.as_ref();
        let bytes = name.len().saturating_add(value.len());
        if self.headers.len() >= MAX_EXTRA_HEADERS
            || self.header_bytes.saturating_add(bytes) > MAX_EXTRA_HEADER_BYTES
        {
            return Err(HttpHealthProbeError::InvalidHeader);
        }
        let name = http::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| HttpHealthProbeError::InvalidHeader)?;
        http::HeaderValue::from_str(value).map_err(|_| HttpHealthProbeError::InvalidHeader)?;
        if matches!(
            name.as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding" | "expect"
                | "upgrade" | "te" | "trailer" | "accept-encoding" | "content-encoding"
                | "proxy-connection"
        ) {
            return Err(HttpHealthProbeError::InvalidHeader);
        }
        self.headers.push((name.as_str().to_owned(), value.to_owned()));
        self.header_bytes += bytes;
        Ok(self)
    }

    /// Set the complete response-body byte bound, from zero through one MiB.
    ///
    /// Zero permits only empty responses. No response decompression is applied;
    /// the request explicitly asks for identity content coding.
    pub fn with_max_body_bytes(mut self, bytes: usize) -> Result<Self, HttpHealthProbeError> {
        if bytes > MAX_BODY_BYTES {
            return Err(HttpHealthProbeError::InvalidBodyLimit);
        }
        self.max_body_bytes = bytes;
        Ok(self)
    }

    /// Enable HTTPS using the caller's certificate, pinning, and identity policy.
    ///
    /// The connector may advertise only `http/1.1`, or omit ALPN for HTTP/1.1
    /// fallback. A connector advertising `h2` is rejected: this probe never
    /// sends HTTP/1.1 bytes on a negotiated HTTP/2 connection. The logical
    /// authority's host is the validated TLS name; its optional port is omitted.
    #[cfg(feature = "tls")]
    pub fn with_tls(
        mut self,
        connector: crate::tls::TlsConnector,
    ) -> Result<Self, HttpHealthProbeError> {
        crate::tls::TlsConnector::validate_domain(self.server_name())
            .map_err(|_| HttpHealthProbeError::InvalidTls)?;
        if connector.config().alpn_protocols.iter().any(|protocol| protocol != b"http/1.1") {
            return Err(HttpHealthProbeError::InvalidTls);
        }
        self.tls = Some(connector);
        Ok(self)
    }

    #[cfg(feature = "tls")]
    fn server_name(&self) -> &str {
        let host = self.authority.host();
        host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host)
    }

    async fn check(&self, endpoint: SocketAddr, path: String) -> ProbeOutcome {
        let request = Request::get(path)
            .header("host", self.authority.as_str())
            .header("connection", "close")
            .header("accept-encoding", "identity")
            .headers(self.headers.iter().cloned())
            .build();
        let Ok(stream) = TcpStream::connect_socket_addr(endpoint).await else {
            return ProbeOutcome::Unhealthy;
        };
        #[cfg(feature = "tls")]
        if let Some(connector) = &self.tls {
            let Ok(stream) = connector.connect(self.server_name(), stream).await else {
                return ProbeOutcome::Unhealthy;
            };
            if stream.alpn_protocol().is_some_and(|protocol| protocol != b"http/1.1") {
                return ProbeOutcome::Unhealthy;
            }
            return self.exchange(stream, request).await;
        }
        self.exchange(stream, request).await
    }

    async fn exchange<T>(&self, io: T, request: Request) -> ProbeOutcome
    where
        T: crate::io::AsyncRead + crate::io::AsyncWrite + Unpin,
    {
        match Http1Client::request_with_io_and_max_body_size(io, request, self.max_body_bytes).await {
            Ok((response, io, _)) => {
                drop(io);
                if (200..300).contains(&response.status) {
                    ProbeOutcome::Healthy
                } else {
                    ProbeOutcome::Unhealthy
                }
            }
            Err(_) => ProbeOutcome::Unhealthy,
        }
    }
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= MAX_PATH_BYTES
        && path.is_ascii()
        && !path.contains('#')
        && !path.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
        && path.parse::<http::uri::PathAndQuery>().is_ok()
}

impl AsyncHealthProbe<SocketAddr> for HttpHealthProbe {
    fn supports_kind(&self, kind: &HealthProbeKind) -> bool {
        matches!(kind, HealthProbeKind::Http { path } if valid_path(path))
    }

    fn probe(&self, cx: Cx, endpoint: SocketAddr, kind: HealthProbeKind) -> HealthProbeFuture<'_> {
        let mut owner = RefreshOwner::new(&cx);
        Box::pin(async move {
            let HealthProbeKind::Http { path } = kind else {
                return ProbeOutcome::Unhealthy;
            };
            if !valid_path(&path) {
                return ProbeOutcome::Unhealthy;
            }
            let mut exchange = std::pin::pin!(self.check(endpoint, path));
            poll_fn(|task| {
                if owner.check::<Infallible>(task).is_err() {
                    return Poll::Ready(ProbeOutcome::Unhealthy);
                }
                let result = {
                    let _current = cx.clone().set_current_restricted();
                    exchange.as_mut().poll(task)
                };
                if owner.check::<Infallible>(task).is_err() {
                    return Poll::Ready(ProbeOutcome::Unhealthy);
                }
                result
            })
            .await
        })
    }
}

impl fmt::Debug for HttpHealthProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("HttpHealthProbe");
        debug.field("authority", &self.authority)
            .field("extra_headers", &self.headers.len())
            .field("max_body_bytes", &self.max_body_bytes);
        #[cfg(feature = "tls")]
        debug.field("tls", &self.tls.is_some());
        debug.finish()
    }
}

#[cfg(test)]
#[path = "http_health_tests.rs"]
mod tests;
