//! Owner-bound, read-only queries of a shared receiver's current-process registry.
//!
//! This opt-in ALPN shares the existing mutually authenticated resume listener.
//! A nonce selects only a session owned by the verified client certificate. A
//! response is a collected receiver observation, never final sender Proof or
//! permission to recreate a transfer whose durable history is not loaded.

use super::NativeClientCertificateId;
use super::service::ResumeSessionSnapshot;
use super::super::super::{
    LiveStreamError, LiveStreamPrefix, LiveStreamReceipt, LiveStreamSender, Wire, authorize, bounded,
};
use crate::cx::Cx;
use crate::net::TcpStream;
use crate::net::atp::protocol::frames::{Frame, FrameType, ProtocolVersion};
use crate::runtime::{JoinError, SpawnError};
use crate::tls::{TlsConnector, TlsStream};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

/// Explicitly negotiated read-only profile; never offered by the legacy binder.
pub const RESUME_STATUS_ALPN: &[u8] = b"atp-live-status/1";
pub(super) const MAX_STATUS_FRAME_BYTES: usize = 512;
const REQUEST_MAGIC: &[u8; 8] = b"ATPQRY01";
const RESPONSE_MAGIC: &[u8; 8] = b"ATPSTS01";
const REQUEST_BYTES: usize = 8 + 32 + 32;

/// State in this receiver process, not an assertion about unloaded disk history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeStatusState {
    /// No key is present in the current process registry. Do not infer that a
    /// previous process never accepted or committed this nonce.
    Unknown,
    /// A worker owns the session, including a terminal join not yet collected.
    Active,
    /// A retained receiver is idle between attempts.
    Idle,
    /// An explicit tombstone prevents this process from recreating the session.
    Retired,
}

/// One authenticated observation, without source bytes, paths or other owners.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ResumeStatusReport {
    /// Nonce requested by the caller, bound to its TLS identity on the receiver.
    pub stream_nonce: [u8; 32],
    /// Current registry state when the manager admitted the response.
    pub state: ResumeStatusState,
    /// Last collected transfer result. An active worker may have progressed
    /// beyond it. A completed receipt is receiver-local application commit
    /// evidence, not proof that the sender received its final acknowledgment.
    pub snapshot: Option<ResumeSessionSnapshot>,
}

/// Query failure. No variant changes transfer state or authorizes a retry.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ResumeStatusError {
    /// Original capability, TLS, bounded I/O, timeout or cancellation failure.
    #[error(transparent)]
    Transfer(#[from] LiveStreamError),
    /// The peer did not return the exact negotiated query/response contract.
    #[error("invalid resume status exchange: {0}")]
    Protocol(&'static str),
    /// Current receiver policy denies this certificate or exact session.
    #[error("resume status authority was denied")]
    Denied,
    /// Admission ended before an authenticated request was routed.
    #[error("resume status service is stopping")]
    Stopping,
    /// The runtime refused a response worker.
    #[error("resume status worker admission failed: {0:?}")]
    Spawn(SpawnError),
    /// Canonical child cancellation or panic, with no fabricated query result.
    #[error("resume status worker failed: {0:?}")]
    Join(JoinError),
}

#[derive(Clone, Copy)]
pub(super) struct Request {
    pub correlation: [u8; 32],
    pub nonce: [u8; 32],
}

fn validate_frame(frame: &Frame, kind: FrameType) -> Result<(), ResumeStatusError> {
    if frame.header.version != ProtocolVersion::V0
        || frame.frame_type() != kind
        || !frame.header.extensions.is_empty()
    {
        return Err(ResumeStatusError::Protocol("unexpected frame"));
    }
    Ok(())
}

fn encode_request(request: &Request) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(REQUEST_BYTES);
    bytes.extend_from_slice(REQUEST_MAGIC);
    bytes.extend_from_slice(&request.correlation);
    bytes.extend_from_slice(&request.nonce);
    bytes
}

pub(super) fn decode_request(frame: &Frame) -> Result<Request, ResumeStatusError> {
    validate_frame(frame, FrameType::Handshake)?;
    let bytes = frame.payload();
    if bytes.len() != REQUEST_BYTES || &bytes[..8] != REQUEST_MAGIC {
        return Err(ResumeStatusError::Protocol(
            "invalid request length or version",
        ));
    }
    Ok(Request {
        correlation: bytes[8..40].try_into().expect("fixed query token"),
        nonce: bytes[40..72].try_into().expect("fixed query nonce"),
    })
}

/// None encodes a policy denial, with no registry information attached.
pub(super) fn encode_response(request: &Request, report: Option<&ResumeStatusReport>) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(217);
    bytes.extend_from_slice(RESPONSE_MAGIC);
    bytes.extend_from_slice(&request.correlation);
    bytes.extend_from_slice(&request.nonce);
    let Some(report) = report else {
        bytes.extend_from_slice(&[4, 0]);
        return bytes;
    };
    bytes.push(match report.state {
        ResumeStatusState::Unknown => 0,
        ResumeStatusState::Active => 1,
        ResumeStatusState::Idle => 2,
        ResumeStatusState::Retired => 3,
    });
    bytes.push(u8::from(report.snapshot.is_some()));
    if let Some(snapshot) = &report.snapshot {
        bytes.extend_from_slice(&snapshot.attempts.to_be_bytes());
        bytes.extend_from_slice(&snapshot.sink_written_bytes.to_be_bytes());
        bytes.push(u8::from(snapshot.failed));
        bytes.push(u8::from(snapshot.prefix.is_some()));
        if let Some(prefix) = &snapshot.prefix {
            encode_prefix(&mut bytes, prefix);
        }
        bytes.push(u8::from(snapshot.completed.is_some()));
        if let Some(receipt) = &snapshot.completed {
            encode_prefix(&mut bytes, &receipt.prefix);
            bytes.extend_from_slice(&receipt.source_sha256);
        }
    }
    bytes
}

fn encode_prefix(bytes: &mut Vec<u8>, prefix: &LiveStreamPrefix) {
    bytes.extend_from_slice(&prefix.epochs.to_be_bytes());
    bytes.extend_from_slice(&prefix.bytes.to_be_bytes());
    bytes.extend_from_slice(&prefix.chain);
}

struct Fields<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl Fields<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], ResumeStatusError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or(ResumeStatusError::Protocol("field overflow"))?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(ResumeStatusError::Protocol("truncated response"))?;
        self.offset = end;
        Ok(bytes.try_into().expect("checked field length"))
    }

    fn flag(&mut self) -> Result<bool, ResumeStatusError> {
        match self.take::<1>()?[0] {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ResumeStatusError::Protocol("invalid boolean")),
        }
    }

    fn prefix(&mut self, nonce: [u8; 32]) -> Result<LiveStreamPrefix, ResumeStatusError> {
        Ok(LiveStreamPrefix {
            stream_nonce: nonce,
            epochs: u64::from_be_bytes(self.take()?),
            bytes: u64::from_be_bytes(self.take()?),
            chain: self.take()?,
        })
    }
}

fn decode_response(frame: &Frame, request: &Request) -> Result<ResumeStatusReport, ResumeStatusError> {
    validate_frame(frame, FrameType::HandshakeAck)?;
    let mut fields = Fields {
        bytes: frame.payload(),
        offset: 0,
    };
    if fields.take::<8>()? != *RESPONSE_MAGIC
        || fields.take::<32>()? != request.correlation
        || fields.take::<32>()? != request.nonce
    {
        return Err(ResumeStatusError::Protocol("response correlation mismatch"));
    }
    let state = fields.take::<1>()?[0];
    let has_snapshot = fields.flag()?;
    if state > 4 || ((state == 0 || state == 4) && has_snapshot) {
        return Err(ResumeStatusError::Protocol("invalid status state"));
    }
    let snapshot = if has_snapshot {
        let attempts = u32::from_be_bytes(fields.take()?);
        let sink_written_bytes = u64::from_be_bytes(fields.take()?);
        let failed = fields.flag()?;
        let prefix = if fields.flag()? {
            Some(fields.prefix(request.nonce)?)
        } else {
            None
        };
        let completed = if fields.flag()? {
            Some(LiveStreamReceipt {
                prefix: fields.prefix(request.nonce)?,
                source_sha256: fields.take()?,
            })
        } else {
            None
        };
        Some(ResumeSessionSnapshot {
            prefix,
            completed,
            attempts,
            sink_written_bytes,
            failed,
        })
    } else {
        None
    };
    if fields.offset != fields.bytes.len() {
        return Err(ResumeStatusError::Protocol("trailing response bytes"));
    }
    let state = match state {
        0 => ResumeStatusState::Unknown,
        1 => ResumeStatusState::Active,
        2 => ResumeStatusState::Idle,
        3 => ResumeStatusState::Retired,
        4 => return Err(ResumeStatusError::Denied),
        _ => unreachable!("status discriminant checked"),
    };
    Ok(ResumeStatusReport {
        stream_nonce: request.nonce,
        state,
        snapshot,
    })
}

pub(super) fn peer_certificate(
    tls: &TlsStream<TcpStream>,
) -> Result<NativeClientCertificateId, ResumeStatusError> {
    if tls.alpn_protocol() != Some(RESUME_STATUS_ALPN) {
        return Err(ResumeStatusError::Protocol("status ALPN was not negotiated"));
    }
    let certificate = tls
        .peer_leaf_certificate_der()
        .ok_or(ResumeStatusError::Protocol(
            "missing authenticated peer certificate",
        ))?;
    Ok(NativeClientCertificateId::from_sha256(
        Sha256::digest(certificate).into(),
    ))
}

impl LiveStreamSender {
    /// Query one of this TLS identity's retained sessions without resuming it.
    ///
    /// Requires the receiver's explicitly enabled status ALPN. Fresh mTLS,
    /// current client policy, shared admission and operation deadlines apply.
    /// No source is opened, transfer attempt consumed or automatic retry made.
    /// The result is current-process receiver evidence, never final peer Proof.
    /// The caller and receiver must leave connection/admission headroom; this
    /// method does not bypass a full transfer budget and can then time out.
    pub async fn query_session_status(
        &self,
        cx: &Cx,
        remote: SocketAddr,
        stream_nonce: [u8; 32],
    ) -> Result<ResumeStatusReport, ResumeStatusError> {
        authorize(cx)?;
        let _permit = self.admission.reserve()?;
        let mut correlation = [0; 32];
        cx.random_bytes(&mut correlation);
        let request = Request {
            correlation,
            nonce: stream_nonce,
        };
        let mut config = (**self.connector.config()).clone();
        config.alpn_protocols = vec![RESUME_STATUS_ALPN.to_vec()];
        let connector = TlsConnector::new(config);
        let timeout = self.config.operation_timeout;
        let tcp = bounded(
            cx,
            timeout,
            "resume status connect",
            TcpStream::connect(remote),
        )
        .await?;
        let tls = bounded(
            cx,
            timeout,
            "resume status TLS",
            connector.connect(&self.domain, tcp),
        )
        .await?;
        peer_certificate(&tls)?;
        let mut wire = Wire::with_max_frame_size(tls, MAX_STATUS_FRAME_BYTES);
        bounded(
            cx,
            timeout,
            "resume status request",
            wire.send(FrameType::Handshake, encode_request(&request)),
        )
        .await?;
        let frame = bounded(cx, timeout, "resume status response", wire.receive()).await?;
        decode_response(&frame, &request)
    }
}

#[cfg(test)]
#[path = "status_inline_tests.rs"]
mod tests;
