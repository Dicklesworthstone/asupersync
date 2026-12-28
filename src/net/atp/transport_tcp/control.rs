//! Bounded, negotiated TCP control-message segmentation.
//!
//! The canonical frame ceiling is unchanged. A logical JSON message may use
//! several ordinary frames only after both peers accept this exact profile.
//! Small messages keep their legacy wire bytes. Larger messages retain their
//! original frame type and repeat the same metadata on every fragment, so a
//! Merkle commitment cannot be detached from the payload it describes.

use super::{FrameTransport, TransportError};
use crate::io::{AsyncReadExt, AsyncWriteExt};
use crate::net::atp::protocol::frames::{
    Frame, FrameHeader, FrameType, MAX_FRAME_SIZE, ProtocolVersion,
};
use serde::{Serialize, de::DeserializeOwned};
use std::io::Write;
use std::time::Duration;

pub(super) const CONTROL_OFFER_EXTENSION: u16 = 0x0107;
pub(super) const CONTROL_ACCEPT_EXTENSION: u16 = 0x0108;
pub(super) const CONTROL_FRAGMENT_EXTENSION: u16 = 0x0109;

/// A logical control payload, independently bounded from each wire frame.
pub(super) const MAX_CONTROL_BYTES: usize = 16 * 1024 * 1024;
pub(super) const CONTROL_FRAGMENT_BYTES: usize = 256 * 1024;

// Record version, log2(maximum aggregate bytes), log2(fragment bytes).
// This is a fixed profile, not an offer of arbitrary peer-selected limits.
const CAPABILITY: [u8; 3] = [1, 24, 18];
const FRAGMENT_RECORD_BYTES: usize = 9;

pub(super) fn offer(hello: &mut Frame) {
    hello
        .header
        .extensions
        .insert(CONTROL_OFFER_EXTENSION, CAPABILITY.to_vec());
}

/// Unknown offers leave the legacy path available. Only an exact supported
/// profile permits the sender to change the control framing.
pub(super) fn accept(hello: &Frame, ack: &mut Frame) -> bool {
    let supported = hello
        .header
        .extensions
        .get(&CONTROL_OFFER_EXTENSION)
        .is_some_and(|bytes| bytes.as_slice() == CAPABILITY);
    if supported {
        ack.header
            .extensions
            .insert(CONTROL_ACCEPT_EXTENSION, CAPABILITY.to_vec());
    }
    supported
}

pub(super) fn accepted(ack: &Frame) -> Result<bool, TransportError> {
    match ack.header.extensions.get(&CONTROL_ACCEPT_EXTENSION) {
        None => Ok(false),
        Some(bytes) if bytes.as_slice() == CAPABILITY => Ok(true),
        Some(_) => Err(TransportError::Frame(
            "malformed or unsupported TCP control-segmentation acceptance".into(),
        )),
    }
}

/// Handshake extension of a sender that accepts keep-alives while it waits for
/// an answer. A receiver of an older release ignores it and sends none.
pub(super) const KEEP_ALIVE_OFFER_EXTENSION: u16 = 0x010D;

const KEEP_ALIVE_OFFER_VERSION: u8 = 1;

/// No sender is told more often than this, whatever its offer says.
const SHORTEST_KEEP_ALIVE_PAUSE: Duration = Duration::from_millis(10);

/// Tells the receiver that this sender accepts keep-alives, and that it waits
/// at most `patience` for a frame.
pub(super) fn offer_keep_alive(hello: &mut Frame, patience: Duration) {
    let millis = u32::try_from(patience.as_millis()).unwrap_or(u32::MAX);
    let mut record = vec![KEEP_ALIVE_OFFER_VERSION];
    record.extend_from_slice(&millis.to_be_bytes());
    hello
        .header
        .extensions
        .insert(KEEP_ALIVE_OFFER_EXTENSION, record);
}

/// How often a receiver that waits `patience` itself tells the sender of
/// `hello` that it is alive: four times in the shorter of the two limits.
/// `None` if the sender made no offer, or one that this release does not know.
pub(super) fn keep_alive_pause(hello: &Frame, patience: Duration) -> Option<Duration> {
    let record = hello.header.extensions.get(&KEEP_ALIVE_OFFER_EXTENSION)?;
    let [KEEP_ALIVE_OFFER_VERSION, millis @ ..] = <[u8; 5]>::try_from(record.as_slice()).ok()?
    else {
        return None;
    };
    let theirs = Duration::from_millis(u32::from_be_bytes(millis).into());
    Some((theirs.min(patience) / 4).max(SHORTEST_KEEP_ALIVE_PAUSE))
}

/// Reject fragment markers at the raw frame boundary too, so a marker on a
/// handshake, data chunk or completion cannot be silently ignored by another
/// stage of the transfer state machine.
pub(super) fn validate_frame_marker(frame: &Frame, negotiated: bool) -> Result<(), TransportError> {
    let Some(record) = frame.header.extensions.get(&CONTROL_FRAGMENT_EXTENSION) else {
        return Ok(());
    };
    if !negotiated {
        return Err(TransportError::Frame(
            "TCP control fragment was sent without negotiation".into(),
        ));
    }
    control_kind(frame.frame_type())?;
    FragmentRecord::parse(record)?;
    Ok(())
}

/// A bounded JSON payload and its empty frame metadata envelope.
///
/// Keeping the payload separate ensures that no oversized `Frame` is created,
/// even temporarily. Callers may attach negotiated Merkle metadata to `frame`;
/// only the bounded wire frames produced below are passed to the codec.
#[derive(Debug)]
pub(super) struct ControlMessage {
    pub(super) frame: Frame,
    payload: Vec<u8>,
}

impl ControlMessage {
    pub(super) fn new<T: Serialize>(kind: FrameType, value: &T) -> Result<Self, TransportError> {
        control_kind(kind)?;
        let mut writer = BoundedJsonWriter::default();
        if let Err(error) = serde_json::to_writer(&mut writer, value) {
            return Err(if writer.exceeded {
                TransportError::Frame(format!(
                    "{kind:?} JSON exceeds the {MAX_CONTROL_BYTES}-byte TCP control-message limit"
                ))
            } else {
                TransportError::Control(error.to_string())
            });
        }
        Ok(Self {
            frame: Frame::empty(kind).map_err(|error| TransportError::Frame(error.to_string()))?,
            payload: writer.bytes,
        })
    }

    pub(super) fn parse<T: DeserializeOwned>(&self) -> Result<T, TransportError> {
        serde_json::from_slice(&self.payload)
            .map_err(|error| TransportError::Control(error.to_string()))
    }

    /// Include the actual binary header and all attached metadata. This is
    /// checked again after negotiation because a Merkle root adds header bytes.
    pub(super) fn fits_single_frame(&self) -> Result<bool, TransportError> {
        let header = self.header(self.payload.len())?;
        Ok(header.encoded_len().saturating_add(self.payload.len()) as u64 <= MAX_FRAME_SIZE)
    }

    fn header(&self, payload_len: usize) -> Result<FrameHeader, TransportError> {
        if !self.frame.payload.is_empty()
            || self
                .frame
                .header
                .extensions
                .contains_key(&CONTROL_FRAGMENT_EXTENSION)
        {
            return Err(TransportError::Frame(
                "invalid TCP control-message metadata envelope".into(),
            ));
        }
        let mut header = FrameHeader::new(
            self.frame.version(),
            self.frame.frame_type(),
            payload_len as u64,
        )
        .map_err(|error| TransportError::Frame(error.to_string()))?;
        header.extensions.clone_from(&self.frame.header.extensions);
        Ok(header)
    }

    fn wire_frame(&self, offset: usize, segmented: bool) -> Result<Frame, TransportError> {
        let remaining = self.payload.len().checked_sub(offset).ok_or_else(|| {
            TransportError::Frame("TCP control fragment offset is outside its payload".into())
        })?;
        let len = if segmented {
            remaining.min(CONTROL_FRAGMENT_BYTES)
        } else {
            remaining
        };
        let mut header = self.header(len)?;
        if segmented {
            header.extensions.insert(
                CONTROL_FRAGMENT_EXTENSION,
                FragmentRecord {
                    total: self.payload.len(),
                    offset,
                }
                .to_bytes()?,
            );
        }
        if header.encoded_len().saturating_add(len) as u64 > MAX_FRAME_SIZE {
            return Err(TransportError::Frame(
                "TCP control fragment exceeds the canonical frame limit".into(),
            ));
        }
        Ok(Frame {
            header,
            payload: self.payload[offset..offset + len].to_vec(),
        })
    }

    fn from_frame(mut frame: Frame) -> Result<Self, TransportError> {
        let payload = std::mem::take(&mut frame.payload);
        let mut header = FrameHeader::new(frame.version(), frame.frame_type(), 0)
            .map_err(|error| TransportError::Frame(error.to_string()))?;
        header.extensions = frame.header.extensions;
        frame.header = header;
        Ok(Self { frame, payload })
    }
}

/// serde writes through a strict cap rather than allocating an unbounded JSON
/// vector and checking its length afterwards. Capacity grows only with bytes
/// actually produced, and never above the aggregate admission ceiling.
#[derive(Default)]
struct BoundedJsonWriter {
    bytes: Vec<u8>,
    exceeded: bool,
}

impl Write for BoundedJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let Some(next) = self.bytes.len().checked_add(bytes.len()) else {
            self.exceeded = true;
            return Err(std::io::Error::other("control JSON size overflow"));
        };
        if next > MAX_CONTROL_BYTES {
            self.exceeded = true;
            return Err(std::io::Error::other(
                "control JSON exceeds admission limit",
            ));
        }
        grow_for_received_bytes(&mut self.bytes, next, MAX_CONTROL_BYTES)
            .map_err(std::io::Error::other)?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn grow_for_received_bytes(
    bytes: &mut Vec<u8>,
    next: usize,
    limit: usize,
) -> Result<(), std::collections::TryReserveError> {
    if next > bytes.capacity() {
        let capacity = next.next_power_of_two().min(limit);
        bytes.try_reserve_exact(capacity.saturating_sub(bytes.len()))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct FragmentRecord {
    total: usize,
    offset: usize,
}

impl FragmentRecord {
    fn to_bytes(self) -> Result<Vec<u8>, TransportError> {
        let total = u32::try_from(self.total)
            .map_err(|_| TransportError::Frame("TCP control total exceeds u32".into()))?;
        let offset = u32::try_from(self.offset)
            .map_err(|_| TransportError::Frame("TCP control offset exceeds u32".into()))?;
        let mut record = Vec::with_capacity(FRAGMENT_RECORD_BYTES);
        record.push(1);
        record.extend_from_slice(&total.to_be_bytes());
        record.extend_from_slice(&offset.to_be_bytes());
        Ok(record)
    }

    fn parse(bytes: &[u8]) -> Result<Self, TransportError> {
        if bytes.len() != FRAGMENT_RECORD_BYTES || bytes[0] != 1 {
            return Err(TransportError::Frame(
                "malformed or unsupported TCP control fragment".into(),
            ));
        }
        let total = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        let offset = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
        // At least two canonical fragments are required. This also excludes
        // empty totals and prevents a zero-length-fragment progress loop.
        if total <= CONTROL_FRAGMENT_BYTES || total > MAX_CONTROL_BYTES || offset >= total {
            return Err(TransportError::Frame(
                "TCP control fragment total or offset is outside its admission limit".into(),
            ));
        }
        Ok(Self { total, offset })
    }
}

fn control_kind(kind: FrameType) -> Result<&'static str, TransportError> {
    match kind {
        FrameType::ObjectManifest => Ok("ObjectManifest"),
        FrameType::ObjectRequest => Ok("ObjectRequest"),
        FrameType::Proof => Ok("Proof receipt"),
        _ => Err(TransportError::Frame(format!(
            "{kind:?} is not a segmentable TCP control message"
        ))),
    }
}

/// One message at a time: contiguous offsets and canonical fragment lengths
/// bound both bytes and frame count. No peer-declared total is preallocated.
struct ControlAssembly {
    expected: FrameType,
    negotiated: bool,
    total: Option<usize>,
    message: Option<ControlMessage>,
}

impl ControlAssembly {
    fn new(expected: FrameType, negotiated: bool) -> Result<Self, TransportError> {
        control_kind(expected)?;
        Ok(Self {
            expected,
            negotiated,
            total: None,
            message: None,
        })
    }

    fn push(&mut self, mut frame: Frame) -> Result<Option<ControlMessage>, TransportError> {
        if frame.frame_type() != self.expected {
            return Err(TransportError::Unexpected {
                got: frame.frame_type(),
                expected: control_kind(self.expected)?,
            });
        }
        if frame.version() != ProtocolVersion::CURRENT
            || frame.header.payload_length.value() != frame.payload.len() as u64
            || frame.encoded_len() as u64 > MAX_FRAME_SIZE
        {
            return Err(TransportError::Frame(
                "invalid TCP control wire-frame envelope".into(),
            ));
        }
        let fragment = frame.header.extensions.remove(&CONTROL_FRAGMENT_EXTENSION);
        let Some(fragment) = fragment else {
            if self.message.is_some() {
                return Err(TransportError::Frame(
                    "unsegmented frame interrupted a TCP control message".into(),
                ));
            }
            return ControlMessage::from_frame(frame).map(Some);
        };
        if !self.negotiated {
            return Err(TransportError::Frame(
                "TCP control fragment was sent without negotiation".into(),
            ));
        }
        let record = FragmentRecord::parse(&fragment)?;
        let received = self
            .message
            .as_ref()
            .map_or(0, |message| message.payload.len());
        if record.offset != received
            || self.total.is_some_and(|total| total != record.total)
            || frame.payload.len() != (record.total - record.offset).min(CONTROL_FRAGMENT_BYTES)
        {
            return Err(TransportError::Frame(
                "TCP control fragment has a noncontiguous offset, changed total, or invalid length"
                    .into(),
            ));
        }
        if let Some(message) = &mut self.message {
            if message.frame.version() != frame.version()
                || message.frame.header.extensions != frame.header.extensions
            {
                return Err(TransportError::Frame(
                    "TCP control fragment metadata changed within the message".into(),
                ));
            }
            let next = received + frame.payload.len();
            grow_for_received_bytes(&mut message.payload, next, record.total)
                .map_err(|error| TransportError::Frame(format!("control allocation: {error}")))?;
            message.payload.extend_from_slice(&frame.payload);
        } else {
            self.message = Some(ControlMessage::from_frame(frame)?);
            self.total = Some(record.total);
        }
        if self
            .message
            .as_ref()
            .is_some_and(|message| message.payload.len() == record.total)
        {
            return Ok(self.message.take());
        }
        Ok(None)
    }
}

impl<S> FrameTransport<S>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    /// Send one logical message. The caller applies its existing whole-control
    /// timeout and, for final proofs, its cancellation mask and stop grace.
    pub(super) async fn send_control(
        &mut self,
        message: &ControlMessage,
    ) -> Result<(), TransportError> {
        let segmented = !message.fits_single_frame()?;
        if segmented && !self.control_segments {
            return Err(TransportError::Frame(format!(
                "{:?} needs TCP control segmentation, but the peer did not negotiate it",
                message.frame.frame_type()
            )));
        }
        // Validate the full metadata envelope before writing any part. Every
        // later fragment has the same metadata and no larger payload.
        let first = message.wire_frame(0, segmented)?;
        self.send(&first).await?;
        if segmented {
            let mut offset = first.payload.len();
            while offset < message.payload.len() {
                let fragment = message.wire_frame(offset, true)?;
                offset += fragment.payload.len();
                self.send(&fragment).await?;
            }
        }
        Ok(())
    }

    /// Receive one logical message. EOF, interleaving and malformed fragments
    /// return an error without exposing any partially assembled JSON.
    pub(super) async fn recv_control(
        &mut self,
        expected: FrameType,
    ) -> Result<ControlMessage, TransportError> {
        let mut assembly = ControlAssembly::new(expected, self.control_segments)?;
        loop {
            let frame = self.recv().await?;
            if let Some(message) = assembly.push(frame)? {
                return Ok(message);
            }
        }
    }
}

#[cfg(test)]
include!("control_inline_tests.rs");
