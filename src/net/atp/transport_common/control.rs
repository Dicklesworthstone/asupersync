//! Bounded, negotiated segmentation of ATP control messages.
//!
//! The canonical frame ceiling is unchanged. A logical JSON message may use
//! several ordinary frames only after both peers accept this exact profile.
//! Small messages keep their legacy wire bytes. Larger messages retain their
//! original frame type and repeat the same metadata on every fragment, so a
//! Merkle commitment cannot be detached from the payload it describes.
//!
//! TCP builds a [`ControlMessage`] and sends its fragments. QUIC and RaptorQ
//! hold a message as one [`Frame`], which may then be larger than a wire frame:
//! [`split`] cuts it up where it is sent, and [`ControlJoin`] puts it together
//! again where it is received. Signatures and commitments over the frame cover
//! the whole message that way.

use crate::net::atp::protocol::frames::{
    Frame, FrameHeader, FrameType, MAX_FRAME_SIZE, ProtocolVersion,
};
use serde::{Serialize, de::DeserializeOwned};
use std::io::Write;
use std::path::PathBuf;

pub(crate) const CONTROL_OFFER_EXTENSION: u16 = 0x0107;
pub(crate) const CONTROL_ACCEPT_EXTENSION: u16 = 0x0108;
pub(crate) const CONTROL_FRAGMENT_EXTENSION: u16 = 0x0109;

/// A logical control payload, independently bounded from each wire frame.
pub(crate) const MAX_CONTROL_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const CONTROL_FRAGMENT_BYTES: usize = 256 * 1024;

// Record version, log2(maximum aggregate bytes), log2(fragment bytes).
// This is a fixed profile, not an offer of arbitrary peer-selected limits.
const CAPABILITY: [u8; 3] = [1, 24, 18];
const FRAGMENT_RECORD_BYTES: usize = 9;

/// Why a control message cannot be sent or accepted. Each transport turns it
/// into its own error of the same kind.
#[derive(Debug)]
pub(crate) enum ControlError {
    Frame(String),
    Control(String),
    Unexpected {
        got: FrameType,
        expected: &'static str,
    },
}

pub(crate) fn offer(hello: &mut Frame) {
    hello
        .header
        .extensions
        .insert(CONTROL_OFFER_EXTENSION, CAPABILITY.to_vec());
}

/// Unknown offers leave the legacy path available. Only an exact supported
/// profile permits the sender to change the control framing.
pub(crate) fn accept(hello: &Frame, ack: &mut Frame) -> bool {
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

pub(crate) fn accepted(ack: &Frame) -> Result<bool, ControlError> {
    match ack.header.extensions.get(&CONTROL_ACCEPT_EXTENSION) {
        None => Ok(false),
        Some(bytes) if bytes.as_slice() == CAPABILITY => Ok(true),
        Some(_) => Err(ControlError::Frame(
            "malformed or unsupported control-segmentation acceptance".into(),
        )),
    }
}

/// For TCP, which joins a message only where it expects one: reject fragment
/// markers at the raw frame boundary too, so a marker on a handshake, data chunk
/// or completion cannot be silently ignored by another stage of the transfer
/// state machine. [`ControlJoin`] sees every frame and needs no such check.
pub(crate) fn validate_frame_marker(frame: &Frame, negotiated: bool) -> Result<(), ControlError> {
    let Some(record) = frame.header.extensions.get(&CONTROL_FRAGMENT_EXTENSION) else {
        return Ok(());
    };
    if !negotiated {
        return Err(ControlError::Frame(
            "control fragment was sent without negotiation".into(),
        ));
    }
    control_kind(frame.frame_type())?;
    if frame.frame_type() == FrameType::ObjectComplete {
        return Err(ControlError::Frame(
            "a completion over TCP is empty and has no fragments".into(),
        ));
    }
    FragmentRecord::parse(record)?;
    Ok(())
}

/// Whether one wire frame can carry `frame` with its actual header.
pub(crate) fn fits_wire_frame(frame: &Frame) -> bool {
    frame.encoded_len() as u64 <= MAX_FRAME_SIZE
}

/// What a user can do about a control message that is too large.
fn way_out(kind: FrameType) -> &'static str {
    match kind {
        FrameType::ObjectManifest => {
            "it lists every file, each with about 260 bytes: send fewer files at once"
        }
        FrameType::Proof => {
            "it names every file with its whole path: receive into a directory with a shorter \
             path, or send fewer files at once"
        }
        FrameType::ObjectComplete => {
            "it has a digest or two for every file: send fewer files at once"
        }
        _ => "send without delta",
    }
}

/// The refusal of a message larger than one frame, for a peer that takes no
/// fragments.
pub(crate) fn not_negotiated(kind: FrameType, bytes: usize) -> ControlError {
    ControlError::Frame(format!(
        "{kind:?} takes {bytes} bytes, more than the {MAX_FRAME_SIZE} of one frame, and the peer \
         did not negotiate control segmentation, like all releases up to 0.7.0; {}",
        way_out(kind)
    ))
}

/// The JSON of `value`, within what one logical message of this kind may hold:
/// one frame, or the aggregate limit for the kinds that can be segmented.
pub(crate) fn bounded_json<T: Serialize>(
    kind: FrameType,
    value: &T,
) -> Result<Vec<u8>, ControlError> {
    let (limit, advice) = if control_kind(kind).is_ok() {
        (MAX_CONTROL_BYTES, way_out(kind))
    } else {
        (MAX_FRAME_SIZE as usize, "it has to fit into one frame")
    };
    let mut writer = BoundedJsonWriter {
        bytes: Vec::new(),
        limit,
        exceeded: false,
    };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.bytes),
        Err(_) if writer.exceeded => Err(ControlError::Frame(format!(
            "{kind:?} JSON exceeds the {limit}-byte control-message limit; {advice}"
        ))),
        Err(error) => Err(ControlError::Control(error.to_string())),
    }
}

/// A logical message as one frame. Of the kinds that can be segmented it may be
/// larger than a wire frame; sending it splits it.
pub(crate) fn json_frame<T: Serialize>(kind: FrameType, value: &T) -> Result<Frame, ControlError> {
    let frame = Frame::new(ProtocolVersion::CURRENT, kind, bounded_json(kind, value)?)
        .map_err(|error| ControlError::Frame(error.to_string()))?;
    if control_kind(kind).is_err() && !fits_wire_frame(&frame) {
        return Err(ControlError::Frame(format!(
            "{kind:?} JSON frame encodes to {} bytes (max {MAX_FRAME_SIZE})",
            frame.encoded_len()
        )));
    }
    Ok(frame)
}

/// How many bytes `value` takes as JSON, without holding them.
pub(crate) fn json_size(value: &impl Serialize) -> Result<usize, ControlError> {
    #[derive(Default)]
    struct Counter(usize);

    impl Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(bytes.len())
                .ok_or_else(|| std::io::Error::other("JSON byte count overflow"))?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut size = Counter::default();
    serde_json::to_writer(&mut size, value)
        .map_err(|error| ControlError::Control(error.to_string()))?;
    Ok(size.0)
}

/// Checks that a message with `size` bytes of JSON can be sent later. `envelope`
/// is an empty frame with the metadata that goes along.
pub(crate) fn preflight(
    envelope: &Frame,
    size: usize,
    negotiated: bool,
) -> Result<(), ControlError> {
    let kind = envelope.frame_type();
    if size > MAX_CONTROL_BYTES {
        return Err(ControlError::Frame(format!(
            "{kind:?} JSON needs {size} bytes, more than the {MAX_CONTROL_BYTES}-byte \
             control-message limit; {}",
            way_out(kind)
        )));
    }
    let encoded = size.saturating_add(wire_header(envelope, size)?.encoded_len());
    if !negotiated && encoded as u64 > MAX_FRAME_SIZE {
        return Err(not_negotiated(kind, encoded));
    }
    Ok(())
}

/// Checks before any data is taken that the receiver will be able to confirm what
/// it is about to publish. The prefix of the destination repeats in every path of
/// the Proof, so the limit of the manifest does not bound it.
///
/// `proof` is the Proof without its `paths`, and `envelope` an empty frame with
/// the metadata that goes along. Nothing holds the whole list.
pub(crate) fn preflight_proof<E: From<ControlError>>(
    proof: &impl Serialize,
    paths: impl IntoIterator<Item = Result<PathBuf, E>>,
    envelope: &Frame,
    negotiated: bool,
) -> Result<(), E> {
    let mut size = json_size(proof)?;
    for (index, path) in paths.into_iter().enumerate() {
        let separator = usize::from(index != 0);
        size = json_size(&path?.display().to_string())?
            .checked_add(separator)
            .and_then(|path| size.checked_add(path))
            .ok_or_else(|| ControlError::Frame("Proof JSON byte count overflow".into()))?;
        if size > MAX_CONTROL_BYTES {
            return Err(E::from(ControlError::Frame(format!(
                "successful Proof JSON needs more than {MAX_CONTROL_BYTES} bytes; destination \
                 paths exceed the bounded control-message limit; {}",
                way_out(FrameType::Proof)
            ))));
        }
    }
    Ok(preflight(envelope, size, negotiated)?)
}

/// The wire frames of a message that does not fit one.
pub(crate) fn split(
    message: &Frame,
    negotiated: bool,
) -> Result<impl Iterator<Item = Result<Frame, ControlError>> + '_, ControlError> {
    let kind = message.frame_type();
    control_kind(kind)?;
    if !negotiated {
        return Err(not_negotiated(kind, message.encoded_len()));
    }
    if message.payload.len() > MAX_CONTROL_BYTES {
        return Err(ControlError::Frame(format!(
            "{kind:?} exceeds the {MAX_CONTROL_BYTES}-byte control-message limit; {}",
            way_out(kind)
        )));
    }
    // Every later fragment has the same metadata and no larger payload, so a
    // header that is too large fails here, before anything is sent.
    wire_frame(message, &message.payload, 0, true)?;
    Ok((0..message.payload.len())
        .step_by(CONTROL_FRAGMENT_BYTES)
        .map(|offset| wire_frame(message, &message.payload, offset, true)))
}

fn wire_header(envelope: &Frame, payload_len: usize) -> Result<FrameHeader, ControlError> {
    if envelope
        .header
        .extensions
        .contains_key(&CONTROL_FRAGMENT_EXTENSION)
    {
        return Err(ControlError::Frame(
            "invalid control-message metadata envelope".into(),
        ));
    }
    let mut header = FrameHeader::new(
        envelope.version(),
        envelope.frame_type(),
        payload_len as u64,
    )
    .map_err(|error| ControlError::Frame(error.to_string()))?;
    header.extensions.clone_from(&envelope.header.extensions);
    Ok(header)
}

/// The part of `payload` at `offset` with the metadata of `envelope`.
fn wire_frame(
    envelope: &Frame,
    payload: &[u8],
    offset: usize,
    segmented: bool,
) -> Result<Frame, ControlError> {
    let remaining = payload.len().checked_sub(offset).ok_or_else(|| {
        ControlError::Frame("control fragment offset is outside its payload".into())
    })?;
    let len = if segmented {
        remaining.min(CONTROL_FRAGMENT_BYTES)
    } else {
        remaining
    };
    let mut header = wire_header(envelope, len)?;
    if segmented {
        header.extensions.insert(
            CONTROL_FRAGMENT_EXTENSION,
            FragmentRecord {
                total: payload.len(),
                offset,
            }
            .to_bytes()?,
        );
    }
    if header.encoded_len().saturating_add(len) as u64 > MAX_FRAME_SIZE {
        return Err(ControlError::Frame(
            "control fragment exceeds the canonical frame limit".into(),
        ));
    }
    Ok(Frame {
        header,
        payload: payload[offset..offset + len].to_vec(),
    })
}

/// A bounded JSON payload and its empty frame metadata envelope.
///
/// Keeping the payload separate ensures that no oversized `Frame` is created,
/// even temporarily. Callers may attach negotiated Merkle metadata to `frame`;
/// only the bounded wire frames produced below are passed to the codec.
#[derive(Debug)]
pub(crate) struct ControlMessage {
    pub(crate) frame: Frame,
    payload: Vec<u8>,
}

impl ControlMessage {
    pub(crate) fn new<T: Serialize>(kind: FrameType, value: &T) -> Result<Self, ControlError> {
        control_kind(kind)?;
        Ok(Self {
            payload: bounded_json(kind, value)?,
            frame: Frame::empty(kind).map_err(|error| ControlError::Frame(error.to_string()))?,
        })
    }

    pub(crate) fn parse<T: DeserializeOwned>(&self) -> Result<T, ControlError> {
        serde_json::from_slice(&self.payload)
            .map_err(|error| ControlError::Control(error.to_string()))
    }

    pub(crate) fn payload_len(&self) -> usize {
        self.payload.len()
    }

    /// Include the actual binary header and all attached metadata. This is
    /// checked again after negotiation because a Merkle root adds header bytes.
    pub(crate) fn fits_single_frame(&self) -> Result<bool, ControlError> {
        let header = self.header(self.payload.len())?;
        Ok(header.encoded_len().saturating_add(self.payload.len()) as u64 <= MAX_FRAME_SIZE)
    }

    fn header(&self, payload_len: usize) -> Result<FrameHeader, ControlError> {
        if !self.frame.payload.is_empty() {
            return Err(ControlError::Frame(
                "invalid control-message metadata envelope".into(),
            ));
        }
        wire_header(&self.frame, payload_len)
    }

    pub(crate) fn wire_frame(&self, offset: usize, segmented: bool) -> Result<Frame, ControlError> {
        self.header(0)?;
        wire_frame(&self.frame, &self.payload, offset, segmented)
    }

    fn from_frame(mut frame: Frame) -> Result<Self, ControlError> {
        let payload = std::mem::take(&mut frame.payload);
        let mut header = FrameHeader::new(frame.version(), frame.frame_type(), 0)
            .map_err(|error| ControlError::Frame(error.to_string()))?;
        header.extensions = frame.header.extensions;
        frame.header = header;
        Ok(Self { frame, payload })
    }

    /// The message as one frame, which may be larger than a wire frame.
    fn into_frame(self) -> Result<Frame, ControlError> {
        Ok(Frame {
            header: self.header(self.payload.len())?,
            payload: self.payload,
        })
    }
}

/// serde writes through a strict cap rather than allocating an unbounded JSON
/// vector and checking its length afterwards. Capacity grows only with bytes
/// actually produced, and never above the aggregate admission ceiling.
struct BoundedJsonWriter {
    bytes: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl Write for BoundedJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let Some(next) = self.bytes.len().checked_add(bytes.len()) else {
            self.exceeded = true;
            return Err(std::io::Error::other("control JSON size overflow"));
        };
        if next > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other(
                "control JSON exceeds admission limit",
            ));
        }
        grow_for_received_bytes(&mut self.bytes, next, self.limit)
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
    fn to_bytes(self) -> Result<Vec<u8>, ControlError> {
        let total = u32::try_from(self.total)
            .map_err(|_| ControlError::Frame("control total exceeds u32".into()))?;
        let offset = u32::try_from(self.offset)
            .map_err(|_| ControlError::Frame("control offset exceeds u32".into()))?;
        let mut record = Vec::with_capacity(FRAGMENT_RECORD_BYTES);
        record.push(1);
        record.extend_from_slice(&total.to_be_bytes());
        record.extend_from_slice(&offset.to_be_bytes());
        Ok(record)
    }

    fn parse(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() != FRAGMENT_RECORD_BYTES || bytes[0] != 1 {
            return Err(ControlError::Frame(
                "malformed or unsupported control fragment".into(),
            ));
        }
        let total = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        let offset = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
        // At least two canonical fragments are required. This also excludes
        // empty totals and prevents a zero-length-fragment progress loop.
        if total <= CONTROL_FRAGMENT_BYTES || total > MAX_CONTROL_BYTES || offset >= total {
            return Err(ControlError::Frame(
                "control fragment total or offset is outside its admission limit".into(),
            ));
        }
        Ok(Self { total, offset })
    }
}

fn control_kind(kind: FrameType) -> Result<&'static str, ControlError> {
    match kind {
        FrameType::ObjectManifest => Ok("ObjectManifest"),
        FrameType::ObjectRequest => Ok("ObjectRequest"),
        // RaptorQ over its control stream repeats the digests of all files here.
        FrameType::ObjectComplete => Ok("ObjectComplete"),
        FrameType::Proof => Ok("Proof receipt"),
        _ => Err(ControlError::Frame(format!(
            "{kind:?} is not a segmentable control message"
        ))),
    }
}

/// One message at a time: contiguous offsets and canonical fragment lengths
/// bound both bytes and frame count. No peer-declared total is preallocated.
pub(crate) struct ControlAssembly {
    expected: FrameType,
    negotiated: bool,
    total: Option<usize>,
    message: Option<ControlMessage>,
}

impl ControlAssembly {
    pub(crate) fn new(expected: FrameType, negotiated: bool) -> Result<Self, ControlError> {
        control_kind(expected)?;
        Ok(Self {
            expected,
            negotiated,
            total: None,
            message: None,
        })
    }

    pub(crate) fn push(
        &mut self,
        mut frame: Frame,
    ) -> Result<Option<ControlMessage>, ControlError> {
        if frame.frame_type() != self.expected {
            return Err(ControlError::Unexpected {
                got: frame.frame_type(),
                expected: control_kind(self.expected)?,
            });
        }
        if frame.version() != ProtocolVersion::CURRENT
            || frame.header.payload_length.value() != frame.payload.len() as u64
            || !fits_wire_frame(&frame)
        {
            return Err(ControlError::Frame(
                "invalid control wire-frame envelope".into(),
            ));
        }
        let fragment = frame.header.extensions.remove(&CONTROL_FRAGMENT_EXTENSION);
        let Some(fragment) = fragment else {
            if self.message.is_some() {
                return Err(ControlError::Frame(
                    "unsegmented frame interrupted a control message".into(),
                ));
            }
            return ControlMessage::from_frame(frame).map(Some);
        };
        if !self.negotiated {
            return Err(ControlError::Frame(
                "control fragment was sent without negotiation".into(),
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
            return Err(ControlError::Frame(
                "control fragment has a noncontiguous offset, changed total, or invalid length"
                    .into(),
            ));
        }
        if let Some(message) = &mut self.message {
            if message.frame.version() != frame.version()
                || message.frame.header.extensions != frame.header.extensions
            {
                return Err(ControlError::Frame(
                    "control fragment metadata changed within the message".into(),
                ));
            }
            let next = received + frame.payload.len();
            grow_for_received_bytes(&mut message.payload, next, record.total)
                .map_err(|error| ControlError::Frame(format!("control allocation: {error}")))?;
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

/// Joins the fragments of a message where a transport reads its frames. Every
/// other frame passes through, but none may come between two fragments.
#[derive(Default)]
pub(crate) struct ControlJoin {
    /// Set once both peers accepted the profile.
    pub(crate) negotiated: bool,
    open: Option<ControlAssembly>,
}

impl ControlJoin {
    /// The next logical frame, or `None` if `frame` left its message incomplete.
    pub(crate) fn push(&mut self, frame: Frame) -> Result<Option<Frame>, ControlError> {
        let fragment = frame
            .header
            .extensions
            .contains_key(&CONTROL_FRAGMENT_EXTENSION);
        if self.open.is_none() && !fragment {
            return Ok(Some(frame));
        }
        let mut assembly = match self.open.take() {
            Some(assembly) => assembly,
            None => ControlAssembly::new(frame.frame_type(), self.negotiated)?,
        };
        if let Some(message) = assembly.push(frame)? {
            return message.into_frame().map(Some);
        }
        self.open = Some(assembly);
        Ok(None)
    }

    /// Whether the peer owes the rest of a message. The end of its stream is then an error.
    pub(crate) fn is_open(&self) -> bool {
        self.open.is_some()
    }
}

#[cfg(test)]
include!("control_inline_tests.rs");
