//! Control messages over TCP: the shared segmentation, sent and received whole,
//! and the keep-alives of a receiver that still works on its disk.

use super::{FrameTransport, TransportError};
use crate::io::{AsyncReadExt, AsyncWriteExt};
use crate::net::atp::protocol::frames::{Frame, FrameType};
#[cfg(test)]
pub(super) use crate::net::atp::transport_common::control::{
    CONTROL_FRAGMENT_BYTES, CONTROL_FRAGMENT_EXTENSION,
};
use crate::net::atp::transport_common::control::{ControlAssembly, ControlError, not_negotiated};
pub(super) use crate::net::atp::transport_common::control::{
    ControlMessage, MAX_CONTROL_BYTES, accept, accepted, json_size, offer, preflight_proof,
    validate_frame_marker,
};
use std::time::Duration;

impl From<ControlError> for TransportError {
    fn from(error: ControlError) -> Self {
        match error {
            ControlError::Frame(reason) => Self::Frame(reason),
            ControlError::Control(reason) => Self::Control(reason),
            ControlError::Unexpected { got, expected } => Self::Unexpected { got, expected },
        }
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
            let kind = message.frame.frame_type();
            return Err(not_negotiated(kind, message.payload_len()).into());
        }
        // Validate the full metadata envelope before writing any part. Every
        // later fragment has the same metadata and no larger payload.
        let first = message.wire_frame(0, segmented)?;
        self.send(&first).await?;
        if segmented {
            let mut offset = first.payload.len();
            while offset < message.payload_len() {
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
