//! Experimental: used only by `asupersync atp relay`, `mailbox` and `swarm`, and by the
//! experimental clients in `atp::adapter::live`. Open defects: `asupersync-bi2462.193`.
//!
//! Joint authenticated encryption for ATP control (TCP) and data (UDP symbols)
//! transports under one authenticated session (FrankenOS UCR-34).
//!
//! # Security Design & Crypto Provider Contract
//!
//! - **Supported crypto providers (pure-Rust, audited RustCrypto crates enabled
//!   under `asupersync`'s default `service-protocols` feature):**
//!   - [`TransportCipherSuite::ChaCha20Poly1305`] (RFC 8439, 256-bit key,
//!     96-bit nonce, 128-bit Poly1305 tag via `chacha20poly1305`).
//!   - [`TransportCipherSuite::Aes256Gcm`] (NIST SP 800-38D, 256-bit key,
//!     96-bit nonce, 128-bit GHASH tag via `aes_gcm`).
//!   - HKDF-SHA256 (`hmac` + `sha2`) for epoch key derivation and rekeying.
//! - **No unprotected downgrade:** [`TransportProtectionPolicy::negotiate`]
//!   accepts ONLY an explicit AEAD cipher suite and rejects plaintext/MAC-only
//!   or mismatched offers with [`TransportCryptoError::UnprotectedDowngradeDenied`].
//! - **Key separation (4 independent subkeys + 4 independent 96-bit IV bases
//!   per key epoch):**
//!   1. `PRK = HMAC-SHA256(salt = "ATP-UCR34-SALT-V1" || session_id || version_be, ikm = root_secret)`
//!   2. Epoch secret ratchet: `epoch_prk(0) = PRK`,
//!      `epoch_prk(e + 1) = HMAC-SHA256(epoch_prk(e), "ATP-UCR34-REKEY-V1" || (e + 1)_be || session_id)`
//!   3. For each `(channel, direction)` in
//!      `{TcpControl, UdpSymbols} x {InitiatorToResponder, ResponderToInitiator}`,
//!      derive `(key[32], iv_base[12])` via HKDF-Expand with info:
//!      `"ATP-UCR34-SUBKEY-V1" || epoch_be || channel_u8 || direction_u8 || version_be || suite_u8 || len(transfer_id)_be || transfer_id`.
//!   Because every `(session, transfer, version, epoch, channel, direction)` tuple
//!   yields a cryptographically independent key and IV base, cross-session,
//!   cross-transfer, cross-channel, cross-direction, and cross-epoch substitution
//!   all fail AEAD verification before any plaintext is released.
//! - **Nonce uniqueness:** Each outgoing record on a `(channel, direction, epoch)`
//!   lane increments a strictly monotonic 64-bit counter `seq` bounded by
//!   `max_records_per_epoch`. The 96-bit AEAD nonce is
//!   `iv_base XOR (epoch_u32_be || seq_u64_be)`. When `seq == max_records_per_epoch`,
//!   encryption fails closed with [`TransportCryptoError::KeyExpired`] until
//!   [`JointTransportSession::rekey`] advances the epoch.
//! - **Associated data (AAD) binding:** Every AEAD operation authenticates
//!   `"ATP-UCR34-AAD-V1" || negotiated_version || suite || channel || direction || epoch || seq || session_id || transfer_id || payload_kind`.
//! - **Replay handling:**
//!   - [`TransportChannel::TcpControl`]: strict monotonically increasing order
//!     (`seq == expected_seq`); duplicates, out-of-order frames, or replayed
//!     frames fail closed with [`TransportCryptoError::ReplayDetected`].
//!   - [`TransportChannel::UdpSymbols`]: RFC 6479 128-bit sliding anti-replay
//!     window accepting out-of-order datagrams within the window while rejecting
//!     duplicates and too-old packets. Crucially, the replay window advances ONLY
//!     AFTER AEAD authentication succeeds, preventing unauthenticated window
//!     poisoning.
//! - **Rekey & shutdown:** [`JointTransportSession::rekey`] derives fresh
//!   directional subkeys, raises `min_accepted_epoch`, and explicitly zeroes the
//!   retired epoch's key material. [`JointTransportSession::shutdown`] zeroes all
//!   live keys, IV bases, and root PRK immediately and rejects any subsequent
//!   encrypt/decrypt with [`TransportCryptoError::SessionClosed`].
//! - **Fresh keys are up to the caller:** two sessions with the same root key,
//!   session ID, transfer ID, version and suite have the same keys and nonces.
//!   Until `br-asupersync-bi2462.193` changes that, a session ID must never be
//!   used a second time, not even to resume the same transfer.
//! - **Objects without a session:** relay, mailbox and swarm seal for a
//!   recipient who is not there. `seal_object` mixes 32 random bytes into the
//!   key of each object and sends them in its header.
//! - **Evidence hygiene:** [`SessionRootKey`], subkeys, and session diagnostics
//!   never print keys, sensitive paths, or plaintext payloads in `Debug`/`Display`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce as AesNonce, Tag as AesTag};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, Tag as ChaChaTag};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Wire magic header on every UCR-34 protected packet (`"AT34"`).
pub const PROTECTED_PACKET_MAGIC: [u8; 4] = *b"AT34";
/// Current protocol version for joint TCP-control + UDP-symbol AEAD sessions.
pub const ATP_JOINT_CRYPTO_VERSION_V1: u32 = 1;
/// AEAD authentication tag length in bytes (128 bits for both supported suites).
pub const AEAD_TAG_LEN: usize = 16;
/// AEAD nonce length in bytes (96 bits).
pub const AEAD_NONCE_LEN: usize = 12;
/// Fixed header length before `ciphertext || tag`.
pub const PROTECTED_HEADER_LEN: usize = 4 + 4 + 1 + 1 + 1 + 1 + 4 + 8 + 16 + 4;
/// Default sliding anti-replay window size for UDP symbol datagrams.
pub const UDP_REPLAY_WINDOW_BITS: u64 = 128;

/// Supported AEAD cipher suites for joint ATP transport protection.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
#[repr(u8)]
pub enum TransportCipherSuite {
    /// ChaCha20-Poly1305 (RFC 8439).
    ChaCha20Poly1305 = 1,
    /// AES-256-GCM (NIST SP 800-38D).
    Aes256Gcm = 2,
}

impl TransportCipherSuite {
    /// Parse wire tag into a supported AEAD suite (rejects 0 / unprotected).
    pub fn from_wire(tag: u8) -> Result<Self, TransportCryptoError> {
        match tag {
            1 => Ok(Self::ChaCha20Poly1305),
            2 => Ok(Self::Aes256Gcm),
            0 => Err(TransportCryptoError::UnprotectedDowngradeDenied(
                "wire suite 0 (unprotected) is forbidden".to_owned(),
            )),
            other => Err(TransportCryptoError::UnprotectedDowngradeDenied(format!(
                "unsupported or downgrade cipher suite tag {other}"
            ))),
        }
    }

    /// Stable wire tag.
    #[must_use]
    pub const fn wire_tag(self) -> u8 {
        self as u8
    }
}

/// Transport channel bound into both HKDF key derivation and AEAD AAD.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
#[repr(u8)]
pub enum TransportChannel {
    /// Reliable TCP control plane (handshake, manifest, rekey, receipt).
    TcpControl = 1,
    /// Unreliable UDP data plane (RaptorQ / chunked data symbols).
    UdpSymbols = 2,
}

impl TransportChannel {
    fn from_wire(tag: u8) -> Result<Self, TransportCryptoError> {
        match tag {
            1 => Ok(Self::TcpControl),
            2 => Ok(Self::UdpSymbols),
            other => Err(TransportCryptoError::MalformedPacket(format!(
                "invalid transport channel tag {other}"
            ))),
        }
    }
}

/// Peer direction bound into both HKDF key derivation and AEAD AAD.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash)]
#[repr(u8)]
pub enum TrafficDirection {
    /// Sender / initiator -> receiver / responder.
    InitiatorToResponder = 1,
    /// Receiver / responder -> sender / initiator.
    ResponderToInitiator = 2,
}

impl TrafficDirection {
    fn from_wire(tag: u8) -> Result<Self, TransportCryptoError> {
        match tag {
            1 => Ok(Self::InitiatorToResponder),
            2 => Ok(Self::ResponderToInitiator),
            other => Err(TransportCryptoError::MalformedPacket(format!(
                "invalid traffic direction tag {other}"
            ))),
        }
    }
}

/// Logical role of one endpoint in the authenticated session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRole {
    /// Session initiator (typically sender).
    Initiator,
    /// Session responder (typically receiver).
    Responder,
}

impl SessionRole {
    /// Direction for packets sent by this role.
    #[must_use]
    pub const fn send_direction(self) -> TrafficDirection {
        match self {
            Self::Initiator => TrafficDirection::InitiatorToResponder,
            Self::Responder => TrafficDirection::ResponderToInitiator,
        }
    }

    /// Direction for packets received by this role.
    #[must_use]
    pub const fn recv_direction(self) -> TrafficDirection {
        match self {
            Self::Initiator => TrafficDirection::ResponderToInitiator,
            Self::Responder => TrafficDirection::InitiatorToResponder,
        }
    }
}

/// Typed payload kind authenticated inside the AEAD header/AAD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ProtectedPayloadKind {
    /// Control-channel session manifest (transfers total chunks & expected SHA-256).
    ControlManifest = 1,
    /// Control-channel rekey notice advancing epoch.
    ControlRekey = 2,
    /// Control-channel end-of-transfer notification.
    ControlComplete = 3,
    /// Control-channel authenticated receipt after integrity verification.
    ControlReceipt = 4,
    /// Data-channel chunk/symbol payload.
    DataSymbol = 5,
    /// Opaque application control message.
    ControlCustom = 6,
}

impl ProtectedPayloadKind {
    fn from_wire(tag: u8) -> Result<Self, TransportCryptoError> {
        match tag {
            1 => Ok(Self::ControlManifest),
            2 => Ok(Self::ControlRekey),
            3 => Ok(Self::ControlComplete),
            4 => Ok(Self::ControlReceipt),
            5 => Ok(Self::DataSymbol),
            6 => Ok(Self::ControlCustom),
            other => Err(TransportCryptoError::MalformedPacket(format!(
                "invalid payload kind {other}"
            ))),
        }
    }

    fn expected_channel(self) -> TransportChannel {
        match self {
            Self::DataSymbol => TransportChannel::UdpSymbols,
            Self::ControlManifest
            | Self::ControlRekey
            | Self::ControlComplete
            | Self::ControlReceipt
            | Self::ControlCustom => TransportChannel::TcpControl,
        }
    }
}

/// Explicit protection policy refusing any unprotected downgrade.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportProtectionPolicy {
    /// Required AEAD cipher suite.
    pub required_suite: TransportCipherSuite,
    /// Allowed protocol version range (inclusive).
    pub min_version: u32,
    /// Maximum supported protocol version (inclusive).
    pub max_version: u32,
    /// Maximum outgoing records permitted per `(channel, direction, epoch)`
    /// before key expiry forces an explicit rekey.
    pub max_records_per_epoch: u64,
    /// Maximum protected payload bytes per packet.
    pub max_packet_payload_bytes: usize,
}

impl Default for TransportProtectionPolicy {
    fn default() -> Self {
        Self {
            required_suite: TransportCipherSuite::ChaCha20Poly1305,
            min_version: ATP_JOINT_CRYPTO_VERSION_V1,
            max_version: ATP_JOINT_CRYPTO_VERSION_V1,
            max_records_per_epoch: 1 << 20,
            max_packet_payload_bytes: 64 * 1024,
        }
    }
}

impl TransportProtectionPolicy {
    /// Negotiate version and suite strictly — any `None` / unprotected offer
    /// or version outside `[min_version, max_version]` fails closed.
    pub fn negotiate(
        &self,
        offered_version: u32,
        offered_suite: Option<TransportCipherSuite>,
    ) -> Result<(u32, TransportCipherSuite), TransportCryptoError> {
        let Some(suite) = offered_suite else {
            return Err(TransportCryptoError::UnprotectedDowngradeDenied(
                "peer offered unprotected/plaintext transport".to_owned(),
            ));
        };
        if suite != self.required_suite {
            return Err(TransportCryptoError::UnprotectedDowngradeDenied(format!(
                "peer offered suite {suite:?}, policy requires {:?}",
                self.required_suite
            )));
        }
        if offered_version < self.min_version || offered_version > self.max_version {
            return Err(TransportCryptoError::VersionMismatch {
                offered: offered_version,
                min: self.min_version,
                max: self.max_version,
            });
        }
        if self.max_records_per_epoch == 0 {
            return Err(TransportCryptoError::InvalidConfiguration(
                "max_records_per_epoch must be >= 1",
            ));
        }
        Ok((offered_version, suite))
    }
}

/// Redacted 32-byte shared authenticated session root secret.
///
/// Explicitly zeroes its bytes on `Drop` and redacts `Debug` output so keys
/// never leak into logs or failure evidence.
#[derive(Clone)]
pub struct SessionRootKey([u8; 32]);

impl SessionRootKey {
    /// Wrap a 32-byte authenticated session secret (e.g. exported from TLS 1.3
    /// / mutual-auth handshake). Rejects the all-zero key.
    pub fn new(bytes: [u8; 32]) -> Result<Self, TransportCryptoError> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(TransportCryptoError::InvalidConfiguration(
                "all-zero session root key is forbidden",
            ));
        }
        Ok(Self(bytes))
    }
}

impl fmt::Debug for SessionRootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionRootKey(<redacted>)")
    }
}

impl Drop for SessionRootKey {
    fn drop(&mut self) {
        zero_bytes(&mut self.0);
    }
}

/// Typed failures for joint ATP transport authenticated encryption.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransportCryptoError {
    /// Invalid configuration or key material.
    InvalidConfiguration(&'static str),
    /// Peer requested or sent an unprotected/plaintext or mismatched suite.
    UnprotectedDowngradeDenied(String),
    /// Negotiated protocol version outside allowed range or mismatched in header.
    VersionMismatch {
        /// Offered or received version.
        offered: u32,
        /// Minimum allowed version.
        min: u32,
        /// Maximum allowed version.
        max: u32,
    },
    /// Wire packet truncated or structurally malformed.
    MalformedPacket(String),
    /// Session or transfer binding mismatch (cross-session / cross-transfer).
    SessionBindingMismatch(String),
    /// Channel or direction mismatch (cross-channel / reflection attempt).
    ChannelDirectionMismatch(String),
    /// AEAD tag verification failed (tampered ciphertext, header, or wrong key).
    AuthenticationFailed,
    /// Duplicate, out-of-window, or out-of-order replay detected.
    ReplayDetected {
        /// Channel where replay occurred.
        channel: TransportChannel,
        /// Sequence number rejected.
        sequence: u64,
    },
    /// Key epoch expired (outgoing counter limit reached or retired epoch received).
    KeyExpired {
        /// Expired epoch number.
        epoch: u32,
    },
    /// Session was shut down and its keys were zeroized.
    SessionClosed,
    /// Transfer payload integrity mismatch against authenticated manifest.
    IntegrityMismatch,
    /// The operating system gave no random bytes, so nothing was sealed.
    NoRandomBytes(String),
    /// Underlying socket I/O error.
    Io(String),
}

impl fmt::Display for TransportCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(msg) => write!(f, "invalid transport crypto config: {msg}"),
            Self::UnprotectedDowngradeDenied(msg) => {
                write!(f, "unprotected downgrade denied: {msg}")
            }
            Self::VersionMismatch { offered, min, max } => {
                write!(f, "version {offered} outside allowed [{min}, {max}]")
            }
            Self::MalformedPacket(msg) => write!(f, "malformed protected packet: {msg}"),
            Self::SessionBindingMismatch(msg) => write!(f, "session binding mismatch: {msg}"),
            Self::ChannelDirectionMismatch(msg) => {
                write!(f, "channel/direction mismatch: {msg}")
            }
            Self::AuthenticationFailed => f.write_str("AEAD authentication failed"),
            Self::ReplayDetected { channel, sequence } => {
                write!(f, "replay detected on {channel:?} at sequence {sequence}")
            }
            Self::KeyExpired { epoch } => write!(f, "key epoch {epoch} expired"),
            Self::SessionClosed => f.write_str("transport crypto session is closed"),
            Self::IntegrityMismatch => f.write_str("transfer digest mismatch against manifest"),
            Self::NoRandomBytes(msg) => write!(f, "no random bytes: {msg}"),
            Self::Io(msg) => write!(f, "transport I/O error: {msg}"),
        }
    }
}

impl std::error::Error for TransportCryptoError {}

/// Immutable session identity bound across both TCP control and UDP symbols.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedSessionIdentity {
    /// 128-bit session identifier, which the caller must never use twice.
    pub session_id: [u8; 16],
    /// Transfer identifier bound into both key derivation and AAD.
    pub transfer_id: String,
    /// Negotiated protocol version.
    pub negotiated_version: u32,
    /// Negotiated AEAD cipher suite.
    pub suite: TransportCipherSuite,
}

/// Wire-encoded protected packet sent over either TCP control or UDP symbols.
#[derive(Clone, Eq, PartialEq)]
pub struct ProtectedWirePacket {
    /// Negotiated protocol version.
    pub version: u32,
    /// Negotiated AEAD suite tag.
    pub suite: TransportCipherSuite,
    /// Channel (`TcpControl` or `UdpSymbols`).
    pub channel: TransportChannel,
    /// Traffic direction.
    pub direction: TrafficDirection,
    /// Typed payload kind.
    pub payload_kind: ProtectedPayloadKind,
    /// Key epoch used to protect this packet.
    pub key_epoch: u32,
    /// Per-(channel, direction, epoch) monotonic sequence number.
    pub sequence: u64,
    /// Bound session identifier.
    pub session_id: [u8; 16],
    /// AEAD ciphertext bytes (same length as plaintext).
    pub ciphertext: Vec<u8>,
    /// 16-byte AEAD authentication tag.
    pub auth_tag: [u8; AEAD_TAG_LEN],
}

impl fmt::Debug for ProtectedWirePacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectedWirePacket")
            .field("version", &self.version)
            .field("suite", &self.suite)
            .field("channel", &self.channel)
            .field("direction", &self.direction)
            .field("payload_kind", &self.payload_kind)
            .field("key_epoch", &self.key_epoch)
            .field("sequence", &self.sequence)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl ProtectedWirePacket {
    /// Serialize to canonical big-endian wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(PROTECTED_HEADER_LEN + self.ciphertext.len() + AEAD_TAG_LEN);
        out.extend_from_slice(&PROTECTED_PACKET_MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(self.suite.wire_tag());
        out.push(self.channel as u8);
        out.push(self.direction as u8);
        out.push(self.payload_kind as u8);
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.auth_tag);
        out
    }

    /// Parse canonical wire bytes, rejecting truncated or downgraded frames.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, TransportCryptoError> {
        if raw.len() < PROTECTED_HEADER_LEN + AEAD_TAG_LEN {
            return Err(TransportCryptoError::MalformedPacket(
                "packet shorter than minimum protected frame".to_owned(),
            ));
        }
        if raw[0..4] != PROTECTED_PACKET_MAGIC {
            return Err(TransportCryptoError::UnprotectedDowngradeDenied(
                "missing AT34 protected packet magic (possible plaintext downgrade)".to_owned(),
            ));
        }
        let version = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let suite = TransportCipherSuite::from_wire(raw[8])?;
        let channel = TransportChannel::from_wire(raw[9])?;
        let direction = TrafficDirection::from_wire(raw[10])?;
        let payload_kind = ProtectedPayloadKind::from_wire(raw[11])?;
        let key_epoch = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let sequence = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&raw[24..40]);
        let ct_len = u32::from_be_bytes([raw[40], raw[41], raw[42], raw[43]]) as usize;
        let expected_len = PROTECTED_HEADER_LEN
            .checked_add(ct_len)
            .and_then(|n| n.checked_add(AEAD_TAG_LEN))
            .ok_or_else(|| TransportCryptoError::MalformedPacket("length overflow".to_owned()))?;
        if raw.len() != expected_len {
            return Err(TransportCryptoError::MalformedPacket(format!(
                "length mismatch: expected {expected_len}, got {}",
                raw.len()
            )));
        }
        let ciphertext = raw[PROTECTED_HEADER_LEN..PROTECTED_HEADER_LEN + ct_len].to_vec();
        let mut auth_tag = [0u8; AEAD_TAG_LEN];
        auth_tag.copy_from_slice(&raw[PROTECTED_HEADER_LEN + ct_len..]);
        Ok(Self {
            version,
            suite,
            channel,
            direction,
            payload_kind,
            key_epoch,
            sequence,
            session_id,
            ciphertext,
            auth_tag,
        })
    }
}

/// RFC 6479 128-bit sliding anti-replay window for UDP symbol datagrams.
#[derive(Clone, Debug, Default)]
struct SlidingReplayWindow {
    initialized: bool,
    highest_seq: u64,
    bitmap: u128,
}

impl SlidingReplayWindow {
    fn check(&self, seq: u64) -> Result<(), TransportCryptoError> {
        if !self.initialized {
            return Ok(());
        }
        if seq > self.highest_seq {
            return Ok(());
        }
        let diff = self.highest_seq - seq;
        if diff >= UDP_REPLAY_WINDOW_BITS {
            return Err(TransportCryptoError::ReplayDetected {
                channel: TransportChannel::UdpSymbols,
                sequence: seq,
            });
        }
        if (self.bitmap & (1u128 << diff)) != 0 {
            return Err(TransportCryptoError::ReplayDetected {
                channel: TransportChannel::UdpSymbols,
                sequence: seq,
            });
        }
        Ok(())
    }

    fn commit(&mut self, seq: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1u128;
            return;
        }
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= UDP_REPLAY_WINDOW_BITS {
                self.bitmap = 1u128;
            } else {
                self.bitmap = (self.bitmap << shift) | 1u128;
            }
            self.highest_seq = seq;
        } else {
            let diff = self.highest_seq - seq;
            if diff < UDP_REPLAY_WINDOW_BITS {
                self.bitmap |= 1u128 << diff;
            }
        }
    }
}

struct SubkeyMaterial {
    key: [u8; 32],
    iv_base: [u8; AEAD_NONCE_LEN],
}

impl Drop for SubkeyMaterial {
    fn drop(&mut self) {
        zero_bytes(&mut self.key);
        zero_bytes(&mut self.iv_base);
    }
}

struct EpochKeyBundle {
    tcp_init_to_resp: SubkeyMaterial,
    tcp_resp_to_init: SubkeyMaterial,
    udp_init_to_resp: SubkeyMaterial,
    udp_resp_to_init: SubkeyMaterial,
    send_seq_tcp: u64,
    send_seq_udp: u64,
    recv_expected_tcp: u64,
    recv_udp_window: SlidingReplayWindow,
}

impl EpochKeyBundle {
    fn subkey(&self, channel: TransportChannel, direction: TrafficDirection) -> &SubkeyMaterial {
        match (channel, direction) {
            (TransportChannel::TcpControl, TrafficDirection::InitiatorToResponder) => {
                &self.tcp_init_to_resp
            }
            (TransportChannel::TcpControl, TrafficDirection::ResponderToInitiator) => {
                &self.tcp_resp_to_init
            }
            (TransportChannel::UdpSymbols, TrafficDirection::InitiatorToResponder) => {
                &self.udp_init_to_resp
            }
            (TransportChannel::UdpSymbols, TrafficDirection::ResponderToInitiator) => {
                &self.udp_resp_to_init
            }
        }
    }
}

/// Telemetry counters kept strictly free of keys, sensitive paths, and payloads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SessionCryptoStats {
    /// Protected TCP control packets sent.
    pub control_sent: u64,
    /// Authenticated TCP control packets accepted.
    pub control_received: u64,
    /// Protected UDP symbol packets sent.
    pub symbols_sent: u64,
    /// Authenticated UDP symbol packets accepted.
    pub symbols_received: u64,
    /// Packets rejected for AEAD authentication failure.
    pub auth_failures: u64,
    /// Packets rejected for replay or duplicate sequence.
    pub replay_rejections: u64,
    /// Packets rejected for expired key epoch.
    pub expired_key_rejections: u64,
    /// Packets rejected for cross-session/channel/version binding mismatch.
    pub binding_rejections: u64,
    /// Total explicit rekeys completed.
    pub rekey_count: u64,
}

/// Authenticated joint TCP-control + UDP-symbol cryptographic session.
///
/// **Experimental:** see the [module](crate::net::atp::crypto::transport_session).
pub struct JointTransportSession {
    role: SessionRole,
    identity: AuthenticatedSessionIdentity,
    policy: TransportProtectionPolicy,
    epoch_prk: [u8; 32],
    current_epoch: u32,
    min_accepted_epoch: u32,
    epochs: BTreeMap<u32, EpochKeyBundle>,
    closed: bool,
    stats: SessionCryptoStats,
}

impl fmt::Debug for JointTransportSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JointTransportSession")
            .field("role", &self.role)
            .field("negotiated_version", &self.identity.negotiated_version)
            .field("suite", &self.identity.suite)
            .field("current_epoch", &self.current_epoch)
            .field("min_accepted_epoch", &self.min_accepted_epoch)
            .field("closed", &self.closed)
            .field("stats", &self.stats)
            .finish()
    }
}

impl Drop for JointTransportSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl JointTransportSession {
    /// Establish one side of a joint TCP+UDP AEAD session after strict policy
    /// negotiation (rejects unprotected downgrade and empty transfer IDs).
    ///
    /// `session_id` must be new for every session under one root key: with the same arguments
    /// the keys and nonces of an earlier session come back.
    pub fn establish(
        role: SessionRole,
        session_id: [u8; 16],
        transfer_id: impl Into<String>,
        offered_version: u32,
        offered_suite: Option<TransportCipherSuite>,
        policy: TransportProtectionPolicy,
        root_key: &SessionRootKey,
    ) -> Result<Self, TransportCryptoError> {
        let transfer_id = transfer_id.into();
        if transfer_id.trim().is_empty() || transfer_id.len() > 256 {
            return Err(TransportCryptoError::InvalidConfiguration(
                "transfer_id must be 1..=256 bytes",
            ));
        }
        let (negotiated_version, suite) = policy.negotiate(offered_version, offered_suite)?;
        let identity = AuthenticatedSessionIdentity {
            session_id,
            transfer_id,
            negotiated_version,
            suite,
        };
        let epoch_prk = derive_initial_prk(&identity, &root_key.0);
        let bundle = derive_epoch_bundle(&identity, &epoch_prk, 0);
        let mut epochs = BTreeMap::new();
        epochs.insert(0, bundle);
        Ok(Self {
            role,
            identity,
            policy,
            epoch_prk,
            current_epoch: 0,
            min_accepted_epoch: 0,
            epochs,
            closed: false,
            stats: SessionCryptoStats::default(),
        })
    }

    /// Borrow session identity metadata (contains no secrets).
    #[must_use]
    pub const fn identity(&self) -> &AuthenticatedSessionIdentity {
        &self.identity
    }

    /// Active sending key epoch.
    #[must_use]
    pub const fn current_epoch(&self) -> u32 {
        self.current_epoch
    }

    /// Whether the session has been shut down and zeroized.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Current sanitized security/packet statistics.
    #[must_use]
    pub const fn stats(&self) -> SessionCryptoStats {
        self.stats
    }

    /// Advance the session to the next key epoch via HKDF ratcheting, optionally
    /// expiring previous epochs immediately (`expire_previous = true` drops and
    /// zeroes all older epoch key material).
    pub fn rekey(&mut self, expire_previous: bool) -> Result<u32, TransportCryptoError> {
        if self.closed {
            return Err(TransportCryptoError::SessionClosed);
        }
        let next_epoch =
            self.current_epoch
                .checked_add(1)
                .ok_or(TransportCryptoError::KeyExpired {
                    epoch: self.current_epoch,
                })?;
        let next_prk = ratchet_epoch_prk(&self.epoch_prk, &self.identity, next_epoch);
        zero_bytes(&mut self.epoch_prk);
        self.epoch_prk = next_prk;
        let bundle = derive_epoch_bundle(&self.identity, &self.epoch_prk, next_epoch);
        self.epochs.insert(next_epoch, bundle);
        self.current_epoch = next_epoch;
        if expire_previous {
            self.min_accepted_epoch = next_epoch;
            let stale: Vec<u32> = self
                .epochs
                .keys()
                .copied()
                .filter(|&e| e < next_epoch)
                .collect();
            for e in stale {
                self.epochs.remove(&e); // Drop zeroes retired SubkeyMaterial
            }
        }
        self.stats.rekey_count += 1;
        Ok(next_epoch)
    }

    /// Seal an authenticated `ControlRekey` control packet under the **current**
    /// key epoch so the peer can verify it before ratcheting, then immediately
    /// advance the local session to `current_epoch + 1`.
    pub fn seal_rekey_and_advance(
        &mut self,
        expire_previous: bool,
    ) -> Result<(u32, ProtectedWirePacket), TransportCryptoError> {
        if self.closed {
            return Err(TransportCryptoError::SessionClosed);
        }
        let next_epoch =
            self.current_epoch
                .checked_add(1)
                .ok_or(TransportCryptoError::KeyExpired {
                    epoch: self.current_epoch,
                })?;
        let rekey_pkt = self.seal(
            TransportChannel::TcpControl,
            ProtectedPayloadKind::ControlRekey,
            &next_epoch.to_be_bytes(),
        )?;
        let advanced = self.rekey(expire_previous)?;
        debug_assert_eq!(advanced, next_epoch);
        Ok((advanced, rekey_pkt))
    }

    /// Explicitly expire all epochs strictly below `min_epoch`, zeroing retired
    /// key material immediately.
    pub fn expire_epochs_before(&mut self, min_epoch: u32) {
        if min_epoch > self.min_accepted_epoch {
            self.min_accepted_epoch = min_epoch;
        }
        let stale: Vec<u32> = self
            .epochs
            .keys()
            .copied()
            .filter(|&e| e < self.min_accepted_epoch)
            .collect();
        for e in stale {
            self.epochs.remove(&e);
        }
    }

    /// Shut down the session and immediately zeroize all key material.
    pub fn shutdown(&mut self) {
        self.closed = true;
        zero_bytes(&mut self.epoch_prk);
        self.epochs.clear(); // Drop impl on SubkeyMaterial zeroes every key & IV base
    }

    /// Encrypt and authenticate one outgoing record on either `TcpControl` or
    /// `UdpSymbols`. Fails closed on closed session, oversized payload, channel
    /// mismatch, or expired epoch nonce limit.
    pub fn seal(
        &mut self,
        channel: TransportChannel,
        payload_kind: ProtectedPayloadKind,
        plaintext: &[u8],
    ) -> Result<ProtectedWirePacket, TransportCryptoError> {
        if self.closed {
            return Err(TransportCryptoError::SessionClosed);
        }
        if payload_kind.expected_channel() != channel {
            return Err(TransportCryptoError::ChannelDirectionMismatch(format!(
                "payload kind {payload_kind:?} not allowed on channel {channel:?}"
            )));
        }
        if plaintext.len() > self.policy.max_packet_payload_bytes {
            return Err(TransportCryptoError::MalformedPacket(format!(
                "payload {} exceeds max {}",
                plaintext.len(),
                self.policy.max_packet_payload_bytes
            )));
        }
        let epoch = self.current_epoch;
        let direction = self.role.send_direction();
        let bundle = self
            .epochs
            .get_mut(&epoch)
            .ok_or(TransportCryptoError::KeyExpired { epoch })?;
        let sequence = match channel {
            TransportChannel::TcpControl => bundle.send_seq_tcp,
            TransportChannel::UdpSymbols => bundle.send_seq_udp,
        };
        if sequence >= self.policy.max_records_per_epoch {
            return Err(TransportCryptoError::KeyExpired { epoch });
        }
        let subkey = bundle.subkey(channel, direction);
        let nonce = derive_record_nonce(&subkey.iv_base, epoch, sequence);
        let aad = build_aad(
            &self.identity,
            channel,
            direction,
            payload_kind,
            epoch,
            sequence,
        );
        let (ciphertext, auth_tag) =
            aead_seal(self.identity.suite, &subkey.key, &nonce, &aad, plaintext)?;
        match channel {
            TransportChannel::TcpControl => bundle.send_seq_tcp = sequence + 1,
            TransportChannel::UdpSymbols => bundle.send_seq_udp = sequence + 1,
        }
        match channel {
            TransportChannel::TcpControl => self.stats.control_sent += 1,
            TransportChannel::UdpSymbols => self.stats.symbols_sent += 1,
        }
        Ok(ProtectedWirePacket {
            version: self.identity.negotiated_version,
            suite: self.identity.suite,
            channel,
            direction,
            payload_kind,
            key_epoch: epoch,
            sequence,
            session_id: self.identity.session_id,
            ciphertext,
            auth_tag,
        })
    }

    /// Authenticate and decrypt one incoming packet received on `expected_channel`.
    ///
    /// Rejects downgrade, version mismatch, session mismatch, channel/direction
    /// mismatch, expired key epoch, replay, and AEAD tag corruption BEFORE
    /// returning any plaintext bytes.
    pub fn open(
        &mut self,
        expected_channel: TransportChannel,
        packet: &ProtectedWirePacket,
    ) -> Result<Vec<u8>, TransportCryptoError> {
        if self.closed {
            return Err(TransportCryptoError::SessionClosed);
        }
        if packet.version != self.identity.negotiated_version {
            self.stats.binding_rejections += 1;
            return Err(TransportCryptoError::VersionMismatch {
                offered: packet.version,
                min: self.identity.negotiated_version,
                max: self.identity.negotiated_version,
            });
        }
        if packet.suite != self.identity.suite {
            self.stats.binding_rejections += 1;
            return Err(TransportCryptoError::UnprotectedDowngradeDenied(
                "packet cipher suite differs from negotiated suite".to_owned(),
            ));
        }
        if packet.session_id != self.identity.session_id {
            self.stats.binding_rejections += 1;
            return Err(TransportCryptoError::SessionBindingMismatch(
                "packet session_id does not belong to this session".to_owned(),
            ));
        }
        let expected_direction = self.role.recv_direction();
        if packet.channel != expected_channel
            || packet.direction != expected_direction
            || packet.payload_kind.expected_channel() != expected_channel
        {
            self.stats.binding_rejections += 1;
            return Err(TransportCryptoError::ChannelDirectionMismatch(format!(
                "expected ({expected_channel:?}, {expected_direction:?}), got ({:?}, {:?}, {:?})",
                packet.channel, packet.direction, packet.payload_kind
            )));
        }
        if packet.key_epoch < self.min_accepted_epoch {
            self.stats.expired_key_rejections += 1;
            return Err(TransportCryptoError::KeyExpired {
                epoch: packet.key_epoch,
            });
        }
        if packet.key_epoch > self.current_epoch {
            // Peer has not yet synced to this epoch; reject fail-closed rather
            // than silently advancing without authenticated control rekey.
            self.stats.expired_key_rejections += 1;
            return Err(TransportCryptoError::KeyExpired {
                epoch: packet.key_epoch,
            });
        }
        let Some(bundle) = self.epochs.get(&packet.key_epoch) else {
            self.stats.expired_key_rejections += 1;
            return Err(TransportCryptoError::KeyExpired {
                epoch: packet.key_epoch,
            });
        };

        // Pre-check replay window BEFORE decrypt (do NOT advance until tag verifies!).
        match expected_channel {
            TransportChannel::TcpControl => {
                if packet.sequence != bundle.recv_expected_tcp {
                    self.stats.replay_rejections += 1;
                    return Err(TransportCryptoError::ReplayDetected {
                        channel: TransportChannel::TcpControl,
                        sequence: packet.sequence,
                    });
                }
            }
            TransportChannel::UdpSymbols => {
                if let Err(err) = bundle.recv_udp_window.check(packet.sequence) {
                    self.stats.replay_rejections += 1;
                    return Err(err);
                }
            }
        }

        let subkey = bundle.subkey(expected_channel, expected_direction);
        let nonce = derive_record_nonce(&subkey.iv_base, packet.key_epoch, packet.sequence);
        let aad = build_aad(
            &self.identity,
            expected_channel,
            expected_direction,
            packet.payload_kind,
            packet.key_epoch,
            packet.sequence,
        );
        let plaintext = match aead_open(
            self.identity.suite,
            &subkey.key,
            &nonce,
            &aad,
            &packet.ciphertext,
            &packet.auth_tag,
        ) {
            Ok(pt) => pt,
            Err(err) => {
                self.stats.auth_failures += 1;
                return Err(err);
            }
        };

        // Advance anti-replay state strictly AFTER AEAD authentication succeeded.
        if let Some(bundle_mut) = self.epochs.get_mut(&packet.key_epoch) {
            match expected_channel {
                TransportChannel::TcpControl => {
                    bundle_mut.recv_expected_tcp = packet.sequence.saturating_add(1);
                    self.stats.control_received += 1;
                }
                TransportChannel::UdpSymbols => {
                    bundle_mut.recv_udp_window.commit(packet.sequence);
                    self.stats.symbols_received += 1;
                }
            }
        }
        Ok(plaintext)
    }
}

/// Authenticated manifest carried over the encrypted TCP control stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedTransferManifest {
    /// Expected number of fixed-order symbol chunks.
    pub chunk_count: u32,
    /// Exact expected total payload byte length.
    pub total_bytes: u64,
    /// Expected SHA-256 digest of the complete reconstructed payload.
    pub payload_sha256: [u8; 32],
}

impl ProtectedTransferManifest {
    /// Encode manifest payload bytes (`chunk_count:u32 || total_bytes:u64 || sha256[32]`).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 8 + 32);
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&self.total_bytes.to_be_bytes());
        out.extend_from_slice(&self.payload_sha256);
        out
    }

    /// Decode manifest payload bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, TransportCryptoError> {
        if raw.len() != 44 {
            return Err(TransportCryptoError::MalformedPacket(
                "manifest payload must be exactly 44 bytes".to_owned(),
            ));
        }
        let chunk_count = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let total_bytes = u64::from_be_bytes([
            raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
        ]);
        let mut payload_sha256 = [0u8; 32];
        payload_sha256.copy_from_slice(&raw[12..44]);
        Ok(Self {
            chunk_count,
            total_bytes,
            payload_sha256,
        })
    }
}

/// Sealed receipt returned ONLY after both TCP control and UDP symbol channels
/// authenticate and reconstructed payload matches the manifest SHA-256.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProtectedTransferReceipt {
    /// Bound session identifier.
    pub session_id: [u8; 16],
    /// Verified payload SHA-256 digest.
    pub payload_sha256: [u8; 32],
    /// Verified payload byte count.
    pub verified_bytes: u64,
    /// Authenticated chunk count received over UDP.
    pub verified_chunks: u32,
}

impl ProtectedTransferReceipt {
    /// Encode receipt payload bytes for the encrypted TCP control stream.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 32 + 8 + 4);
        out.extend_from_slice(&self.session_id);
        out.extend_from_slice(&self.payload_sha256);
        out.extend_from_slice(&self.verified_bytes.to_be_bytes());
        out.extend_from_slice(&self.verified_chunks.to_be_bytes());
        out
    }

    /// Decode receipt payload bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, TransportCryptoError> {
        if raw.len() != 60 {
            return Err(TransportCryptoError::MalformedPacket(
                "receipt payload must be exactly 60 bytes".to_owned(),
            ));
        }
        let mut session_id = [0u8; 16];
        session_id.copy_from_slice(&raw[0..16]);
        let mut payload_sha256 = [0u8; 32];
        payload_sha256.copy_from_slice(&raw[16..48]);
        let verified_bytes = u64::from_be_bytes([
            raw[48], raw[49], raw[50], raw[51], raw[52], raw[53], raw[54], raw[55],
        ]);
        let verified_chunks = u32::from_be_bytes([raw[56], raw[57], raw[58], raw[59]]);
        Ok(Self {
            session_id,
            payload_sha256,
            verified_bytes,
            verified_chunks,
        })
    }
}

/// Fail-closed receiver staging authenticated chunks from a dual TCP+UDP
/// [`JointTransportSession`].
///
/// Publishes ZERO plaintext and NO receipt unless every control frame, symbol
/// packet, and final SHA-256 check passes.
///
/// **Experimental:** see the [module](crate::net::atp::crypto::transport_session).
pub struct ProtectedDualTransportReceiver {
    session: JointTransportSession,
    manifest: Option<ProtectedTransferManifest>,
    chunks: BTreeMap<u32, Vec<u8>>,
    published: Option<Vec<u8>>,
    failed: bool,
}

impl ProtectedDualTransportReceiver {
    /// Create a receiver bound to an established responder session.
    #[must_use]
    pub fn new(session: JointTransportSession) -> Self {
        Self {
            session,
            manifest: None,
            chunks: BTreeMap::new(),
            published: None,
            failed: false,
        }
    }

    /// Borrow current sanitized crypto statistics.
    #[must_use]
    pub const fn stats(&self) -> SessionCryptoStats {
        self.session.stats()
    }

    /// Borrow published plaintext ONLY if final verification succeeded.
    #[must_use]
    pub fn published_payload(&self) -> Option<&[u8]> {
        self.published.as_deref()
    }

    /// Borrow the underlying session (e.g. for explicit rekey or shutdown).
    #[must_use]
    pub const fn session(&self) -> &JointTransportSession {
        &self.session
    }

    /// Mutable borrow of the underlying session.
    pub fn session_mut(&mut self) -> &mut JointTransportSession {
        &mut self.session
    }

    /// Process one incoming TCP control packet.
    pub fn ingest_control_packet(
        &mut self,
        packet: &ProtectedWirePacket,
    ) -> Result<(), TransportCryptoError> {
        if self.failed {
            return Err(TransportCryptoError::SessionClosed);
        }
        let pt = match self.session.open(TransportChannel::TcpControl, packet) {
            Ok(pt) => pt,
            Err(err) => {
                self.mark_failed();
                return Err(err);
            }
        };
        match packet.payload_kind {
            ProtectedPayloadKind::ControlManifest => {
                let manifest = ProtectedTransferManifest::from_bytes(&pt)?;
                self.manifest = Some(manifest);
                Ok(())
            }
            ProtectedPayloadKind::ControlRekey => {
                if pt.len() != 4 {
                    self.mark_failed();
                    return Err(TransportCryptoError::MalformedPacket(
                        "rekey control payload must be 4-byte epoch".to_owned(),
                    ));
                }
                let target_epoch = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
                let new_epoch = self.session.rekey(true)?;
                if new_epoch != target_epoch {
                    self.mark_failed();
                    return Err(TransportCryptoError::KeyExpired {
                        epoch: target_epoch,
                    });
                }
                Ok(())
            }
            ProtectedPayloadKind::ControlComplete | ProtectedPayloadKind::ControlCustom => Ok(()),
            other => {
                self.mark_failed();
                Err(TransportCryptoError::ChannelDirectionMismatch(format!(
                    "unexpected control payload kind {other:?}"
                )))
            }
        }
    }

    /// Process one incoming UDP data-symbol packet (`chunk_idx:u32 || chunk_bytes`).
    ///
    /// On ANY authentication/replay/binding/expiry failure, no plaintext is
    /// staged. Callers may either treat invalid datagrams as dropped (default
    /// UDP behavior) or fail closed with `fail_on_error = true`.
    pub fn ingest_symbol_packet(
        &mut self,
        packet: &ProtectedWirePacket,
        fail_on_error: bool,
    ) -> Result<u32, TransportCryptoError> {
        if self.failed {
            return Err(TransportCryptoError::SessionClosed);
        }
        let pt = match self.session.open(TransportChannel::UdpSymbols, packet) {
            Ok(pt) => pt,
            Err(err) => {
                if fail_on_error {
                    self.mark_failed();
                }
                return Err(err);
            }
        };
        if pt.len() < 4 {
            return Err(TransportCryptoError::MalformedPacket(
                "symbol payload missing 4-byte chunk index".to_owned(),
            ));
        }
        let chunk_idx = u32::from_be_bytes([pt[0], pt[1], pt[2], pt[3]]);
        if let Some(manifest) = &self.manifest
            && chunk_idx >= manifest.chunk_count
        {
            return Err(TransportCryptoError::MalformedPacket(format!(
                "chunk index {chunk_idx} >= manifest chunk_count {}",
                manifest.chunk_count
            )));
        }
        self.chunks
            .entry(chunk_idx)
            .or_insert_with(|| pt[4..].to_vec());
        Ok(chunk_idx)
    }

    /// Reconstruct, verify SHA-256 against the authenticated TCP manifest,
    /// publish plaintext ONLY on exact match, and return the encrypted TCP
    /// receipt packet.
    pub fn finalize_and_seal_receipt(
        &mut self,
    ) -> Result<(ProtectedTransferReceipt, ProtectedWirePacket), TransportCryptoError> {
        if self.failed {
            return Err(TransportCryptoError::SessionClosed);
        }
        let Some(manifest) = self.manifest.clone() else {
            self.mark_failed();
            return Err(TransportCryptoError::MalformedPacket(
                "cannot finalize without authenticated control manifest".to_owned(),
            ));
        };
        if self.chunks.len() != manifest.chunk_count as usize {
            self.mark_failed();
            return Err(TransportCryptoError::IntegrityMismatch);
        }
        let mut reconstructed = Vec::with_capacity(manifest.total_bytes as usize);
        for idx in 0..manifest.chunk_count {
            let Some(chunk) = self.chunks.get(&idx) else {
                self.mark_failed();
                return Err(TransportCryptoError::IntegrityMismatch);
            };
            reconstructed.extend_from_slice(chunk);
        }
        if reconstructed.len() as u64 != manifest.total_bytes {
            self.mark_failed();
            return Err(TransportCryptoError::IntegrityMismatch);
        }
        let observed_hash: [u8; 32] = Sha256::digest(&reconstructed).into();
        if observed_hash != manifest.payload_sha256 {
            self.mark_failed();
            return Err(TransportCryptoError::IntegrityMismatch);
        }
        let receipt = ProtectedTransferReceipt {
            session_id: self.session.identity().session_id,
            payload_sha256: observed_hash,
            verified_bytes: manifest.total_bytes,
            verified_chunks: manifest.chunk_count,
        };
        let receipt_pkt = self.session.seal(
            TransportChannel::TcpControl,
            ProtectedPayloadKind::ControlReceipt,
            &receipt.to_bytes(),
        )?;
        self.published = Some(reconstructed);
        Ok((receipt, receipt_pkt))
    }

    fn mark_failed(&mut self) {
        self.failed = true;
        self.published = None;
        for chunk in self.chunks.values_mut() {
            zero_bytes(chunk);
        }
        self.chunks.clear();
    }
}

/// Write one length-framed protected packet onto a TCP control stream.
pub fn write_tcp_protected_packet(
    stream: &mut TcpStream,
    packet: &ProtectedWirePacket,
) -> Result<(), TransportCryptoError> {
    let bytes = packet.to_bytes();
    let len = (bytes.len() as u32).to_be_bytes();
    stream
        .write_all(&len)
        .and_then(|()| stream.write_all(&bytes))
        .and_then(|()| stream.flush())
        .map_err(|err| TransportCryptoError::Io(err.to_string()))
}

/// Read one length-framed protected packet from a TCP control stream.
pub fn read_tcp_protected_packet(
    stream: &mut TcpStream,
    max_wire_bytes: usize,
) -> Result<ProtectedWirePacket, TransportCryptoError> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|err| TransportCryptoError::Io(err.to_string()))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_wire_bytes {
        return Err(TransportCryptoError::MalformedPacket(format!(
            "TCP control frame length {len} outside 1..={max_wire_bytes}"
        )));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .map_err(|err| TransportCryptoError::Io(err.to_string()))?;
    ProtectedWirePacket::from_bytes(&buf)
}

/// Helper binding an ephemeral loopback TCP control listener + UDP symbol socket
/// for real dual-transport testing without exposing external interfaces.
pub fn bind_loopback_dual_transports()
-> Result<(TcpListener, SocketAddr, UdpSocket, SocketAddr), TransportCryptoError> {
    let tcp_listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| TransportCryptoError::Io(e.to_string()))?;
    let tcp_addr = tcp_listener
        .local_addr()
        .map_err(|e| TransportCryptoError::Io(e.to_string()))?;
    let udp_socket =
        UdpSocket::bind("127.0.0.1:0").map_err(|e| TransportCryptoError::Io(e.to_string()))?;
    udp_socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| TransportCryptoError::Io(e.to_string()))?;
    let udp_addr = udp_socket
        .local_addr()
        .map_err(|e| TransportCryptoError::Io(e.to_string()))?;
    Ok((tcp_listener, tcp_addr, udp_socket, udp_addr))
}

/// Encode one chunk payload for the UDP symbol channel (`chunk_idx:u32 || data`).
#[must_use]
pub fn encode_symbol_chunk(chunk_idx: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&chunk_idx.to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// First bytes of an object sealed by [`seal_object`].
const SEALED_OBJECT_MAGIC: [u8; 4] = *b"AT1S";
const SEALED_OBJECT_VERSION_V1: u8 = 1;
const SEALED_OBJECT_RANDOM_LEN: usize = 32;
/// Magic, version, cipher suite, random bytes.
const SEALED_OBJECT_HEADER_LEN: usize = 4 + 1 + 1 + SEALED_OBJECT_RANDOM_LEN;

/// Seal one object for a recipient who cannot answer, such as mail or a piece of a data set.
///
/// Every call draws 32 random bytes from the operating system. They travel in the header and go
/// into the key, so each call has a key and a nonce of its own, even for the same object. If the
/// system has no random bytes, nothing is sealed.
///
/// `object_id` is authenticated but not sent: the recipient has to know which object they expect.
/// A recipient who gets the same object a second time cannot tell it from the first, and whoever
/// learns the root key later can open every object recorded before.
pub(crate) fn seal_object(
    root_key: &SessionRootKey,
    suite: TransportCipherSuite,
    object_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, TransportCryptoError> {
    let mut random = [0u8; SEALED_OBJECT_RANDOM_LEN];
    getrandom::fill(&mut random)
        .map_err(|err| TransportCryptoError::NoRandomBytes(err.to_string()))?;
    seal_object_with(root_key, suite, object_id, plaintext, &random)
}

/// Bytes that were used before give a key and a nonce away. Only tests choose them.
fn seal_object_with(
    root_key: &SessionRootKey,
    suite: TransportCipherSuite,
    object_id: &str,
    plaintext: &[u8],
    random: &[u8; SEALED_OBJECT_RANDOM_LEN],
) -> Result<Vec<u8>, TransportCryptoError> {
    let mut sealed = Vec::with_capacity(SEALED_OBJECT_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN);
    sealed.extend_from_slice(&SEALED_OBJECT_MAGIC);
    sealed.push(SEALED_OBJECT_VERSION_V1);
    sealed.push(suite.wire_tag());
    sealed.extend_from_slice(random);
    let subkey = derive_object_key(root_key, random, &sealed, object_id);
    let aad = object_context(b"ATP-ONESHOT-AAD-V1\0", &sealed, object_id);
    let (ciphertext, auth_tag) = aead_seal(suite, &subkey.key, &subkey.iv_base, &aad, plaintext)?;
    sealed.extend_from_slice(&ciphertext);
    sealed.extend_from_slice(&auth_tag);
    Ok(sealed)
}

/// Open an object from [`seal_object`]. It opens only under the root key, the cipher suite and the
/// name that it was sealed with.
pub(crate) fn open_object(
    root_key: &SessionRootKey,
    suite: TransportCipherSuite,
    object_id: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, TransportCryptoError> {
    if sealed.len() < SEALED_OBJECT_HEADER_LEN + AEAD_TAG_LEN {
        return Err(TransportCryptoError::MalformedPacket(format!(
            "{} bytes are too few for a sealed object",
            sealed.len()
        )));
    }
    let (header, body) = sealed.split_at(SEALED_OBJECT_HEADER_LEN);
    let (ciphertext, tag) = body.split_at(body.len() - AEAD_TAG_LEN);
    if header[..4] != SEALED_OBJECT_MAGIC {
        return Err(TransportCryptoError::MalformedPacket(
            "this is no sealed object".to_owned(),
        ));
    }
    if header[4] != SEALED_OBJECT_VERSION_V1 {
        return Err(TransportCryptoError::VersionMismatch {
            offered: u32::from(header[4]),
            min: u32::from(SEALED_OBJECT_VERSION_V1),
            max: u32::from(SEALED_OBJECT_VERSION_V1),
        });
    }
    let sealed_with = TransportCipherSuite::from_wire(header[5])?;
    if sealed_with != suite {
        return Err(TransportCryptoError::UnprotectedDowngradeDenied(format!(
            "the object is sealed with {sealed_with:?}, not with {suite:?}"
        )));
    }
    let mut random = [0u8; SEALED_OBJECT_RANDOM_LEN];
    random.copy_from_slice(&header[6..]);
    let mut auth_tag = [0u8; AEAD_TAG_LEN];
    auth_tag.copy_from_slice(tag);
    let subkey = derive_object_key(root_key, &random, header, object_id);
    let aad = object_context(b"ATP-ONESHOT-AAD-V1\0", header, object_id);
    aead_open(
        suite,
        &subkey.key,
        &subkey.iv_base,
        &aad,
        ciphertext,
        &auth_tag,
    )
}

/// What the key and the tag of an object depend on, besides the root key.
fn object_context(label: &[u8], header: &[u8], object_id: &str) -> Vec<u8> {
    let mut context = Vec::with_capacity(label.len() + header.len() + 4 + object_id.len());
    context.extend_from_slice(label);
    context.extend_from_slice(header);
    context.extend_from_slice(&(object_id.len() as u32).to_be_bytes());
    context.extend_from_slice(object_id.as_bytes());
    context
}

/// HKDF-SHA256 with the random bytes in the salt. `iv_base` is the nonce of the only record.
fn derive_object_key(
    root_key: &SessionRootKey,
    random: &[u8; SEALED_OBJECT_RANDOM_LEN],
    header: &[u8],
    object_id: &str,
) -> SubkeyMaterial {
    let mut salt = b"ATP-ONESHOT-SALT-V1\0".to_vec();
    salt.extend_from_slice(random);
    let mut prk = hmac_sha256(&salt, &root_key.0);
    let info = object_context(b"ATP-ONESHOT-KEY-V1\0", header, object_id);
    let subkey = expand_subkey(&prk, &info);
    zero_bytes(&mut prk);
    subkey
}

fn zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        *b = 0;
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut prev: Vec<u8> = Vec::new();
    let mut offset = 0usize;
    let mut counter = 1u8;
    while offset < out.len() {
        let mut mac = HmacSha256::new_from_slice(prk).expect("HMAC-SHA256 accepts 32-byte PRK");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        let block: [u8; 32] = mac.finalize().into_bytes().into();
        let take = (out.len() - offset).min(32);
        out[offset..offset + take].copy_from_slice(&block[..take]);
        prev = block.to_vec();
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

fn derive_initial_prk(identity: &AuthenticatedSessionIdentity, root_secret: &[u8; 32]) -> [u8; 32] {
    let mut salt = Vec::with_capacity(64);
    salt.extend_from_slice(b"ATP-UCR34-SALT-V1\0");
    salt.extend_from_slice(&identity.session_id);
    salt.extend_from_slice(&identity.negotiated_version.to_be_bytes());
    salt.push(identity.suite.wire_tag());
    hmac_sha256(&salt, root_secret)
}

fn ratchet_epoch_prk(
    prev_prk: &[u8; 32],
    identity: &AuthenticatedSessionIdentity,
    next_epoch: u32,
) -> [u8; 32] {
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"ATP-UCR34-REKEY-V1\0");
    info.extend_from_slice(&next_epoch.to_be_bytes());
    info.extend_from_slice(&identity.session_id);
    info.extend_from_slice(&identity.negotiated_version.to_be_bytes());
    hmac_sha256(prev_prk, &info)
}

fn derive_subkey(
    identity: &AuthenticatedSessionIdentity,
    epoch_prk: &[u8; 32],
    epoch: u32,
    channel: TransportChannel,
    direction: TrafficDirection,
) -> SubkeyMaterial {
    let mut info = Vec::with_capacity(64 + identity.transfer_id.len());
    info.extend_from_slice(b"ATP-UCR34-SUBKEY-V1\0");
    info.extend_from_slice(&epoch.to_be_bytes());
    info.push(channel as u8);
    info.push(direction as u8);
    info.extend_from_slice(&identity.negotiated_version.to_be_bytes());
    info.push(identity.suite.wire_tag());
    info.extend_from_slice(&(identity.transfer_id.len() as u32).to_be_bytes());
    info.extend_from_slice(identity.transfer_id.as_bytes());
    expand_subkey(epoch_prk, &info)
}

fn expand_subkey(prk: &[u8; 32], info: &[u8]) -> SubkeyMaterial {
    let mut okm = [0u8; 32 + AEAD_NONCE_LEN];
    hkdf_expand(prk, info, &mut okm);
    let mut key = [0u8; 32];
    let mut iv_base = [0u8; AEAD_NONCE_LEN];
    key.copy_from_slice(&okm[..32]);
    iv_base.copy_from_slice(&okm[32..]);
    zero_bytes(&mut okm);
    SubkeyMaterial { key, iv_base }
}

fn derive_epoch_bundle(
    identity: &AuthenticatedSessionIdentity,
    epoch_prk: &[u8; 32],
    epoch: u32,
) -> EpochKeyBundle {
    EpochKeyBundle {
        tcp_init_to_resp: derive_subkey(
            identity,
            epoch_prk,
            epoch,
            TransportChannel::TcpControl,
            TrafficDirection::InitiatorToResponder,
        ),
        tcp_resp_to_init: derive_subkey(
            identity,
            epoch_prk,
            epoch,
            TransportChannel::TcpControl,
            TrafficDirection::ResponderToInitiator,
        ),
        udp_init_to_resp: derive_subkey(
            identity,
            epoch_prk,
            epoch,
            TransportChannel::UdpSymbols,
            TrafficDirection::InitiatorToResponder,
        ),
        udp_resp_to_init: derive_subkey(
            identity,
            epoch_prk,
            epoch,
            TransportChannel::UdpSymbols,
            TrafficDirection::ResponderToInitiator,
        ),
        send_seq_tcp: 0,
        send_seq_udp: 0,
        recv_expected_tcp: 0,
        recv_udp_window: SlidingReplayWindow::default(),
    }
}

fn derive_record_nonce(
    iv_base: &[u8; AEAD_NONCE_LEN],
    epoch: u32,
    sequence: u64,
) -> [u8; AEAD_NONCE_LEN] {
    let mut counter = [0u8; AEAD_NONCE_LEN];
    counter[0..4].copy_from_slice(&epoch.to_be_bytes());
    counter[4..12].copy_from_slice(&sequence.to_be_bytes());
    let mut nonce = *iv_base;
    for (n, c) in nonce.iter_mut().zip(counter.iter()) {
        *n ^= *c;
    }
    nonce
}

fn build_aad(
    identity: &AuthenticatedSessionIdentity,
    channel: TransportChannel,
    direction: TrafficDirection,
    payload_kind: ProtectedPayloadKind,
    epoch: u32,
    sequence: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + identity.transfer_id.len());
    aad.extend_from_slice(b"ATP-UCR34-AAD-V1\0");
    aad.extend_from_slice(&identity.negotiated_version.to_be_bytes());
    aad.push(identity.suite.wire_tag());
    aad.push(channel as u8);
    aad.push(direction as u8);
    aad.push(payload_kind as u8);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad.extend_from_slice(&identity.session_id);
    aad.extend_from_slice(&(identity.transfer_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(identity.transfer_id.as_bytes());
    aad
}

fn aead_seal(
    suite: TransportCipherSuite,
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), TransportCryptoError> {
    let mut buffer = plaintext.to_vec();
    match suite {
        TransportCipherSuite::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid ChaCha20 key"))?;
            let n = ChaChaNonce::try_from(nonce.as_slice())
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid nonce"))?;
            let tag = cipher
                .encrypt_inout_detached(&n, aad, buffer.as_mut_slice().into())
                .map_err(|_| TransportCryptoError::AuthenticationFailed)?;
            let mut tag_arr = [0u8; AEAD_TAG_LEN];
            tag_arr.copy_from_slice(tag.as_slice());
            Ok((buffer, tag_arr))
        }
        TransportCipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid AES-256 key"))?;
            let n = AesNonce::try_from(nonce.as_slice())
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid nonce"))?;
            let tag = cipher
                .encrypt_inout_detached(&n, aad, buffer.as_mut_slice().into())
                .map_err(|_| TransportCryptoError::AuthenticationFailed)?;
            let mut tag_arr = [0u8; AEAD_TAG_LEN];
            tag_arr.copy_from_slice(tag.as_slice());
            Ok((buffer, tag_arr))
        }
    }
}

fn aead_open(
    suite: TransportCipherSuite,
    key: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
    tag_bytes: &[u8; AEAD_TAG_LEN],
) -> Result<Vec<u8>, TransportCryptoError> {
    let mut buffer = ciphertext.to_vec();
    let result = match suite {
        TransportCipherSuite::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid ChaCha20 key"))?;
            let n = ChaChaNonce::try_from(nonce.as_slice())
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid nonce"))?;
            let tag = ChaChaTag::try_from(tag_bytes.as_slice())
                .map_err(|_| TransportCryptoError::AuthenticationFailed)?;
            cipher.decrypt_inout_detached(&n, aad, buffer.as_mut_slice().into(), &tag)
        }
        TransportCipherSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid AES-256 key"))?;
            let n = AesNonce::try_from(nonce.as_slice())
                .map_err(|_| TransportCryptoError::InvalidConfiguration("invalid nonce"))?;
            let tag = AesTag::try_from(tag_bytes.as_slice())
                .map_err(|_| TransportCryptoError::AuthenticationFailed)?;
            cipher.decrypt_inout_detached(&n, aad, buffer.as_mut_slice().into(), &tag)
        }
    };
    match result {
        Ok(()) => Ok(buffer),
        Err(_) => {
            zero_bytes(&mut buffer);
            Err(TransportCryptoError::AuthenticationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUITES: [TransportCipherSuite; 2] = [
        TransportCipherSuite::ChaCha20Poly1305,
        TransportCipherSuite::Aes256Gcm,
    ];
    const ID: &str = "atp-xfer-00112233445566778899aabbccddeeff:chunk:7";

    fn root_key(first: u8) -> SessionRootKey {
        SessionRootKey::new(std::array::from_fn(|i| first + i as u8)).unwrap()
    }

    #[test]
    fn an_object_sealed_twice_shares_nothing_and_opens_twice() {
        let content = [0x55; 100];
        for suite in SUITES {
            let [one, two] =
                [(); 2].map(|()| seal_object(&root_key(1), suite, ID, &content).unwrap());
            assert_eq!(
                one.len(),
                SEALED_OBJECT_HEADER_LEN + content.len() + AEAD_TAG_LEN
            );
            // A repeated key and nonce would show as equal ciphertext.
            let same = |range: std::ops::Range<usize>| {
                let pairs = one[range.clone()].iter().zip(&two[range]);
                pairs.filter(|(a, b)| a == b).count()
            };
            assert_eq!(same(0..6), 6);
            assert!(same(6..SEALED_OBJECT_HEADER_LEN) < 16, "{suite:?}");
            assert!(same(SEALED_OBJECT_HEADER_LEN..one.len()) < 32, "{suite:?}");
            for sealed in [&one, &two] {
                let opened = open_object(&root_key(1), suite, ID, sealed);
                assert_eq!(opened.unwrap(), content);
            }
        }
    }

    /// The expected bytes come from another implementation: `hkdfSync` and `createCipheriv` of
    /// Node 26.
    #[test]
    fn sealed_objects_have_the_documented_format() {
        let random = std::array::from_fn(|i| 0xa0 + i as u8);
        let content = b"one object for bob";
        for (suite, expected) in [
            (
                TransportCipherSuite::ChaCha20Poly1305,
                "3e2cd069c0ed8e21e54ddcb407a9c61979699200a2d22380d34ba3de6eec24f1af70",
            ),
            (
                TransportCipherSuite::Aes256Gcm,
                "e4054dca512f8daa48de2d5cd5f053580064457f5cf20b6dbbe954302e039bd56905",
            ),
        ] {
            let sealed = seal_object_with(&root_key(1), suite, ID, content, &random).unwrap();
            let (header, body) = sealed.split_at(SEALED_OBJECT_HEADER_LEN);
            assert_eq!(header[..6], [b'A', b'T', b'1', b'S', 1, suite.wire_tag()]);
            assert_eq!(header[6..], random);
            assert_eq!(hex::encode(body), expected, "{suite:?}");
            let opened = open_object(&root_key(1), suite, ID, &sealed);
            assert_eq!(opened.unwrap(), content);
        }
    }

    #[test]
    fn a_sealed_object_opens_only_unchanged_and_as_itself() {
        for suite in SUITES {
            for content in [&b"mail"[..], b""] {
                let sealed = seal_object(&root_key(1), suite, ID, content).unwrap();
                let open = |sealed: &[u8]| open_object(&root_key(1), suite, ID, sealed);
                assert_eq!(open(&sealed).unwrap(), content);

                // Every byte counts, the random ones included.
                for position in 0..sealed.len() {
                    let mut changed = sealed.clone();
                    changed[position] ^= 1;
                    assert!(open(&changed).is_err(), "{suite:?}: byte {position}");
                }
                for length in 0..sealed.len() {
                    assert!(open(&sealed[..length]).is_err(), "{suite:?}: {length}");
                }
                assert!(open(&[&sealed[..], b"x"].concat()).is_err());

                let failed = TransportCryptoError::AuthenticationFailed;
                let other_id = ID.replace("chunk:7", "chunk:8");
                let opened = open_object(&root_key(1), suite, &other_id, &sealed);
                assert_eq!(opened, Err(failed.clone()));
                let opened = open_object(&root_key(2), suite, ID, &sealed);
                assert_eq!(opened, Err(failed));
                let other_suite = SUITES.into_iter().find(|other| *other != suite).unwrap();
                let opened = open_object(&root_key(1), other_suite, ID, &sealed);
                let refused = matches!(
                    opened,
                    Err(TransportCryptoError::UnprotectedDowngradeDenied(_))
                );
                assert!(refused, "{opened:?}");
            }
        }
    }
}
