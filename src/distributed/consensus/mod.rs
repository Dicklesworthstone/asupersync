//! Experimental Byzantine consensus algorithms.
//!
//! The PBFT engine includes the normal-case three-phase path with ordered
//! application execution ([`pbft::PbftExecution`]), checkpoint stability,
//! watermark bounds, log pruning, and certificate-validated view-change /
//! new-view reconciliation. The opt-in [`authenticated`] adapter signs and
//! verifies normal-case replica traffic using an explicitly pinned static
//! membership. Legacy message APIs remain trusted, unsigned boundaries.
//!
//! This module remains **experimental**: authenticated view-change/new-view,
//! durable crash-recovery persistence, state-transfer snapshots for replicas
//! behind a pruned checkpoint, and live replicated fault-tolerance signoff are
//! not complete. See [`pbft`] for the exact supported boundary.

pub mod authenticated;
pub mod pbft;
pub mod types;
#[cfg(not(target_arch = "wasm32"))]
pub mod udp;

pub use authenticated::{
    AuthenticatedPbftNode, AuthenticatedPbftTransport, PbftAuthError, PbftAuthenticator,
    PbftIngressOutcome, PbftMembership, PbftPacketTransport,
};
pub use pbft::{
    PbftCertificateWitness, PbftConfig, PbftConsensus, PbftNode, PbftState, PbftWatermarkConfig,
    PbftWatermarks, StableCheckpoint,
};
pub use types::{
    ConsensusBatch, ConsensusError, ConsensusRequest, ConsensusResponse, MessageCertificate,
    MessageDigest, PhaseKind, ReplicaId, SequenceNumber, ViewNumber,
};
#[cfg(not(target_arch = "wasm32"))]
pub use udp::UdpPbftTransport;

#[cfg(test)]
mod tests;
