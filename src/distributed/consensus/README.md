# PBFT Consensus (experimental)

This module contains an **experimental** implementation of Practical Byzantine Fault Tolerance (PBFT) for the asupersync distributed runtime. It remains **experimental**: do not treat it as certified production Byzantine fault tolerance until live replicated execution, authenticated view changes, durable recovery, and state-transfer snapshots establish progress and safety end to end. Nothing outside this module uses it.

## What exists

- **Normal-case three-phase protocol** (`pbft.rs`): pre-prepare, prepare and commit with 2f+1 quorums, then ordered application execution through `PbftExecution` and an explicit `PbftStateMachine`.
- **View change, new view, checkpoints, watermarks, and log pruning** (`pbft.rs`): `PbftMessage::Checkpoint`, `PbftMessage::ViewChange`, and `PbftMessage::NewView` validate `2f+1` distinct canonical replica certificates (`PbftCertificateWitness`), enforce low/high watermarks (`PbftWatermarkConfig`), select the authoritative stable checkpoint, prune stable log prefixes, install monotone new views, and reconcile prepared requests (with deterministic no-op gap fills) under the declared `3f+1` replica and `2f+1` quorum assumptions.
- **Authenticated transport, opt-in** (`authenticated.rs`): `AuthenticatedPbftNode` and `PbftAuthenticator` sign and verify normal-case replica traffic against an explicitly pinned static membership (`PbftMembership`). View-change, new-view, and checkpoint packets remain explicitly refused at the `PbftAuthenticator` boundary until signed view-change wire coverage is ratified. Legacy `PbftNode` / `PbftExecution` message APIs remain trusted, unsigned boundaries.
- **UDP transport** (`udp.rs`, not on wasm32): `UdpPbftTransport`.
- **Core types** (`types.rs`): `ReplicaId`, `ViewNumber`, `SequenceNumber`, `MessageDigest`, `MessageCertificate`, `ConsensusRequest`, `ConsensusBatch`, `ConsensusResponse`.

## Remaining experimental limitations

- **Unsigned core message boundary**: `PbftNode` / `PbftExecution` validate structural quorum certificates (`2f+1` distinct canonical replica witnesses) without cryptographic signatures; authenticated view-change wire support is not yet wired into `PbftAuthenticator`.
- **No durable crash recovery or checkpoint state transfer**: state is process-local; a replica that falls behind a pruned stable checkpoint requires external catch-up rather than built-in state transfer.
- **Nothing starts a view change by itself**: a caller that sees no progress has to call `initiate_view_change` on the live replicas. A group behind the authenticated adapter does not survive the loss of its primary, because that adapter refuses the messages of a view change.
- **Lost messages are not repeated by `run`**: a retry of the request sends the proposal again, but not the votes. The retransmission of `AuthenticatedPbftNode` is opt-in.
- **Progress depends on synchrony assumptions**: safety requires `<= f` faulty replicas among `3f+1` and honest certificate assumptions; liveness additionally requires eventually bounded message delivery, at least `2f+1` responsive replicas, and a non-faulty primary in the installed view.
- **No dynamic reconfiguration**.

Tracked by `asupersync-v8mszr` (implementation) and `asupersync-bi2462.124` (whether PBFT continues).

## Protocol flow

1. The primary assigns a sequence number within `(low_watermark, high_watermark]` to a request batch and broadcasts `PrePrepare` (and its `Prepare` vote).
2. Replicas validate it and broadcast `Prepare`.
3. After `2f+1` matching `Prepare` messages, replicas broadcast `Commit`.
4. After `2f+1` matching `Commit` messages, replicas execute the batch in gap-free sequence order and (when configured) broadcast `Checkpoint` messages at checkpoint boundaries.
5. Once `2f+1` matching `Checkpoint` witnesses stabilize sequence `h`, watermarks advance to `(h, h + L)` and stable log entries up to `h` are pruned.
6. On primary suspicion, replicas call `initiate_view_change` to broadcast `ViewChange` carrying their stable checkpoint and prepared certificates above `h`. Once `2f+1` validated `ViewChange` messages exist for `v'`, the primary for `v'` constructs and broadcasts `NewView` with reconciled `PrePrepare` messages across `(min_s, max_s]`; replicas validate all evidence before installing `v'`.

## Usage

Use `PbftExecution` with your own `PbftStateMachine` to execute requests and drive view changes. `PbftExecution::run` skips and counts messages that the transport or the protocol refuses (`rejected_messages`); it ends when the transport is finished, when its context is cancelled, or when the replica itself cannot go on. See the rustdoc of `pbft::PbftExecution` and the module's tests for complete examples.

`PbftConsensus::submit` is **deprecated**: it forwards the request and then returns a fixed placeholder response (`b"consensus result"`, view 0, sequence 0). It does not wait for, or return, the replicated result. It remains exported only for compatibility.
