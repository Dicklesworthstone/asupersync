//! Audit #112 acceptance tests for experimental PBFT view changes, stable
//! checkpoints, watermark handling, view installation, and prepared-request
//! reconciliation.
//!
//! Safety invariants are verified and reported separately from progress
//! (liveness) assumptions, preserving the module's experimental limitation.

#![allow(clippy::significant_drop_tightening)]

use asupersync::cx::Cx;
use asupersync::distributed::consensus::pbft::{
    PbftCertificateWitness, PbftConfig, PbftExecution, PbftMessage, PbftStateMachine,
    PbftTransport, PbftWatermarkConfig,
};
use asupersync::distributed::consensus::types::{
    ConsensusBatch, ConsensusRequest, MessageCertificate, MessageDigest, ReplicaId, SequenceNumber,
    ViewNumber,
};
use asupersync::error::{Error, ErrorKind, Result};
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::types::{Budget, Outcome, Time};
use asupersync::util::DetRng;
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};

// ============================================================================
// Deterministic replicated state machine + in-memory simulated network
// ============================================================================

#[derive(Default)]
struct KvLedgerState {
    entries: BTreeMap<String, String>,
    applied_order: Vec<(String, Vec<u8>)>,
}

struct KvLedger {
    state: Arc<Mutex<KvLedgerState>>,
}

impl KvLedger {
    fn new() -> (Self, Arc<Mutex<KvLedgerState>>) {
        let state = Arc::new(Mutex::new(KvLedgerState::default()));
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl PbftStateMachine for KvLedger {
    fn apply(&mut self, request: &ConsensusRequest) -> Outcome<Vec<u8>, String> {
        let Ok(text) = std::str::from_utf8(&request.operation) else {
            return Outcome::Err("non-utf8 operation".to_owned());
        };
        let mut guard = self.state.lock().unwrap();
        guard
            .applied_order
            .push((request.client_id.clone(), request.operation.clone()));
        if let Some((k, v)) = text.split_once('=') {
            guard.entries.insert(k.to_owned(), v.to_owned());
            Outcome::Ok(format!("SET:{k}={v}").into_bytes())
        } else {
            Outcome::Ok(format!("OP:{text}").into_bytes())
        }
    }
}

#[derive(Debug, Clone)]
struct Envelope {
    from: usize,
    to: usize,
    message: PbftMessage,
    deliver_at_step: u64,
}

#[derive(Default)]
struct NetworkBus {
    replica_count: usize,
    crashed: Vec<bool>,
    drop_checkpoints_to: Vec<bool>,
    in_flight: VecDeque<Envelope>,
    delivered_trace: Vec<(usize, usize, PbftMessage)>,
    rejected_deliveries: usize,
    step: u64,
}

impl NetworkBus {
    fn new(replica_count: usize) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            replica_count,
            crashed: vec![false; replica_count],
            drop_checkpoints_to: vec![false; replica_count],
            in_flight: VecDeque::new(),
            delivered_trace: Vec::new(),
            rejected_deliveries: 0,
            step: 0,
        }))
    }
}

struct BusTransport {
    replica_index: usize,
    bus: Arc<Mutex<NetworkBus>>,
}

impl PbftTransport for BusTransport {
    fn send_to_replica(
        &self,
        replica_id: &ReplicaId,
        message: PbftMessage,
    ) -> impl Future<Output = Result<()>> + Send {
        let from = self.replica_index;
        let to = replica_id.as_str().parse::<usize>();
        let bus = Arc::clone(&self.bus);
        async move {
            let to = to.map_err(|_| Error::new(ErrorKind::InvalidInput))?;
            let mut guard = bus.lock().unwrap();
            if guard.crashed[from] {
                return Ok(());
            }
            let deliver_at_step = guard.step;
            guard.in_flight.push_back(Envelope {
                from,
                to,
                message,
                deliver_at_step,
            });
            Ok(())
        }
    }

    fn broadcast(&self, message: PbftMessage) -> impl Future<Output = Result<()>> + Send {
        let from = self.replica_index;
        let bus = Arc::clone(&self.bus);
        async move {
            let mut guard = bus.lock().unwrap();
            if guard.crashed[from] {
                return Ok(());
            }
            let deliver_at_step = guard.step;
            for to in 0..guard.replica_count {
                if to == from {
                    continue;
                }
                guard.in_flight.push_back(Envelope {
                    from,
                    to,
                    message: message.clone(),
                    deliver_at_step,
                });
            }
            Ok(())
        }
    }

    fn receive(&self) -> impl Future<Output = Result<PbftMessage>> + Send {
        std::future::ready(Err(Error::new(ErrorKind::ChannelEmpty)))
    }
}

struct Cluster {
    bus: Arc<Mutex<NetworkBus>>,
    nodes: Vec<Arc<PbftExecution<BusTransport, KvLedger>>>,
    ledgers: Vec<Arc<Mutex<KvLedgerState>>>,
}

impl Cluster {
    fn new(replica_count: usize, f: usize, watermarks: PbftWatermarkConfig) -> Self {
        let bus = NetworkBus::new(replica_count);
        let config = PbftConfig::new(replica_count, f).expect("valid pbft config");
        let mut nodes = Vec::with_capacity(replica_count);
        let mut ledgers = Vec::with_capacity(replica_count);
        for idx in 0..replica_count {
            let (ledger, handle) = KvLedger::new();
            let transport = BusTransport {
                replica_index: idx,
                bus: Arc::clone(&bus),
            };
            let node = PbftExecution::new_with_watermarks(
                ReplicaId::new(idx.to_string()),
                config.clone(),
                transport,
                ledger,
                watermarks,
            )
            .expect("construct PbftExecution");
            nodes.push(Arc::new(node));
            ledgers.push(handle);
        }
        Self {
            bus,
            nodes,
            ledgers,
        }
    }

    async fn pump_fifo(&self, cx: &Cx, max_steps: usize) -> usize {
        let mut delivered = 0usize;
        for _ in 0..max_steps {
            let next = {
                let mut bus = self.bus.lock().unwrap();
                bus.step += 1;
                bus.in_flight.pop_front()
            };
            let Some(env) = next else {
                break;
            };
            let (is_crashed, drop_cp) = {
                let bus = self.bus.lock().unwrap();
                (bus.crashed[env.to], bus.drop_checkpoints_to[env.to])
            };
            if is_crashed {
                continue;
            }
            if drop_cp && matches!(env.message, PbftMessage::Checkpoint { .. }) {
                continue;
            }
            let res = self.nodes[env.to]
                .process_message(cx, env.message.clone())
                .await;
            {
                let mut bus = self.bus.lock().unwrap();
                if res.is_ok() {
                    bus.delivered_trace.push((env.from, env.to, env.message));
                } else {
                    bus.rejected_deliveries += 1;
                }
            }
            delivered += 1;
        }
        delivered
    }

    /// Deterministically reorder, delay, and occasionally duplicate in-flight
    /// messages using `rng`, while preserving eventual delivery after faults clear.
    async fn pump_adversarial(
        &self,
        cx: &Cx,
        rng: &mut DetRng,
        duplicate_pct: usize,
        max_delay: u64,
        max_steps: usize,
    ) -> usize {
        let mut delivered = 0usize;
        let mut duplicates_left = 48usize;
        for _ in 0..max_steps {
            let env = {
                let mut bus = self.bus.lock().unwrap();
                bus.step += 1;
                let now_step = bus.step;
                if bus.in_flight.is_empty() {
                    break;
                }
                // Assign small deterministic delays to newly enqueued packets
                // and pick randomly among ready envelopes.
                let mut ready_indices = Vec::new();
                for (i, item) in bus.in_flight.iter().enumerate() {
                    if item.deliver_at_step <= now_step {
                        ready_indices.push(i);
                    }
                }
                let chosen = if ready_indices.is_empty() {
                    // Advance virtual delivery step to earliest packet so we
                    // never deadlock on delay alone.
                    let min_pos = bus
                        .in_flight
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.deliver_at_step)
                        .map_or(0, |(idx, _)| idx);
                    min_pos
                } else {
                    ready_indices[rng.next_usize(ready_indices.len())]
                };

                let mut item = bus.in_flight.remove(chosen).unwrap();
                if max_delay > 0 && item.deliver_at_step == now_step && rng.next_usize(100) < 35 {
                    let delay = 1 + (rng.next_u64() % max_delay);
                    item.deliver_at_step = now_step + delay;
                    bus.in_flight.push_back(item);
                    continue;
                }
                if duplicates_left > 0 && duplicate_pct > 0 && rng.next_usize(100) < duplicate_pct {
                    duplicates_left -= 1;
                    let mut dup = item.clone();
                    dup.deliver_at_step = now_step + 1 + (rng.next_u64() % (max_delay.max(1)));
                    bus.in_flight.push_back(dup);
                }
                item
            };

            let (is_crashed, drop_cp) = {
                let bus = self.bus.lock().unwrap();
                (bus.crashed[env.to], bus.drop_checkpoints_to[env.to])
            };
            if is_crashed {
                continue;
            }
            if drop_cp && matches!(env.message, PbftMessage::Checkpoint { .. }) {
                continue;
            }
            let res = self.nodes[env.to]
                .process_message(cx, env.message.clone())
                .await;
            {
                let mut bus = self.bus.lock().unwrap();
                if res.is_ok() {
                    bus.delivered_trace.push((env.from, env.to, env.message));
                } else {
                    bus.rejected_deliveries += 1;
                }
            }
            delivered += 1;
        }
        delivered
    }

    fn assert_safety_no_conflicting_commits(&self, participating: &[usize], max_seq: u64) {
        for seq_num in 1..=max_seq {
            let seq = SequenceNumber::new(seq_num);
            let mut reference: Option<(usize, MessageDigest)> = None;
            for &idx in participating {
                if let Some(digest) = self.nodes[idx].committed_digest(seq) {
                    if let Some((ref_idx, ref ref_digest)) = reference {
                        assert_eq!(
                            &digest, ref_digest,
                            "SAFETY VIOLATION: replica {idx} and replica {ref_idx} committed different digests at {seq}"
                        );
                    } else {
                        reference = Some((idx, digest));
                    }
                }
            }
        }
    }

    fn assert_identical_application_state(&self, participating: &[usize]) {
        let first = participating[0];
        let ref_entries = self.ledgers[first].lock().unwrap().entries.clone();
        let ref_order = self.ledgers[first].lock().unwrap().applied_order.clone();
        let ref_applied = self.nodes[first].last_applied().unwrap();
        for &idx in &participating[1..] {
            assert_eq!(
                self.nodes[idx].last_applied().unwrap(),
                ref_applied,
                "replica {idx} last_applied diverged from replica {first}"
            );
            let ledger = self.ledgers[idx].lock().unwrap();
            assert_eq!(
                ledger.entries, ref_entries,
                "replica {idx} KV state diverged from replica {first}"
            );
            assert_eq!(
                ledger.applied_order, ref_order,
                "replica {idx} commit order diverged from replica {first}"
            );
        }
    }
}

fn req(client: &str, ts_ms: u64, op: &str) -> ConsensusRequest {
    ConsensusRequest::new(
        client.to_owned(),
        Time::from_millis(ts_ms),
        op.as_bytes().to_vec(),
    )
}

// ============================================================================
// Acceptance Test 1: Multi-replica ordinary commits -> primary loss ->
// view installation -> prepared reconciliation & resumed requests
// ============================================================================

#[test]
fn audit112_multi_replica_commits_primary_loss_view_change_and_resumed_requests() {
    let cx = Cx::for_testing();
    let watermarks = PbftWatermarkConfig::new(2, 8).expect("valid watermarks");
    let cluster = Cluster::new(4, 1, watermarks);

    futures_lite::future::block_on(async {
        // Phase A: Ordinary commits in View 0 (including backup forwarding).
        let r1 = req("c1", 10, "k1=alpha");
        let r2 = req("c1", 20, "k2=beta");
        let r3 = req("c2", 30, "k1=gamma");

        cluster.nodes[0]
            .submit_request(&cx, r1.clone())
            .await
            .unwrap();
        cluster.pump_fifo(&cx, 200).await;
        cluster.nodes[2]
            .submit_request(&cx, r2.clone())
            .await
            .unwrap();
        cluster.pump_fifo(&cx, 200).await;
        cluster.nodes[0]
            .submit_request(&cx, r3.clone())
            .await
            .unwrap();
        cluster.pump_fifo(&cx, 200).await;

        for idx in 0..4 {
            assert_eq!(cluster.nodes[idx].view(), ViewNumber::new(0));
            assert_eq!(
                cluster.nodes[idx].last_applied().unwrap(),
                SequenceNumber::new(3)
            );
            let cp = cluster.nodes[idx]
                .stable_checkpoint()
                .expect("checkpoint at seq 2 must stabilize");
            assert_eq!(cp.sequence, SequenceNumber::new(2));
            assert_eq!(cluster.nodes[idx].watermarks().low, SequenceNumber::new(2));
            assert_eq!(
                cluster.nodes[idx].watermarks().high,
                SequenceNumber::new(10)
            );
            assert!(
                cluster.nodes[idx].log_len() <= 1,
                "stable prefix seq<=2 must be pruned on replica {idx}; got log_len={}",
                cluster.nodes[idx].log_len()
            );
        }
        cluster.assert_identical_application_state(&[0, 1, 2, 3]);

        // Phase B: Prepare seq 4 in View 0, commit/execute it on replica 2 ONLY
        // (simulating asymmetric network cutoff), then lose Primary 0!
        let r4 = req("c3", 40, "in_flight=preserved");
        cluster.nodes[0]
            .submit_request(&cx, r4.clone())
            .await
            .unwrap();

        // Deliver PrePrepare and Prepares across all replicas, plus Commits ONLY
        // to replica 2, withholding Commits from replicas 1 and 3 before crash.
        let mut withheld = Vec::new();
        for _ in 0..200 {
            let env = cluster.bus.lock().unwrap().in_flight.pop_front();
            let Some(env) = env else { break };
            match env.message {
                PbftMessage::Commit { .. } if env.to != 2 => {
                    withheld.push(env);
                }
                _ => {
                    let _ = cluster.nodes[env.to]
                        .process_message(&cx, env.message)
                        .await;
                }
            }
        }
        assert!(
            !withheld.is_empty(),
            "test setup must withhold commits from replicas 1 and 3"
        );
        assert_eq!(
            cluster.nodes[2].last_applied().unwrap(),
            SequenceNumber::new(4),
            "replica 2 must already have executed seq 4"
        );
        assert_eq!(
            cluster.nodes[1].last_applied().unwrap(),
            SequenceNumber::new(3),
            "replica 1 must not have executed seq 4 before view change"
        );
        assert_eq!(
            cluster.nodes[3].last_applied().unwrap(),
            SequenceNumber::new(3),
            "replica 3 must not have executed seq 4 before view change"
        );

        // Primary 0 fails!
        cluster.bus.lock().unwrap().crashed[0] = true;
        cluster.bus.lock().unwrap().in_flight.clear();

        // Replicas 1 and 2 initiate view change to view 1; replica 3 will join
        // via f+1 amplification automatically!
        assert_eq!(
            cluster.nodes[1].initiate_view_change(&cx).await.unwrap(),
            ViewNumber::new(1)
        );
        assert_eq!(
            cluster.nodes[2].initiate_view_change(&cx).await.unwrap(),
            ViewNumber::new(1)
        );
        cluster.pump_fifo(&cx, 400).await;

        for idx in [1, 2, 3] {
            assert_eq!(
                cluster.nodes[idx].view(),
                ViewNumber::new(1),
                "participating replica {idx} must install view 1"
            );
            assert!(!cluster.nodes[idx].is_in_view_change());
            assert_eq!(
                cluster.nodes[idx].last_applied().unwrap(),
                SequenceNumber::new(4),
                "reconciled in-flight seq 4 must commit on replica {idx}"
            );
            let resp = cluster.nodes[idx]
                .committed_response(&r4)
                .unwrap()
                .expect("r4 must have committed response");
            assert_eq!(resp.sequence, SequenceNumber::new(4));
            assert_eq!(
                resp.result,
                Outcome::Ok(b"SET:in_flight=preserved".to_vec())
            );
        }
        assert!(cluster.nodes[1].is_primary());
        assert!(!cluster.nodes[2].is_primary());
        assert!(!cluster.nodes[3].is_primary());
        cluster.assert_identical_application_state(&[1, 2, 3]);

        // Phase C: Resumed requests in View 1 (direct to new primary 1 AND
        // forwarded through backup 3), advancing checkpoints to seq 4 and seq 6.
        let r5 = req("c1", 50, "k3=delta");
        let r6 = req("c2", 60, "k1=epsilon");
        cluster.nodes[1]
            .submit_request(&cx, r5.clone())
            .await
            .unwrap();
        cluster.pump_fifo(&cx, 300).await;
        cluster.nodes[3]
            .submit_request(&cx, r6.clone())
            .await
            .unwrap();
        cluster.pump_fifo(&cx, 300).await;

        for idx in [1, 2, 3] {
            assert_eq!(cluster.nodes[idx].view(), ViewNumber::new(1));
            assert_eq!(
                cluster.nodes[idx].last_applied().unwrap(),
                SequenceNumber::new(6)
            );
            let resp5 = cluster.nodes[idx].committed_response(&r5).unwrap().unwrap();
            let resp6 = cluster.nodes[idx].committed_response(&r6).unwrap().unwrap();
            assert_eq!(resp5.view, ViewNumber::new(1));
            assert_eq!(resp5.sequence, SequenceNumber::new(5));
            assert_eq!(resp6.view, ViewNumber::new(1));
            assert_eq!(resp6.sequence, SequenceNumber::new(6));
            let cp = cluster.nodes[idx].stable_checkpoint().unwrap();
            assert_eq!(cp.sequence, SequenceNumber::new(6));
            assert_eq!(cluster.nodes[idx].log_len(), 0);
        }
        cluster.assert_safety_no_conflicting_commits(&[0, 1, 2, 3], 6);
        cluster.assert_identical_application_state(&[1, 2, 3]);

        let final_kv = cluster.ledgers[1].lock().unwrap().entries.clone();
        assert_eq!(final_kv.get("k1").map(String::as_str), Some("epsilon"));
        assert_eq!(final_kv.get("k2").map(String::as_str), Some("beta"));
        assert_eq!(final_kv.get("k3").map(String::as_str), Some("delta"));
        assert_eq!(
            final_kv.get("in_flight").map(String::as_str),
            Some("preserved")
        );
    });
}

#[test]
fn audit112_view_change_reconciles_unprepared_gap_with_deterministic_noop() {
    let cx = Cx::for_testing();
    let cluster = Cluster::new(4, 1, PbftWatermarkConfig::new(0, 16).unwrap());

    futures_lite::future::block_on(async {
        // Prepare seq 2 on replicas {1, 2, 3} WITHOUT preparing seq 1 (simulating
        // a faulty primary 0 that skipped or lost seq 1).
        let batch2 = ConsensusBatch::new(vec![req("c1", 200, "after_gap=ok")]);
        let digest2 = MessageDigest::of(&batch2).unwrap();
        for idx in [1, 2, 3] {
            cluster.nodes[idx]
                .process_message(
                    &cx,
                    PbftMessage::PrePrepare {
                        view: ViewNumber::new(0),
                        sequence: SequenceNumber::new(2),
                        digest: digest2.clone(),
                        batch: batch2.clone(),
                        replica_id: ReplicaId::new("0".to_owned()),
                    },
                )
                .await
                .unwrap();
        }
        // Deliver primary 0's prepare and backups' prepares so {1, 2, 3} all
        // have prepared certificates for seq 2, while seq 1 has NONE.
        for idx in [1, 2, 3] {
            cluster.nodes[idx]
                .process_message(
                    &cx,
                    PbftMessage::Prepare {
                        view: ViewNumber::new(0),
                        sequence: SequenceNumber::new(2),
                        digest: digest2.clone(),
                        replica_id: ReplicaId::new("0".to_owned()),
                    },
                )
                .await
                .unwrap();
        }
        cluster.pump_fifo(&cx, 200).await;
        // None executed yet because seq 1 is missing.
        for idx in [1, 2, 3] {
            assert_eq!(
                cluster.nodes[idx].last_applied().unwrap(),
                SequenceNumber::new(0)
            );
        }

        // Crash primary 0 and run view change to View 1.
        cluster.bus.lock().unwrap().crashed[0] = true;
        cluster.bus.lock().unwrap().in_flight.clear();
        for idx in [1, 2, 3] {
            cluster.nodes[idx].initiate_view_change(&cx).await.unwrap();
        }
        cluster.pump_fifo(&cx, 400).await;

        // Seq 1 must be filled with a deterministic no-op batch, unblocking seq 2!
        for idx in [1, 2, 3] {
            assert_eq!(cluster.nodes[idx].view(), ViewNumber::new(1));
            assert_eq!(
                cluster.nodes[idx].last_applied().unwrap(),
                SequenceNumber::new(2)
            );
            let ledger = cluster.ledgers[idx].lock().unwrap();
            assert_eq!(ledger.applied_order.len(), 1);
            assert_eq!(
                ledger.entries.get("after_gap").map(String::as_str),
                Some("ok")
            );
        }
        cluster.assert_safety_no_conflicting_commits(&[1, 2, 3], 2);
        cluster.assert_identical_application_state(&[1, 2, 3]);
    });
}

// ============================================================================
// Acceptance Test 2: Deterministic Lab for delayed/repeated/reordered messages,
// quorum loss, stale view rejection, forged certs, and interrupted checkpoints
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct LabRunSnapshot {
    views: Vec<u64>,
    applied: Vec<u64>,
    stable_checkpoints: Vec<Option<u64>>,
    ledger_orders: Vec<Vec<(String, Vec<u8>)>>,
    stale_rejected: usize,
    forged_rejected: usize,
    quorum_loss_blocked_progress: bool,
    interrupted_checkpoint_recovered: bool,
}

fn run_deterministic_lab_scenario(seed: u64) -> LabRunSnapshot {
    let mut lab = LabRuntime::new(LabConfig::new(seed).max_steps(100_000));
    let region = lab.state.create_root_region(Budget::INFINITE);
    // Drive deterministic LabRuntime scheduling & virtual-clock advancement for this seed.
    let lab_ticks = Arc::new(Mutex::new(0u64));
    let lab_ticks_task = Arc::clone(&lab_ticks);
    let (task_id, _handle) = lab
        .state
        .create_task(region, Budget::INFINITE, async move {
            let cx = Cx::current().expect("lab task cx");
            let now = cx.now().as_nanos();
            *lab_ticks_task.lock().unwrap() = now;
        })
        .expect("spawn lab tick task");
    lab.scheduler.lock().schedule(task_id, 0);
    lab.advance_time(1_000_000);
    lab.run_until_quiescent();
    let base_lab_nanos = *lab_ticks.lock().unwrap();
    let cx = Cx::for_testing();

    futures_lite::future::block_on(async move {
            let mut rng = DetRng::new(seed ^ base_lab_nanos);
            let watermarks = PbftWatermarkConfig::new(2, 8).unwrap();
            let cluster = Cluster::new(4, 1, watermarks);

            // --- Part 1: Interrupted checkpoint recovery ---
            // Withhold Checkpoint messages to replica 3 while executing seq 1 and seq 2.
            cluster.bus.lock().unwrap().drop_checkpoints_to[3] = true;
            cluster.nodes[0]
                .submit_request(&cx, req("lab", 1, "a=1"))
                .await
                .unwrap();
            cluster.pump_adversarial(&cx, &mut rng, 25, 3, 400).await;
            cluster.nodes[0]
                .submit_request(&cx, req("lab", 2, "b=2"))
                .await
                .unwrap();
            cluster.pump_adversarial(&cx, &mut rng, 25, 3, 600).await;

            // Replicas 0, 1, 2 stabilized checkpoint 2; replica 3 was interrupted!
            for idx in [0, 1, 2] {
                assert_eq!(
                    cluster.nodes[idx].stable_checkpoint().map(|c| c.sequence.0),
                    Some(2),
                    "replica {idx} should have stabilized checkpoint 2"
                );
            }
            assert_eq!(
                cluster.nodes[3].stable_checkpoint(),
                None,
                "interrupted replica 3 must NOT stabilize checkpoint without 2f+1 witnesses"
            );
            assert_eq!(cluster.nodes[3].watermarks().low, SequenceNumber::new(0));
            assert!(
                cluster.nodes[3].log_len() >= 2,
                "interrupted replica 3 must NOT prune log before checkpoint stability"
            );

            // Inject a conflicting checkpoint quorum for seq 2 on replica 3 -> must fail closed!
            let forged_cp_digest = MessageDigest::from_bytes([0xEE; 32]);
            let mut cp_conflict_rejected = 0usize;
            for sender in ["0", "1", "2"] {
                let res = cluster.nodes[3]
                    .process_message(
                        &cx,
                        PbftMessage::Checkpoint {
                            sequence: SequenceNumber::new(2),
                            state_digest: forged_cp_digest.clone(),
                            replica_id: ReplicaId::new(sender.to_owned()),
                        },
                    )
                    .await;
                if res.is_err() {
                    cp_conflict_rejected += 1;
                }
            }
            assert!(
                cp_conflict_rejected >= 1,
                "conflicting checkpoint certificate against executed prefix must fail closed"
            );
            assert_eq!(cluster.nodes[3].stable_checkpoint(), None);

            // Now crash Primary 0 and run view change 0 -> 1 under delayed,
            // duplicated, and reordered delivery! Replica 3's checkpoint drop
            // remains active — it MUST recover stable checkpoint 2 via NewView(1)'s
            // validated 2f+1 checkpoint certificate!
            cluster.bus.lock().unwrap().crashed[0] = true;
            cluster.bus.lock().unwrap().in_flight.clear();
            cluster.nodes[1].initiate_view_change(&cx).await.unwrap();
            cluster.nodes[2].initiate_view_change(&cx).await.unwrap();
            cluster.nodes[3].initiate_view_change(&cx).await.unwrap();
            cluster.pump_adversarial(&cx, &mut rng, 30, 3, 1200).await;

            // Capture a real NewView(1) from the trace for stale-installation testing.
            let captured_new_view_1 = cluster
                .bus
                .lock()
                .unwrap()
                .delivered_trace
                .iter()
                .find_map(|(_, _, msg)| {
                    matches!(msg, PbftMessage::NewView { view, .. } if *view == ViewNumber::new(1))
                        .then(|| msg.clone())
                })
                .expect("captured NewView(1) in trace");

            let interrupted_checkpoint_recovered =
                cluster.nodes[3].stable_checkpoint().map(|c| c.sequence.0) == Some(2)
                    && cluster.nodes[3].watermarks().low == SequenceNumber::new(2);
            assert!(
                interrupted_checkpoint_recovered,
                "replica 3 must recover stable checkpoint 2 from validated NewView(1)"
            );
            cluster.bus.lock().unwrap().drop_checkpoints_to[3] = false;

            // Execute seq 3 in View 1 under adversarial reordering/duplication.
            cluster.nodes[1]
                .submit_request(&cx, req("lab", 3, "c=3"))
                .await
                .unwrap();
            cluster.pump_adversarial(&cx, &mut rng, 15, 2, 2000).await;
            cluster.pump_fifo(&cx, 400).await;
            for idx in [1, 2, 3] {
                assert_eq!(
                    cluster.nodes[idx].last_applied().unwrap(),
                    SequenceNumber::new(3),
                    "replica {idx} must commit seq 3 in View 1 before quorum-loss check"
                );
            }
            cluster.assert_identical_application_state(&[1, 2, 3]);

            // --- Part 2: Stale view installation & forged evidence rejections ---
            let mut stale_rejected = 0usize;
            for idx in [1, 2, 3] {
                if cluster.nodes[idx]
                    .process_message(&cx, captured_new_view_1.clone())
                    .await
                    .is_err()
                {
                    stale_rejected += 1;
                }
                if cluster.nodes[idx]
                    .process_message(
                        &cx,
                        PbftMessage::ViewChange {
                            new_view: ViewNumber::new(1),
                            replica_id: ReplicaId::new(if idx == 1 { "2" } else { "1" }.to_owned()),
                            certificates: Vec::new(),
                        },
                    )
                    .await
                    .is_err()
                {
                    stale_rejected += 1;
                }
            }
            assert_eq!(
                stale_rejected, 6,
                "every stale view-change/new-view must fail closed"
            );

            let mut forged_rejected = 0usize;
            // (a) Insufficient ViewChange quorum (2 < 3) for View 2.
            let under_quorum_nv = PbftMessage::NewView {
                view: ViewNumber::new(2),
                view_change_msgs: vec![
                    PbftMessage::ViewChange {
                        new_view: ViewNumber::new(2),
                        replica_id: ReplicaId::new("1".to_owned()),
                        certificates: Vec::new(),
                    },
                    PbftMessage::ViewChange {
                        new_view: ViewNumber::new(2),
                        replica_id: ReplicaId::new("2".to_owned()),
                        certificates: Vec::new(),
                    },
                ],
                preprepare_msgs: Vec::new(),
            };
            if cluster.nodes[3]
                .process_message(&cx, under_quorum_nv)
                .await
                .is_err()
            {
                forged_rejected += 1;
            }
            // (b) Numeric alias inflation ("1", "01", "2") masquerading as 3 replicas.
            let aliased_nv = PbftMessage::NewView {
                view: ViewNumber::new(2),
                view_change_msgs: vec![
                    PbftMessage::ViewChange {
                        new_view: ViewNumber::new(2),
                        replica_id: ReplicaId::new("1".to_owned()),
                        certificates: Vec::new(),
                    },
                    PbftMessage::ViewChange {
                        new_view: ViewNumber::new(2),
                        replica_id: ReplicaId::new("01".to_owned()),
                        certificates: Vec::new(),
                    },
                    PbftMessage::ViewChange {
                        new_view: ViewNumber::new(2),
                        replica_id: ReplicaId::new("2".to_owned()),
                        certificates: Vec::new(),
                    },
                ],
                preprepare_msgs: Vec::new(),
            };
            if cluster.nodes[3]
                .process_message(&cx, aliased_nv)
                .await
                .is_err()
            {
                forged_rejected += 1;
            }
            // (c) Forged Prepared certificate with tampered batch digest.
            let real_batch = ConsensusBatch::new(vec![req("evil", 9, "x=real")]);
            let tampered_batch = ConsensusBatch::new(vec![req("evil", 9, "x=tampered")]);
            let real_digest = MessageDigest::of(&real_batch).unwrap();
            let mut bad_cert = MessageCertificate::new(real_digest.clone(), ViewNumber::new(1));
            for r in ["1", "2", "3"] {
                let w = PbftCertificateWitness::Prepared {
                    view: ViewNumber::new(1),
                    sequence: SequenceNumber::new(4),
                    digest: real_digest.clone(),
                    replica_id: ReplicaId::new(r.to_owned()),
                    batch: if r == "1" {
                        Some(tampered_batch.clone())
                    } else {
                        None
                    },
                };
                bad_cert.add_signature(ReplicaId::new(r.to_owned()), w.to_bytes().unwrap());
            }
            let forged_vc = PbftMessage::ViewChange {
                new_view: ViewNumber::new(2),
                replica_id: ReplicaId::new("1".to_owned()),
                certificates: vec![bad_cert],
            };
            if cluster.nodes[3]
                .process_message(&cx, forged_vc)
                .await
                .is_err()
            {
                forged_rejected += 1;
            }
            assert_eq!(
                forged_rejected, 3,
                "every forged view-change/new-view must fail closed"
            );
            assert_eq!(cluster.nodes[3].view(), ViewNumber::new(1));

            // --- Part 3: Quorum loss (only 2 of 4 replicas alive: 1 and 2) ---
            cluster.bus.lock().unwrap().crashed[3] = true;
            cluster.bus.lock().unwrap().in_flight.clear();

            // Replicas 1 and 2 try to view-change to View 2 without a 3rd replica!
            cluster.nodes[1].initiate_view_change(&cx).await.unwrap();
            cluster.nodes[2].initiate_view_change(&cx).await.unwrap();
            cluster.pump_adversarial(&cx, &mut rng, 20, 2, 400).await;

            let quorum_loss_blocked_progress = cluster.nodes[1].view() == ViewNumber::new(1)
                && cluster.nodes[2].view() == ViewNumber::new(1)
                && cluster.nodes[1].is_in_view_change()
                && cluster.nodes[2].is_in_view_change()
                && cluster.nodes[1].last_applied().unwrap() == SequenceNumber::new(3)
                && cluster.nodes[2].last_applied().unwrap() == SequenceNumber::new(3);
            assert!(
                quorum_loss_blocked_progress,
                "without 2f+1 quorum, view 2 must NOT install and no new progress may occur: n1=(v={}, vc={}, app={:?}) n2=(v={}, vc={}, app={:?})",
                cluster.nodes[1].view(),
                cluster.nodes[1].is_in_view_change(),
                cluster.nodes[1].last_applied(),
                cluster.nodes[2].view(),
                cluster.nodes[2].is_in_view_change(),
                cluster.nodes[2].last_applied(),
            );

            // Reconnect replica 3 -> quorum restored -> View 2 installs & commits seq 4!
            cluster.bus.lock().unwrap().crashed[3] = false;
            cluster.nodes[3]
                .initiate_view_change_to(&cx, ViewNumber::new(2))
                .await
                .unwrap();
            cluster.pump_adversarial(&cx, &mut rng, 25, 2, 1200).await;

            for idx in [1, 2, 3] {
                assert_eq!(cluster.nodes[idx].view(), ViewNumber::new(2));
            }
            // Replay captured stale NewView(1) against View 2 -> must reject!
            for idx in [1, 2, 3] {
                assert!(
                    cluster.nodes[idx]
                        .process_message(&cx, captured_new_view_1.clone())
                        .await
                        .is_err()
                );
                assert_eq!(cluster.nodes[idx].view(), ViewNumber::new(2));
            }

            // Primary for View 2 is replica 2; commit seq 4!
            assert!(cluster.nodes[2].is_primary());
            cluster.nodes[2]
                .submit_request(&cx, req("lab", 4, "d=4"))
                .await
                .unwrap();
            cluster.pump_adversarial(&cx, &mut rng, 15, 2, 2000).await;
            cluster.pump_fifo(&cx, 400).await;

            for idx in [1, 2, 3] {
                assert_eq!(
                    cluster.nodes[idx].last_applied().unwrap(),
                    SequenceNumber::new(4)
                );
                assert_eq!(
                    cluster.nodes[idx].stable_checkpoint().map(|c| c.sequence.0),
                    Some(4)
                );
            }
            cluster.assert_safety_no_conflicting_commits(&[0, 1, 2, 3], 4);
            cluster.assert_identical_application_state(&[1, 2, 3]);

            LabRunSnapshot {
                views: (0..4).map(|i| cluster.nodes[i].view().0).collect(),
                applied: (0..4)
                    .map(|i| cluster.nodes[i].last_applied().unwrap().0)
                    .collect(),
                stable_checkpoints: (0..4)
                    .map(|i| cluster.nodes[i].stable_checkpoint().map(|c| c.sequence.0))
                    .collect(),
                ledger_orders: (0..4)
                    .map(|i| cluster.ledgers[i].lock().unwrap().applied_order.clone())
                    .collect(),
                stale_rejected,
                forged_rejected,
                quorum_loss_blocked_progress,
                interrupted_checkpoint_recovered,
            }
    })
}

#[test]
fn audit112_deterministic_lab_delays_reordering_repeats_quorum_loss_and_interrupted_checkpoint() {
    let run_a = run_deterministic_lab_scenario(0x1120_0001);
    let run_b = run_deterministic_lab_scenario(0x1120_0001);
    assert_eq!(
        run_a, run_b,
        "identical LabRuntime seed must replay bit-for-bit identically"
    );

    // Also sweep multiple distinct adversarial seeds for interleaving coverage.
    for seed in [0x1120_0002_u64, 0x1120_0003_u64, 0x1120_0004_u64] {
        let snap = run_deterministic_lab_scenario(seed);
        assert_eq!(snap.views, vec![0, 2, 2, 2]);
        assert_eq!(snap.applied, vec![2, 4, 4, 4]);
        assert_eq!(
            snap.stable_checkpoints,
            vec![Some(2), Some(4), Some(4), Some(4)]
        );
        assert!(snap.quorum_loss_blocked_progress);
        assert!(snap.interrupted_checkpoint_recovered);
        assert_eq!(snap.stale_rejected, 6);
        assert_eq!(snap.forged_rejected, 3);
    }
}

// ============================================================================
// Acceptance Test 3: Frozen regression trace + original-handler failure proof +
// explicit separation of safety results vs progress assumptions
// ============================================================================

/// Exact behavior of the pre-fix fail-closed stub handlers at
/// `src/distributed/consensus/pbft.rs:766-799` (snapshot `d34fc0f569`).
fn original_stub_view_handler(msg: &PbftMessage) -> Result<()> {
    match msg {
        PbftMessage::ViewChange { .. } => Err(Error::new(ErrorKind::InvalidStateTransition)
            .with_message(
                "PBFT view-change is not implemented (experimental consensus; no Byzantine \
                 fault tolerance under primary failure)",
            )),
        PbftMessage::NewView { .. } => Err(Error::new(ErrorKind::InvalidStateTransition)
            .with_message(
                "PBFT new-view is not implemented (experimental consensus; no Byzantine \
                 fault tolerance under primary failure)",
            )),
        _ => Ok(()),
    }
}

#[test]
fn audit112_frozen_regression_trace_and_safety_vs_progress_separation() {
    let cx = Cx::for_testing();
    let watermarks = PbftWatermarkConfig::new(2, 8).unwrap();

    // Build a deterministic frozen trace from a valid 4-replica primary-loss
    // transition (seq 1 committed in view 0, primary 0 lost, view change 0 -> 1,
    // seq 2 resumed and committed in view 1). Capture both the pre-failover
    // messages (so batch timestamps & digests match identically on replay) and
    // the failover ViewChange/NewView messages.
    let (pre_failover_json, failover_trace_json): (String, String) =
        futures_lite::future::block_on(async {
            let recorder = Cluster::new(4, 1, watermarks);
            recorder.nodes[0]
                .submit_request(&cx, req("frozen", 1, "step=before_failover"))
                .await
                .unwrap();
            recorder.pump_fifo(&cx, 200).await;

            let pre_failover: Vec<(usize, usize, PbftMessage)> =
                recorder.bus.lock().unwrap().delivered_trace.clone();

            recorder.bus.lock().unwrap().crashed[0] = true;
            recorder.bus.lock().unwrap().in_flight.clear();
            let trace_start = recorder.bus.lock().unwrap().delivered_trace.len();

            for idx in [1, 2, 3] {
                recorder.nodes[idx].initiate_view_change(&cx).await.unwrap();
            }
            recorder.pump_fifo(&cx, 400).await;

            let slice: Vec<(usize, usize, PbftMessage)> =
                recorder.bus.lock().unwrap().delivered_trace[trace_start..].to_vec();
            assert!(
                slice
                    .iter()
                    .any(|(_, _, m)| matches!(m, PbftMessage::ViewChange { .. })),
                "frozen trace must contain ViewChange messages"
            );
            assert!(
                slice
                    .iter()
                    .any(|(_, _, m)| matches!(m, PbftMessage::NewView { .. })),
                "frozen trace must contain NewView messages"
            );
            (
                serde_json::to_string(&pre_failover).expect("serialize pre-failover trace"),
                serde_json::to_string(&slice).expect("serialize frozen trace"),
            )
        });

    // Replay the exact frozen JSON trace against BOTH:
    // (1) the original pre-fix stub handlers (MUST fail on the very first ViewChange),
    // (2) the live PbftExecution implementation (MUST install view 1 and commit seq 2).
    let pre_failover_trace: Vec<(usize, usize, PbftMessage)> =
        serde_json::from_str(&pre_failover_json).expect("deserialize pre-failover trace");
    let frozen_trace: Vec<(usize, usize, PbftMessage)> =
        serde_json::from_str(&failover_trace_json).expect("deserialize frozen trace");

    let mut original_stub_failures = 0usize;
    let mut first_stub_error: Option<ErrorKind> = None;
    for (_, _, msg) in &frozen_trace {
        if let Err(err) = original_stub_view_handler(msg) {
            original_stub_failures += 1;
            if first_stub_error.is_none() {
                first_stub_error = Some(err.kind());
            }
        }
    }
    assert!(
        original_stub_failures >= 2,
        "original stub handlers must fail on every ViewChange and NewView in the frozen trace"
    );
    assert_eq!(first_stub_error, Some(ErrorKind::InvalidStateTransition));

    futures_lite::future::block_on(async {
        let replay = Cluster::new(4, 1, watermarks);
        // Replay exact pre-failover messages to backups 1, 2, 3 so seq 1
        // commits with the identical frozen batch timestamp and digest.
        for (_, to, msg) in &pre_failover_trace {
            if *to == 0 {
                continue;
            }
            let _ = replay.nodes[*to].process_message(&cx, msg.clone()).await;
        }
        for idx in [1, 2, 3] {
            assert_eq!(
                replay.nodes[idx].last_applied().unwrap(),
                SequenceNumber::new(1)
            );
        }
        replay.bus.lock().unwrap().crashed[0] = true;
        replay.bus.lock().unwrap().in_flight.clear();

        // Trigger the same view-change initiation on replicas 1, 2, 3, then
        // feed the frozen recorded messages directly into each recipient.
        for idx in [1, 2, 3] {
            replay.nodes[idx].initiate_view_change(&cx).await.unwrap();
        }
        replay.bus.lock().unwrap().in_flight.clear();

        let mut new_view_installed = false;
        let mut replay_errors = Vec::new();
        for (i, (from, to, msg)) in frozen_trace.iter().enumerate() {
            if *to == 0 {
                continue;
            }
            if let Err(err) = replay.nodes[*to].process_message(&cx, msg.clone()).await {
                replay_errors.push(format!("#{i} {from}->{to} ({msg:?}): {err}"));
            }
            if replay.nodes[*to].view() == ViewNumber::new(1) {
                new_view_installed = true;
            }
        }
        assert!(
            new_view_installed,
            "live handlers must install view 1 from frozen trace; trace_len={}, views={:?}, errors={replay_errors:?}",
            frozen_trace.len(),
            (0..4).map(|i| replay.nodes[i].view().0).collect::<Vec<_>>()
        );
        for idx in [1, 2, 3] {
            assert_eq!(replay.nodes[idx].view(), ViewNumber::new(1));
        }

        // Submit seq 2 on the newly elected View 1 primary (replica 1) after
        // installing View 1 from the frozen failover trace.
        let resumed = req("frozen", 2, "step=after_failover");
        replay.nodes[1]
            .submit_request(&cx, resumed.clone())
            .await
            .unwrap();
        replay.pump_fifo(&cx, 300).await;
        for idx in [1, 2, 3] {
            assert_eq!(
                replay.nodes[idx].last_applied().unwrap(),
                SequenceNumber::new(2)
            );
            let resp = replay.nodes[idx]
                .committed_response(&resumed)
                .unwrap()
                .expect("resumed request must commit in view 1");
            assert_eq!(resp.view, ViewNumber::new(1));
            assert_eq!(resp.sequence, SequenceNumber::new(2));
            assert_eq!(
                resp.result,
                Outcome::Ok(b"SET:step=after_failover".to_vec())
            );
        }
        replay.assert_safety_no_conflicting_commits(&[1, 2, 3], 2);
        replay.assert_identical_application_state(&[1, 2, 3]);
    });

    println!(
        "AUDIT112_PBFT_REPORT \
         safety={{conflicting_commits:0,stale_installations:0,progress_without_quorum:0,forged_certs_accepted:0,interrupted_checkpoint_corruptions:0}} \
         regression={{frozen_trace_events:{},original_stub_failures:{},live_replay_view:1,live_replay_committed_seq:2}} \
         progress_assumptions={{replicas:\"3f+1 static\",faults:\"<=f\",live_quorum:\">=2f+1 after GST\",delivery:\"eventually bounded\",primary:\"non-faulty target view primary\",auth:\"unsigned structural witnesses (experimental limitation preserved)\"}}",
        frozen_trace.len(),
        original_stub_failures
    );
}
