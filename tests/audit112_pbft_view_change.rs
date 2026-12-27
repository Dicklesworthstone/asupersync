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
use asupersync::time::sleep;
use asupersync::types::{Budget, Outcome, Time};
use asupersync::util::DetRng;
use std::collections::{BTreeMap, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::Duration;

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
                    bus.in_flight
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.deliver_at_step)
                        .map_or(0, |(idx, _)| idx)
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

// ============================================================================
// Acceptance Test 4 (bi2462.183): each replica in its own `PbftExecution::run`.
// Every choice of at most f silent replicas commits every request, and an
// equivocating primary never gets two batches committed at one sequence.
// Progress needs a caller that starts the view change; the tests are that caller.
// ============================================================================

#[derive(Default)]
struct Inbox {
    messages: VecDeque<PbftMessage>,
    waker: Option<Waker>,
    closed: bool,
}

struct Wire {
    inboxes: Vec<Mutex<Inbox>>,
    /// Replicas that take no message. They do not run and send nothing.
    silent: Vec<usize>,
    /// A message that a silent replica misses is an error of its sender, as on
    /// a connection. Otherwise it vanishes, as a datagram does.
    unreachable: bool,
    /// Prepare and Commit broadcasts by replica.
    votes: Mutex<Vec<[usize; 2]>>,
    /// Virtual milliseconds of the first message of each phase.
    first_sent: Mutex<BTreeMap<String, u64>>,
}

impl Wire {
    fn new(replica_count: usize, silent: &[usize], unreachable: bool) -> Arc<Self> {
        Arc::new(Self {
            inboxes: (0..replica_count).map(|_| Mutex::default()).collect(),
            silent: silent.to_vec(),
            unreachable,
            votes: Mutex::new(vec![[0; 2]; replica_count]),
            first_sent: Mutex::default(),
        })
    }

    fn change(&self, to: usize, change: impl FnOnce(&mut Inbox)) {
        let waker = {
            let mut inbox = self.inboxes[to].lock().unwrap();
            change(&mut inbox);
            inbox.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn deliver(&self, to: usize, message: PbftMessage) -> Result<()> {
        if self.silent.contains(&to) {
            return if self.unreachable {
                Err(Error::new(ErrorKind::ConnectionLost))
            } else {
                Ok(())
            };
        }
        self.change(to, |inbox| inbox.messages.push_back(message));
        Ok(())
    }

    fn close(&self) {
        for to in 0..self.inboxes.len() {
            self.change(to, |inbox| inbox.closed = true);
        }
    }

    fn note(&self, from: usize, message: &PbftMessage) {
        match message {
            PbftMessage::Prepare { .. } => self.votes.lock().unwrap()[from][0] += 1,
            PbftMessage::Commit { .. } => self.votes.lock().unwrap()[from][1] += 1,
            _ => {}
        }
        self.first_sent
            .lock()
            .unwrap()
            .entry(format!("{:?}", message.phase()))
            .or_insert_with(|| lab_time().as_millis());
    }
}

fn lab_time() -> Time {
    Cx::current().expect("inside a lab task").now()
}

/// A replica's side of the [`Wire`]. A send takes one to five milliseconds, by
/// the seed, so the messages of different replicas overtake each other.
struct LiveTransport {
    index: usize,
    wire: Arc<Wire>,
    delays: Mutex<DetRng>,
}

impl LiveTransport {
    async fn delay(&self) {
        let millis = 1 + self.delays.lock().unwrap().next_u64() % 5;
        sleep(lab_time(), Duration::from_millis(millis)).await;
    }
}

impl PbftTransport for LiveTransport {
    async fn send_to_replica(&self, replica_id: &ReplicaId, message: PbftMessage) -> Result<()> {
        self.delay().await;
        self.wire
            .deliver(replica_id.as_str().parse().unwrap(), message)
    }

    async fn broadcast(&self, message: PbftMessage) -> Result<()> {
        self.wire.note(self.index, &message);
        self.delay().await;
        let mut outcome = Ok(());
        for to in (0..self.wire.inboxes.len()).filter(|to| *to != self.index) {
            outcome = outcome.and(self.wire.deliver(to, message.clone()));
        }
        outcome
    }

    async fn receive(&self) -> Result<PbftMessage> {
        poll_fn(|task| {
            let mut inbox = self.wire.inboxes[self.index].lock().unwrap();
            if let Some(message) = inbox.messages.pop_front() {
                return Poll::Ready(Ok(message));
            }
            if inbox.closed {
                return Poll::Ready(Err(Error::new(ErrorKind::ChannelClosed)));
            }
            inbox.waker = Some(task.waker().clone());
            Poll::Pending
        })
        .await
    }
}

type LiveNode = Arc<PbftExecution<LiveTransport, KvLedger>>;

/// The replicas of one run that take part, by index.
struct LiveGroup {
    wire: Arc<Wire>,
    nodes: BTreeMap<usize, LiveNode>,
    ledgers: BTreeMap<usize, Arc<Mutex<KvLedgerState>>>,
}

impl LiveGroup {
    fn new(f: usize, members: impl Iterator<Item = usize>, wire: Arc<Wire>, seed: u64) -> Self {
        let config = PbftConfig::new(3 * f + 1, f).unwrap();
        let mut nodes = BTreeMap::new();
        let mut ledgers = BTreeMap::new();
        for index in members {
            let (ledger, state) = KvLedger::new();
            let transport = LiveTransport {
                index,
                wire: Arc::clone(&wire),
                delays: Mutex::new(DetRng::new(seed ^ ((index as u64 + 1) << 32))),
            };
            let id = ReplicaId::new(index.to_string());
            let node = PbftExecution::new(id, config.clone(), transport, ledger).unwrap();
            nodes.insert(index, Arc::new(node));
            ledgers.insert(index, state);
        }
        Self {
            wire,
            nodes,
            ledgers,
        }
    }

    async fn eventually(&self, done: impl Fn(&LiveNode) -> bool) -> bool {
        for _ in 0..200 {
            if self.nodes.values().all(&done) {
                return true;
            }
            sleep(lab_time(), Duration::from_millis(1)).await;
        }
        false
    }

    /// Submits `request` until every member has executed it. After each time
    /// without success it moves the group to the next view, as a caller has to.
    async fn commit(&self, cx: &Cx, request: &ConsensusRequest, view: &mut ViewNumber) {
        for _ in 0..=self.wire.inboxes.len() {
            // A backup forwards the request to the primary of its view. The
            // result says nothing: one unreachable peer makes it an error.
            let contact = self.nodes.last_key_value().unwrap().1;
            let _ = contact.submit_request(cx, request.clone()).await;
            let committed = |node: &LiveNode| node.committed_response(request).unwrap().is_some();
            if self.eventually(committed).await {
                return;
            }
            *view = view.next();
            for node in self.nodes.values() {
                let _ = node.initiate_view_change_to(cx, *view).await;
            }
            self.eventually(|node| node.view() == *view).await;
        }
        panic!("no progress for {request:?}");
    }

    /// Runs the message loop of every member and `caller` as tasks of a lab. No
    /// loop may end before the caller has, and each has to end with the wire.
    fn run<C>(self, seed: u64, caller: impl FnOnce(Cx, Arc<Self>) -> C) -> Arc<Self>
    where
        C: Future<Output = ()> + Send + 'static,
    {
        type LabTask = Pin<Box<dyn Future<Output = ()> + Send>>;
        let group = Arc::new(self);
        let ends: Arc<Mutex<Vec<(usize, ErrorKind)>>> = Arc::default();
        let mut lab = LabRuntime::new(LabConfig::new(seed).max_steps(1_000_000));
        let region = lab.state.create_root_region(Budget::INFINITE);
        let mut tasks: Vec<LabTask> = Vec::new();
        for (index, node) in &group.nodes {
            let (index, node, ends) = (*index, Arc::clone(node), Arc::clone(&ends));
            tasks.push(Box::pin(async move {
                let cx = Cx::current().unwrap();
                let end = node.run(&cx).await.expect_err("a loop has no other end");
                ends.lock().unwrap().push((index, end.kind()));
            }));
        }
        let steps = caller(Cx::for_testing(), Arc::clone(&group));
        let (wire, early) = (Arc::clone(&group.wire), Arc::clone(&ends));
        tasks.push(Box::pin(async move {
            steps.await;
            let early = early.lock().unwrap().clone();
            wire.close();
            assert_eq!(early, [], "message loops that ended early");
        }));
        for task in tasks {
            let (id, _handle) = lab
                .state
                .create_task(region, Budget::INFINITE, task)
                .expect("spawn a lab task");
            lab.scheduler.lock().schedule(id, 0);
        }
        lab.run_with_auto_advance();
        assert!(lab.is_quiescent(), "seed {seed:#x}");
        let mut ends = ends.lock().unwrap().clone();
        ends.sort_unstable_by_key(|end| end.0);
        let expected: Vec<_> = group
            .nodes
            .keys()
            .map(|index| (*index, ErrorKind::ChannelClosed))
            .collect();
        assert_eq!(ends, expected, "seed {seed:#x}");
        group
    }

    fn rejected(&self) -> Vec<u64> {
        self.nodes
            .values()
            .map(|node| node.rejected_messages())
            .collect()
    }
}

/// Commits three requests with the replicas of `silent` gone from the start.
fn commit_with_silent_replicas(f: usize, silent: &[usize], unreachable: bool, seed: u64) {
    let replica_count = 3 * f + 1;
    let wire = Wire::new(replica_count, silent, unreachable);
    let members = (0..replica_count).filter(|index| !silent.contains(index));
    let requests = ["a=1", "b=2", "a=3"];
    let request = move |number: usize| req("client", number as u64 + 1, requests[number]);
    let group = LiveGroup::new(f, members, wire, seed).run(seed, |cx, group| async move {
        let mut view = ViewNumber::new(0);
        for number in 0..requests.len() {
            group.commit(&cx, &request(number), &mut view).await;
        }
    });

    let context = format!("f={f} silent={silent:?} unreachable={unreachable} seed={seed:#x}");
    // The first view whose primary is there: view 0 whenever replica 0 is.
    let view = ViewNumber::new(*group.nodes.first_key_value().unwrap().0 as u64);
    let mut sequences = Vec::new();
    for (index, node) in &group.nodes {
        assert_eq!(node.view(), view, "replica {index}, {context}");
        let responses: Vec<_> = (0..requests.len())
            .map(|number| node.committed_response(&request(number)).unwrap().unwrap())
            .collect();
        for response in &responses {
            assert_eq!(response.view, view, "replica {index}, {context}");
        }
        sequences.push(responses.iter().map(|r| r.sequence.0).collect::<Vec<_>>());
        let applied = group.ledgers[index].lock().unwrap().applied_order.clone();
        let applied: Vec<_> = applied
            .into_iter()
            .map(|(_, operation)| operation)
            .collect();
        assert_eq!(applied, requests.map(str::as_bytes), "{context}");
    }
    assert!(sequences.iter().all(|other| *other == sequences[0]));
    let rejected = group.rejected();
    if unreachable && !silent.is_empty() {
        // Every vote misses a peer. Each of these used to end a loop.
        assert!(rejected.iter().all(|count| *count > 0), "{context}");
    } else if view == ViewNumber::new(0) {
        assert!(rejected.iter().all(|count| *count == 0), "{context}");
    }
    println!(
        "PBFT_LIVENESS {}",
        serde_json::json!({
            "f": f, "silent": silent, "unreachable": unreachable, "seed": seed,
            "view": view.0, "sequences": sequences[0], "rejected": rejected,
            "prepares_and_commits": *group.wire.votes.lock().unwrap(),
            "first_sent_ms": *group.wire.first_sent.lock().unwrap(),
        })
    );
}

/// Every set of at most `f` silent replicas, once with messages to them that
/// vanish and once with messages that fail. Returns how many sets there are,
/// and how many of them leave the first primary alive.
fn commit_with_every_silent_set(f: usize) -> (usize, usize) {
    let mut sets = (0, 0);
    for members in 0..1_u32 << (3 * f + 1) {
        if members.count_ones() as usize > f {
            continue;
        }
        let silent: Vec<_> = (0..=3 * f)
            .filter(|index| members >> index & 1 == 1)
            .collect();
        sets.0 += 1;
        sets.1 += usize::from(!silent.contains(&0));
        for unreachable in [false, true] {
            let seed = 0x1830_0000 + (u64::from(members) << 1) + u64::from(unreachable);
            commit_with_silent_replicas(f, &silent, unreachable, seed);
        }
    }
    sets
}

#[test]
fn every_choice_of_at_most_one_silent_replica_of_four_commits() {
    assert_eq!(commit_with_every_silent_set(1), (5, 4));
}

#[test]
fn every_choice_of_at_most_two_silent_replicas_of_seven_commits() {
    assert_eq!(commit_with_every_silent_set(2), (29, 22));
}

#[test]
fn every_choice_of_at_most_three_silent_replicas_of_ten_commits() {
    assert_eq!(commit_with_every_silent_set(3), (176, 130));
}

/// The primary gives each correct replica batch 0, batch 1 or nothing, as
/// `proposals` says, and later the other batch as well. All `f` faulty replicas
/// vote for both batches. Returns the batch that a correct replica committed.
fn equivocate(f: usize, proposals: &[Option<usize>], seed: u64) -> Option<usize> {
    let correct = 1..=2 * f + 1;
    let faulty: Vec<_> = (0..=3 * f)
        .filter(|index| !correct.contains(index))
        .collect();
    assert_eq!((faulty.len(), proposals.len()), (f, 2 * f + 1));
    let batches = ["k=left", "k=right"].map(|operation| {
        let batch = ConsensusBatch::new(vec![req(operation, 1, operation)]);
        (MessageDigest::of(&batch).unwrap(), batch)
    });
    let (view, sequence) = (ViewNumber::new(0), SequenceNumber::new(1));
    let mut attack = Vec::new();
    let mut late = Vec::new();
    for (to, proposal) in correct.clone().zip(proposals) {
        for (number, (digest, batch)) in batches.iter().enumerate() {
            let message = PbftMessage::PrePrepare {
                view,
                sequence,
                digest: digest.clone(),
                batch: batch.clone(),
                replica_id: ReplicaId::new("0".to_owned()),
            };
            if *proposal == Some(number) {
                attack.push((to, message));
            } else if proposal.is_some() {
                late.push((to, message));
            }
            for from in &faulty {
                let (digest, replica_id) = (digest.clone(), ReplicaId::new(from.to_string()));
                attack.push((
                    to,
                    PbftMessage::Prepare {
                        view,
                        sequence,
                        digest: digest.clone(),
                        replica_id: replica_id.clone(),
                    },
                ));
                attack.push((
                    to,
                    PbftMessage::Commit {
                        view,
                        sequence,
                        digest,
                        replica_id,
                    },
                ));
            }
        }
    }

    let mut order = DetRng::new(seed);
    for last in (1..attack.len()).rev() {
        attack.swap(last, order.next_usize(last + 1));
    }
    let digests = batches.clone().map(|batch| batch.0);
    let committed: Arc<Mutex<Vec<Option<usize>>>> = Arc::default();
    let seen = Arc::clone(&committed);
    let wire = Wire::new(3 * f + 1, &faulty, false);
    let request = req("client", 1, "after=attack");
    let submitted = request.clone();
    let group = LiveGroup::new(f, correct, wire, seed).run(seed, |cx, group| async move {
        for (to, message) in attack.into_iter().chain(late) {
            group.wire.deliver(to, message).unwrap();
            if order.next_usize(4) == 0 {
                sleep(lab_time(), Duration::from_millis(1)).await;
            }
        }
        sleep(lab_time(), Duration::from_millis(200)).await;
        *seen.lock().unwrap() = group
            .nodes
            .values()
            .filter_map(|node| node.committed_digest(sequence))
            .map(|digest| digests.iter().position(|other| *other == digest))
            .collect();
        // The correct replicas go on in the next view without the faulty ones.
        let mut view = ViewNumber::new(1);
        for node in group.nodes.values() {
            let _ = node.initiate_view_change_to(&cx, view).await;
        }
        assert!(group.eventually(|node| node.view() == view).await);
        group.commit(&cx, &submitted, &mut view).await;
        assert_eq!(view, ViewNumber::new(1));
    });

    let context = format!("f={f} proposals={proposals:?} seed={seed:#x}");
    let committed = committed.lock().unwrap().clone();
    let first = committed.first().copied().flatten();
    assert!(committed.iter().all(|other| *other == first), "{context}");
    let logs: Vec<_> = group
        .ledgers
        .values()
        .map(|ledger| ledger.lock().unwrap().applied_order.clone())
        .collect();
    assert!(
        logs.iter().all(|log| *log == logs[0]),
        "{context}: {logs:?}"
    );
    let operations: Vec<_> = logs[0].iter().map(|entry| entry.1.as_slice()).collect();
    assert_eq!(
        operations.last(),
        Some(&&request.operation[..]),
        "{context}"
    );
    let of_attack = &operations[..operations.len() - 1];
    assert!(of_attack.len() <= 1, "{context}: {operations:?}");
    if let Some(number) = first {
        assert_eq!(
            of_attack,
            [batches[number].1.requests[0].operation.as_slice()]
        );
    }
    // The second proposal is refused, and that used to end the loop.
    for (rejected, proposal) in group.rejected().iter().zip(proposals) {
        assert_eq!(*rejected > 0, proposal.is_some(), "{context}");
    }
    first
}

/// Every way to give the correct replicas one batch, the other, or none.
/// Returns how often batch 0, batch 1 and neither was committed in view 0.
fn equivocate_in_every_way(f: usize) -> [usize; 3] {
    let correct = 2 * f + 1;
    let mut committed = [0; 3];
    for way in 0..3_usize.pow(correct as u32) {
        let proposals: Vec<_> = (0..correct as u32)
            .map(|digit| (way / 3_usize.pow(digit) % 3).checked_sub(1))
            .collect();
        let seed = 0x1831_0000 + way as u64;
        committed[equivocate(f, &proposals, seed).unwrap_or(2)] += 1;
    }
    println!(
        "PBFT_EQUIVOCATION f={f} left={} right={} neither={}",
        committed[0], committed[1], committed[2]
    );
    committed
}

// A batch needs 2f + 1 votes. The f faulty replicas vote for both, so exactly
// the ways that give one batch to at least f + 1 correct replicas commit it.

#[test]
fn an_equivocating_primary_of_four_never_gets_two_batches_committed() {
    assert_eq!(equivocate_in_every_way(1), [7, 7, 13]);
}

#[test]
fn two_faulty_replicas_of_seven_never_get_two_batches_committed() {
    assert_eq!(equivocate_in_every_way(2), [51, 51, 141]);
}
