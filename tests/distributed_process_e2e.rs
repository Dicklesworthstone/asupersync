//! A region that replicates itself to separate processes over mutual TLS.
//!
//! The test process is the origin. Every replica is a process of its own with its own store and
//! runtime, and so is the node that takes the region over. Each scenario prints rows behind
//! `E2E_ROW `, one JSON object per step. Suite: asupersync-bi2462.294.11; its other scenarios join
//! this file together with the repairs that they prove. E2E-DIST-01 is about the symbol router and
//! needs sockets, but no second process. E2E-DIST-04 runs a PBFT group with a faulty replica, each
//! replica in a task with a socket of its own. In E2E-DIST-05 the other process is a worker that
//! learns from signed epochs which capability tokens are revoked.
//!
//! `E2E_DIST_PLANT=old_sync` puts `RegionBridge::sync`, which sends nothing, in the place of
//! `RegionBridge::sync_replicas`. E2E-DIST-02 and E2E-DIST-03 must fail then.

#![cfg(all(
    unix,
    not(target_arch = "wasm32"),
    feature = "tls",
    feature = "test-internals"
))]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`; see tests/symbol_durable_process.rs.
#![recursion_limit = "256"]

use asupersync::cx::{MacaroonToken, RevocationClocks, RevocationLimits, RevocationSet};
use asupersync::distributed::consensus::pbft::{PbftExecution, PbftMessage};
use asupersync::distributed::consensus::{
    AuthenticatedPbftTransport, ConsensusRequest, MessageDigest, PbftAuthenticator, PbftConfig,
    PbftMembership, PbftPacketTransport, ReplicaId, SequenceNumber, UdpPbftTransport, ViewNumber,
};
use asupersync::distributed::distribution::{DistributionConfig, SymbolDistributor};
use asupersync::distributed::symbol_service::checkpoint::{
    CheckpointConfig, CheckpointError, ManifestLimits, RecoveryManifest, ReplicatedCheckpoint,
};
use asupersync::distributed::symbol_service::recovery::{
    RemoteRecoveryConfig, SnapshotDecodeLimits, SnapshotIdentity,
};
use asupersync::distributed::symbol_service::{
    RemoteSymbolTransport, SYMBOL_SERVICE_COMPUTATION, SymbolBatchLimits, SymbolReplicaStore,
    SymbolStoreLimits, register_symbol_service,
};
use asupersync::distributed::{
    EncodingConfig, RegionBridge, RegionSnapshot, ReplicaSync, ReplicaSyncError, ReplicaSyncResult,
    StateEncoder, SyncResult, TaskState,
};
use asupersync::net::UdpSocket;
use asupersync::record::distributed_region::{
    ConsistencyLevel, DistributedRegionConfig, ReplicaInfo,
};
use asupersync::remote::{
    NodeId, RemoteComputationClient, RemoteComputationClientConfig, RemoteComputationRegistry,
    RemoteComputationService, RemoteComputationServiceConfig, RemotePeerAdmissionPolicy,
    RemoteProtocolVersion,
};
use asupersync::runtime::{JoinError, RuntimeBuilder, SpawnError, TaskHandle};
use asupersync::security::{AuthKey, SecurityContext};
use asupersync::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use asupersync::tls::{
    Certificate, CertificateChain, CertificatePin, CertificatePinSet, ClientAuth, PrivateKey,
    RootCertStore, TlsAcceptor, TlsAcceptorBuilder, TlsConnector, TlsConnectorBuilder,
};
use asupersync::transport::{
    DispatchConfig, DispatchStrategy, Endpoint, EndpointId, RoutingTable, SymbolDatagramLimits,
    SymbolDispatcher, SymbolRouter, UdpSymbolSink,
};
use asupersync::types::{
    Budget, ObjectId, Outcome, RegionId, Symbol, SymbolId, SymbolKind, TaskId, Time,
};
use asupersync::util::DetRng;
use asupersync::{Cx, Error, ErrorKind};
use nkeys::{KeyPair, KeyPairType};
use std::io::{self, BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket as StdUdpSocket};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CERT: &[u8] = include_bytes!("fixtures/tls/server.crt");
const KEY: &[u8] = include_bytes!("fixtures/tls/server.key");
const PREFIX: &str = "ASUPERSYNC_DIST_";
const NOW: Time = Time::from_secs(10);
/// Long enough for a TLS handshake between debug builds on a loaded host.
const PATIENT: Duration = Duration::from_secs(20);
/// Only for a call that has to miss its acknowledgements.
const IMPATIENT: Duration = Duration::from_secs(3);
/// How old the newest epoch of a worker may be. No scenario takes this long.
const MAX_AGE: Duration = Duration::from_secs(1800);
const ORIGIN_ID: u64 = 77;
const EPOCH: u64 = 5;

/// The scenarios start processes and hold time limits, so they do not run beside each other.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn symbol_key() -> AuthKey {
    AuthKey::from_seed(42)
}
fn snapshot_key() -> AuthKey {
    AuthKey::from_seed(88)
}
fn manifest_key() -> AuthKey {
    AuthKey::from_seed(99)
}
fn region() -> RegionId {
    RegionId::new_for_test(9, 3)
}
fn task(index: u32) -> TaskId {
    TaskId::new_for_test(index, 0)
}

fn limits() -> SymbolBatchLimits {
    SymbolBatchLimits {
        max_encoded_bytes: 32_768,
        max_symbols: 64,
        max_payload_bytes: 16_384,
        max_decoded_bytes: 65_536,
    }
}
fn manifest_limits() -> ManifestLimits {
    ManifestLimits {
        max_encoded_bytes: 4096,
        max_replicas: 3,
        max_decoded_bytes: 4096,
    }
}
fn decode_limits() -> SnapshotDecodeLimits {
    SnapshotDecodeLimits {
        max_snapshot_bytes: 4096,
        max_source_symbols_per_block: 32,
        max_source_blocks: 4,
    }
}
fn store(id: &str) -> Arc<SymbolReplicaStore> {
    let bounds = SymbolStoreLimits {
        max_batches: 16,
        max_bytes: 262_144,
        max_batches_per_peer: 16,
        max_bytes_per_peer: 262_144,
    };
    Arc::new(SymbolReplicaStore::new(id, symbol_key(), limits(), bounds).expect("store"))
}

fn tls() -> (TlsAcceptor, TlsConnector, CertificatePinSet) {
    let certificate = Certificate::from_pem(CERT).unwrap().remove(0);
    let chain = CertificateChain::from_pem(CERT).unwrap();
    let key = PrivateKey::from_pem(KEY).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(&certificate).unwrap();
    let acceptor = TlsAcceptorBuilder::new(chain.clone(), key.clone())
        .client_auth(ClientAuth::Required(roots))
        .build()
        .unwrap();
    let mut pins = CertificatePinSet::new();
    pins.add(CertificatePin::compute_spki_sha256(&certificate).unwrap());
    let connector = TlsConnectorBuilder::new()
        .add_root_certificate(&certificate)
        .identity(chain, key)
        .with_certificate_pins(pins.clone())
        .build()
        .unwrap();
    (acceptor, connector, pins)
}

/// Routes to replicas r0, r1, … at ENDPOINTS, as the node "origin".
fn transport(cx: &Cx, endpoints: &[(String, SocketAddr)]) -> RemoteSymbolTransport {
    let (_, connector, _) = tls();
    let mut registry = RemoteComputationRegistry::new();
    register_symbol_service(&mut registry, store("schema-only")).unwrap();
    let policy = RemotePeerAdmissionPolicy::new(
        RemoteProtocolVersion::V1,
        registry.schema_registry().clone(),
    );
    let routes: Vec<_> = endpoints
        .iter()
        .map(|(id, endpoint)| {
            let config = RemoteComputationClientConfig::new()
                .with_max_attempts(1)
                .with_connect_timeout(PATIENT)
                .with_attempt_timeout(PATIENT);
            let client =
                RemoteComputationClient::new(*endpoint, "localhost", connector.clone(), config)
                    .unwrap();
            (id.clone(), client)
        })
        .collect();
    RemoteSymbolTransport::new_bounded(
        cx.clone(),
        policy.hello_for(NodeId::new("origin")),
        routes,
        Arc::new(symbol_key()),
        limits(),
        3,
    )
    .unwrap()
}

async fn recover(
    transport: &RemoteSymbolTransport,
    encoded_manifest: &[u8],
    expected: SnapshotIdentity,
) -> RegionSnapshot {
    let manifest = RecoveryManifest::from_canonical_bytes(
        encoded_manifest,
        &manifest_key(),
        expected,
        &NodeId::new("origin"),
        manifest_limits(),
    )
    .expect("manifest");
    let config = RemoteRecoveryConfig {
        max_replicas: 3,
        max_concurrent_requests: 3,
        required_replicas: 1,
        recovery_timeout: PATIENT * 2,
        replica_timeout: PATIENT,
        max_received_symbols: 192,
        max_received_payload_bytes: 49_152,
    };
    transport
        .recover_checkpoint_on_quorum(&manifest, config, decode_limits(), &snapshot_key())
        .await
        .expect("recovery")
}

/// What two nodes must agree on after a recovery. `create_snapshot` only looks at the region: its
/// number belongs to the exports, not to the replicas.
fn describe(bridge: &mut RegionBridge) -> String {
    let snapshot = bridge.create_snapshot(NOW);
    let mut tasks: Vec<_> = snapshot
        .tasks
        .iter()
        .map(|task| (task.task_id, task.state, task.priority))
        .collect();
    tasks.sort_by_key(|entry| entry.0);
    format!("{:?} {tasks:?} {:?}", snapshot.state, snapshot.children)
}

fn identity(sequence: u64) -> SnapshotIdentity {
    SnapshotIdentity {
        region_id: region(),
        origin_id: ORIGIN_ID,
        epoch: EPOCH,
        sequence,
    }
}

fn say(word: &str, text: &str) {
    println!("{PREFIX}{word} {text}");
    io::stdout().flush().unwrap();
}

fn variable(name: &str) -> String {
    std::env::var(name).expect(name)
}

// The other processes. This entry is ignored on purpose: the scenarios below start it.
#[test]
#[ignore = "started by the scenarios as a process of its own"]
fn other_process() {
    match variable("ASUP_DIST_ROLE").as_str() {
        "replica" => replica(&variable("ASUP_DIST_ID")),
        "heir" => heir(),
        "worker" => worker(),
        role => panic!("unknown role {role}"),
    }
}

fn replica(id: &str) {
    let retained = store(id);
    let mut registry = RemoteComputationRegistry::new();
    register_symbol_service(&mut registry, Arc::clone(&retained)).unwrap();
    let (acceptor, _, pins) = tls();
    let mut policy = RemotePeerAdmissionPolicy::new(
        RemoteProtocolVersion::V1,
        registry.schema_registry().clone(),
    );
    policy
        .grant_tls_peer(NodeId::new("origin"), pins, [SYMBOL_SERVICE_COMPUTATION])
        .unwrap();
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let service = runtime
        .block_on(RemoteComputationService::bind(
            "127.0.0.1:0",
            acceptor,
            policy,
            registry,
            RemoteComputationServiceConfig::new()
                .with_max_connections(Some(8))
                .with_drain_timeout(Duration::from_secs(5)),
        ))
        .unwrap();
    let operator = service.handle();
    say("READY", &service.local_addr().unwrap().to_string());
    let stdin = thread::spawn(move || {
        let _ = io::stdin().read(&mut [0]);
        let _ = operator.begin_drain();
    });
    runtime
        .block_on(async {
            let cx = Cx::current().unwrap();
            asupersync::time::timeout(cx.now(), Duration::from_secs(240), service.run(&cx)).await
        })
        .expect("replica deadline")
        .expect("replica drain");
    stdin.join().unwrap();
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
    say("DONE", &retained.stats().batches.to_string());
}

/// Takes the region over with nothing but a manifest, the keys and the address of one replica.
fn heir() {
    let sequence = variable("ASUP_DIST_SEQUENCE").parse().unwrap();
    let encoded = std::fs::read(variable("ASUP_DIST_MANIFEST")).unwrap();
    let endpoint = variable("ASUP_DIST_ENDPOINT").parse().unwrap();
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        // The other two are gone, and the heir does not know where they were.
        let mut endpoints = closed_endpoints();
        endpoints[2].1 = endpoint;
        let transport = transport(&cx, &endpoints);
        let snapshot = recover(&transport, &encoded, identity(sequence)).await;
        let mut bridge = new_bridge(ConsistencyLevel::Quorum);
        bridge.apply_snapshot(&snapshot).expect("apply");
        assert_eq!(bridge.sync_state.last_applied_inbound_sequence, sequence);
        say("STATE", &describe(&mut bridge));
        bridge
            .begin_replication(ORIGIN_ID, EPOCH + 1)
            .expect("the next owner starts a series of its own");
    });
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
}

fn token_key() -> AuthKey {
    AuthKey::from_seed(241)
}

/// The clock that the issuer of epochs and its followers share.
fn wall_clock() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap()
}

/// Starts tasks only with tokens that the epochs of the test process leave valid. Every line that
/// it reads is one step: whether the epoch comes while the spawns are queued, and the epoch. It
/// answers with rules and numbers, never with a token, a key or an epoch.
fn worker() {
    let follower = RevocationSet::follower(token_key(), MAX_AGE, RevocationLimits::default());
    let runtime = RuntimeBuilder::current_thread()
        .require_spawn_authorization(token_key())
        .with_spawn_revocations(follower.clone())
        .build()
        .unwrap();
    let (steps, mut next_step) = asupersync::channel::mpsc::channel(4);
    let stdin = thread::spawn(move || {
        for line in io::stdin().lines() {
            steps.try_send(line.unwrap()).unwrap();
        }
    });
    let offer = |cx: &Cx, epoch: Option<Vec<u8>>| {
        let Some(epoch) = epoch else {
            return "no epoch".to_owned();
        };
        let now = RevocationClocks {
            issuer_ms: wall_clock().as_millis().try_into().unwrap(),
            verifier_ms: cx.now().as_millis(),
        };
        match follower.accept_epoch(&epoch, now) {
            Ok(number) => format!("epoch {number}"),
            Err(error) => format!("{error:?}"),
        }
    };
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        say("REGION", &cx.region_id().as_u64().to_string());
        let tokens: [Vec<u8>; 2] =
            serde_json::from_str(&next_step.recv(&cx).await.unwrap()).unwrap();
        let holders = tokens.map(|token| {
            let token = MacaroonToken::from_binary(&token).unwrap();
            cx.clone().with_macaroon(token)
        });
        let ran = Arc::new(AtomicU64::new(0));
        let spawn = |holder: &Cx| {
            let ran = Arc::clone(&ran);
            holder.spawn(move |_| {
                ran.fetch_add(1, Ordering::SeqCst);
                async {}
            })
        };
        let beats = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let mut earlier = None;
        while let Ok(step) = next_step.recv(&cx).await {
            let (queued, epoch): (bool, Option<Vec<u8>>) = serde_json::from_str(&step).unwrap();
            // This thread is the runtime's only worker. It admits nothing before it is given back.
            let early = queued.then(|| holders.each_ref().map(spawn));
            let mut said = vec![offer(&cx, epoch)];
            let tasks = early.unwrap_or_else(|| holders.each_ref().map(spawn));
            let before = ran.swap(0, Ordering::SeqCst);
            assert_eq!(before, 0, "nothing was admitted yet");
            let mut admitted = 0;
            for (name, task) in ["child", "sibling"].into_iter().zip(tasks) {
                let fate = fate(&cx, task).await;
                admitted += u64::from(fate == "ran");
                said.push(format!("{name} {fate}"));
            }
            assert_eq!(ran.swap(0, Ordering::SeqCst), admitted);
            if earlier.is_none() && admitted == 2 {
                let (beats, stop) = (Arc::clone(&beats), Arc::clone(&stop));
                let work = holders[0].spawn(move |cx| async move {
                    while !stop.load(Ordering::SeqCst) {
                        beats.fetch_add(1, Ordering::SeqCst);
                        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
                    }
                });
                earlier = Some(work.unwrap());
            }
            let work = match &earlier {
                None => "no earlier task",
                Some(_) if goes_on(&cx, &beats).await => "earlier task goes on",
                Some(_) => "earlier task stands still",
            };
            said.push(work.to_owned());
            say("STEP", &said.join("; "));
        }
        stop.store(true, Ordering::SeqCst);
        earlier.unwrap().join(&cx).await.unwrap();
    });
    stdin.join().unwrap();
    assert!(runtime.is_quiescent());
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
}

/// What became of a spawn, with the rule that refused it.
async fn fate(cx: &Cx, task: Result<TaskHandle<()>, SpawnError>) -> String {
    let rule = |text: &str| {
        let (_, rule) = text.split_once("refused by: ").expect("a rule");
        rule.split_once(')').expect("its end").0.to_owned()
    };
    match task {
        Err(error) => format!("refused at the call: {}", rule(&error.to_string())),
        Ok(mut task) => match task.join(cx).await {
            Ok(()) => "ran".to_owned(),
            Err(JoinError::Cancelled(reason)) => {
                format!("refused at admission: {}", rule(&reason.message.unwrap()))
            }
            Err(error) => panic!("{error}"),
        },
    }
}

async fn goes_on(cx: &Cx, beats: &AtomicU64) -> bool {
    let before = beats.load(Ordering::SeqCst);
    let limit = Instant::now() + PATIENT;
    while beats.load(Ordering::SeqCst) < before + 3 {
        if Instant::now() > limit {
            return false;
        }
        asupersync::time::sleep(cx.now(), Duration::from_millis(2)).await;
    }
    true
}

struct Process {
    child: Child,
    input: Option<ChildStdin>,
    pump: Option<JoinHandle<()>>,
    messages: mpsc::Receiver<String>,
}

impl Process {
    fn start(role: &str, variables: &[(&str, String)]) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "other_process", "--ignored", "--nocapture"])
            .env("ASUP_DIST_ROLE", role)
            .envs(variables.iter().map(|(name, value)| (*name, value)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start another process");
        let stdout = child.stdout.take().unwrap();
        let input = child.stdin.take();
        let (sender, messages) = mpsc::channel();
        let pump = thread::spawn(move || {
            for line in io::BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Some((_, message)) = line.split_once(PREFIX) {
                    let _ = sender.send(message.to_owned());
                }
            }
        });
        Self {
            child,
            input,
            pump: Some(pump),
            messages,
        }
    }

    /// One line for the process to read.
    fn tell(&mut self, line: &str) {
        writeln!(self.input.as_mut().unwrap(), "{line}").expect("it still reads");
    }

    /// The rest of the next message, which must begin with WORD.
    fn hear(&self, word: &str) -> String {
        let message = self
            .messages
            .recv_timeout(Duration::from_secs(90))
            .expect(word);
        let (first, rest) = message.split_once(' ').unwrap();
        assert_eq!(first, word);
        rest.to_owned()
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([name, &self.child.id().to_string()])
            .status()
            .expect("kill");
        assert!(status.success(), "kill {name}");
    }

    /// Ends the process without a chance to clean up.
    fn kill(&mut self) {
        self.child.kill().expect("kill");
        assert!(!self.child.wait().expect("reap").success());
    }

    /// Asks the process to end and waits for a clean exit.
    fn finish(&mut self) {
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("poll") {
                break status;
            }
            assert!(Instant::now() < deadline, "the process does not end");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "{status}");
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(pump) = self.pump.take() {
            let _ = pump.join();
        }
    }
}

fn start_replicas() -> (Vec<Process>, Vec<(String, SocketAddr)>) {
    let ids = ["r0", "r1", "r2"];
    let processes = ids.map(|id| Process::start("replica", &[("ASUP_DIST_ID", id.to_owned())]));
    let endpoints = ids
        .iter()
        .zip(&processes)
        .map(|(id, process)| ((*id).to_owned(), process.hear("READY").parse().unwrap()))
        .collect();
    (processes.into(), endpoints)
}

/// Addresses where nobody listens.
fn closed_endpoints() -> Vec<(String, SocketAddr)> {
    let listeners = ["r0", "r1", "r2"].map(|id| (id, TcpListener::bind("127.0.0.1:0").unwrap()));
    listeners
        .iter()
        .map(|(id, listener)| ((*id).to_owned(), listener.local_addr().unwrap()))
        .collect()
}

fn new_bridge(level: ConsistencyLevel) -> RegionBridge {
    let config = DistributedRegionConfig {
        write_consistency: level,
        ..Default::default()
    };
    assert_eq!(config.replication_factor, 3);
    let mut bridge = RegionBridge::new_distributed(region(), None, Budget::default(), config);
    bridge
        .set_local_node(NodeId::new("origin"))
        .expect("node name");
    bridge
}

#[derive(Debug)]
enum Answer {
    NotNeeded,
    Synced(u64, Option<Box<ReplicatedCheckpoint>>),
    Pending(u64),
}

impl Answer {
    fn text(&self) -> String {
        match self {
            Self::NotNeeded => "NotNeeded".to_owned(),
            Self::Synced(sequence, _) => format!("Synced {sequence}"),
            Self::Pending(sequence) => format!("Pending {sequence}"),
        }
    }
}

/// Whether the run is the control with `RegionBridge::sync`.
fn old_sync() -> bool {
    std::env::var_os("E2E_DIST_PLANT").is_some_and(|plant| plant == "old_sync")
}

/// The owner of the region, and what the scenario has printed so far.
struct Origin {
    scenario: &'static str,
    level: ConsistencyLevel,
    acknowledged: usize,
    bridge: RegionBridge,
    encoder: StateEncoder,
    security: SecurityContext,
    replicas: Vec<ReplicaInfo>,
}

impl Origin {
    fn new(scenario: &'static str, level: ConsistencyLevel) -> Self {
        let mut bridge = new_bridge(level);
        bridge
            .begin_replication(ORIGIN_ID, EPOCH)
            .expect("replication series");
        let security = SecurityContext::new(symbol_key());
        let replicas = ["r0", "r1", "r2"].map(|id| {
            security.authorize_replica(id, None).unwrap();
            ReplicaInfo::new(id, "not used for routing")
        });
        let config = EncodingConfig {
            symbol_size: 128,
            max_source_blocks: 2,
            min_repair_symbols: 0,
            repair_overhead: 1.0,
            path_quality: None,
        };
        Self {
            scenario,
            level,
            acknowledged: 0,
            bridge,
            encoder: StateEncoder::new(config, DetRng::new(3)),
            security,
            replicas: replicas.into(),
        }
    }

    async fn send(
        &mut self,
        transport: &RemoteSymbolTransport,
        patience: Duration,
    ) -> Result<ReplicaSyncResult, ReplicaSyncError> {
        let mut distributor = SymbolDistributor::new(DistributionConfig {
            consistency: self.level,
            max_concurrent: 3,
            ack_timeout: patience,
            ..Default::default()
        });
        let request = ReplicaSync {
            transport,
            distributor: &mut distributor,
            encoder: &mut self.encoder,
            replicas: &self.replicas,
            security: &self.security,
            snapshot_key: &snapshot_key(),
            manifest_key: &manifest_key(),
            config: CheckpointConfig {
                manifest: manifest_limits(),
                decode: decode_limits(),
                minimum_recovery_replicas: 1,
                timeout: patience * 3,
            },
        };
        self.bridge.sync_replicas(NOW, request).await
    }

    async fn sync(&mut self, transport: &RemoteSymbolTransport, patience: Duration) -> Answer {
        self.acknowledged = 0;
        if old_sync() {
            return match self.bridge.sync(NOW).expect("sync") {
                SyncResult::NotNeeded => Answer::NotNeeded,
                SyncResult::Synced { sequence } => Answer::Synced(sequence, None),
                SyncResult::Pending { sequence } => Answer::Pending(sequence),
            };
        }
        match self.send(transport, patience).await {
            Ok(ReplicaSyncResult::NotNeeded) => Answer::NotNeeded,
            Ok(ReplicaSyncResult::Synced {
                sequence,
                checkpoint,
            }) => {
                self.acknowledged = checkpoint.distribution().acks.len();
                assert!(self.acknowledged >= 2, "two of three");
                Answer::Synced(sequence, Some(checkpoint))
            }
            Ok(ReplicaSyncResult::Pending { sequence, reason }) => {
                assert!(
                    matches!(
                        reason,
                        CheckpointError::Quorum { .. } | CheckpointError::Deadline
                    ),
                    "{reason:?}"
                );
                assert!(self.bridge.sync_state.last_sync_error.is_some());
                Answer::Pending(sequence)
            }
            other => panic!("{other:?}"),
        }
    }

    /// One call, its row and the comparison. Returns the checkpoint of a `Synced`.
    async fn expect(
        &mut self,
        step: &str,
        expected: &str,
        transport: &RemoteSymbolTransport,
        patience: Duration,
    ) -> Option<Box<ReplicatedCheckpoint>> {
        let started = Instant::now();
        let answer = self.sync(transport, patience).await;
        self.row(step, expected, &answer.text(), started);
        assert_eq!(answer.text(), expected, "{} {step}", self.scenario);
        match answer {
            Answer::Synced(_, checkpoint) => checkpoint,
            _ => None,
        }
    }

    fn row(&self, step: &str, expected: &str, observed: &str, started: Instant) {
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        let clock = &self.bridge.distributed().expect("distributed").vector_clock;
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.249\",\
             \"scenario_id\":\"{}\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
             \"pid\":{},\"region\":\"{}\",\"clock\":\"{clock}\",\"consistency\":\"{:?}\",\
             \"acknowledged\":{},\"pending_ops\":{},\"expected_outcome\":\"{expected}\",\
             \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
            self.scenario,
            std::process::id(),
            region(),
            self.level,
            self.acknowledged,
            self.bridge.sync_state.pending_ops,
            started.elapsed().as_millis()
        );
    }
}

/// Runs a scenario on a runtime of its own and checks that nothing of it is left.
fn run<F: Future<Output = ()>>(scenario: impl FnOnce(Cx) -> F) {
    let runtime = RuntimeBuilder::multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        scenario(Cx::current().unwrap()).await;
    });
    assert!(runtime.diagnostics().find_leaked_obligations().is_empty());
    assert!(runtime.shutdown_timeout(Duration::from_secs(5)));
}

/// Three sockets that belong to nobody but the test, one behind each endpoint of a table.
struct Sockets {
    receivers: Vec<StdUdpSocket>,
    table: Arc<RoutingTable>,
    dispatcher: SymbolDispatcher,
    sent: u32,
}

impl Sockets {
    fn new(table: RoutingTable, required: bool) -> Self {
        let table = Arc::new(table);
        let router = Arc::new(SymbolRouter::new(Arc::clone(&table)));
        let dispatcher = SymbolDispatcher::new(router, DispatchConfig::default());
        let receivers = (1..=3)
            .map(|id| {
                let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
                // Loopback delivers before `send_to` returns; this only bounds the empty reads.
                socket
                    .set_read_timeout(Some(Duration::from_millis(300)))
                    .unwrap();
                let address = socket.local_addr().unwrap().to_string();
                table.register_endpoint(Endpoint::new(EndpointId(id), address));
                socket
            })
            .collect();
        Self {
            receivers,
            table,
            dispatcher: if required {
                dispatcher.with_required_sinks()
            } else {
                dispatcher
            },
            sent: 0,
        }
    }

    async fn add_sink(&self, id: usize) {
        let peer = self.receivers[id - 1].local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sink = UdpSymbolSink::new(socket, peer, SymbolDatagramLimits::default()).unwrap();
        let id = EndpointId(id as u64);
        self.dispatcher.add_sink(id, Box::new(sink));
    }

    /// One symbol to every endpoint. Compares where the dispatcher says that it went with what
    /// the sockets have, and prints both. A failed endpoint has to be named as one without a sink.
    async fn broadcast(&mut self, cx: &Cx, step: &str, expected: &str) {
        let started = Instant::now();
        self.sent += 1;
        let text = format!("symbol number {} of {step}", self.sent);
        let id = SymbolId::new(ObjectId::new(2, 12), 0, self.sent);
        let symbol = Symbol::new(id, text.clone().into_bytes(), SymbolKind::Source);
        let symbol = SecurityContext::new(symbol_key()).sign_symbol(&symbol);
        let result = self
            .dispatcher
            .dispatch_with_strategy(cx, symbol, DispatchStrategy::Broadcast)
            .await
            .expect("broadcast");

        let sent_to: Vec<_> = result.sent_to.iter().map(|id| id.0).collect();
        let mut without_sink = Vec::new();
        for (id, error) in &result.failed_endpoints {
            assert!(error.to_string().contains("no sink registered"), "{error}");
            without_sink.push(id.0);
        }
        let mut received = Vec::new();
        for (id, socket) in (1_u64..).zip(&self.receivers) {
            let mut datagram = [0; 2048];
            while let Ok(length) = socket.recv(&mut datagram) {
                let found = datagram[..length]
                    .windows(text.len())
                    .any(|part| part == text.as_bytes());
                assert!(found, "{step}: socket {id} has a datagram of another step");
                received.push(id);
            }
        }
        let observed =
            format!("sent to {sent_to:?}, received by {received:?}, no sink {without_sink:?}");
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.212\",\
             \"scenario_id\":\"E2E-DIST-01\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
             \"pid\":{},\"messaging_fabric\":{},\"expected_outcome\":\"{expected}\",\
             \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
            std::process::id(),
            cfg!(feature = "messaging-fabric"),
            started.elapsed().as_millis()
        );
        assert_eq!(observed, expected, "{step}");
    }
}

/// The suite is built without `messaging-fabric`, as every default build is. Until
/// asupersync-bi2462.212 such a build could not remove an endpoint, and a dispatcher counted a
/// symbol for an endpoint without a sink as sent. By default it still does; that is the control.
#[test]
fn e2e_dist_01_a_symbol_counts_as_sent_where_a_socket_received_it() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    run(|cx| async move {
        let (table, admin) = RoutingTable::new_with_admin();
        let mut sockets = Sockets::new(table, true);
        for id in [1, 2] {
            sockets.add_sink(id).await;
        }
        let two_of_three = "sent to [1, 2], received by [1, 2], no sink [3]";
        sockets
            .broadcast(&cx, "one of three without a sink", two_of_three)
            .await;
        sockets.add_sink(3).await;
        let all = "sent to [1, 2, 3], received by [1, 2, 3], no sink []";
        sockets.broadcast(&cx, "three sinks", all).await;

        let second = EndpointId(2);
        let removed = sockets.table.remove_endpoint_with(&admin, second).unwrap();
        let address = removed.expect("endpoint 2").address.clone();
        let removed = "sent to [1, 3], received by [1, 3], no sink []";
        sockets.broadcast(&cx, "endpoint removed", removed).await;
        sockets
            .table
            .register_endpoint(Endpoint::new(second, address));
        let again = "sent to [1, 3], received by [1, 3], no sink [2]";
        sockets
            .broadcast(&cx, "added again, its old sink still there", again)
            .await;
        sockets.add_sink(2).await;
        sockets
            .broadcast(&cx, "added again, with a new sink", all)
            .await;

        let mut control = Sockets::new(RoutingTable::new(), false);
        for id in [1, 2] {
            control.add_sink(id).await;
        }
        let simulated = "sent to [1, 2, 3], received by [1, 2], no sink []";
        control
            .broadcast(&cx, "control: sinks not required", simulated)
            .await;
    });
}

#[test]
fn e2e_dist_02_a_quorum_is_counted_and_another_node_takes_over() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    run(|cx| async move {
        let (mut replicas, endpoints) = start_replicas();
        let transport = transport(&cx, &endpoints);
        let mut origin = Origin::new("E2E-DIST-02", ConsistencyLevel::Quorum);
        for index in [1, 2] {
            origin.bridge.add_task(task(index)).unwrap();
        }
        origin
            .bridge
            .add_child(RegionId::new_for_test(10, 0))
            .unwrap();
        origin
            .bridge
            .set_task_state(task(1), TaskState::Completed, 9)
            .unwrap();
        origin
            .expect("three replicas", "Synced 1", &transport, PATIENT)
            .await;
        origin
            .expect("no change since", "NotNeeded", &transport, PATIENT)
            .await;

        replicas[0].kill();
        origin
            .bridge
            .set_task_state(task(2), TaskState::Cancelled, 3)
            .unwrap();
        let second = origin
            .expect("one replica killed", "Synced 2", &transport, PATIENT)
            .await;
        assert_eq!(origin.bridge.sync_state.pending_ops, 0);
        let promised = describe(&mut origin.bridge);

        replicas[1].kill();
        origin.bridge.add_task(task(3)).unwrap();
        for step in ["two replicas killed", "the same call again"] {
            origin.expect(step, "Pending 3", &transport, PATIENT).await;
            assert!(origin.bridge.sync_state.sync_pending);
        }

        let checkpoint = second.expect("a checkpoint");
        let acknowledged = checkpoint.manifest().replicas();
        assert!(acknowledged.iter().any(|entry| entry.replica_id == "r2"));
        assert!(acknowledged.iter().all(|entry| entry.replica_id != "r0"));
        let started = Instant::now();
        let mut heir = Process::start(
            "heir",
            &[
                ("ASUP_DIST_SEQUENCE", "2".to_owned()),
                ("ASUP_DIST_ENDPOINT", endpoints[2].1.to_string()),
                (
                    "ASUP_DIST_MANIFEST",
                    write_manifest(checkpoint.encoded_manifest()),
                ),
            ],
        );
        let recovered = heir.hear("STATE");
        heir.finish();
        let same = if recovered == promised {
            "same state"
        } else {
            "another state"
        };
        origin.row(
            "a new process recovers number 2 from the last replica",
            "same state",
            same,
            started,
        );
        assert_eq!(recovered, promised);
        replicas[2].finish();
    });
}

/// The file stays: a test does not delete what a failure may have to be read from.
fn write_manifest(bytes: &[u8]) -> String {
    let path: PathBuf =
        std::env::temp_dir().join(format!("asupersync-dist-manifest-{}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    path.to_str().expect("a printable path").to_owned()
}

#[test]
fn e2e_dist_03_a_lost_snapshot_is_sent_again_and_leaves_no_gap() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    run(|cx| async move {
        let mut origin = Origin::new("E2E-DIST-03", ConsistencyLevel::Quorum);
        origin.bridge.add_task(task(1)).unwrap();
        let nowhere = transport(&cx, &closed_endpoints());
        for step in ["no network", "no network, second call"] {
            origin.expect(step, "Pending 1", &nowhere, PATIENT).await;
        }

        let (mut replicas, endpoints) = start_replicas();
        let transport = transport(&cx, &endpoints);
        let mut checkpoint = origin
            .expect("network back", "Synced 1", &transport, PATIENT)
            .await
            .expect("a checkpoint");
        let mut reader = new_bridge(ConsistencyLevel::Quorum);
        for number in 1..=4 {
            if number > 1 {
                origin.bridge.add_task(task(number)).unwrap();
                checkpoint = origin
                    .expect("in order", &format!("Synced {number}"), &transport, PATIENT)
                    .await
                    .expect("a checkpoint");
            }
            let expected = identity(number.into());
            let snapshot = recover(&transport, checkpoint.encoded_manifest(), expected).await;
            reader.apply_snapshot(&snapshot).expect("in order");
        }

        // Two replicas stand still, so number 5 misses its quorum. They may store it later.
        origin.bridge.add_task(task(5)).unwrap();
        for replica in &replicas[..2] {
            replica.signal("-STOP");
        }
        origin
            .expect("number 5 is lost", "Pending 5", &transport, IMPATIENT)
            .await;
        for replica in &replicas[..2] {
            replica.signal("-CONT");
        }

        // A later change waits for its turn behind the one that was lost.
        origin
            .bridge
            .set_task_state(task(5), TaskState::Completed, 1)
            .unwrap();
        origin
            .expect("number 5 again", "Synced 5", &transport, PATIENT)
            .await;
        assert_eq!(origin.bridge.sync_state.pending_ops, 1);
        let sixth = origin
            .expect("then number 6", "Synced 6", &transport, PATIENT)
            .await
            .expect("a checkpoint");
        origin
            .expect("nothing is left", "NotNeeded", &transport, PATIENT)
            .await;

        // The reader never saw number 5.
        let started = Instant::now();
        let snapshot = recover(&transport, sixth.encoded_manifest(), identity(6)).await;
        assert!(reader.apply_snapshot(&snapshot).is_err(), "a gap");
        reader
            .apply_checkpoint(&snapshot, identity(6))
            .expect("named exactly");
        let reached = reader.sync_state.last_applied_inbound_sequence.to_string();
        origin.row("the reader catches up", "6", &reached, started);
        assert_eq!(reached, "6");
        assert_eq!(describe(&mut reader), describe(&mut origin.bridge));

        // Repeated bytes are the same batch: six numbers, never a seventh entry.
        for replica in &mut replicas {
            replica.finish();
            let batches: u64 = replica.hear("DONE").parse().unwrap();
            assert!((5..=6).contains(&batches), "{batches} batches");
        }
    });
}

/// `Local` asks for no acknowledgement, and the other levels cannot get one here.
#[test]
fn e2e_dist_03_no_level_says_synced_without_a_replica() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    run(|cx| async move {
        let nowhere = transport(&cx, &closed_endpoints());
        for level in [
            ConsistencyLevel::One,
            ConsistencyLevel::Quorum,
            ConsistencyLevel::All,
            ConsistencyLevel::Local,
        ] {
            for listed in [3, 0] {
                let mut origin = Origin::new("E2E-DIST-03", level);
                origin.replicas.truncate(listed);
                origin.bridge.add_task(task(1)).unwrap();
                let started = Instant::now();
                let observed = if old_sync() {
                    origin.sync(&nowhere, PATIENT).await.text()
                } else {
                    match origin.send(&nowhere, PATIENT).await {
                        Ok(ReplicaSyncResult::Pending { sequence, .. }) => {
                            format!("Pending {sequence}")
                        }
                        Err(ReplicaSyncError::Policy) => "too few replicas".to_owned(),
                        Err(ReplicaSyncError::Checkpoint(CheckpointError::Configuration)) => {
                            "refused".to_owned()
                        }
                        other => format!("{other:?}"),
                    }
                };
                let expected = match (listed, level) {
                    (0, _) => "too few replicas",
                    (_, ConsistencyLevel::Local) => "refused",
                    _ => "Pending 1",
                };
                let step = format!("{listed} replicas listed, none reachable");
                origin.row(&step, expected, &observed, started);
                assert_eq!(observed, expected, "{level:?}, {listed} replicas listed");
                assert!(origin.bridge.sync_state.sync_pending);
                assert!(origin.bridge.sync_state.pending_ops > 0);
                assert_eq!(origin.bridge.sync_state.last_synced_sequence, 0);
            }
        }
    });
}

/// The packets of one replica, over two clones of its socket. A [`UdpPbftTransport`] allows one
/// operation at a time, and the message loop always receives, so a second one has to send.
struct Packets {
    receiver: UdpPbftTransport,
    sender: Arc<AsyncMutex<UdpPbftTransport>>,
}

impl Packets {
    async fn sender(&self) -> Result<OwnedMutexGuard<UdpPbftTransport>, Error> {
        let cx = Cx::current().expect("inside a task");
        OwnedMutexGuard::lock(Arc::clone(&self.sender), &cx)
            .await
            .map_err(|_| Error::new(ErrorKind::Cancelled))
    }
}

impl PbftPacketTransport for Packets {
    async fn send_packet(&self, to: &ReplicaId, packet: Vec<u8>) -> Result<(), Error> {
        self.sender().await?.send_packet(to, packet).await
    }

    async fn broadcast_packet(&self, packet: Vec<u8>) -> Result<(), Error> {
        self.sender().await?.broadcast_packet(packet).await
    }

    async fn receive_packet(&self, limit: usize) -> Result<Vec<u8>, Error> {
        self.receiver.receive_packet(limit).await
    }
}

/// Four replicas on sockets of their own. Replica 3 is the faulty one: it has its key and its
/// address, but no message of it is valid. Before every second request it sends each of the others
/// a datagram with a wrong signature and one that is cut off. The first of them used to end the
/// message loop of a replica.
#[test]
fn e2e_dist_04_a_faulty_replica_ends_no_message_loop() {
    const REQUESTS: u64 = 50;
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    run(|cx| async move {
        let sockets = [(); 4].map(|()| StdUdpSocket::bind("127.0.0.1:0").unwrap());
        let routes = sockets.each_ref().map(|it| it.local_addr().unwrap());
        let ports = routes.map(|address| address.port());
        let key = |index| KeyPair::new_from_raw(KeyPairType::User, [index + 1; 32]).unwrap();
        let keys = [0, 1, 2, 3].map(|index| key(index).public_key());
        let members = PbftMembership::new([4; 32], 1, &keys).unwrap();
        let authority = |index: u8| {
            let id = ReplicaId::new(index.to_string());
            Arc::new(PbftAuthenticator::new(members.clone(), id, key(index), 4096).unwrap())
        };

        let mut replicas = Vec::new();
        let mut loops = Vec::new();
        for (index, socket) in (0..3).zip(&sockets) {
            let authority = authority(index);
            let udp = || {
                let socket = UdpSocket::from_std(socket.try_clone().unwrap()).unwrap();
                UdpPbftTransport::new(socket, &authority, routes.to_vec()).unwrap()
            };
            let packets = Packets {
                receiver: udp(),
                sender: Arc::new(AsyncMutex::new(udp())),
            };
            // A result names the place of its request, so equal results mean an equal order.
            let mut place = 0;
            let application = move |request: &ConsensusRequest| {
                place += 1;
                let operation = String::from_utf8_lossy(&request.operation);
                Outcome::Ok(format!("{place}: {operation}").into_bytes())
            };
            let replica = PbftExecution::new(
                authority.local_replica().clone(),
                PbftConfig::new(4, 1).unwrap(),
                AuthenticatedPbftTransport::new(packets, authority),
                application,
            );
            let replica = Arc::new(replica.unwrap());
            replicas.push(Arc::clone(&replica));
            loops.push(
                cx.spawn(move |cx| async move { replica.run(&cx).await })
                    .unwrap(),
            );
        }

        let vote = PbftMessage::Prepare {
            view: ViewNumber::new(0),
            sequence: SequenceNumber::new(1),
            digest: MessageDigest::of(&"nothing that anybody proposed").unwrap(),
            replica_id: ReplicaId::new("3".to_owned()),
        };
        let mut forged = authority(3).seal(None, &vote).unwrap();
        let cut_off = forged[..forged.len() / 2].to_vec();
        *forged.last_mut().unwrap() ^= 1;

        let row = |step: &str, expected: &str, observed: &str, started: Instant| {
            let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
            println!(
                "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.183\",\
                 \"scenario_id\":\"E2E-DIST-04\",\"step\":\"{step}\",\"commit\":\"{commit}\",\
                 \"pid\":{},\"ports\":{ports:?},\"faulty_replica\":3,\"truncated_at\":{},\
                 \"expected_outcome\":\"{expected}\",\"observed_outcome\":\"{observed}\",\
                 \"duration_ms\":{}}}",
                std::process::id(),
                cut_off.len(),
                started.elapsed().as_millis()
            );
            assert_eq!(observed, expected, "{step}");
        };
        let started = Instant::now();
        let mut committed = 0;
        for number in 1..=REQUESTS {
            if number % 2 == 1 {
                for datagram in [&forged, &cut_off] {
                    for peer in &routes[..3] {
                        let sent = sockets[3].send_to(datagram, peer).unwrap();
                        assert_eq!(sent, datagram.len());
                    }
                }
            }
            let operation = format!("request {number}");
            let time = Time::from_millis(number);
            let request =
                ConsensusRequest::new("client".to_owned(), time, operation.clone().into_bytes());
            replicas[0]
                .submit_request(&cx, request.clone())
                .await
                .unwrap();
            let expected = (
                SequenceNumber::new(number),
                Outcome::Ok(format!("{number}: {operation}").into_bytes()),
            );
            let limit = Instant::now() + PATIENT;
            let everywhere = || {
                replicas.iter().all(|replica| {
                    let response = replica.committed_response(&request).unwrap();
                    response.is_some_and(|it| (it.sequence, it.result) == expected)
                })
            };
            while !everywhere() && Instant::now() < limit {
                asupersync::time::sleep(cx.now(), Duration::from_millis(1)).await;
            }
            if !everywhere() {
                break;
            }
            committed = number;
        }
        row(
            "fifty requests beside a faulty replica",
            "50 committed on replicas 0 to 2 with the same results",
            &format!("{committed} committed on replicas 0 to 2 with the same results"),
            started,
        );
        let started = Instant::now();
        let active = loops.iter().filter(|task| !task.is_finished()).count();
        row(
            "the message loops afterwards",
            "3 active",
            &format!("{active} active"),
            started,
        );
        let rejected: Vec<_> = replicas.iter().map(|it| it.rejected_messages()).collect();
        row(
            "the bad datagrams that each replica counted",
            "[50, 50, 50]",
            &format!("{rejected:?}"),
            started,
        );
        for mut task in loops {
            task.abort();
            let end = asupersync::time::timeout(cx.now(), PATIENT, task.join(&cx)).await;
            let end = end.expect("a cancelled message loop ends");
            assert!(!matches!(end, Ok(Ok(()))), "{end:?}");
        }
    });
}

/// The test process hands out tokens and signs epochs. The worker is another process: it learns
/// only from an epoch that the parent of one of its tokens was revoked.
#[test]
fn e2e_dist_05_a_revoked_parent_stops_new_work_in_another_process() {
    let _alone = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let key = token_key();
    let issuer = RevocationSet::issuer(RevocationLimits::default());
    let mut worker = Process::start("worker", &[]);
    let region = worker.hear("REGION");
    let root = MacaroonToken::mint(&key, &format!("spawn:region_{region}"), "tests/issuer");
    let derive = |token: &MacaroonToken, id| token.clone().try_add_delegation_id([id; 16]).unwrap();
    let parent = derive(&root, 1);
    let tokens = [derive(&parent, 2), derive(&root, 3)].map(|token| token.to_binary());
    worker.tell(&serde_json::to_string(&tokens).unwrap());

    let sign = |set: &RevocationSet, key: &AuthKey, age: Duration| {
        let issued_at = wall_clock().checked_sub(age).unwrap();
        let issued_at = issued_at.as_millis().try_into().unwrap();
        set.sign_epoch(key, issued_at).unwrap()
    };
    let mut step = |name: &str, queued: bool, epoch: Option<&[u8]>, expected: &str| {
        let started = Instant::now();
        worker.tell(&serde_json::to_string(&(queued, epoch)).unwrap());
        let observed = worker.hear("STEP");
        let commit = std::env::var("E2E_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
        println!(
            "E2E_ROW {{\"schema_version\":1,\"bead_id\":\"asupersync-bi2462.241\",\
             \"scenario_id\":\"E2E-DIST-05\",\"step\":\"{name}\",\"commit\":\"{commit}\",\
             \"process\":\"worker\",\"pid\":{},\"expected_outcome\":\"{expected}\",\
             \"observed_outcome\":\"{observed}\",\"duration_ms\":{}}}",
            worker.child.id(),
            started.elapsed().as_millis()
        );
        assert_eq!(observed, expected, "{name}");
    };
    let stale = "refused at the call: stale revocations";
    step(
        "no epoch yet",
        false,
        None,
        &format!("no epoch; child {stale}; sibling {stale}; no earlier task"),
    );
    let first = sign(&issuer, &key, Duration::ZERO);
    let all_run = "epoch 1; child ran; sibling ran; earlier task goes on";
    step("nothing is revoked", false, Some(&first), all_run);

    issuer.revoke(&key, &parent).unwrap();
    let second = sign(&issuer, &key, Duration::ZERO);
    step(
        "the parent is revoked while a spawn for each token is queued",
        true,
        Some(&second),
        "epoch 2; child refused at admission: revoked; sibling ran; earlier task goes on",
    );
    let since = "child refused at the call: revoked; sibling ran; earlier task goes on";
    step("a new call", false, None, &format!("no epoch; {since}"));
    step(
        "the first epoch once more",
        false,
        Some(&first),
        &format!("NotNewer {{ offered: 1, current: 2 }}; {since}"),
    );
    // Somebody else's third epoch: its number is right and it is fresh.
    let stranger = RevocationSet::issuer(RevocationLimits::default());
    let [_, _, forged] = [(); 3].map(|()| sign(&stranger, &symbol_key(), Duration::ZERO));
    step(
        "an epoch with a wrong signature",
        false,
        Some(&forged),
        &format!("WrongSignature; {since}"),
    );
    let held_back = sign(&issuer, &key, MAX_AGE * 2);
    step(
        "an epoch that was held back for too long",
        false,
        Some(&held_back),
        &format!(
            "epoch 3; child refused at the call: revoked; sibling {stale}; earlier task goes on"
        ),
    );
    let fourth = sign(&issuer, &key, Duration::ZERO);
    step(
        "a fresh epoch",
        false,
        Some(&fourth),
        &format!("epoch 4; {since}"),
    );
    worker.finish();
}
