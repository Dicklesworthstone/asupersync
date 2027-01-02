# ATP Proof Lane Manifest

The proof lanes of ATP: which tests or scripts each one runs, and what a pass shows. Two
scripts run them, one gate for each lane:

- `scripts/atp_enhanced_release_gates.sh` runs the lanes P1 to D3.
- `scripts/atp_release_gates.sh` runs the lanes `LANE-*`, the dependency audit, the platform
  check, the advisory scan and the documentation tests.

Both test one commit, `E2E_BASE` or `HEAD`, and not the files in the working tree. They read
this list from their own code. `scripts/validate_dod.sh` fails when a command below names a
test, a benchmark or a script that does not exist.

## How a Lane Is Judged

- Cargo runs on an RCH worker, never on this host. A command below that starts with `cargo`
  stands for this one:

  ```bash
  RCH_REQUIRE_REMOTE=1 rch exec --base COMMIT --clean-overlay --no-overlay -- \
    env CARGO_TARGET_DIR="${RCH_TARGET_BASE:-${TMPDIR:-/tmp}}/rch_target_atp_release_gates" \
    cargo test --locked -p asupersync \
    --features atp-cli,atpd-daemon,benchmark-adapters,cli,criterion-benches,http3,test-internals,tls,tokio-compat ...
  ```

- All unit-test lanes of a script share one such command, and all lanes made of integration
  tests share another. Each lane is judged by its own tests alone.
- A lane passes only when its command succeeded and at least one of its checks ran. It does
  not pass when a test is ignored without being declared, when its filter matches no test, or
  when its script skipped a check.
- A commit is approved only when the script ran all its gates and every one passed. `missing`,
  `skipped` and `not_run` block the approval. A mode that leaves gates out never approves.

A pass says something about the tests that ran. It is no statement about code that they do not
reach, about throughput, or about other implementations of a protocol unless the lane says so.

## Core Protocol Proof Lanes

### P1: Native QUIC
- **Command**: `cargo test --lib -- net::quic_native`
- **Guarantee**: The unit tests of the native QUIC code pass: connections, streams, loss recovery, the TLS handshake driver, endpoints.
- **Does not show**: Conformance with a foreign implementation. No other QUIC stack takes part.

### P2: ATP Protocol Codec
- **Command**: `cargo test --lib -- atp::protocol`
- **Guarantee**: The unit tests of the wire format pass: frames, variable-length integers, sessions, transcripts, QUIC frames and transport parameters.
- **Does not show**: Compatibility between two released versions of ATP.

### P3: Manifest Integrity
- **Command**: `cargo test --lib -- atp::manifest`
- **Guarantee**: A manifest has one canonical form, and a change of a bound field changes its Merkle root.
- **Does not show**: That a transfer refuses a changed manifest. The lanes A1 and `LANE-resume_transfer` run transfers.

### P4: Crash Safety
- **Command**: `cargo test --lib -- atp::journal`
- **Guarantee**: The unit tests of the journal pass: sparse writes, the append-only journal, recovery, atomic commit.
- **Does not show**: What happens when a process is killed. `LANE-crash_safety` does that.

### P5: Resume
- **Command**: `cargo test --lib -- atp::transfer`
- **Guarantee**: The unit tests of the transfer service pass: offers, answers, cancellation, resumption by the owner.
- **Does not show**: A reconnect over a real network connection. `LANE-resume_transfer` does that.

### P6: Dogfooding
- **Command**: `cargo test --test atp_dogfood_integration`
- **Guarantee**: The workflow coordinator stores and archives build artifacts, a data set, a fuzz corpus and a proof bundle, and `scripts/atp_dogfood_coordinator.sh` starts.
- **Does not show**: A transfer between two hosts. The artifacts are small files that the test writes.

### P7: Relay
- **Command**: `cargo test --lib -- atp::relay`
- **Guarantee**: The relay forwards opaque bytes unchanged and keeps its quotas and expiry times.
- **Does not show**: Encryption between the two ends. The relay never sees whether its bytes are encrypted.

### P8: RaptorQ
- **Command**: `cargo test --lib -- raptorq`
- **Guarantee**: The unit tests of the encoder and decoder pass, with recovery from lost symbols and the tables of RFC 6330. Two tests are declared as ignored: one writes golden files, one measures time.
- **Does not show**: The speed of the codec.

### P9: Swarm
- **Command**: `cargo test --lib -- atp::swarm`
- **Guarantee**: The unit tests of piece maps, peer selection and the end game pass.
- **Does not show**: A transfer with several peers over a network.

### P10: Cache
- **Command**: `cargo test --lib -- atp::cache`
- **Guarantee**: The cache keeps scopes apart, refuses access without authority, keeps its size limit and checks digests.
- **Does not show**: Behaviour on a full disk.

### P11: All Unit Tests of ATP
- **Command**: `cargo test --lib -- atp::`
- **Guarantee**: Every unit test below `src/atp` and `src/net/atp` passes, those of the transports, the SDK and all other parts without a lane of their own included. None is ignored.
- **Does not show**: Tests behind the feature `legacy-internal-test-harnesses`, which no lane turns on.

## Application & Integration Proof Lanes

### A1: CLI
- **Command**: `cargo test --test atp_cli_journey --test atp_files_e2e`
- **Guarantee**: Real `asupersync` and `atp` processes send and receive files over loopback, and the digests agree. On Linux the journey also covers local sync, mirror and watch.
- **Does not show**: Transfers over a link with loss or delay.

### A2: Workflow Coordinator
- **Command**: `cargo test --lib -- cli::atp_workflows`
- **Guarantee**: The unit tests of the coordinator pass: creation, digests, retention times, and the cache policy that it hands on.
- **Does not show**: Whole workflows. P6 runs them.

### A3: atpd
- **Command**: `cargo test --test atp_atpd_appspec --test atp_daemon_signal_shutdown`
- **Guarantee**: The declared process tree of atpd has a fixed order of start and stop, and the real daemons drain and end with 0 on SIGINT and SIGTERM.
- **Does not show**: Days of operation.

### A4: Platforms
- **Command**: `scripts/cross_platform_test.sh`
- **Guarantee**: The crate compiles for Linux, macOS, Windows and wasm32 on workers that have the target, and the tests that the script names pass.
- **Does not show**: Tests that ran on Windows or in a browser. A platform without a worker counts as skipped, and a skipped check blocks the approval.

## Security & Compliance Proof Lanes

### S1: Dependency Audit
- **Command**: `scripts/dependency_audit.sh --atp-core-only`
- **Guarantee**: The dependency graph of four production profiles holds no external QUIC stack and no Tokio, and the sources of the ATP core do not use Tokio.
- **Does not show**: Advisories. The gate `SECURITY` runs `scripts/ci/audit_dependencies.sh run`.

### S2: Encryption
- **Command**: `cargo test --lib -- atp::crypto`
- **Guarantee**: A sealed object opens only unchanged and as itself, and nonces, tags and policies of the wrong form are refused.
- **Does not show**: Resistance against side channels, or a review of the design.

### S3: Capabilities
- **Command**: `cargo test --lib -- cx::cap`
- **Guarantee**: Typed capability sets order as documented, and a ticket without its requirements is refused.
- **Does not show**: That no code has ambient authority.

## Performance & Reliability Proof Lanes

### R1: Benchmarks
- **Command**: `cargo bench --bench atp_j5_workflows_bench`
- **Guarantee**: The benchmarks of the workflows run to their end and report times.
- **Does not show**: A threshold, a comparison with an earlier version, or a comparison with rsync. For the last one see `docs/atp_bench_matrix_spec.md`.

### R2: Stress
- **Command**: missing: `scripts/atp_stress_test.sh` was never written
- **Guarantee**: None. The gate R2 blocks the approval until a stress test exists.

### R3: Replay Tools
- **Command**: `cargo test --test atp_e2e_proof_suite`
- **Guarantee**: The tools that record, replay and shorten a failed transfer work on recorded events of the test.
- **Does not show**: The replay of a real transfer.

## Documentation & Governance Proof Lanes

### D1: Architecture Documentation
- **Command**: missing: nothing compares the architecture documents with the code
- **Guarantee**: None. The gate D1 blocks the approval until such a check exists.

### D2: Proof Lane Coverage
- **Command**: `cargo test --lib -- atp:: net::atp::`
- **Guarantee**: Every public module that `src/atp/mod.rs` and `src/net/atp/mod.rs` declare has a unit test of its own that passed in this run. The gate names those without one. A module whose file holds nothing but `use` needs none.
- **Does not show**: That the tests of a module are sufficient. One test is enough for this gate.

### D3: Definition of Done
- **Command**: `scripts/validate_dod.sh`
- **Guarantee**: Each part of ATP has a source folder with unit tests, this list names existing tests, and S1 passes.
- **Does not show**: That the tests of a part are sufficient, or that they passed.

## Lanes of `scripts/atp_release_gates.sh`

The lanes `atp_protocol_codec`, `manifest_merkle`, `relay_forwarding`, `raptorq_repair` and
`atp_library` run the same tests as P2, P3, P7, P8 and P11. `cli_ux` runs the first target of
A1, `daemon_shutdown` the second target of A3.

### LANE-quic_conformance
- **Command**: `cargo test --test quic_frame_codec_wire_conformance --test quic_datagram_frame_rfc9221_wire_conformance --test quic_native_handshake_udp_loopback --test quic_h3_wire_e2e`
- **Guarantee**: Frames have the bytes that RFC 9000 and RFC 9221 give, the TLS 1.3 handshake completes over real UDP sockets, and a relay on the path sees what it should. Two tests are declared as ignored: others start them as processes of their own.
- **Does not show**: Interoperability with a foreign implementation.

### LANE-crash_safety
- **Command**: `cargo test --test atp_checkpoint_recovery --test atp_receiver_journal`
- **Guarantee**: Killed processes continue after a restart: a sender from its checkpoint over UDP with TLS, a receiver from its journal over TCP with mutual TLS. Damaged journals are refused.
- **Does not show**: Loss of power, or a disk that lies about a flush.

### LANE-resume_transfer
- **Command**: `cargo test --test atp_live_resume --test atp_resume_service`
- **Guarantee**: A transfer continues after an interrupted connection with mutual TLS, and no byte is written or committed twice. Another certificate cannot take it over.
- **Does not show**: A restart of the process. `LANE-crash_safety` does that.

### LANE-path_graph
- **Command**: `cargo test --lib -- atp::path`
- **Guarantee**: The model of path candidates and NAT classes chooses and refuses paths as documented.
- **Does not show**: A connection through a real NAT.

### LANE-lab_scenarios
- **Command**: `cargo test --lib -- lab::scenario`
- **Guarantee**: Scenario files load, run in the lab runtime and give the same result for the same seed.
- **Does not show**: Anything about ATP by itself. The scenarios are general.

### LANE-deterministic_replay
- **Command**: `cargo test --lib -- lab::replay`
- **Guarantee**: The lab runtime gives the same trace for the same seed, and the comparison of two traces finds the first difference.
- **Does not show**: The replay of a real transfer.

### LANE-security_validation
- **Command**: `cargo test --test atpd_live_cli`
- **Guarantee**: Sender and receiver of the live profile, as independent processes, commit files with mutual TLS. A peer that is not listed, has expired or has another server name is refused.
- **Does not show**: A penetration test.

### LANE-benchmarks
- **Command**: `cargo bench --bench atp_lab_benchmarks -- --test`
- **Guarantee**: Each benchmark of the lab tools runs once without an error.
- **Does not show**: Any time. The gate `PERFORMANCE` runs the benchmark of R1.

## Changing a Lane

1. Change the gate in the script and the entry here in one commit.
2. Name a test, a benchmark or a script that exists. When there is none, write
   `missing:` and the reason, and keep the gate in the script: it then blocks the approval.
3. Run `scripts/validate_dod.sh` and `scripts/test_gate_controls_e2e.sh`. The second one plants
   faults into both release gate scripts and expects each to be found.
