# Asupersync Bridge Plan — reality check refreshed 2026-12-21

## December 21 assessment: the code moved a long way; proof, release and tracking did not follow

**Verdict: most September defects are fixed in source and four releases shipped, but the project can no longer
say what state `main` is in. The release-blocking cancellation contract is red. The lib test binary has not compiled since the evening
of December 21; before that the full lib suite hung, and without the two hanging modules it ended with 62 failures. The default
`cargo check --all-targets` gate is red, the `mysql` feature and every browser build do not compile, and `main` is too large to publish. A second, complete pass over every plan and contract document found the deeper problem: about
forty operations report success without doing the work, and their tests agree. Of 78 promised goals, 7 work as promised.**

This section describes `main` at `9be1b2d64` (2026-12-21, 23:27 EST). Commits after that are not assessed.

What went right since September 24 (3,738 commits):
- v0.6.0, v0.6.1, v0.6.2 and v0.7.0 reached crates.io. v0.7.0 (2026-11-21) matches its tagged source and has five signed
  archives. v0.6.0 has no GitHub release and v0.6.2 has one without binaries.
- The kernel, HTTP/2, QUIC, gRPC, PostgreSQL, SQLite and supervisor defects listed in September are mostly repaired in source.
- An independent Linux re-run of the release-blocker list (GitHub #90, at `47596174f`) found most of its failures fixed.

What went wrong:
- **Nobody is checking `main`.** The last main-watchdog receipt is dated 2026-10-17. 1,392 commits have landed since.
  Rule 3 ("receipt within 2 hours") has had no operator for nine weeks. Default clippy is red with 11 library lints as a result.
- **The cancellation contract that blocks every release is red: 48 passed, 4 failed.** Three failures come from `af999c34f`
  (2026-12-06): `Cx::spawn_blocking` no longer keeps a running closure inside its region, so region close stops waiting for it.
  v0.7.0 documents the opposite. The commit was landed uncompiled and did not ask for this lane to be run. After #101 the lane is
  still red: 49 passed, 3 failed, and timing decides which.
- **The full lib suite cannot finish.** It hangs after 16,053 of 29,793 tests in the split WebSocket write path. The same code ships in
  v0.7.0 (R102). Without the two hanging modules it does finish at `537a844cd`: 29,618 passed, **62 failed**. 50 of the 62 came with commits that say
  they were not compiled or run. For 33 the test or its scripted peer is wrong. Five more have a cause that was read, and three of those five show real
  defects (R103a, R103b). 20 are unexplained and 4 belong to R92. Of the 40 that failed in the first run, no bead had named 36 (R103).
- **The newest commits broke things again, on the day of this assessment.** `9be1b2d64` (#102) stops every wasm32 build (R173, executed).
  `e6f99040f` (#101) leaves the lib test binary unable to compile, so none of about 29,800 lib tests can run (R174, executed). It made spawning cheaper and, by reading,
  lost a wake-up, a revocation rule and a cancel case on the way (R170-R172).
  Both issues were closed within two minutes of the commit. The lanes that show the damage are not among the ones reported there.
- **The `mysql` feature has not compiled since 2026-11-26.** No build of it since then is on record. Eight later MySQL
  commits are stacked on the break; every one says it was not compiled.
- **The first gate in AGENTS.md has been red since 2026-11-24.** Two test targets do not compile. The
  pre-push hook runs that gate, so it refuses pushes from the agents who enabled it. The default library does compile.
- **`main` cannot be published.** `cargo package` at `bcce83219` produces 10,635,016 bytes. The crates.io cap is
  10,485,760. v0.7.0 was 9,931,632.
- **The newest runtime work is unreachable and has serious defects.** The io_uring completion reactor, the
  per-core executor, the kernel-budget bridge and the embedded ATP endpoint have no caller in the shipping runtime or CLI.
  The joint transport crypto got its first ones, relay, mailbox and swarm, on December 21. Their GitHub issues are closed on receipts from their own fixtures.
- **The tracker stopped being the plan.** Work moved to GitHub issues #90-#119. No live bead cited any of them before this refresh, and
  844 of 986 live beads have not been touched since before November 1.
- **The documented way to build `atp` now produces a binary that cannot use QUIC.**
- **False success is the most common defect.** FABRIC answers its own requests, `RegionBridge::sync` says `Synced` without sending, `doctor`
  prints a healthy example, and the lab-to-live comparison compares constants (S19, S20).
- **The new store-and-forward mail of ATP can lose mail.** A stranger can delete a finished transfer, and a restart or a full disk can
  drop one that was acknowledged (R168). It is not in a release yet.
- **Public documents claim measurements that were never made,** above all the Tokio-replacement readiness score (S21).

The limiting factor changed again. In September it was validation capacity. Landing has since dropped to about 8
commits a day, which the fleet can afford. What is missing is someone who runs the validation, workers with
enough free disk to accept it, and tests that would notice if the product did nothing.

### Assessment basis and limits

- Read by the root in full: AGENTS.md (1,501 lines), README.md, `asupersync_plan_v4.md`, `asupersync_v4_formal_semantics.md`, and this plan.
- The first pass left 139 of 218 plan, specification and contract documents (24,719 lines) unread. The second pass closed that: twelve more
  read-only auditors took every one of them, eleven by document group and one by scanning the code for stubs. They checked 807 separate promises.
  The root read the findings and checked in source the critical ones and most of the major ones; other auditor findings keep the label "read".
- Six read-only auditors covered ATP; runtime; network and data; distributed; lab, formal and tests; release, browser
  and docs. The root re-read the source for every defect that gets a package below. Three auditor claims did not survive
  that check and are recorded as gaps, not defects (R77, R79, R82).
- Execution lanes are pinned to `4a623b46d`, the tip when they were launched, with `RCH_REQUIRE_REMOTE=1 rch exec
  --base <sha> --clean-overlay --no-overlay`. `b81bb35e5` (UCR-34) and `bcce83219` (UCR-23) landed during the
  assessment. Both were read in source. `c14c94a46` (#112) and `ac42dec2d` (#107) landed during the first pass. `d4bd671eb` (#108) and `72a273501` (#109) landed during the second, which reads source at `72a273501`.
  No file behind a red lane changed between `4a623b46d` and that commit. The dependency graph was checked at `b81bb35e5` and package size at both.
- `9aa6ac697` (#116), `e2cf3dbc1` (#106), `e6f99040f` (#101) and `9be1b2d64` (#102) landed later still. Each got its own audit by reading, and the lanes marked
  with their commits below. Line numbers in the beads name the commit at which they were read.
- A defect labelled "read in source" was not reproduced by a test. Its bead starts with a failing test.
- Not run in this assessment: non-Linux targets, satellite crates, real databases and brokers, io_uring on a real kernel, any
  ATP benchmark, the clippy and test stages of the stable lane. Lean was not rebuilt; its source hash equals the one in the September 2 build receipt.
- Submitted and never admitted by the fleet, so without a result: the suites of #106, #107, #109 and #116 (up to 22 attempts each). A rerun of the 62
  failing tests by name, one at a time: still compiling when this section was written, so without a result.

### Fresh execution evidence

| Lane | Result |
|---|---|
| `cargo tree -e normal -p asupersync -i tokio` (default, and `--features metrics`) at `b81bb35e5` | "nothing to print" for both: no Tokio in the production graph |
| `cargo package --no-verify` at `b81bb35e5`, then `bcce83219` | 10,622,304 bytes compressed, then **10,635,016: 149,256 over the cap** (1,427 files, 48.4 MiB raw) |
| `cargo check --all-targets --keep-going` (default) | **Red, exit 101.** A complete `--keep-going` run fails on exactly two targets, `http2_client_native` and `web_static_files_streaming` (R99). Worker vmi1152480, 3,827 s |
| `cargo check --all-targets --all-features --keep-going` | **Red, exit 101.** The library fails with 3 errors, all in `src/database/mysql.rs:6705-6725` (R96). No other feature's library code reports an error. Targets that need the library were not reached. Worker vmi1153651 |
| `cargo clippy --all-targets -- -D warnings` (default) | **Red, exit 101.** 11 errors, all in the library (R92). Tests, benches and examples were not reached. Worker vmi1156319, 1,004 s |
| `cargo fmt --check` | **Red, exit 1.** 2,291 hunks in 350 files. Admitted on the fourth attempt, vmi1227854 |
| Native parked-task cancellation contract + 16 default-feature native targets | **Red at compile, exit 101.** `web_static_files_streaming` does not compile, so none of the 17 ran (R99) |
| The contract alone, with the exact AGENTS.md flags | **Red, exit 101. 48 passed, 4 failed, 0 ignored**, vmi1149989 (R100). Two failures are behavioural, two are source-text pins |
| The other 15 native targets | **Green.** 15 targets, 115 passed, 0 failed, 0 ignored, ovh-a. The completion-reactor suite ran against its in-memory model; its real-kernel test needs `io-uring` and was not compiled |
| Feature-gated ATP, HTTP/2, database and remote targets | **Red.** Without `mysql` and without `http2_client_native`, which cannot compile, 13 targets ran on hz3: 201 passed, 7 failed, 0 ignored; 11 targets are green. Serial rerun of the two red ones on ovh-a: `atpd_live_cli` 54 of 54 (its failures were load, `kh02d2.1.4`), `http2_listener_connect` still 6 of 7 (R101). The first submission, with `mysql`, did not compile (R96) |
| Full lib suite (`--features test-internals`) | **Red, and it does not finish.** Without incremental artifacts it compiled, printed 16,013 ok and 40 failed of 29,793, and hung in two split-WebSocket tests (R102, R103). 13,740 tests have no result. An earlier run was stopped by RCH after 64 minutes for its disk budget (`RCH-E330`). Worker vmi1149989 |
| `cargo +1.95.0 check -p asupersync --lib`, default features, at `537a844cd` | **Green**, vmi1149989, 966 s. This is only the library check of the stable lane; its clippy and test stages were not run |
| `cargo check -p asupersync-browser-core --target wasm32-unknown-unknown` at `537a844cd` | **Green**, vmi1156319, 307 s. Superseded by the red run after #102 below |
| The suite of #108 (`tests/audit108…`) at `537a844cd` | **Green.** 3 passed, vmi1227854, 681 s |
| Full lib suite without the two hanging WebSocket modules, at `537a844cd` | **Red.** 29,618 passed, 62 failed, 24 ignored, 89 filtered out by the skips, hz4 (R103) |
| The contract and five neighbouring targets at `2341bdb1a`, after #101 | **Red, exit 101**, vmi1152480, 994 s. Contract **49 passed, 3 failed**; one of the four earlier failures passed this time, so timing decides it (R100). Neighbours: 2 of 2; 11 of 14; 18 of 19; 13 of 16; gauntlet pin 3 passed, 3 ignored. Four of the seven failures there are source-text pins or behaviour that #101 changed (R84, R171) |
| 5 groups of lib tests around the code of #101, at `2341bdb1a` | **Red at compile**, vmi1149989. One error, E0308 in `src/runtime/task_handle_inline_tests.rs:1678`: #101 changed a type and not the test that builds it. No lib test can run at this commit or any later one (R174) |
| `cargo check -p asupersync-browser-core --target wasm32-unknown-unknown` at `9be1b2d64`, after #102 | **Red at compile, exit 101**, hz3: "feature `native-runtime` is forbidden on wasm32 browser builds" (R173) |
| `cargo check --lib --no-default-features --features host-supplied-runtime` at `9be1b2d64` | **Green on Linux**, vmi1227854, 233 s. The same check for macOS was refused at every attempt and has no result; by reading it does not compile there (R87a) |
| Browser SDK in Chromium 159, Firefox 159 and WebKit 27.2, and the Node suites | **Red.** The runtime throws in dedicated workers in all three engines (R113). The one JavaScript suite for a real engine fails in Chromium with "Failed to fetch dynamically imported module". On Node 26.8.1, 591 tests fail because Node removed its `transform` mode; with a stand-in for it 1,925 of 1,926 pass. The committed wasm file is within its size budget (343,357 bytes raw) |
| `cargo run --example onramp_level0` | **Green.** Built on hz3 in 8 m 06 s and printed `hello from asupersync`; exit 0. This also shows that the default library compiles |
| `cargo run --features cli --bin asupersync -- lab run examples/scenarios/smoke_happy_path.yaml` | **Exit 0 on hz4, but it proves little.** 24 of 24 oracles pass with `steps: 0`, `event_hash: 0` and 12 oracles unfed. The scenario declares no participant, so no task ran (`nq2dgn`) |
| Independent re-run posted on GitHub #90 at `47596174f`, December 3 (not run here) | Lib and tests compile (it probably skipped `http2_client_native`, which was already broken; see R99); wasm32 browser-core checks; HTTP/1 produced responses 9/9; named supervision 3/3; ATP QUIC loopback 13 passed, 2 ignored. Still failing: gRPC balancer endpoint-deadline test, four contract suites, three ambient-audit tests, clippy with `kafka`, fmt (268 files) |

### Systemic findings added on December 21 (S11-S18; S1-S10 are history except where repeated here)

- **S11. Validation stopped while landing continued.**
  - Last watchdog receipt: 2026-10-17, batch `a7c6da386..b56d31daa`. GitHub Actions is disabled (last run 2026-09-07).
  - 571 commits landed after v0.7.0, 551 of them up to `4a623b46d`. A search of the messages of those 551 finds about 434 that say the code was not compiled or run.
  - 54 live beads titled "NO GREEN RECEIPT after 6 h" and 10 live red or flaky beads record the backlog. Nobody is working them.
  - The cost is now measured. `3ae78666a` changed a struct under a function written in October and broke the `mysql` build.
    Eight commits followed on the same files in 12 days, each asking for a receipt that no one produced (R96, R97).
  - `d2eef5b6a` and `280d09a95` did the same to default test targets on 2026-11-24 and 2026-12-07 (R99), and `af999c34f` changed a documented cancellation promise on
    2026-12-06 (R100). The contract was last recorded green at `a167877bd` on November 24.
  - This is an operating gap. The watchdog exists, works, and has closed 147 of its own beads.
- **S12. Fleet disk headroom now blocks admission.**
  - 16 workers are healthy. None would admit a 4-core asupersync build; 2-core lanes wait or are refused with
    `RCH-I001 queue_timeout` and `RCH-E330` (disk admission). `bi2462.82.4` (artifact budget) has its measurements from
    October 9 but no lane defaults were changed.
- **S13. Issues are closed on fixture-only evidence.**
  - #92-#96, #99 and #100 closed December 21. Each cites real receipts, for tests written with the code. None showed a
    shipped entry point using the code, because none did (since #106 the relay, mailbox and swarm commands use the joint transport crypto of #100). #99 is the clearest case: its tests are green and only ever send
    from the hub to its peers. In the other direction the first two transfers collide (R98).
  - The matching beads (`fos-ucr-01`..`05`, `-23`, `-34`) were still open and had no comments.
  - #101 and #102 closed the same evening. #101 names nine green suites and leaves out the release-blocking lane and the lib tests, which it broke.
    #102 lists two Linux targets and leaves out wasm32, which it broke.
- **S14. Release gates can pass without running a test.**
  - `scripts/atp_enhanced_release_gates.sh:263-266` filters on `cli::atp_command_tree`, which contains no tests.
  - `scripts/atp_release_gates.sh:217` turns `_` into `-` when it builds a test-name filter. No Rust test path contains a
    hyphen, so those lanes select nothing and exit 0.
  - `scripts/main_watchdog.py` (~825-834) rejects a lane with zero passing tests overall, but accepts one target with zero
    among others that pass.
  - 36 whole-file feature-gated tests have no `required-features`. Up to 21 of them (227 tests) report success with zero run under default features. `bi2462.87`, which was to prevent this, is closed.
- **S15. `main` is not releasable.** The release-blocking contract is red, the lib tests do not compile (and hang once they do), the tarball is over the cap, one feature, the browser builds and two default test targets do not compile. 34 public modules disappear with
  `default-features = false`, which is a SemVer break that AGENTS.md requires the owner to approve in writing. No
  approval, migration plan or downstream compile record exists. `[Unreleased]` in CHANGELOG.md does not mention it.
- **S16. The documented build path regressed without a gate noticing.** Commit `39a5dd72a` removed the crypto provider
  from `atp-cli`. AGENTS.md:785, a workflow, the benchmark harness and `docs/atpd_live.md` still use `--features atp-cli`.
- **S17. Stale hash pins hide real failures.** 871 of 1,547 whole-file hash pins no longer match (547 in September).
  About 57 test files are red for that reason alone, so a new red in those files looks like the old one (`8xb1id`).
- **S18. Unwired public code keeps growing.** September recorded this as "islands" (R48). December added five more, and
  each carries a public API that a downstream crate can start depending on before anyone has run it in the runtime.

- **S19. False success.** An operation returns its happy value and has no effect. The review found about forty: replies without a callee and
  acknowledgements of failed writes (R105, R106), symbols "sent" without a sink (R111), region state "synced" without a transport (R148),
  invented network paths (R129), invented operator reports (R127), dropped telemetry attributes (R125), and a dozen small ones (R132).
  Most are public API. A user cannot see the difference until data is missing.
- **S20. The proof measures itself.** The tests next to these operations check return values, literals, JSON written by the same author, or a
  parser defined in the test file. Examples: the ATP crash-recovery suite writes `recovered=true` and reads it back (R133); the lab-to-live
  comparison compares constants (R135); the documented cancellation test inspects a runtime nobody used (R137). A higher test count would not
  have found one of them. The question that finds all of them is: would the test still pass if the body returned `Ok` at once? (R165)
- **S21. Claims without a measurement.** The Tokio-replacement documents give a readiness score of 0.9045, latency within 1.2x on all tracks
  and six passed migrations. No result file for any of them has ever been in git. The first real comparison, in October, showed spawn plus join
  10 to 29 times slower, and README now reports 7.7 to 23 times (R120). The better numbers of #101 stand only in a GitHub comment, without a result file. The browser p95 values come from a formula (R117).
- **S22. Features land without a host.** Since `72a273501` no `asupersync atp` command refuses as "not implemented". But `get`, `share`, `pair`,
  `seed`, `inbox`, `resume`, `cancel` and transfer status all need a service that only tests start (R130). The relay and mailbox of #106 are the exception:
  `asupersync atp relay serve` starts them, so their defects reach users as soon as they are released (R168, R168a, R168b). The same holds for per-peer limits (R131),
  the timed lane (R145), and the latency and wait-cause reports (R166).
- **S23. Rules that cannot fire.** Browser support rows expired on July 26, regex evidence on October 23, interop matrices in the spring. Their tests
  compare with a frozen date or look for the words. Three semantic checks and ten release gates have no runner. 54 of 92 dependency gaps are owned
  by closed beads (R119, R121, R143).

### Phase 1 answers (December 21)

1. **What works now.**
   - Published v0.7.0: installs, matches its source commit, and has signed binaries.
   - At `47596174f` (December 3), on an independent run: the default lib and the tests it reached compile; HTTP/1 produced responses, named
     supervision, exact exploration, QUIC checkpoint resume and native SDK directory transfer pass their named tests.
   - No Tokio in the default or metrics graph (verified at `b81bb35e5`).
   - Fixed in source since September, each read by an auditor: `#[main]` drain; `TaskHandle` outliving its runtime; opt-in
     UCB1 with a live clock; HTTP/2 DoS bounds; QUIC Retry and queue caps on the managed endpoint; native gRPC streaming;
     PostgreSQL CancelRequest; SQLite per-connection workers; per-signal registration; remote
     lease renewal and silent-peer detection; supervisor dependency restarts; opt-in Poll/Wake emission for replay.
   - Seven of the 78 goals below: named supervision, canonical ATP frames, landing, owner-cancellable races, the Tokio-free graph,
     the Tokio speed comparison, and the statistical diagnostics. Channels and locks were the eighth until #101.
   - The default library compiles on stable Rust 1.95.0. The browser core compiled on wasm32 until `9be1b2d64`.
   - `asupersync atp send/serve` and `atp send/pull/recv/serve/live/bond` move real files. Plain TCP refuses a
     non-loopback peer unless `--allow-plaintext` is given.
2. **What does not work.**
   - A blocking closure can outlive the region that owns it, against README and the v0.7.0 docs. The release-blocking contract fails (R100).
   - A build with `mysql`, or with all features, fails with three errors (R96). Every wasm32 build fails since `9be1b2d64` (R173).
   - `cargo check --all-targets` and `cargo test` fail with default features (R99), and since #101 the lib tests cannot be built (R174).
   - The full lib suite cannot finish. After 16,053 of 29,793 tests it hangs in two split-WebSocket heartbeat tests. The write path has a loop
     that ends only if `Waker::will_wake` is true, which the standard library does not promise. v0.7.0 has the same code (R102).
     With those two modules skipped, 62 of 29,680 tests fail (R103). Real defects among them: a cancelled NATS request makes a client without supervisor close
     its healthy connection, also in v0.7.0 (R103a), and the web extractors report a cancelled upload as "consumer dropped" (R103b).
   - Since #101: closing an HTTP/2 client at the wrong moment is noticed only at the next socket event, a changed copy of a `Cx` can register obligations
     after its task has ended, and a cancel before a masked first poll can be lost (R170-R172).
   - The refused-tunnel test of the new HTTP/2 CONNECT listener stalls, on a busy worker and again alone (R101).
   - `atp` built as documented has no crypto provider, so every QUIC route fails (R68).
   - `atpd` listens on `0.0.0.0:8472` in plaintext by default, and reports relay and mailbox services that do not exist (R69, R70).
   - After one signal-pipe read error the process ignores Ctrl+C and SIGTERM (R75).
   - A buffered HTTP/1 response that takes more than 60 s to send is cut, even when the client reads steadily (R76).
   - The five new unwired pieces have memory-safety, starvation, budget, nonce-reuse and lost-transfer defects (R72, R73, R74, R91, R98).
   - The first example scenario reports `passed: true` with zero steps: it declares no task to run (`nq2dgn`).
   - One malformed message ends a PBFT replica's loop (R78). At `4a623b46d` four replicas also stopped when one backup was silent; `c14c94a46`,
     which landed during this assessment, repairs that and adds view changes.
   - Eight `asupersync atp` commands need a discovery or transfer service that no shipped program starts, and the discovery protocol accepts replayed
     requests and unauthenticated answers (R130). None refuses with ASUP-E701 any more.
   - ATP relay and mailbox do have a shipped host. Anyone who knows a transfer id can delete that transfer, mail can be lost at a restart or on a full disk, two
     mails with one file name overwrite each other, and secrets stand on the command line (R168, R168a, R168b).
   - About forty operations report work they did not do (S19). The ones most likely to hurt: `RegionBridge::sync` (R148), `path_diagnose` (R129),
     the `doctor` reports (R127, R128), FABRIC replies (R105).
   - Security: private keys in PKCS#8 form pass the evidence filter (R128); a Kafka alias, or a second server after a comma, bypasses the plaintext guard (R110); browser code reached an
     ungranted server through a redirect and through a raw WebSocket, both executed (R114); any FABRIC caller can grant itself access (R107).
   - The browser runtime throws in dedicated workers in all three engines, by default (R113).
   - Pools hand out dead connections, and PostgreSQL deadlock victims are not retried (R124).
   - A grandchild process that ignores SIGTERM survives its region (R156).
   - The evidence that would show all this is itself unreliable (S20).
3. **What blocks progress.** Nobody runs validation (S11). Workers lack disk (S12). `main` cannot be released (S15).
   Beads no longer describe the work (S13, tracker metrics below).
   Tests confirm false successes (S20), so a green lane is weaker evidence than it looks.
4. **Would finishing every open bead close the gap? No.** The new defects, the package cap, the owner decision on 0.8.0,
   the zero-test gates and GitHub #90, #102, #104 and #116 had no bead. The second pass and the commits that landed during it added 75 more gaps without one, among them every item in S19. The backlog is also not executable as it stands:
   597 unfinished P0/P1 beads cannot all be first.
5. **Vision goals with no covering bead before this refresh.** 28 of the 70 rows open at that time had none. The most important:
   - a `main` that can be published, and an ATP build and daemon that are safe as documented;
   - operations that tell the truth about what they did, and tests that would notice (rows 36, 46, 47, 49, 50, 70);
   - published comparisons that rest on a measurement (row 38);
   - browser grants, workers and engine proofs (rows 65-67);
   - revocable capability tokens, rolling upgrade and reattachment of remote work (rows 43, 58);
   - whole-tree process cleanup (row 57), deadline scheduling (row 52);
   - FABRIC as anything more than an in-process model (row 41).

Tracker metrics against the September exit targets, before the new beads: unfinished P0/P1 597 (target 60; was 446), with them 655. In-progress beads
untouched for 30 days: 205 of 206 (target 10; was 110). Blocked beads with no blocking edge: 29 of 31 (target 0; was 30).
Beads closed per month: September 380, October 291, November 2, December 5.

### Vision Checklist (December 21, complete; replaces every earlier crosswalk)

How to read it:
- Rows 1-37 keep their earlier numbers. Rows 38-78 are promises that no earlier checklist listed. They came from reading the 218 plan, specification and contract documents.
- Priority: C = core, I = important, N = nice to have. Severity is that of the gap, for a user.
- Evidence: **[X]** executed in this assessment, **[G]** executed by the independent run on GitHub #90, **[R]** read in source at `72a273501`. A row is WORKING only for the scope it names.
- Bead ids omit the prefix `asupersync-`. R-keys are in the task index.

**Result: 7 of 78 rows work as promised (9 %), and 2 of the 23 core rows.** Row 72 worked until #101 landed. Below the rows are 807 separate promises checked by eleven
document audits: 188 work (23 %). Most of the rest are partly there. The percentages count promises, not code, and a partial row can be close.

| # | Goal, as something that can be tested | Source | Pri | Status | Severity | Beads | Evidence |
|---|---|---|---|---|---|---|---|
| 1 | Cancelling a parked task gives its typed result and finishes cleanup, on the native runtime | README 315; AGENTS "release-blocking" | C | REGRESSED | Critical | R100, R101, R172 | [X] contract 48 passed, 4 failed; after #101 49 and 3 |
| 2 | A closed region has no live child and has run every finalizer | README 263; plan §4 | C | REGRESSED for `spawn_blocking`, otherwise working | Critical | R100, R88, R171, R103b | [X] three contract failures; [R] kernel audit |
| 3 | A reserved send, ack or lease is always committed or aborted; nothing is lost at an await | README 380 | C | PARTIAL | Major | `bi2462.28/.29`; R152, R171 | [R] checked reserve is separate from the default API; `bracket` releases unmasked |
| 4 | Cleanup has a finite bound a user can inspect per primitive | plan §7.6 | I | PARTIAL | Major | `bi2462.30/.31`; R74 | [R] a declared table of 44 entries that no primitive reads |
| 5 | Pipeline and map-reduce run as structured work | README 2192 | I | PARTIAL | Minor | `bi2462.33` | [R] real executors, last green run September 6 |
| 6 | Region heap memory is reclaimed once at close and used by real code | README 1340; plan §10 | I | PARTIAL | Minor | `bi2462.39-.41` | [R] sound; one public consumer |
| 7 | The scheduler is fair and scales over workers | README 1281-1328 | C | PARTIAL | Major | R73, R82, R145, R172; `m9wsza` | [R] cancel bound holds; timed lane empty; a batch of admitted tasks wakes no other worker |
| 8 | A production failure can be replayed in the lab | README 2509 | C | PARTIAL | Major | `bi2462.8/.9`; R144 | [R] poll and wake order captured; other sources missing without a marker |
| 9 | Exploration covers distinct schedules without repeats | README 559 | I | PARTIAL | Minor | `bi2462.44/.45/.97` | [G] exact-prefix tests pass |
| 10 | Lean and TLA+ statements describe the runtime's rules | README 446 | I | PARTIAL, one rule WRONG_APPROACH | Major | `bi2462.98`; R147, R154 | [R] mask termination is proved for a rule the runtime does not follow |
| 11 | HTTP/1, HTTP/2, WebSocket and gRPC work with independent peers | README 1473-1590 | C | PARTIAL | Major | R76, R92, R101, R102, R103b, R162, R170 | [X] WebSocket suite hangs; h2spec last run in October |
| 12 | SQLite, PostgreSQL, MySQL and files are usable and cancel-correct | README 1686-1863 | C | REGRESSED (`mysql` does not compile) | Critical | R96, R124, R163; `bi2462.110` | [X] all-features build |
| 13 | A remote task belongs to the region that started it | README 1874 | I | PARTIAL | Major | `bi2462.16`; `kpmoy5.4.4` | [R] default `spawn_remote` is not region-owned; README says it is |
| 14 | Region state survives the loss of a replica | README 1874-2117 | I | PARTIAL | Major | `bi2462.10`; R148 | [R] real symbol transports; the bridge reports `Synced` without sending |
| 15 | Membership finds peers, and losing one cancels its work | README 1874-2117 | I | PARTIAL | Major | `bi2462.11/.12` | [R] authenticated driver, opt-in; no rejoin |
| 16 | A supervisor restarts and escalates by its strategy | README 2663 | I | WORKING | none | R146 (which rule is right after a panic) | [G] named supervision 3 of 3 |
| 17 | ATP moves files without exposing or losing them | README 2414 | C | PARTIAL | Critical | R91, R69, R133, R168; `fos-ucr-34-w6g` | [R] RaptorQ payload in the clear; `atpd` plaintext on all interfaces |
| 18 | The ATP SDK and CLI do what their help says | README 2414-2509 | C | PARTIAL | Major | R68, R70, R71, R98, R129, R168a; `bi2462.73` | [X] 54 of 54 live `atpd` CLI tests; [R] documented build has no QUIC |
| 19 | ATP speed is measured against tuned rsync over the whole matrix | README 2432; AGENTS "Benchmarking" | I | UNPROVEN | Major | `et48up`; R142 | [R] no measurement since September 10 |
| 20 | The Browser Edition runs, cancels and ships | README 3221-3398 | I | REGRESSED | Major | R173, R113-R119; `94g51y` | [X] three browser engines; [X] no wasm32 build since #102 |
| 21 | Dependencies are replaced without losing capability | dependency plan | I | PARTIAL | Major | `sarszu`, `kt3nx6`; R121 | [R] 45 of 144 promises work |
| 22 | The runtime is a sound base for the remote build system | RABS plan §44 | I | PARTIAL | Major | R156-R159 | [R] 9 of 47 |
| 23 | Default, stable, feature and platform builds compile | README 1048, 2934 | C | REGRESSED | Critical | R99, R96, R174, R173, R92, R87a; `bi2462.19-.21` | [X] red: default all-targets, `mysql`, clippy, lib tests since #101, wasm32 since #102. Green: default library, library on stable 1.95.0, the host-supplied profile on Linux |
| 24 | Users receive source that was proved | release checklist | C | PARTIAL | Critical | R83a-c, R95 | [X] package too large; v0.7.0 matches its tag |
| 25 | README and docs describe what a user can reach | README | C | PARTIAL | Major | R120, R161; `kpmoy5.4.4` | [R] about 40 README lines and seven groups of documents |
| 26 | One canonical ATP frame encoding | ATP spec | I | WORKING | none | none needed | [R] sorted encoding, unit tests |
| 27 | An AppSpec manifest starts services with limited authority | AppSpec docs | I | PARTIAL | Major | `bi2462.46/.47`; R161 | [R] `bind_managed*` works in tests; no listener; the docs deny it exists |
| 28 | A restored snapshot resumes work | README 1874-2117 | I | PARTIAL | Major | `bi2462.48-.50` | [R] explicitly saved values only |
| 29 | Managed QUIC makes progress on packets and deadlines | README 1590 | I | PARTIAL | Major | `bi2462.76`; R160 | [R] |
| 30 | A remote host limits what one peer can use | README 1874-2117 | I | PARTIAL | Minor | `bi2462.77/.78` | [R] admission exists, opt-in |
| 31 | Every landed change is compiled and tested | AGENTS "Validation Path" | C | REGRESSED | Critical | R84, R85, R97; `bi2462.147` | [X] no receipt since October 17 |
| 32 | Every source file is compiled or archived | hygiene | N | PARTIAL | Minor | `zhrx9m`, `bi2462.141` | [R] 229 files are not |
| 33 | The tracker shows the work | AGENTS "Beads" | I | REGRESSED | Major | `bi2462.88`; R87, R141 | [X] 205 of 206 in-progress beads idle for 30 days |
| 34 | Validated work reaches origin once | AGENTS RULE 2 | I | WORKING | none | none needed | [X] `main` equals origin |
| 35 | The owner of a race can cancel it, and losers drain | README 2192 | C | WORKING | none | none needed | [R] `bi2462.165` closed with receipts |
| 36 | Public runtime code can be reached, or is labelled experimental | S18 | I | PARTIAL | Major | R93, R111, R131, R132; `bi2462.150` | [R] |
| 37 | `main` can be published at any time | release policy | C | REGRESSED | Critical | R83a | [X] 149,256 bytes over the cap |
| 38 | Published comparisons rest on a measurement | Tokio replacement docs | C | WRONG_APPROACH | Critical | R120 | [R] "0.9045", "p99 within 1.2x": no result file in git history |
| 39 | Tokio-based crates work through the compat crate | functional parity contracts | I | PARTIAL | Major | R122, R123; `slgzib`, `bi2462.136` | [R] default executor drops futures; no test uses a real crate |
| 40 | Accepted architecture decisions hold until amended | ADR-001 to -012 | I | REGRESSED | Major | R121, R143 | [R] four broken by one commit |
| 41 | FABRIC delivers messages, replies and streams with exact acknowledgements | NATS ideas proposal | I | STUB | Major | R104-R109, R112 | [R] 13 of 86; no transport |
| 42 | Kafka, NATS and Redis clients are safe against real brokers | README 1812; ADR-009 | I | PARTIAL | Major | R110, R77, R103a, R163; `sarszu.2` | [R] plaintext guard can be bypassed; [X] a cancelled NATS request ends a healthy connection |
| 43 | A delegated capability token can be narrowed and taken back | capability token model | I | PARTIAL | Major | R140; `s45073` | [R] narrowing works; no revocation |
| 44 | The runtime tunes itself within verified limits | runtime ascension contracts | N | STUB | Major | R139, R166 | [R] 11 of 54; the rest checks its own JSON |
| 45 | Metrics and traces are correct, and pressure is acted upon | README 2520 | I | PARTIAL | Major | R125, R126, R166; `1ir2em` | [R] exporter works; resource attributes dropped; actions only counted |
| 46 | `doctor` reports on the user's own system | CLI help | I | PARTIAL | Major | R127, R128, R167 | [R] 8 of 25 subcommands look at anything |
| 47 | A gate can turn red | AGENTS "never weaken a gate" | C | PARTIAL | Critical | R80, R133, R134, R142, R143 | [R] zero-test, self-testing and aborting gates |
| 48 | Swarm tools describe today's work | swarm runbooks | N | STUB | Minor | R141 | [X] the reaper reports beads from June |
| 49 | Lab and live runs are compared, and minimised failures still fail | README 421; lab/live contract | C | STUB | Critical | R135, R136 | [R] 8 of 9 scenarios compare literals |
| 50 | Users can prove their own code cancel-safe | cancellation testing guide | C | PARTIAL | Critical | R137; `vcu2oz` | [R] the documented call checks an untouched runtime; `run_owned` works |
| 51 | A trace holds every source of nondeterminism or says what is missing | hindsight contract | I | PARTIAL | Major | R144 | [R] |
| 52 | Work with a deadline is scheduled by deadline | README 1281, 1309 | I | STUB | Major | R145 | [R] nothing enqueues into the timed lane |
| 53 | I/O in flight is owned by its region; acquire and release are bracketed | plan 422-428, 776, 978 | N | NOT_STARTED | Minor | R149, R150, R152; `yhueis` | [R] |
| 54 | Leaks and futurelocks are found outside the lab | plan 245-281, 743-762 | N | STUB | Minor | R151, R153 | [R] |
| 55 | A trace certificate proves what ran | semantics §8.3 | N | PARTIAL | Minor | R154 | [R] 64-bit hash, half of the fields |
| 56 | GenServer, links, monitors and names follow the Spork semantics | README 2663-2744 | I | PARTIAL | Minor | R146, R155 | [R] core working; no name expiry |
| 57 | Closing a region ends the whole child process tree | README 1602; RABS | I | PARTIAL | Major | R156, R159; `7tg3di`, `e66q35` | [R] a grandchild that ignores SIGTERM survives |
| 58 | Remote hosts upgrade one at a time, and callers find their work again | RABS 2293-2305 | I | NOT_STARTED | Major | R157, R158; `bi2462.125` | [R] |
| 59 | RaptorQ follows RFC 6330 and matches another implementation | README 2264 | I | PARTIAL | Minor | R162, R103 | [R] tables and mathematics agree; no run since the decoder changed |
| 60 | QUIC and HTTP/3 work with other implementations and survive restarts | README 1590 | I | UNPROVEN | Major | `bi2462.188`; R160 | [R] no independent peer has been used |
| 61 | Peers can find each other, share, and leave files for later | ATP plan; #109 | I | PARTIAL | Major | R130, R168, R168a, R168b, R169; `bi2462.63` | [R] discovery has no shipped host; relay and mailbox have one and can lose mail |
| 62 | One peer cannot use up an ATP server; the sender adapts to the path | ATP plan | I | STUB | Major | R131 | [R] |
| 63 | No ATP release without tested critical modules | ATP test contract | I | NOT_STARTED | Major | R164, R133 | [R] 0 of 283 marked tested |
| 64 | Semantic contracts and code are compared automatically | semantic contract set | I | NOT_STARTED | Minor | R143, R147 | [R] scripts exist, nothing runs them |
| 65 | Browser code reaches only granted origins | browser plan 893-895 | I | PARTIAL | Critical | R114 | [X] an ungranted server received a request |
| 66 | Browser workers host the runtime | readiness matrix 36 | I | REGRESSED | Major | R173, R113, R118 | [X] throws in Chromium, Firefox and WebKit |
| 67 | Browser packages are proved in real engines and published | browser plan 964 | I | WRONG_APPROACH | Major | R117, R119; `yxwno1` | [R] p95 values are formulas; nothing on npm |
| 68 | A browser incident can be captured and replayed | browser plan 595-843 | N | NOT_STARTED | Minor | R118 | [R] |
| 69 | Documented code and commands work when copied | migration guides, README | I | PARTIAL | Major | R161, R94, R137 | [R] |
| 70 | A test fails when the feature does nothing | AGENTS "never behavioral proof" | C | PARTIAL | Critical | R138, R163, R165 | [R] about forty false successes had green tests |
| 71 | The production crate has no Tokio in its graph | README 635; AGENTS | C | WORKING | none | none needed | [X] `cargo tree`, default and metrics |
| 72 | Channels and sync primitives are safe to cancel | README 2140 | C | REGRESSED on `main`; WORKING in v0.7.0 | Major | R170 | [X] parked mutex, channel and semaphore cases of the contract still pass; [R] since #101 the channel receiver can lose a wake and keeps the task's waker |
| 73 | Join, race, timeout, hedge, quorum and retry keep structure | README 2192 | C | PARTIAL | Major | `combinator-time-audit-fqdvqn`, `v8rp1h`; R103 | [X] 12 structured-concurrency tests failed in the lib run, for most of them the test is outdated; [R] `Scope::timeout` cannot stop a sleeping operation |
| 74 | Runtime speed is compared with Tokio in one run, and losses are reported | README 1366-1448 | I | WORKING | none | `kpmoy5.1` for the speed itself | [R] README reports spawn plus join as 7.7 to 23 times slower |
| 75 | Macros keep the structure and explain misuse | README 2538 | I | PARTIAL | Minor | `bi2462.143`, `u1z5hn.10` | [X] `#[main]` example; [R] three examples use fake types |
| 76 | Statistical diagnostics state what they do not prove | README 535-591 | N | WORKING | none | none needed | [R] connected in the lab explorer, scheduler and diagnostics |
| 77 | One object can be pulled from several donors | README 2443 | I | PARTIAL | Major | `z01bbr.2-.9` | [R] `atp bond-pull` exists; aggregation, resume and security phases open |
| 78 | PBFT, sagas and leases tolerate the faults they name | README 1874-2117 | I | PARTIAL | Major | R78; `bi2462.124`, `8y37kz.8` | [R] local saga works; one malformed message ends a PBFT replica |

Rows by status: 7 working, 44 partial, 11 regressed, 7 stub, 5 not started, 2 unproven, 2 built the wrong way. A row with two words counts under the first.

**Coverage before this refresh.** For 28 of the 70 rows that were open before #101 a search of the live beads found none for the gap named here; every open row has one now. The full audit tables name another
hundred or so small promises without a bead. They are listed by area in R149, R159, R132, R138 and R161 instead of one bead each.

### Document register

Which documents may still be read as current. "History" documents stay in place; R161 and R139 add the status lines.

| Documents | State |
|---|---|
| `asupersync_plan_v4.md`, `asupersync_v4_formal_semantics.md` | Current as the target. Differences from the code are listed in R147 and R149 |
| README, AGENTS.md, TESTING.md, TESTING_FOR_AGENTS.md | Current, with the corrections in `kpmoy5.4.4`, R94, R161 |
| RABS plan §44, dependency plan, ADR-004 to -007 and -010 to -012 | Current |
| ADR-001, -002, -003, -008, -009 | Broken or superseded, not amended (R121) |
| NATS ideas proposal, FABRIC guardrails and threat model | Aspirational (R104) |
| `docs/tokio_*` readiness, limitation, interop and GA documents | Contain claims without evidence (R120) |
| The sixteen runtime ascension contracts | Design notes (R139) |
| Browser plan, shared-worker design, readiness and consumer matrices | Partly expired (R117-R119) |
| ATP proof lane manifest, E2E matrix, coverage ledger, Definition of Done | Do not describe what runs (R133, R134, R164) |
| AppSpec, `scheduler_arena_plan`, `named_supervision`, `existing_quic_http3_structure` | Behind the code: they deny features that exist (R161) |
| September sections of this plan | History |

### Bridge order (supersedes September 23 where they conflict)

1. **Say only what is true, today.** These need no compiler or very little: withdraw the unmeasured claims (R120), label fixture output in `doctor`
   (first step of R127), return "no transport" from `RegionBridge::sync` (first step of R148), correct the cancellation guide (R137). They are small, and every
   later decision relies on them.
2. **Settle the cancellation contract (R100, needs the owner), the WebSocket hang (R102) and the two build breaks (R99, R96), then get one honest receipt for the tip (R84).** Batch at HEAD, bisect only what is red.
   Do not walk 1,392 commits. Ask the owner about rule 3 (R97). Repair the breaks of December 21 first (R174, R173, then R170): one line, a few lines, one removed field.
3. **Make a release possible (R83a) and get the owner's 0.8.0 decisions (R83b, R121).** Every fix below reaches users only through a release.
4. **Fix what can hurt a user of the released or documented surface.** Exposure first: R69, R110, R128, R114. Then loss: R124, R156, R148, R122, R103a. Then R68, R75, R76.
   **Before 0.8.0 ships, fix what only `main` has:** R168 and the first items of R168a and R168b, R171, R172, R103b.
5. **Contain the islands before anyone depends on them (R93),** then fix R72, R73, R74, R91 and R98 behind that label. FABRIC waits for R104.
6. **Make the proof able to fail:** R80, R134, R135, R136, R133, then the effect-oracle programme (R165) in slices of 20 operations.
7. **Prove the candidate as an installed artifact (R95, R167), and point the tracker at the work again (R87, R141, `bi2462.88`).**
8. Browser publication: R113, R114, R117, R119, then `yxwno1`.
9. Then the remaining rows, in the order of their severity.

Eight decisions wait for the owner. None blocks step 1: R83b, R90, R97, R100, R104, R121, R139, R146. Two smaller ones are R118 and R164.
A new one is part of R83b: `9be1b2d64` already took the native I/O away from builds with `default-features = false`. Keep that for 0.8.0, or go back?

### New work packages (December 21)

Keys continue from September 23. "Done" means landed code plus a terminal RCH receipt with positive selected and passed
counts and zero ignored or filtered for the named tests, bound to a commit SHA. Every defect that was only read in source
begins with a test that fails on the current code. API changes stay additive unless the owner approves a break.

- **R68 — `atp` built as documented cannot use QUIC (P1 bug).**
  - Failure: `cargo build --release --bin atp --features atp-cli` succeeds, and every QUIC route and `atp live` (TLS over TCP) then fail for lack of a crypto provider.
  - Mechanism: `39a5dd72a` changed `atp-cli` to `["full-runtime","dep:clap","tls-core","dep:rustls-native-certs"]` (`Cargo.toml:384`). `tls-core` links no provider. The error is at `src/bin/atp.rs:1788-1803`.
  - Also affected: AGENTS.md:785; `.github/workflows/atp-proof-lanes.yml:135`; `scripts/atp_bench/matrix_bench.sh:396-399`; `docs/atpd_live.md:12`. `39ewgd` would ship this build as a download.
  - Direction: two requirements meet. The UCR-05 contract (`fos-ucr-05-yco`) says to move `atp-cli` off `tls`; v0.7.0 shipped `atp-cli` with ring. Recommended: give `atp-cli` a provider again and move the ring-free closure to a new feature, agreed with the FrankenOS side. Alternatives: require a provider feature on the binary target so that the old command stops at build time, or adopt a provider without ring. A binary that builds cleanly and fails at run time is not acceptable.
  - Proof: a test that builds the documented command line, then runs a real loopback QUIC transfer with it and compares SHA-256; a second build proving the ring-free closure still has no `ring` in `cargo tree`; every documented command is taken from one place and executed.
- **R69 — `atpd` accepts plaintext from the network by default (P1 security).**
  - `src/bin/atpd.rs:510` binds `0.0.0.0:8472` with `enable_quic: false`. The file has no loopback or plaintext guard. The same line is in published v0.7.0. `asupersync atp serve` and `atp serve` both have one (`--allow-plaintext`).
  - Direction: apply the same rule and flag to `atpd`, in configuration as well as on the command line. Default to loopback. The guard judges the plaintext TCP listener itself: the daemon always binds it, and `enable_quic` only adds a second listener, so "QUIC is on" is no excuse. A census classifies every listener in the ATP binaries and in `src/atp`. State the change in the CHANGELOG as a security fix.
  - Proof: process tests. Default start is unreachable from a non-loopback address; an explicit non-loopback bind without authentication exits non-zero naming the flag; with the flag it starts and logs a warning; an old config file with `0.0.0.0` gets the same refusal.
- **R70 — `atpd` reports relay and mailbox services it does not run (P2 bug).** `enable_relay` adds a role and a log line; `enable_mailbox` is only a flag, `enable_relay_discovery` is a third one, and status lists eight planned services even with all switches off. Refuse to start with any of the three set, naming the missing service. #106 provides relay and mailbox only through `asupersync atp relay serve`, not in `atpd`. Status output lists only services with a live listener. Proof: process tests for both flags and for status.
- **R71 — ATP flags that are accepted and ignored (P3 bug).** `asupersync atp send --streams`, `--progress`, and `--profile` outside the send plan; `atp serve --daemon` and `--profile`. No code reads `args.streams`, `args.progress` or `args.daemon`. Since #108 `--streams` is printed in the send plan, which is not an effect. Implement each flag or refuse it with a message. Proof: a test enumerates every clap argument of all `asupersync atp` commands and requires either an observable effect or a refusal; a planted unread flag must fail it. Owner: `bi2462.73`.
- **R72 — The io_uring completion reactor can free memory the kernel still uses (P1 bug, soundness).**
  - Mechanism 1: `src/runtime/reactor/completion.rs` ~1347-1367 pushes an SQE and calls `ring.submit()`. If that fails, the slot is freed and the buffer returned to the caller while the SQE stays in the ring. The next successful submit hands the kernel a stale pointer.
  - Mechanism 2: `Drop` (~1085-1101) cancels in-flight operations and waits at most 2 s. After the deadline the buffers are freed regardless.
  - Mechanism 3: `reap(None)` (~1440) blocks in `submit_and_wait(1)` while holding the only mutex, so no other thread can submit or cancel.
  - Two consequences found in review: the slot is reused with the same generation, so a late completion is taken for the next operation; and `Drop` checks its deadline only between waits without a timeout, so it can also hang for ever.
  - No kernel completion wakes a pump, so a caller must poll by hand.
  - Direction: a buffer returns to the caller only when the kernel cannot reach it: a completion was reaped, or the SQE is provably still unconsumed and has been replaced. On a drop deadline, leak the buffer and count it; a leak is safe and a reuse is not. Wait for completions without holding the mutex.
  - Proof: an injected submit failure followed by a successful submit, with a buffer-ownership oracle; drop with an operation that never completes, asserting the leak counter and no reuse; concurrent submit during a blocked reap; the existing suite on a kernel where `io_uring` is real (skipping counts as not run). Update `artifacts/unsafe_boundary_ledger_v1.json`.
- **R73 — Per-core executor: starvation, panics in spawning factories, unbounded shutdown and a constant metric (P2 bug; not reachable today).**
  - A cancelled task that returns `Pending` goes straight back to the cancel lane (`src/runtime/per_core.rs:1672-1676`), and that lane always wins (`:1627-1637`). One masked cleanup waiting for I/O spins its core and starves every ready task on it.
  - The user's factory runs inside `tls.borrow_mut()` (`:1523-1540`), so a factory that spawns panics.
  - Shutdown reports a timeout and then calls `handle.join()` with no bound (`:1984`).
  - `global_runtime_mutex_acquisitions: 0` is a literal (`:827`, `:834`), not a measurement. #94 cites it.
  - The executor emits no lifecycle or replay events.
  - Direction: requeue a cancelled task only when it is woken, and once per pending poll; bound consecutive cancel dispatches with one counter since the last ready dispatch; run factories outside the borrow; honour the shutdown bound and report the worker that missed it; remove the metric, because this executor has no such mutex to count.
  - Proof: a masked cleanup parked on an external wake next to a ready task on the same core, asserting ready progress and a poll-count ceiling; a factory that spawns; a factory that panics must fail only its own handle; a task that never yields during shutdown.
- **R74 — The kernel bridge treats a deadline as a quota (P2 bug; not reachable today).**
  - `sync_runtime_budget` (`src/cx/kernel_bridge.rs:333-345`) sets the deadline to `anchor_now + spendable_ms`. Carving a child removes its grant from `spendable_ms`, so a parent with 1,000 ms that grants 600 ms to a child gets a 400 ms deadline and expires while waiting for that child.
  - The child copies the parent's old anchor (`:740`). A 600 ms grant made 500 ms after the anchor leaves 100 ms.
  - A child that is dropped without `finalize` is not counted (`:910-917` counts live `Weak` references), and its whole grant, including what it spent, is refunded (`:923-924`).
  - `bind_child_cx` overwrites the child's own budget, which can widen it.
  - Direction: see ambition pass 3. A deadline narrows by taking the earlier of two times. Only cost and poll quotas are divided.
  - Proof: property tests over random carve, charge, drop and finalize sequences for two laws (quota is conserved; a child's deadline is never later than its parent's and carving never moves the parent's); the 1,000/600 example as a named test; a drop-without-finalize test; agreement with the `franken_kernel` types, which already define parent to child as the minimum. The accepted UCR-04 test encodes the quota reading for time and has to be rewritten together with the FrankenOS side.
- **R75 — A dead signal dispatcher leaves the process immune to termination (P2 bug; rare trigger, severe result).**
  - `src/signal/signal.rs:305-354`: on a self-pipe error or EOF the loop records the exit and returns. Installed handlers stay installed, so default termination does not come back, and tasks waiting in `ctrl_c()` or `signal()` are never woken.
  - Direction: on dispatcher exit, bring default termination back for the signals this process took over (with signal-hook's conditional default, because a direct reset would remove other libraries' handlers), then wake every waiter with an error. v0.7.0 has the same defect in an older form. New registrations return the error at once.
  - Proof: subprocess tests that force EOF and `EBADF`. A parked `ctrl_c()` returns an error; a following SIGTERM ends the process with the signal status; a later registration fails immediately.
- **R76 — HTTP/1 cuts slow but active clients after 60 s (P1 bug).**
  - `ResponseWritePolicy` (`src/http/h1/server.rs` ~4655-4745) puts one timeout around the flush of a whole buffered response. The default is one minute (`:204`). A 100 MB buffered body to a 10 Mbit/s client needs 80 s and is cut, although bytes flow the entire time.
  - Direction: restart the timer whenever the transport accepts bytes. Add a separate optional total bound and a minimum-rate bound, so that a client that drains one byte a minute is still ended. `Http1Config` is an exhaustive public struct, so the new bounds go on a builder. HTTP/2 already measures progress in bytes; share that code. H1 streaming has the same defect for one large chunk.
  - Proof: native loopback tests on a throttled reader. Steady progress past the timeout completes with the right digest; a stalled reader is cut at the timeout; a trickling reader is cut by the rate bound. Check the HTTP/2 and H1 streaming paths for the same unit of progress.
- **R77 — Redis Cluster has never been run (P2).** `src/messaging/redis/cluster.rs` and its 13 tests landed without a receipt. Refresh is documented as explicit and does try the other known nodes when the seed is dead. What is missing: automatic refresh after a primary fails without sending `MOVED`; a real cluster run. Proof: first run of the 13 tests; a three-primary container test that kills a primary and shows recovery, with either an automatic refresh or the documented call.
- **R78 — PBFT liveness (P2 bug; #112). Partly repaired by `c14c94a46`: the primary now votes and view changes exist. Left: a rejected message still ends the run loop; nothing starts a view change by itself, so a silent primary still stops a group that only calls `run()`; and the exhaustive test.** At `4a623b46d`: The quorum is `2f+1` (`src/distributed/consensus/pbft.rs:101`). A backup counts received prepares plus its own (`:591`) but not the primary's pre-prepare. With four replicas and one silent, each live backup reaches 2 of 3 and never commits. Any message error also ends the pump through `?` (`:861`, `:1108`), so one malformed message stops a replica. View change is a stub. Proof: for f = 1, 2, 3, every choice of at most f silent replicas commits; a malformed message is rejected and the next one is processed; primary failure completes a view change, or the public docs say it cannot. Owner: `bi2462.124`.
- **R79 — SWIM rejoin and outbound cancellation (amend `bi2462.11`, `bi2462.12`).** Death is final by design (`src/distributed/membership/swim.rs:50-70`). After a healed partition both sides hold each other dead, and nothing says how to return. Define a rejoin with a new identity or generation, test a partition that heals, and make `node/outbound.rs:568` use `run_remote_with_swim` so that losing a member cancels work in flight.
- **R80 — Gates that pass with zero tests (P1).** Fix the three sites in S14. Make the watchdog and every release script require a positive passed count for each named target. A registration census already exists and is red with 19 files; register them. Ten more files use `any(...)`, which `required-features` cannot express, so only the per-target count can catch them. Proof: planted cases for a filter that matches nothing, a target that does not exist, and a green lane hiding one empty target; each must fail the gate. Reopen the acceptance of `bi2462.87` by reference.
- **R81 — Lab test creates two root regions (P2 bug).** `src/lab/runtime_inline_tests.rs:6960-6961` calls `create_root_region` twice, which `src/runtime/state.rs:5682` forbids. `6f78facc8` repaired the same mistake in the DPOR tests and missed this one. Use a child region, then search every test for the pattern. Merged into R92.
- **R82 — Extend the timed-lane fairness bound to every mode (P3).** The scheduler's module header promises timed-lane fairness only under `MeetDeadlines`, and the code matches it (`src/runtime/scheduler/three_lane.rs:49-52`, `:8655-8740`). In the default mode timed work has no bound against ready work. Two corrections from review: charging the timed streak in every mode does not help, because the cancel and timed streaks reset each other, so one common counter is needed; and no runtime code feeds the timed lane today (R145), so users cannot reach the defect yet. It must be repaired before R145 adds a producer. Proof: always-due timed tasks next to one ready task on the native scheduler, plus a benchmark comparison.
- **R83 — Make 0.8.0 possible.**
  - **R83a (P0 bug):** bring the package under the cap with margin, and add a ratchet. The largest shares are `src/net` (1.8 MB compressed), `src/runtime` (1.1 MB) and `src/atp` (0.7 MB); test-named files are only 0.12 MB, so excluding more tests will not be enough. Since #107 to #109 the package is about 10.72 MB (estimate), and all no-break measures together miss the cap by about 39,000 bytes: publishing now needs a higher limit or a crate split. Options are in ambition pass 1.
  - **R83b (P1, owner):** approve or reject the `full-runtime` module gating as a break. Needs the list of 34 modules, a migration note, a compatible alternative, and downstream compile results. The new public field `lifecycle_observation` in `RuntimeConfig` and `LabConfig` also breaks exhaustive literals and is not in the CHANGELOG. Three more breaks of that kind were found by reading: the variant `Checkpoint` in `PbftMessage` and `PhaseKind`, and the field `remote_url` in `WebTransportSession`. The surface comparison of `bi2462.139` has to be built first.
  - **R83c (P1):** the release bead for the candidate: CHANGELOG `[Unreleased]` completed, the advisory exceptions reviewed (`RUSTSEC-2025-0134` is stale; two unmaintained-crate findings fail `cargo audit`), the checklist in `docs/release_checklist.md` executed at one SHA.
- **R84 — One receipt for the tip, then keep it current (P0; amend `bi2462.147`).** Run the watchdog's lanes at HEAD. Bisect only the reds. A green receipt at HEAD that covers the targets a commit touched answers that commit's "NO GREEN RECEIPT" bead; close those with the receipt and keep the rest. The tool's own closing rule does not check which targets ran, so `--file-beads` stays off until **R84a (P1)** repairs it; R84a also adds a full lib lane, a feature matrix, failure identity by message and waiting times. Then name an operator and a schedule. Acceptance: seven consecutive days on which the newest receipt is under 24 hours old.
- **R85 — First-run ledger for suites added since v0.7.0 (P1; child of `bi2462.86`).** List every test target and lib module added since the last receipt (`b56d31daa`) with its first terminal result: 67 targets, of which 23 ran on December 21, 43 are owed and one does not compile. New reds get root causes, not blanket ignores.
- **R86 — README and docs corrections (amend `kpmoy5.4.4`).** About 40 verified line items: features described as released that exist only on `main`; `spawn_remote` ownership; a CLI install line that builds no binary; UCB1 "default-on"; ten missing feature rows; CI described as blocking while Actions is disabled.
- **R87 — Map GitHub issues to beads (P2).** One bead for each issue without one (#90 → R92, #102 → R87a and R173, #104 → R87b, #116 → R87c; #101 → R170 to R172 and R174), a comment on the bead that already covers each of the others, and a check that fails when an open upstream issue has no bead. Close `fos-ucr` beads only against their stated contract, not because the issue closed. The reverse failure is also real: #98, #101, #102, #106 to #109, #112 and #116 closed, and their beads were not told. Open on December 21: #72, #90, #104, #105.
  R87a now holds what #102 left undone: the profile does not compile on macOS and Windows (read), its shutdown has no bound, and a `Sleep` without a timer never wakes.
- **R88 — `#[main]` hides an incomplete drain (P2).** When the drain bound expires, tasks are abandoned and nothing is reported unless `drain_report = true`. Tracing alone would stay silent, because `tracing-integration` is not a default feature. Owner decision: one line on stderr after a timed-out drain, or silence that README states. A non-zero exit only if the user asks. Proof: a subprocess test with a task that outlives the bound.
- **R89 — Lifecycle rule ids are not traceable (P3).** `FML-*` ids in the trace and tests do not appear in the formal semantics document. Add the mapping and a test that every id resolves both ways.
- **R90 — Tracked junk (P3, needs the owner's permission to delete).** `test_starts_with` and `test_then_some` (4.3 MB binaries), `patch.py`, and a 4.46 MB benchmark binary under `tests/artifacts/perf/round2_20260508_063812/`. An untracked `src/.DS_Store` also matches the package `include` rule; add an exclusion.
- **R91 — Joint transport crypto: nonce reuse and no user (P1 security).**
  - `JointTransportSession::establish` (`src/net/atp/crypto/transport_session.rs:682`) takes `session_id` from the caller and starts every counter at zero. The keys depend only on the root key, session id, transfer id, version and suite. Establishing twice with the same inputs, for example after a restart or on resume, repeats every (key, nonce) pair. For both supported ciphers that reveals plaintext relations and permits forgery. The receiver's replay window starts empty as well, so a recorded session is accepted a second time. The field is documented as "unique" but nothing generates or checks it.
  - Since `e2cf3dbc1` the relay, mailbox and swarm commands use it, with a fresh session id, so they do not repeat a key. No direct send or receive path does, so
    #100's headline (protected ATP control and data) is still not true for `atp send` and `asupersync atp send`.
  - Direction: both peers contribute fresh randomness to the key derivation, inside `establish`. Keep the caller's id only as a label. Then connect the RQ path (`fos-ucr-34-w6g`).
  - Proof: two sessions with identical inputs produce different ciphertext for the same plaintext; restart and resume tests; a captured `atp` transfer that contains no plaintext; tampering refused on the real path.
- **R92 — Heal what is still red (P1; #90).** Default clippy: 11 library lints in ten files, from commits dated 2026-11-30 to 2026-12-08. Eight test targets print overflow warnings that `-D warnings` will reject. The gRPC balancer endpoint-deadline test fails because its scripted peer closes the socket too early; `35f985305` repaired one such peer. Four contract suites and three ambient-audit tests; the thread census must also cover the new ATP services, one of which drops a JoinHandle; formatting (`gwl7yn`). `013872b83` (SDK pre-poll cancel) and `6f78facc8` (DPOR single root) are green now. Includes R81. All-features clippy waits for R96.
- **R93 — Contain unwired public runtime code (P1; child of the island census `bi2462.150`).** Eight new modules (the five below, `AtpTransferService`, `AtpDiscoveryService` and `remote_transfer_service`) are not in v0.7.0, so labelling or gating them now breaks no released user; FrankenOS builds from git and must be told. The ATP adapters and PBFT are in v0.7.0 and can only be labelled. For each island: record its entry point or mark it experimental in rustdoc and README, and say so in the CHANGELOG. Applies to the completion reactor, the per-core executor, the kernel bridge, the transport crypto, the embedded ATP endpoint, and the ATP adapter models (#116). A census lists public modules with no non-test user in the workspace; the number may only fall.

- **R94 — Run the documented commands (P2).** One lane extracts every shell command marked runnable from README, AGENTS.md and `docs/`, runs it in a clean checkout and checks the stated result. An unmarked fence fails. The exit code alone proves nothing: all three broken commands that motivated this bead exit 0. The runner refuses anything that publishes, pushes or deletes. 858 fences in 350 documents, so README, AGENTS.md and the guides come first. See ambition pass 2.
- **R95 — Installed-artifact journeys for the release candidate (P1 test).** Unpack the `.crate`, build new projects against it in three configurations, and run the server, signal, `atp` and `atpd` journeys with real processes. Run the same script against v0.7.0 to show that it can fail. It starts with the signed release archive and never reads the checkout. An open repair is a known gap with its bead id, and "not run" is never a pass.
- **R96 — `main` does not compile with `mysql` (P0 bug).** `src/database/mysql.rs:6705-6725` reads `database` and `connect_timeout` from `MySqlCancelTarget`, which `3ae78666a` (2026-11-26) put in place of `MySqlConnectOptions`. The options are one level deeper now. Repair it, then run everything stacked on top for the first time: TLS `sha256_password`, stream finish and abort, long-data upload, transaction streaming. Expect more errors behind the first three. A real MySQL 8 server is needed for the login, KILL and pool-reset claims.
- **R97 — OWNER: should land-then-heal stop when receipts stop? (P1 decision).** (a) Recommended: an uncompiled commit may not touch a file or gated module whose previous commit has no green receipt. (b) No uncompiled landing when the newest receipt is older than 24 hours. (c) Keep the rule with a named operator. Measured on the history: while receipts are missing, (a) would have stopped about 888 of 963 uncompiled Rust commits, nearly as many as (b), so R84 has to come first.
- **R98 — Embedded ATP endpoint loses and forges transfers (P1 bug; #99, `fos-ucr-23-gcl`).** Read in source at `bcce83219`, `src/net/atp/embedded.rs`.
  - Every endpoint numbers transfers from 1 and the receiver keys them by that number alone. When two peers each send to one hub, the second transfer is dropped without a reject and its sender waits for ever.
  - Nothing recovers a lost datagram. An incomplete inbound transfer cannot be cancelled or retired, so it holds its memory and the peer's grant until shutdown. A failed or partial send discards the unsent packets.
  - `chunk_count` is not checked against `payload_len`, so a peer that can sign can exceed the caller's ceiling without limit.
  - Only the manifest is signed. An Ack with any length and digest marks the transfer completed.
  - An eighth failure: a retired transfer's manifest is admitted again, so a repeated or recorded transfer is delivered twice.
  - Frames are plain UDP in a private format, not QUIC, although the contract asks for the pump to move to `ManagedQuicEndpoint`.
  - Direction: carry the transfer on a QUIC connection of the managed endpoint, which removes four of these at once. Key by peer and id, add deadlines and inbound cancel, tie chunk count to length, compare each Ack with what was sent.
  - Proof: two peers to one hub; equal ids in both directions; a relay that drops the Nth datagram for every N; a lying manifest; forged Ack, Chunk and Reject; reserved bytes return to zero over random sequences.
- **R99 — The default `--all-targets` gate is red (P0 bug).** `tests/http2_client_native/proxy_connect.rs:177` unwraps a value that is not a `Result` (`d2eef5b6a`, 2026-11-24). `tests/web_static_files_streaming.rs:189` formats a SHA-256 digest with `{:x}`, which sha2 0.11 no longer supports (`280d09a95`, 2026-12-07). Both landed uncompiled. Neither target has run in this form, so first runs may expose defects in the HTTP/2 client or static files. Proof: the full default check exits 0 and both targets pass.
- **R100 — The release-blocking cancellation contract is red (P0 bug, needs an owner decision).** `runtime_abort_vs_cancel_semantics_audit` at `4a623b46d`: 48 passed, 4 failed.
  - Three failures come from `af999c34f` (`f954oj`). It ends the wrapper of `spawn_blocking` and `spawn_blocking_in` when cancellation is visible, so a closure that is already running outlives its region. Its own new suite passes, so two suites now demand opposite behaviour.
  - v0.7.0 already shipped two additive answers to the downstream report behind it: `TaskHandle::join_cancellable` and `spawn_blocking_drained`.
  - The fourth is a source-text pin. `327eb11b7` moved the body of `cancel_with` into a helper; the behaviour reads as intact. It had made the lane red since November 24 and hid the later failures.
  - Decision: (a) recommended, restore the v0.7.0 behaviour and give early release its own name; or (b) approve the break in writing for 0.8.0, with CHANGELOG, README, migration note and contract changed together.
  - Proof: the lane green with 0 ignored and at least 52 tests; a region that closes while a closure runs, asserted on both runtimes; the fastmcp_rust probe.
- **R101 — A refused CONNECT tunnel test stalls (P1 bug).** `http2_listener_connect` came with `3f9ed12e5` (2026-12-08, landed uncompiled). One of seven tests hits its 30 s watchdog, on a busy worker and again in a serial run where the other six took under 2 s together.
  - It covers the four refusals: too much DATA or trailers, in each direction. Either a refused tunnel does not retire, or the test, which has never passed, waits for the wrong thing. The message names neither the case nor the elapsed time.
  - Proof: per-case tests that name the stalled owner, then three green serial runs. Blocks R83c.
- **R102 — Split WebSocket writes can spin forever (P0 bug, published in v0.7.0).** `poll_write_with_heartbeat` (`ddda2bf82`, 2026-11-03, landed uncompiled) leaves its loop only when the stored waker's `will_wake` is true. The standard library documents that answer as best effort.
  - Executed: the lib suite hangs in two virtual-clock tests that poll with `Waker::noop()`. A copy of the loop on the pinned toolchain never exits in an unoptimised build with separate codegen units. Another thread can end it through cancellation or a failed heartbeat; on a current-thread runtime nothing can. `Arc<impl Wake>` wakers, which the asupersync schedulers use, compared equal in every build tried, so ordinary native use is probably safe.
  - Cost: 13,740 lib tests after that point did not run. Work: clone at most once per call and never use `will_wake` as an exit condition; a census over the 78 files that call it (read: 16 calls sit in a loop, and only this one can spin).
  - Proof: a test with a waker whose clones never compare equal, red then green; the full lib suite reaches its summary. Blocks R83c.
- **R103 — 62 lib tests fail (P1 bug).** Run at `537a844cd` with the two hanging modules skipped: 29,618 passed, 62 failed. 35 failed in both runs, 25 had never had a result before.
  - Two independent readers and the root went through all of them. For 33 the test or its peer is wrong, for nine different reasons: gRPC probes that ask for `http` and dial a
    socket path, an outdated rule about finalizer outcomes, a lab clock that does not advance, peers that close too early. Repairing a test needs its red output and the rule it now checks.
  - Five more have a known cause: two outdated expectations and three tests that show defects. 20 are open, 4 belong to R92.
  - No `#[ignore]`, no relaxed assertion. Blocks R83c.
  - **R103a (P1):** a cancelled or timed-out request makes a direct NATS client close its healthy connection; also in v0.7.0. **R103b (P2):** the streaming extractors tell
    the uploader "consumer dropped" after a cancellation, and the server goes on reading; new since v0.7.0.

**Packages of the second pass and of the commits that landed during it (R104-R174, with their children).** Each line gives the gap, its size, the checklist rows it serves and
what has to be true at the end. Mechanism, evidence, work steps, tests and considerations are in the bead of the same key. None of these gaps would close by finishing the beads
that were live before; where one of those overlaps, the bead says which part it covers.

- **R84a** (P1, size M, rows 23, 31 and 47) Watchdog: close backlog beads only on targets that ran, add a full lib lane and a feature matrix, compare failures by message, record waiting time. *Done when:* All cases above pass, with old-red output kept here for the first and for the three identity cases, and one real run at HEAD shows all new fields.
- **R104** (P1, size S, row 41) OWNER: is FABRIC messaging a networked product or an in-process experiment? Today it has no transport but reports deliveries. *Done when:* Your answer is recorded here, the choice is copied into README and the module docs, and bi2462.206 (R105), bi2462.207 (R106), bi2462.208 (R107), bi2462.209 (R108) and bi2462.213 (R112) are rescoped or closed to match.
- **R105** (P1, size M, rows 41 and 3) FABRIC request, certified request and stream report success although no callee ran and nothing was captured. *Done when:* The three tests are red on 72a273501 and green after the change, and no FABRIC call returns a reply or a certificate unless a responder committed it.
- **R106** (P2, size L, row 41) FABRIC acknowledges more than happened: failed durable writes, quorum-free control appends and federation routes that send nothing. *Done when:* Every row of the failure matrix gives the exact expected acknowledgement. A 1,000,000-publish run over changing subjects keeps cells and routes bounded, and the decision records stay at their present cap.
- **R107** (P2, size M, rows 41 and 2) FABRIC authority is not enforced: any Cx holder can grant itself capabilities and any non-empty signature is accepted. *Done when:* Both exploits exist as tests that succeed on 72a273501 and fail after the change.
- **R108** (P2, size L, row 41) The durable stream log loses or rejects its own data: 64 KiB lines, failed partial writes, empty dedup after restart, consumers without payloads. *Done when:* For every cut point and every injected write failure the reopened log equals the accepted prefix, a changed byte is refused, and no accepted record is ever refused on reopen.
- **R109** (P3, size M, row 41) FABRIC's privacy export publishes the noise next to the noised value, so the exact counts can be recovered. *Done when:* The reconstruction test is red, then green, and the serialised form contains no field from which the exact count follows.
- **R110** (P1, size S, row 42) Kafka: the raw property metadata.broker.list bypasses the refusal of plaintext to remote brokers. *Done when:* No accepted configuration names a non-loopback broker for a plaintext connection, under any alias. Addresses that a loopback broker advertises in its metadata are not covered: librdkafka connects to them by itself and validation cannot see them. Say so in the rustdoc. For the native client this is item 17 of the owner decisions in asupersync-dep-p7-kafka-removal-sarszu.2.10.1.
- **R111** (P2, size S, row 36) Transport router: a symbol for an endpoint without a sink counts as sent, and endpoints cannot be removed without the messaging-fabric feature. *Done when:* For any registration state the set in `sent_to` equals the set of sinks that received the symbol.
- **R112** (P2, size M, row 41) Test: FABRIC in two processes, or proof that it refuses honestly. *Done when:* Every public method of `Fabric` (`connect`, `reserve_publish`, `reserve_publish_durable`, `publish`, `subscribe`, `request`, `request_certified`, `stream`) has at least one step whose assertion reads the other side, and the planted fault turns the run red.
- **R113** (P1, size S, rows 20 and 66) Browser Edition: createBrowserRuntime() throws by default in every dedicated worker. *Done when:* All cells match the documented matrix in three engines. The run writes its cells (host, engine, verdict, reason code, commit, date) to a result file of its own. In artifacts/browser_edition_readiness_matrix_v1.json only the evidence and the review date of the rows it covers change, and docs/browser_edition_readiness_matrix.md follows that file. bi2462.220 (R119) owns expiry and the renderer, bi2462.219 (R118) the rows for planned features.
- **R114** (P1, size M, rows 20 and 65) Browser Edition: network grants are not enforced for raw WebSocket, WebTransport and redirected fetches, and framework adapters drop them. *Done when:* The ungranted server sees zero requests in every cell, every granted cell without a redirect succeeds (WebTransport: is admitted and its datagram arrives, or is listed as not supported by the engine), every redirected cell ends in a typed refusal, and removing either check turns the table red.
- **R115** (P2, size M, row 20) Browser host bridge: fetchRequest results are lost, a running fetch cannot be cancelled, and events and socket messages accumulate without bound. *Done when:* The five defects have tests that are red today and green afterwards.
- **R116** (P2, size M, row 20) wasm32 Rust runtime: a task that only sleeps never wakes, because no host timer is armed. *Done when:* All cases pass in Chromium, Firefox and WebKit with lateness under 50 ms in a foreground tab.
- **R117** (P2, size L, rows 20 and 67) Browser proofs measure nothing: p95 values are formulas, "cross-framework E2E" runs native cargo tests and no lane starts a browser. *Done when:* A run on three engines with positive counts per suite; no artifact contains a performance number without a sample count.
- **R117a** (P2, size M, rows 20 and 67) Measure the browser numbers: cold start, heap and time to settle on three real engines. *Done when:* Three engines with measured values or a stated "not available", both controls behave, and no published browser number comes from a formula.
- **R117b** (P2, size M, rows 20 and 45) Compare native and wasm32 traces of the same scenarios instead of native with itself. *Done when:* Six scenarios equal on native and on three engines, or listed with a reason; the control is red.
- **R118** (P2, size S, row 20) OWNER: browser incident replay, worker offload and the shared-worker coordinator are documented but not shipped. Build, or say so?. *Done when:* Every feature named in the browser documents is either exercised in a real engine or labelled planned, and the unread setting no longer accepts a value in silence.
- **R119** (P2, size M, rows 20, 47 and 67) Browser release gates check words, not the product: expired support rows, bundler and GA "certifications", type model, integrity rehearsals, ABI drift. *Done when:* Six planted faults, six reds. No file with "certification" in its name can be produced without a run.
- **R120** (P1, size M, rows 38 and 25) Withdraw the Tokio-replacement readiness claims that have no measurement behind them. *Done when:* The census shows no measured value without evidence, and the changed tests are green.
- **R121** (P1, size M, row 40) OWNER: commit 7ea11dd6a breaks four accepted dependency decisions (ADR-001, -002, -003, -008) and two crates entered without review. *Done when:* Records, manifest and source agree, and the three contract lanes have a receipt.
- **R122** (P1, size M, row 39) asupersync-tokio-compat drops work: the default executor discards futures and the timeout mode ignores its timeout. *Done when:* No public path in the crate drops a future without telling the caller, except `AsupersyncExecutor::noop()`, whose documentation says that it does.
- **R123** (P2, size L, row 39) asupersync-tokio-compat: deliver the promised Handle, time and tonic adapters, and test them with the real crates. *Done when:* Every crate on the published list has a green journey at the released version, and the documents agree.
- **R124** (P1, size M, row 12) Database pools hand out dead connections, PostgreSQL deadlock victims are not retried and backoff has no jitter. *Done when:* After a server restart under load, no connection that was idle at that moment is handed out, at any idle age. A query that was running during the restart returns a typed error for which `is_connection_error` is true. No helper replays it, because its result is unknown (C-RTY-02).
- **R125** (P1, size M, rows 12 and 45) OTLP export: detected resource attributes are discarded, and one short task can poison the active-tasks gauge and end the export. *Done when:* Both tests red, then green; the million-task run has zero rejected updates.
- **R126** (P2, size M, row 45) Resource pressure: the degradation actions only increase counters; nothing is cancelled, paused or reduced. *Done when:* Every counter named as an action has a test that observes the effect.
- **R127** (P1, size L, row 46) asupersync doctor: several shipped commands print invented data as if they had looked at the user's system. *Done when:* No doctor command gives the same verdict for both workspaces unless it says "fixture".
- **R128** (P1, size M, row 46) asupersync doctor explain and franken-export give wrong verdicts and let private keys through. *Done when:* Success and failure export different decisions, no private key format passes, and the scan of a workspace whose `members` does not name its root package lists the root package exactly once (red today). In this repository, where "." is listed, it is also listed once.
- **R129** (P1, size M, rows 18 and 61) ATP SDK path_diagnose invents reachability, round-trip time, loss and relay availability for a peer it never contacts. *Done when:* With all interfaces down the call reports "not measured" for every field.
- **R130** (P1, size L, row 61) ATP get, share, pair, seed, inbox and resume need a service that no shipped program runs; the discovery protocol can be replayed and its answers are not authenticated. *Done when:* In both services, replayed requests, altered answers, a guessed pairing phrase, a blocked accept loop and a path outside the caller's roots all fail to do harm, each with an old-red test. For the relay and the swarm donor the same holds for replayed requests, altered answers ("accepted" from somebody else among them) and a blocked accept loop.
- **R130a** (P2, size M, row 61) Start the ATP discovery and transfer services from atpd, with one documented setup for two machines. *Done when:* A user with the released binaries and the page can share a file between two machines, and `ss -ltn` shows no new port for a config that does not name the services.
- **R131** (P2, size L, rows 62 and 36) ATP networking code without a user: per-peer limits, Byzantine defence, relay capabilities and adaptive estimators. Wire or label each one. *Done when:* Each listed item is reachable from `atp` or `atpd` with a process test, or carries the experimental label and is absent from the feature claims.
- **R132** (P2, size M, rows 36 and 70) Small false successes: eleven public calls that report work they did not do. *Done when:* Eleven tests, each red before its fix.
- **R133** (P1, size L, rows 17, 47 and 63) ATP proof lanes prove nothing about ATP: crash recovery, fuzzing, security, QUIC endpoints and the "no-mock" mailbox matrix test their own code. *Done when:* Removing the journal replay, the frame length check or the authentication check each turns a named lane red.
- **R134** (P1, size M, rows 47 and 63) Four ATP release and Definition-of-Done scripts abort at their first check; behind the abort they approve partial runs. *Done when:* Six self-test cases with exact verdicts, and one real run whose outcome is recorded here, red or green.
- **R135** (P1, size L, row 49) asupersync lab differential compares constants with constants, so it cannot detect drift between lab and live. *Done when:* Nine mutants, nine reds, with no constant left in a closure of a `phase1.*` scenario.
- **R136** (P1, size M, row 49) frankenlab minimize claims a verified reproduction without running it, and the demo calls every failure expected. *Done when:* "Verified still failing" appears only with a replay count of two or more, and a planted scenario that validates and fails its assertions gives the demo a non-zero exit. The tests at frankenlab/src/main.rs:2721, :2762 and :2794, which pin "yes" without a replay, are changed with the old output recorded here.
- **R137** (P1, size M, row 50) The documented cancellation-injection quick start cannot find a leak: .run() checks an untouched runtime. *Done when:* Both guide examples compile and run in the doctest lane, and the four defects are found.
- **R138** (P2, size L, row 70) Self-referential proofs: tests named for a guarantee that only check literals, documents or their own helper functions. *Done when:* No matrix or proof manifest row cites a document check as behavioural evidence, and three mutants are killed.
- **R139** (P2, size S, row 44) OWNER: sixteen "runtime ascension" contracts describe features that do not exist. Build, or mark as design notes?. *Done when:* Your answer is recorded. No contract in this set describes a missing feature in the present tense.
- **R140** (P2, size M, row 43) Capability tokens: promised revocation with cascade does not exist. *Done when:* The property test is green over 10,000 trees, and the drills fail when the ancestor check is removed.
- **R141** (P2, size M, rows 48 and 33) Swarm guardrail commands judge June's fixtures and present the result as today's state. *Done when:* The documented command, run in this repository, lists beads that are in today's tracker.
- **R142** (P2, size M, rows 19 and 74) The performance gate that works is run only by hand; its pull-request copy compares nothing and prints PASS. *Done when:* A weekly receipt with a positive number of comparisons, and the planted slowdown detected.
- **R143** (P2, size L, rows 47 and 64) Rules that nobody runs or that cannot fire: CG gates, semantic checks, ADR-006, expiry dates and waivers. *Done when:* No document says "gate", "blocks" or "expires" without a row in the table, and each program in the table has one recorded run.
- **R144** (P2, size L, rows 8 and 51) Record every source of nondeterminism, and mark a trace incomplete when one is missing. *Done when:* The census has no unexplained row, and the memory figure is in the document with its measurement.
- **R145** (P2, size L for (a), S for (b), rows 7 and 52) The timed lane has no producer: tasks with a deadline are never scheduled by deadline. *Done when:* The failing test is green with the option on, and README and the two places in the formal semantics describe what the default does.
- **R146** (P1, size S, rows 16 and 56) OWNER: may a supervisor restart a child that panicked? The specification says never, the code does. *Done when:* Specification, rustdoc and tests state one rule, and the seven tests above are green.
- **R147** (P2, size M, rows 10 and 64) Specification and code disagree on mask consumption, cancel severity and exploration. Reconcile rule by rule. *Done when:* Items 1, 2, 3, 5, 6 and 7 closed with a commit each, item 4 closed by bi2462.244 (R143), and no theorem is cited for a rule the runtime does not follow.
- **R148** (P1, size L, rows 14 and 36) RegionBridge::sync reports Synced without sending anything, and its snapshots carry an empty vector clock and invented task states. *Done when:* Removing the network from the test turns every `Synced` into `Pending` or an error, and a replica that missed a snapshot catches up afterwards.
- **R149** (P3, epic, row 53) Kernel promises of plan v4 that were never started: obligation-tracked I/O, leak analysis on real code, richer certificates, name leases. *Done when:* Each child is closed, or its section of the plan carries the note "not planned" with the owner's agreement. Serves rows 53 to 56.
- **R150** (P2, size L, row 53) In-flight I/O is not an obligation, and IoCap cannot submit I/O. *Done when:* Region close with an outstanding io_uring operation waits for its completion in 1,000 of 1,000 runs.
- **R151** (P3, size M, row 54) Futurelock detection and "panic when a permit is dropped" exist only in the lab. *Done when:* The report for the example names both the held permit and the wait it blocks.
- **R152** (P2, size M, rows 3 and 53) bracket() runs its release without a mask or a budget, and on drop polls up to 10,000 times and then panics. *Done when:* Five paths, one release each, no spin.
- **R153** (P3, size L, row 54) The static obligation leak checker analyses hand-written examples, not code. *Done when:* The corpus numbers are published and the baseline for src/ is committed.
- **R154** (P3, size L, rows 10 and 55) Trace certificates lack the promised fields, and Lean has fairness for one step only and no trace-equivalence or rewrite theorems. *Done when:* Checker and generator are separate code, and each theorem is linked from the rule it supports.
- **R155** (P3, size M, row 56) Name leases without expiry, no typed task or supervisor capabilities, GenServer steps unknown to the explorer. *Done when:* Item 1 shipped with tests, item 2 decided, item 3 shows fewer runs and equal coverage.
- **R156** (P1, size M, row 57) Owned processes: a descendant that ignores SIGTERM survives cancellation, although the region reports closed. *Done when:* The stubborn grandchild is dead before the region reports closed, in 200 of 200 runs on Linux through RCH. RCH has no Mac, so the macOS half needs a Mac and the owner's word for a local run; record host, SHA, command and output here. Without that run the closing comment and the rustdoc say that the macOS path is not tested.
- **R157** (P2, size L, row 58) Remote services cannot be upgraded one side at a time: any change in the registry breaks every client. *Done when:* The rolling restart test has zero failures for unchanged computations, and a changed one is refused by name.
- **R158** (P2, size M, row 58) A restarted caller cannot find its remote operation again: the idempotency key is generated inside and lost. *Done when:* Four kill points, never two executions, and each answer is the documented one for its mode.
- **R159** (P3, size L, rows 22 and 57) Remaining substrate for the remote build system: output spill, termination cause, a small profile and parser fuzzing. *Done when:* Each item is closed with its own receipt or split into its own bead when someone starts it.
- **R160** (P2, size L, rows 29 and 60) QUIC server: answer unknown versions with Version Negotiation and unknown connections with a stateless reset. *Done when:* Both features have wire-level tests against a raw UDP socket, and after a server restart a client learns within one round trip.
- **R160a** (P2, size M, rows 29 and 60) QUIC soak on real sockets: 5,000 connections, and 100 connections for 24 hours, with loss, address change and restarts. *Done when:* One 15-minute and one 24-hour receipt with the raw JSON lines attached, and a red control.
- **R161** (P2, size L, rows 25 and 69) Documented Rust code that does not compile or names functions that do not exist. *Done when:* Every Rust fence in docs/ and the testing guides is compiled or carries a reason, and the count is published.
- **R162** (P2, size M, rows 11 and 59) Refresh evidence that the code has outrun: RaptorQ vectors and interoperability, HTTP/2 h2spec. *Done when:* Both evidence sets carry a commit from the last 30 days, and nothing cites a file that does not exist.
- **R163** (P2, size L, rows 12, 42 and 70) Tests that pass by skipping: PostgreSQL and MySQL suites, live brokers, and faults that are never injected. *Done when:* The search for early returns after a missing variable (today `test_skipped` in 8 files: postgres_real_server, postgres_make_test_connection_migration, mysql_make_test_connection_migration, postgres_prepared_statement_cache_audit, and mysql, nats, jetstream and dns in tests/integration; plus the Redis and Kafka markers listed in run_real_server_suite.sh, and the 14 early returns after `jlog(suite, "skip", ...)` in tests/database_e2e.rs:365-623) finds none in tests/, and the lane receipt of asupersync-gap-real-server-ci-aoovsx for the five services, taken after item 1 and cited here, shows zero ignored and zero filtered tests.
- **R164** (P2, size S, row 63) OWNER: the documented ATP release gate does not exist: 0 of 283 modules are marked tested and v0.7.0 shipped. *Done when:* The answer is recorded, and the next ATP release refers to a gate that a script computed.
- **R165** (P1, size XL, rows 47 and 70) Effect oracles: every public operation that reports success has a test that fails when the operation does nothing. *Done when:* 100 operations in the table, survivors have beads, and the control stub is reported.
- **R165a** (P1, size M, rows 47 and 70) Effect oracles 1: list the public operations with an effect, build the null-mutant lane and its control. *Done when:* The list exists, both controls behave, and the first five operations of bi2462.260.2 (R165b) have verdicts.
- **R165b** (P1, size L, rows 14, 36, 41, 42 and 70) Effect oracles 2: distributed, remote and messaging operations (20). *Done when:* 20 rows with a verdict; "not run" is none (bi2462.260.1 (R165a) item 3). If the service lane does not exist yet, this bead stays open for these rows, or they move to a child bead that names bi2462.258 (R163) as its blocker. Each survivor has a bead or an effect test. FABRIC rows may end as "not shipped" if bi2462.205 (R104) decides so.
- **R165c** (P1, size L, rows 17, 18, 46 and 70) Effect oracles 3: CLI and ATP operations (20). *Done when:* 20 rows with a verdict; "not run" is none (bi2462.260.1 (R165a) item 3). Each survivor has a bead or an effect test.
- **R165d** (P2, size M, rows 2, 3, 45 and 70) Effect oracles 4: runtime, cancellation, obligation and synchronisation operations (20). *Done when:* 20 rows with a verdict ("not run" is none, bi2462.260.1 (R165a) item 3), and the share of mutants detected by tests that existed before.
- **R165e** (P2, size L, rows 11, 12 and 70) Effect oracles 5: HTTP, gRPC, WebSocket, TLS, file and database operations (20). *Done when:* 20 rows with a verdict; "not run" is none (bi2462.260.1 (R165a) item 3). Each survivor has a bead or an effect test.
- **R165f** (P2, size L, rows 45, 49, 50, 65 and 70) Effect oracles 6: observability, trace, lab and browser operations (20). *Done when:* 20 rows with a verdict; "not run" is none (bi2462.260.1 (R165a) item 3). Each survivor has a bead or an effect test. With this slice the table has 100 rows; publish the survival rate in bi2462.260 (R165), whatever it is.
- **R166** (P3, size L, rows 44 and 45) Latency certificates and wait-cause reports are finished and tested, and nothing can call them. *Done when:* Four blocked tasks, four correct causes on the native runtime.
- **R167** (P2, size M, rows 46 and 70) Test: every shipped command, run against a healthy and a broken subject, must give different answers. *Done when:* Every subcommand has a row. On 72a273501 the run reports the known gaps in bi2462.228 (R127) and bi2462.229 (R128), which proves that it works.
- **R168** (P1, size L, rows 61 and 62) asupersync atp relay: any account can delete all stored transfers, one silent connection stops the service, and the quota does not hold. *Done when:* All tests above are green, each with its old-red output, and the help text of `relay serve` says what the service protects and what it does not. Blocks the next release, because the command ships in the archives.
- **R168a** (P1, size L, row 61) asupersync atp relay and mailbox: received files replace existing ones, mail expires after 60 seconds, secrets are command line arguments, and an interrupted send is lost. *Done when:* A file sent in the evening with default options can be fetched the next morning, no existing file is replaced without `--overwrite`, no secret is on a command line, and an interrupted send continues.
- **R168b** (P2, size M, row 61) asupersync atp swarm cannot be used: no command creates a data set, transfers of more than 128 chunks fail, and one bad donor blocks the others. *Done when:* A user can follow the help text and move a 5 MiB file from three donors, one of them hostile, without writing JSON by hand.
- **R169** (P2, size L, row 62) atpd receives one QUIC transfer at a time and binds its socket again after each: one stalled client blocks everyone. *Done when:* The silent client blocks nobody, `--max-transfers` limits QUIC and TCP alike, and the limits are tested over both.
- **R170** (P0, size S, rows 11 and 72) The cached receiver waker of #101 loses a wake_receiver() during registration and keeps the task's waker alive after the receive has ended. *Done when:* All tests below `channel::` are green in one lib run that does not abort (three of the 20 are in `channel::cancel_registration`), with the old-red output of the 20 names. The three HTTP/2 tests are green, the one with the raw waker and the one for item 4 with their old-red output.
- **R171** (P1, size M, rows 2, 3 and 45) A changed copy of a Cx escapes revocation: after its holder has ended it can still register obligations, and it no longer shares clock and diagnostics (#101). *Done when:* The rustdoc sentence quoted above is true for all five methods, the named tests are green with their old-red output, and the loom model passes.
- **R172** (P1, size M, rows 1 and 7) Native scheduler after #101: a batch of admitted tasks wakes no other worker, and a cancel before a masked first poll is lost. *Done when:* The scheduler test for the batch and the two tests for the lost cancel (first cancel, stronger cancel) are green with their old-red output. The fairness decision is recorded with the measured start delay. The release-blocking lane contains the three cancel tests, the guard for `commit_section` included.
- **R173** (P0, size S, rows 20, 23 and 65) All wasm32 builds fail since 9be1b2d64 (#102): the browser profiles now enable `native-runtime`, which src/lib.rs forbids there. *Done when:* All four browser profiles build for wasm32 at one commit with a receipt, and the guard test fails on Cargo.toml and src/lib.rs of 9be1b2d64 and is green on the repaired tree.
- **R174** (P0, size S, rows 23 and 31) The lib test binary has not compiled since e6f99040f (#101): one test helper builds the old type, so none of about 29,800 lib tests can run. *Done when:* The lib test binary compiles at a commit on `main` with a receipt, and the first complete list of failures after #101 is recorded in bi2462.204 (R103).

Existing beads amended rather than duplicated: `bi2462.147`, `.86`, `.88`, `.11`, `.12`, `.63`, `.73`, `.82.4`, `.110`,
`.124`, `39ewgd`, `kpmoy5.4.4`, `fos-ucr-01`..`05`, `fos-ucr-23-gcl`, `fos-ucr-34-w6g`, `8xb1id`, `gwl7yn`, `yqlhh7`, `nq2dgn`, `f954oj`, `kh02d2.1.4`, `4en1sw`, and the ATP beads that GitHub #105-#109 map to.

### Ambition pass 1: replace backlog-walking and size-trimming with arithmetic

**Validation.** Landing has slowed to 175 commits in 21 days, so λ is about 8 a day. A full gate set was measured at about
90 lane-minutes in September. With two admissible lanes, ρ = 8 × 90 / (2 × 1440) = 0.25: checking every new commit is
affordable. The backlog is not. Walking 1,392 commits at 90 minutes each is about 2,090 lane-hours, or 43 days on two lanes.
- R84 therefore checks only HEAD. A commit's target is healthy now if it is green at HEAD, which is what a user would get.
- Bisecting one red over 1,392 commits takes about 11 steps of one lane each. Bisect only when the failure does not
  already name its cause. Repair forward first.
- Expect reds. Of the six API-landed test targets first run in September, two exposed real defects. On December 21 it was two of 24. Together that is 4 of 30, a
  posterior mean of 15 % with a Jeffreys prior, or about 6 red targets among the 43 that have never run. The lib suite is worse: 62 failures in its first complete
  run. R85 records the real rate and updates this estimate.
- Run first the suites whose failure would hurt users most, not the newest: security, cancellation, data loss, then the rest.
- **Admission is the real queue.** R84 must record, for each lane, minutes waiting against minutes running. If waiting dominates,
  the disk budget (`bi2462.82.4`) is the critical path and gets raised to P1 with that number attached.

**Package size.** From v0.7.0 to `b81bb35e5` the crate grew 690,672 compressed bytes in 30 days, about 23 KB a day. Savings measured at `b81bb35e5`:

| Option | Compressed bytes saved | Days bought at the current rate | Breaks an API? |
|---|---|---|---|
| Move CLI and binaries to `asupersync-cli` | 367,229 | 10 after clearing the overage | `asupersync::cli` moves; `cargo install` name changes |
| Ship a short crates.io README | 99,993 | not enough alone | no |
| Drop test-named sources | 90,921 | not enough alone | no; needs `b1dgjj` first |
| Move ATP (`src/atp`, `src/net/atp`) to `asupersync-atp` | 1,872,768 | about 75 | yes, `asupersync::atp` moves; 0.8.0 is the boundary |
| Ask crates.io for a higher per-crate limit | none | depends on the limit granted | no; owner action |

- The two options that break nothing save 190,914 bytes together. That clears the overage at `bcce83219` by 41,658 bytes, or about two days
  of growth: enough for one release cut at once, not for a policy.
- Recommendation: ask for the higher limit now, because it costs one message and unblocks a patch release. Make the ATP split part of the
  0.8.0 decision (R83b), because only that option lasts. The runtime crate cannot re-export a crate that depends on it, so
  the split needs a migration note and a deprecation release.
- Whatever is chosen, add a ratchet: a test that packages the crate and fails above 9.5 MiB, naming the ten largest files.
  The cap was crossed silently even though #90 had reported 474,789 bytes left on November 24.

**The backlog as a queue.** The tracker holds about 1,110 live beads. By Little's law the average wait is the number in the system divided by the rate at which it
drains. At December's rate of 5 closures a month that is over 18 years; at September's 380 it is three months. No ordering of the list
changes this. Two things do:
- Close by evidence. One green receipt for HEAD answers the 54 "NO GREEN RECEIPT" beads at once (R84), and a live reaper finds the 205 idle claims (R141).
- Work a short path and let the rest wait openly. The path to a release that tells the truth is: R99, R96, R102, R100 → R84 → R103, R101, R92; beside it R83a, R83b, R121,
  R120, R110, R69, R68, R76, R93, R80 and the formatting decision `gwl7yn`; then R95 → R83c. That is 21 beads. The commits of December 20 and 21 added nine that have to land before 0.8.0, because they
  repair code that no release contains yet: R174, R173, R170, R171, R172, R168, the first items of R168a and R168b, and R103b. So 30 out of 1,110. Everything else is
  ranked behind them, and a new P0 or P1 must name the bead it displaces.

**False success as one defect, not forty.** Repairing forty functions one at a time leaves the cause in place: nothing asks whether an effect happened. The null-mutant
criterion (R165) asks exactly that and costs one mutant per operation, so it grows with the public surface and not with the number of tests. After
the first 100 operations, zero survivors would bound the share of untested effects below 3 % with 95 % confidence, by the rule of three. The review so far suggests that the first
sample will be far worse; that number is the result to publish.

### Ambition pass 2: evidence levels, and documentation that is executed

**Evidence levels.** S13 happened because "tests pass" meant five different things. Every closure names one level:

| Level | Meaning | Enough to close |
|---|---|---|
| E0 | read in source | nothing |
| E1 | compiled at a SHA | nothing |
| E2 | its own fixture is green, positive counts | an internal building block labelled experimental |
| E3 | reached from a shipped entry point (`Runtime`, a public listener, `atp`, `atpd`, `asupersync`) and green there | a feature or a fix |
| E4 | green against an independent implementation or a downstream consumer | an interoperability or compatibility claim |

- A closing comment carries four fields: level, entry point, SHA, receipt. The R87 check refuses a close that lacks them.
- By this scale #92-#96, #99 and #100 are at E2. They stay closed on GitHub; their beads stay open until E3.
- R91 at E3 means a captured `atp send` with no plaintext in it. R72 at E3 means `RuntimeBuilder` can select the reactor.

**A support register for the public surface.** Evidence levels describe beads. Users need the same information for features. One generated table lists every public module, cargo feature, CLI
command and npm package with one of four states, and README, rustdoc and `doctor` quote it instead of writing their own words:

| State | Needs | Allowed words |
|---|---|---|
| Supported | E3, a killed null mutant, a green row in the last 30 days | "does" |
| Interoperable | the above plus E4 against a named peer and version | "works with X" |
| Experimental | a label in rustdoc and README | "may change; known gaps: ..." |
| Not shipped | nothing | "planned" |

- A row falls to Experimental by itself when its evidence gets older than its limit, compared with the real date. That is what S23 lacked.
- FABRIC, the completion reactor, the per-core executor, the controller registry, browser offload, the host-supplied profile, and the ATP discovery and relay services start as Experimental or Not shipped.
- R93 builds the table's first version from the island census, R143 supplies the clock, R165 supplies the mutants. A feature without a row fails the release (R83c).

**Executed documentation.** R68 and the CLI install line show that a documented command is an untested interface. One lane
extracts every shell command marked as runnable from README, AGENTS.md and `docs/`, runs it in a clean checkout, and checks the
result it promises. A command that cannot run in the lane is marked with a reason. A planted broken command must fail it.
This extends R86 from correcting 40 lines once to keeping them correct.

**Exit criteria for this refresh**, recorded by the watchdog:
- A receipt under 24 hours old on seven consecutive days.
- `cargo package` at or below 9.5 MiB on every receipt, or the raised limit recorded.
- R96, R99, R100, R101, R102, R103, R168, R170, R173 and R174 closed, and R68, R69, R72, R76, R80, R91, R98, R171 and R172 closed with old-red and new-green receipts at the level the table requires.
- Every open GitHub issue has a bead. No bead is in progress without an owner active in the last 14 days.
- Unfinished P0/P1 at or below 60, reached by re-ranking against this plan rather than by closing.
- R120, R137, R148 (honest error) and the labelling step of R127 landed. They are the cheapest and end the worst false statements.
- The first 100 null mutants run, with the survival rate published, whatever it is.

**Parallel tracks.** T1 validation: R174 and R173, then R170, R100, R102, R99 and R96 → R84 → R85, R92, R103, R171 and R172, with R80 beside it. T2 release: R83a and R83b, then R95, then R83c. T3 user-facing
defects: R68, R69, R70, R75, R76, R103a; no order between them. T9 ATP mail: R168, then R168a and R168b, then R169. T4 islands: R93 first, then R72, R73, R74, R91, R98 in any order. T5 truth: R120, R127, R137, R161 beside R87 → `bi2462.88` and R86.
T6 proof: R134, R135, R136, R133 in any order, then R165. T7 browser: R113 and R114, then R117 and R119, then npm. T8 data and processes: R124, R156, R148, R122, R157, R158.

**A break may not be built upon.** The `mysql` failure cost one line to make and 25 days to see, and nine commits now have to be
debugged together. The two default-target failures (R99) were one line each, unseen for 27 and 14 days. Two controls: the stacking limit in R97, which needs no compiler, and a weekly
`cargo check --lib` for each public feature on its own, added to R84. `9be1b2d64` is the same story in one line of Cargo.toml: a feature list grew by one name, all four browser
profiles reach that list, and the guard test looks at direct members only.

### Ambition pass 3: state the laws the new code broke, and check the code against them

**Budgets are two different algebras (R74).** A deadline is a point in time. Narrowing it is `min`, which is idempotent,
commutative and associative: a meet-semilattice. Doing it twice changes nothing, and giving a deadline to a child takes nothing from the parent.
Cost and poll quotas are quantities. They form a commutative monoid with a conservation law:
`initial = spendable + spent + reserved` at every step, and finalizing or dropping a child moves its reservation to `spent` or back to
`spendable`, never both. The bridge applied the second algebra to the first kind of value. The repair gives them different types: a
deadline type with only `meet`, and a quota type with only `split` and `return`, so the mistake does not compile. The two laws are short enough to
prove in the existing Lean development, and the property tests in R74 check the Rust against the same statements.

**Kernel buffers have one owner at a time (R72).** Model each slot as `User → Queued → Kernel → Reaped → User`. A failed
submit leaves the slot `Queued`; only a reaped completion or a replaced, still-unconsumed SQE returns it. Freeing is legal in `User` and
`Reaped` only. The state space for three slots with injected submit failure, cancel, drop and completion overflow is small
enough to explore completely, so check all interleavings instead of sampling them. The lab's modelled I/O tokens already support this.

**Fairness is a bound, not a priority order (R73, R82).** The per-core executor lets one lane win forever, and the main scheduler has no timed-lane bound outside `MeetDeadlines`. State
one theorem for both: a runnable ready task is dispatched after at most `Kc + Kt + 1` dispatches on its worker, where `Kc` and `Kt` are the
cancel and timed limits. Charging every dispatch to its lane, in every mode, gives that bound for any arrival pattern. Test
it with an adversary that refills both higher lanes before each dispatch. README's fairness paragraph quotes the same constants.

**Quorums can be checked exhaustively (R78).** For f = 1, 2, 3 and n = 3f+1 there are 5, 29 and 176 sets of at most f silent
replicas. Run all 210. Two quorums of `2f+1` share at least `f+1` replicas, which is the safety half; the silent-set runs are the liveness half, and that half is what failed.

**Nonces are unique because of fresh input, not because of a promise (R91).** A counter is unique only within one key. If each side contributes 128
random bits to the derivation, one honest side is enough, and the chance that any two of q sessions share a key is at most
about q²/2^129, or 2^-65 after four billion sessions. The test is the negation: same root, same ids, two sessions, different keys.

**A transfer has a name and an owner (R98).** The name is (peer, direction, number); anything shorter collides as soon as two senders start
from 1. The reserved bytes always equal the sum over live transfers, and every live transfer has an edge to a terminal state that needs no
message from the network: a deadline or a cancel. A model with two peers, two transfers and one lost, repeated or forged datagram is small enough to explore completely.

**An acknowledgement is a meet over witnesses (R106, R105).** Order the boundaries a message can cross: admitted, buffered, stored on k holders, agreed by a quorum, handed to a
peer, served by the callee. Storage and delivery are independent, so this is a product of chains, a finite lattice. Each step returns a witness that only that step
can construct. The acknowledgement is the meet of the witnesses of all required steps. Two properties follow and are easy to test over all subsets of failed steps: the result is never above
any witness, and losing a witness never raises it. Looking the class up by what the caller asked for has neither property.

**A comparison has power only if one side can change alone (R135).** A differential test compares two observations. If both are functions of the same constant, their equality carries no information
about either runtime. The requirement is: for each side there is a mutant of that runtime which changes that side's observation and leaves the other. Nine scenarios need eighteen such
mutants, and a scenario without both is not evidence. The same test applies to oracles: the runtime they inspect must be the one that ran (R137).

**Freshness needs a challenge or a clock, not only a key (R130).** The discovery service authenticates a request by a keyed hash over caller and payload. The same bytes stay valid for ever. A server nonce of 128 bits
makes a repeat fail except with probability 2^-128 per attempt and needs no clock. A time window of W seconds with skew δ needs a cache of all requests of the last W + 2δ seconds; at 100
requests a second and W = 60, δ = 30 that is 12,000 entries. Prefer the nonce. Answers bind the request id, status and body digest under the same key.

**Deadlines: what can be promised (R145).** For one worker, let h(t) be the timed work due within t, n(t) the number of polls in it, L the cancel limit and c the longest poll. Cancel work may run up to L polls
before each timed poll, and one poll may already be running. If `h(t) + (L·n(t) + 1)·c ≤ t` for every t, no deadline is missed. The cancel term is multiplied by n(t); a single L + 1 is the bound
for one dispatch, not for a schedule. For several workers with stealing there is no such simple condition, so the runtime reports lateness instead of promising none.

**Revocation is reachability (R140).** Delegated tokens form a tree. A token is valid exactly when no ancestor is revoked, so checking one costs at most its depth: up to 64 caveats in a chain here, and up to 16 nested discharges. The revoked set needs an
entry only until that token would have expired, so its size is bounded by the revocation rate times the longest lifetime. Tokens without an expiry break this bound, which is
why verifiers that enforce revocation refuse them.

**A cached fast path must keep the slow path's law (R170, R171, R172).** Each defect of #101 is a missing side condition. A cached registration may be used only if no event fell between reading
the epoch and registering. Two copies of a capability may be separate objects only if revoking one revokes the other: revocation has to commute with copying. A check that moves from
before the poll to after it must see every state that could arise in between, the masked ones too. Each law is one property test over a small state machine, and none was written, because the
change was judged by its speed and by suites that do not run the changed code.

**An acknowledged mail has one owner at every moment (R168, R168a).** Relay, sender and recipient hold copies. "Acknowledged" may be said only when the next owner's copy is durable, and a copy
may be removed only after that. With that rule, a crash at any point leaves at least one copy. The states are few (uploading, accepted, committed, ended) and the events too (crash,
repeat, changed file, cancel, expiry), so the table of all pairs is the test plan. Four review rounds each found an empty cell in it; the bead now has a rule for every one.

**Old reds must not hide new ones (S17).** Until `8xb1id` is decided, the watchdog compares failure identity (test name and
message with hashes removed) with the previous receipt and reports only the difference. A file that was red for a stale pin and is now red
for a second reason shows up the same day.

### Phase execution record (December 21)

The owner sent the first result of December 21 back because the phases had not been applied fully. The record below covers both passes.

- **Phase 1, reality check.**
  - First pass: AGENTS.md, README.md, `asupersync_plan_v4.md`, the formal semantics and this plan read in full by the root; six read-only auditors for the code; GitHub #72 and #90-#119 read.
  - Second pass: the other 139 plan, specification and contract documents (24,719 lines) read by eleven auditors, and one stub scan over `src/`. 807 promises checked, 188 of them kept.
    The checklist grew from 37 to 78 rows.
  - Four commits that landed meanwhile (#116, #106, #101, #102) got an audit each. Two of them had broken something that the assessment could then confirm by a run.
  - Software and tests run as listed in the evidence table. What was not run is listed under "Assessment basis and limits".
- **Phase 2, bridge plan.** This section, revised in place. No other plan document was written.
- **Phase 3a, beads.** 124 beads through `br` with the frozen template, all with the label `reality-check-20261221`: 38 in the first pass, the rest in the second. Evidence comments on
  existing beads instead of duplicates. No bead was closed.
- **Phase 4, ambition.** Three passes over this section in place, and a fourth round in the second pass, which added S19 to S23, the support register, the laws for acknowledgements, comparisons,
  freshness, deadlines and revocation, and at the end the two laws for cached fast paths and for mail with one owner.
- **Phase 5, refinement.** The first pass made twelve rounds, but most looked only at the beads that had just changed. The second pass sent **every** bead through independent readers who had not written it:

| Round | Beads read | Findings | High |
|---|---|---|---|
| 13 | all | 433 | about 81 |
| 14 | all | 183 | 33 |
| 15 | all | 113 | 3 |
| 16 | all | 57 | 4 |
| 17 | all 117 | 89 | 10, all in five new or rewritten texts |
| 18 | 19 changed | 31 | 4 |
| 19 | 14 changed | 15 | 3 |
| 20 | 3 changed | 11 | 2 |
| 21 | 2 changed | 0 | 0 |
| 22 | 5 new or rewritten after #101 and #102 | 16 | 1 |
| 23 | the same 5, after round 22 | 7 | 0 |
| 24 | 3 of them that changed again, R174 (new), and 3 that refer to it | 3 | 0 |
| 25 | 2 changed | 0 | 0 |

  Rounds 13 to 17 went over the whole set, so the skill's "four to five rounds over each bead" is met. The later rounds followed the changes until a round found nothing.
  Two lessons: a text that its author finds complete still had 81 serious errors, and new text keeps the error rate of new text, however late it is written.
- **Corrections to my own earlier statements.** The first grouping of the failing lib tests blamed a commit that was innocent and called three correct behaviours defects (R103). Two designs for ATP mail could
  have lost mail or repeated a key and nonce (R168a, R169). The first report said "end to end" when 139 documents had not been read.

### Created task index (December 21)

| Key | Bead | Type | Priority | Title |
|---|---|---|---|---|
| R68 | `asupersync-bi2462.173` | bug | P1 | atp built with the documented --features atp-cli has no TLS crypto provider, so every QUIC route fails |
| R69 | `asupersync-bi2462.174` | bug | P1 | atpd listens on 0.0.0.0:8472 in plaintext by default, with none of the --allow-plaintext protection the other ATP listeners have |
| R70 | `asupersync-bi2462.175` | bug | P2 | atpd accepts enable_relay and enable_mailbox and reports those services, but runs neither |
| R71 | `asupersync-bi2462.176` | bug | P3 | asupersync atp send/serve accept flags that nothing reads (--streams, --progress, --daemon, --profile) |
| R72 | `asupersync-bi2462.177` | bug | P1 | io_uring completion reactor can free or reuse buffers the kernel still owns; reap blocks every other caller |
| R73 | `asupersync-bi2462.178` | bug | P2 | Per-core executor: a cancelled Pending task starves its core, factories that spawn panic, shutdown is unbounded, and the lock metric is a constant |
| R74 | `asupersync-bi2462.179` | bug | P2 | Kernel budget bridge: a deadline is spent like a quota, a child inherits a stale anchor, and a dropped child refunds what it already spent |
| R75 | `asupersync-bi2462.180` | bug | P2 | If the Unix signal dispatcher dies, handlers stay installed and waiters never wake: the process ignores Ctrl+C and SIGTERM |
| R76 | `asupersync-bi2462.181` | bug | P1 | HTTP/1 server cuts a buffered response after 60 s even while the client is still reading |
| R77 | `asupersync-bi2462.182` | task | P2 | Redis Cluster client: first run of its 13 tests, then a real cluster with a primary failover |
| R78 | `asupersync-bi2462.183` | bug | P2 | PBFT: one malformed or stale message ends a replica (run loops leave through ?); prove liveness for every set of at most f silent replicas (view change landed in c14c94a46) |
| R80 | `asupersync-bi2462.184` | bug | P1 | Release and watchdog gates can pass with zero tests run: require positive counts per named target, register every unregistered test file and catch the ten that cannot be registered |
| R82 | `asupersync-bi2462.185` | task | P3 | Extend the timed-lane fairness bound to every scheduler mode: outside MeetDeadlines, due timers have no bound against ready work |
| R83a | `asupersync-bi2462.170` | bug | P0 | main cannot be published: the crate is over the crates.io 10 MiB cap (by 149,256 bytes at bcce83219); get under it and add a size ratchet |
| R83b | `asupersync-bi2462.171` | task | P1 | OWNER: approve or reject the 0.8.0 break (34 modules behind full-runtime, new public config field) and choose the package split |
| R83c | `asupersync-bi2462.172` | task | P1 | Release bead for the next version: CHANGELOG, advisories, checklist at one SHA |
| R84 | `asupersync-bi2462.147.212` | task | P0 | Main watchdog: one terminal receipt at HEAD, retire superseded NO GREEN RECEIPT beads, then keep it current |
| R84a | `asupersync-bi2462.147.212.1` | task | P1 | Watchdog: close backlog beads only on targets that ran, add a full lib lane and a feature matrix, compare failures by message, record waiting time |
| R85 | `asupersync-bi2462.86.8` | task | P1 | First-run ledger: every test target and lib test module added since the last watchdog receipt (b56d31daa) gets a first terminal result |
| R87 | `asupersync-bi2462.186` | task | P2 | Map open GitHub issues to beads, define evidence levels for closing, and make a missing link fail a check |
| R87a | `asupersync-bi2462.187` | feature | P2 | Finish the host-supplied runtime profile of #102: settle the route, build it on macOS and Windows, bound its shutdown, refuse missing services |
| R87b | `asupersync-bi2462.188` | task | P2 | QUIC and HTTP/3 interoperability against an independent implementation (GitHub #104) |
| R87c | `asupersync-bi2462.189` | task | P1 | ATP live adapters after GitHub #116: take back the source break, move TCP/TLS onto the runtime's sockets and Cx, register the test, connect or label the module |
| R88 | `asupersync-bi2462.190` | bug | P2 | #[asupersync::main] abandons tasks silently when the root drain exceeds its bound |
| R89 | `asupersync-bi2462.191` | task | P3 | Lifecycle rule ids (FML-*) used by the trace and tests do not resolve to the formal semantics document |
| R90 | `asupersync-bi2462.192` | task | P3 | OWNER: permission to delete tracked junk (two 4.3 MB binaries, patch.py, a 4.46 MB bench binary) and stray worktrees |
| R91 | `asupersync-bi2462.193` | bug | P1 | ATP joint transport crypto repeats nonces when a session is re-established with the same ids, and the RQ path does not use it |
| R92 | `asupersync-bi2462.194` | bug | P1 | Heal what is still red: default clippy (11 library lints), gRPC balancer deadline test, lab double root, four contract suites, ambient audit, kafka clippy (GitHub #90) |
| R93 | `asupersync-bi2462.150.4` | task | P1 | Contain unwired public runtime code: label it experimental and stop the number of public modules without a user from growing |
| R94 | `asupersync-bi2462.195` | task | P2 | Run the documented commands: one lane executes every runnable command in README, AGENTS.md and docs |
| R95 | `asupersync-bi2462.196` | task | P1 | E2E: install the release candidate the way a user does and run the journeys this refresh repairs |
| R96 | `asupersync-bi2462.197` | bug | P0 | main does not compile with the mysql feature since 3ae78666a (2026-11-26); eight later MySQL commits have never been built |
| R97 | `asupersync-bi2462.198` | task | P1 | OWNER: should land-then-heal stop when receipts stop? Eight commits were stacked on a build that could not compile |
| R98 | `asupersync-bi2462.199` | bug | P1 | Embedded ATP endpoint (UCR-23): transfers from two peers collide, one lost datagram holds capacity until shutdown, completion can be forged |
| R99 | `asupersync-bi2462.200` | bug | P0 | main fails cargo check --all-targets with default features: tests/http2_client_native (d2eef5b6a) and tests/web_static_files_streaming.rs (280d09a95) do not compile |
| R100 | `asupersync-bi2462.201` | bug | P0 | Release-blocking cancellation contract is red (48 passed, 4 failed): spawn_blocking no longer keeps a running closure inside its region (af999c34f) |
| R101 | `asupersync-bi2462.202` | bug | P1 | http2_listener_connect: the refused-CONNECT-tunnel test stalls on both recorded runs, also serially (6 of 7 pass; 3f9ed12e5, landed uncompiled) |
| R102 | `asupersync-bi2462.203` | bug | P0 | Split WebSocket writes can spin forever: poll_write_with_heartbeat exits only if Waker::will_wake is true (ddda2bf82, in v0.7.0); the full lib suite hangs on it |
| R103 | `asupersync-bi2462.204` | bug | P1 | 62 lib tests fail at 537a844cd: for 33 the test or its peer is wrong, 5 more have a known cause, 20 are open, 4 belong to R92; the suite must end with 0 failures |
| R103a | `asupersync-bi2462.204.1` | bug | P1 | One cancelled request makes a direct NATS client unusable: it closes a healthy connection, and every later call fails with NotConnected (also in v0.7.0) |
| R103b | `asupersync-bi2462.204.2` | bug | P2 | Streaming extractors tell the uploader "consumer dropped" when the request was cancelled or ran into its deadline (regression since v0.7.0) |
| R104 | `asupersync-bi2462.205` | task | P1 | OWNER: is FABRIC messaging a networked product or an in-process experiment? Today it has no transport but reports deliveries |
| R105 | `asupersync-bi2462.206` | bug | P1 | FABRIC request, certified request and stream report success although no callee ran and nothing was captured |
| R106 | `asupersync-bi2462.207` | bug | P2 | FABRIC acknowledges more than happened: failed durable writes, quorum-free control appends and federation routes that send nothing |
| R107 | `asupersync-bi2462.208` | bug | P2 | FABRIC authority is not enforced: any Cx holder can grant itself capabilities and any non-empty signature is accepted |
| R108 | `asupersync-bi2462.209` | bug | P2 | The durable stream log loses or rejects its own data: 64 KiB lines, failed partial writes, empty dedup after restart, consumers without payloads |
| R109 | `asupersync-bi2462.210` | bug | P3 | FABRIC's privacy export publishes the noise next to the noised value, so the exact counts can be recovered |
| R110 | `asupersync-bi2462.211` | bug | P1 | Kafka: the raw property metadata.broker.list bypasses the refusal of plaintext to remote brokers |
| R111 | `asupersync-bi2462.212` | bug | P2 | Transport router: a symbol for an endpoint without a sink counts as sent, and endpoints cannot be removed without the messaging-fabric feature |
| R112 | `asupersync-bi2462.213` | test | P2 | Test: FABRIC in two processes, or proof that it refuses honestly |
| R113 | `asupersync-bi2462.214` | bug | P1 | Browser Edition: createBrowserRuntime() throws by default in every dedicated worker |
| R114 | `asupersync-bi2462.215` | bug | P1 | Browser Edition: network grants are not enforced for raw WebSocket, WebTransport and redirected fetches, and framework adapters drop them |
| R115 | `asupersync-bi2462.216` | bug | P2 | Browser host bridge: fetchRequest results are lost, a running fetch cannot be cancelled, and events and socket messages accumulate without bound |
| R116 | `asupersync-bi2462.217` | bug | P2 | wasm32 Rust runtime: a task that only sleeps never wakes, because no host timer is armed |
| R117 | `asupersync-bi2462.218` | test | P2 | Browser proofs measure nothing: p95 values are formulas, "cross-framework E2E" runs native cargo tests and no lane starts a browser |
| R117a | `asupersync-bi2462.263` | test | P2 | Measure the browser numbers: cold start, heap and time to settle on three real engines |
| R117b | `asupersync-bi2462.264` | test | P2 | Compare native and wasm32 traces of the same scenarios instead of native with itself |
| R118 | `asupersync-bi2462.219` | task | P2 | OWNER: browser incident replay, worker offload and the shared-worker coordinator are documented but not shipped. Build, or say so? |
| R119 | `asupersync-bi2462.220` | bug | P2 | Browser release gates check words, not the product: expired support rows, bundler and GA "certifications", type model, integrity rehearsals, ABI drift |
| R120 | `asupersync-bi2462.221` | bug | P1 | Withdraw the Tokio-replacement readiness claims that have no measurement behind them |
| R121 | `asupersync-bi2462.222` | task | P1 | OWNER: commit 7ea11dd6a breaks four accepted dependency decisions (ADR-001, -002, -003, -008) and two crates entered without review |
| R122 | `asupersync-bi2462.223` | bug | P1 | asupersync-tokio-compat drops work: the default executor discards futures and the timeout mode ignores its timeout |
| R123 | `asupersync-bi2462.224` | feature | P2 | asupersync-tokio-compat: deliver the promised Handle, time and tonic adapters, and test them with the real crates |
| R124 | `asupersync-bi2462.225` | bug | P1 | Database pools hand out dead connections, PostgreSQL deadlock victims are not retried and backoff has no jitter |
| R125 | `asupersync-bi2462.226` | bug | P1 | OTLP export: detected resource attributes are discarded, and one short task can poison the active-tasks gauge and end the export |
| R126 | `asupersync-bi2462.227` | bug | P2 | Resource pressure: the degradation actions only increase counters; nothing is cancelled, paused or reduced |
| R127 | `asupersync-bi2462.228` | bug | P1 | asupersync doctor: several shipped commands print invented data as if they had looked at the user's system |
| R128 | `asupersync-bi2462.229` | bug | P1 | asupersync doctor explain and franken-export give wrong verdicts and let private keys through |
| R129 | `asupersync-bi2462.230` | bug | P1 | ATP SDK path_diagnose invents reachability, round-trip time, loss and relay availability for a peer it never contacts |
| R130 | `asupersync-bi2462.231` | feature | P1 | ATP get, share, pair, seed, inbox and resume need a service that no shipped program runs; the discovery protocol can be replayed and its answers are not authenticated |
| R130a | `asupersync-bi2462.231.1` | feature | P2 | Start the ATP discovery and transfer services from atpd, with one documented setup for two machines |
| R131 | `asupersync-bi2462.232` | task | P2 | ATP networking code without a user: per-peer limits, Byzantine defence, relay capabilities and adaptive estimators. Wire or label each one |
| R132 | `asupersync-bi2462.233` | bug | P2 | Small false successes: eleven public calls that report work they did not do |
| R133 | `asupersync-bi2462.234` | test | P1 | ATP proof lanes prove nothing about ATP: crash recovery, fuzzing, security, QUIC endpoints and the "no-mock" mailbox matrix test their own code |
| R134 | `asupersync-bi2462.235` | bug | P1 | Four ATP release and Definition-of-Done scripts abort at their first check; behind the abort they approve partial runs |
| R135 | `asupersync-bi2462.236` | bug | P1 | asupersync lab differential compares constants with constants, so it cannot detect drift between lab and live |
| R136 | `asupersync-bi2462.237` | bug | P1 | frankenlab minimize claims a verified reproduction without running it, and the demo calls every failure expected |
| R137 | `asupersync-bi2462.238` | bug | P1 | The documented cancellation-injection quick start cannot find a leak: .run() checks an untouched runtime |
| R138 | `asupersync-bi2462.239` | test | P2 | Self-referential proofs: tests named for a guarantee that only check literals, documents or their own helper functions |
| R139 | `asupersync-bi2462.240` | task | P2 | OWNER: sixteen "runtime ascension" contracts describe features that do not exist. Build, or mark as design notes? |
| R140 | `asupersync-bi2462.241` | feature | P2 | Capability tokens: promised revocation with cascade does not exist |
| R141 | `asupersync-bi2462.242` | bug | P2 | Swarm guardrail commands judge June's fixtures and present the result as today's state |
| R142 | `asupersync-bi2462.243` | bug | P2 | The performance gate that works is run only by hand; its pull-request copy compares nothing and prints PASS |
| R143 | `asupersync-bi2462.244` | task | P2 | Rules that nobody runs or that cannot fire: CG gates, semantic checks, ADR-006, expiry dates and waivers |
| R144 | `asupersync-bi2462.245` | feature | P2 | Record every source of nondeterminism, and mark a trace incomplete when one is missing |
| R145 | `asupersync-bi2462.246` | feature | P2 | The timed lane has no producer: tasks with a deadline are never scheduled by deadline |
| R146 | `asupersync-bi2462.247` | task | P1 | OWNER: may a supervisor restart a child that panicked? The specification says never, the code does |
| R147 | `asupersync-bi2462.248` | docs | P2 | Specification and code disagree on mask consumption, cancel severity and exploration. Reconcile rule by rule |
| R148 | `asupersync-bi2462.249` | bug | P1 | RegionBridge::sync reports Synced without sending anything, and its snapshots carry an empty vector clock and invented task states |
| R149 | `asupersync-bi2462.250` | epic | P3 | Kernel promises of plan v4 that were never started: obligation-tracked I/O, leak analysis on real code, richer certificates, name leases |
| R150 | `asupersync-bi2462.250.1` | feature | P2 | In-flight I/O is not an obligation, and IoCap cannot submit I/O |
| R151 | `asupersync-bi2462.250.2` | feature | P3 | Futurelock detection and "panic when a permit is dropped" exist only in the lab |
| R152 | `asupersync-bi2462.250.3` | bug | P2 | bracket() runs its release without a mask or a budget, and on drop polls up to 10,000 times and then panics |
| R153 | `asupersync-bi2462.250.4` | feature | P3 | The static obligation leak checker analyses hand-written examples, not code |
| R154 | `asupersync-bi2462.250.5` | feature | P3 | Trace certificates lack the promised fields, and Lean has fairness for one step only and no trace-equivalence or rewrite theorems |
| R155 | `asupersync-bi2462.250.6` | feature | P3 | Name leases without expiry, no typed task or supervisor capabilities, GenServer steps unknown to the explorer |
| R156 | `asupersync-bi2462.251` | bug | P1 | Owned processes: a descendant that ignores SIGTERM survives cancellation, although the region reports closed |
| R157 | `asupersync-bi2462.252` | feature | P2 | Remote services cannot be upgraded one side at a time: any change in the registry breaks every client |
| R158 | `asupersync-bi2462.253` | feature | P2 | A restarted caller cannot find its remote operation again: the idempotency key is generated inside and lost |
| R159 | `asupersync-bi2462.254` | feature | P3 | Remaining substrate for the remote build system: output spill, termination cause, a small profile and parser fuzzing |
| R160 | `asupersync-bi2462.255` | feature | P2 | QUIC server: answer unknown versions with Version Negotiation and unknown connections with a stateless reset |
| R160a | `asupersync-bi2462.255.1` | test | P2 | QUIC soak on real sockets: 5,000 connections, and 100 connections for 24 hours, with loss, address change and restarts |
| R161 | `asupersync-bi2462.256` | docs | P2 | Documented Rust code that does not compile or names functions that do not exist |
| R162 | `asupersync-bi2462.257` | test | P2 | Refresh evidence that the code has outrun: RaptorQ vectors and interoperability, HTTP/2 h2spec |
| R163 | `asupersync-bi2462.258` | test | P2 | Tests that pass by skipping: PostgreSQL and MySQL suites, live brokers, and faults that are never injected |
| R164 | `asupersync-bi2462.259` | task | P2 | OWNER: the documented ATP release gate does not exist: 0 of 283 modules are marked tested and v0.7.0 shipped |
| R165 | `asupersync-bi2462.260` | epic | P1 | Effect oracles: every public operation that reports success has a test that fails when the operation does nothing |
| R165a | `asupersync-bi2462.260.1` | task | P1 | Effect oracles 1: list the public operations with an effect, build the null-mutant lane and its control |
| R165b | `asupersync-bi2462.260.2` | test | P1 | Effect oracles 2: distributed, remote and messaging operations (20) |
| R165c | `asupersync-bi2462.260.3` | test | P1 | Effect oracles 3: CLI and ATP operations (20) |
| R165d | `asupersync-bi2462.260.4` | test | P2 | Effect oracles 4: runtime, cancellation, obligation and synchronisation operations (20) |
| R165e | `asupersync-bi2462.260.5` | test | P2 | Effect oracles 5: HTTP, gRPC, WebSocket, TLS, file and database operations (20) |
| R165f | `asupersync-bi2462.260.6` | test | P2 | Effect oracles 6: observability, trace, lab and browser operations (20) |
| R166 | `asupersync-bi2462.261` | feature | P3 | Latency certificates and wait-cause reports are finished and tested, and nothing can call them |
| R167 | `asupersync-bi2462.262` | test | P2 | Test: every shipped command, run against a healthy and a broken subject, must give different answers |
| R168 | `asupersync-bi2462.265` | bug | P1 | asupersync atp relay: any account can delete all stored transfers, one silent connection stops the service, and the quota does not hold |
| R168a | `asupersync-bi2462.266` | bug | P1 | asupersync atp relay and mailbox: received files replace existing ones, mail expires after 60 seconds, secrets are command line arguments, and an interrupted send is lost |
| R168b | `asupersync-bi2462.267` | bug | P2 | asupersync atp swarm cannot be used: no command creates a data set, transfers of more than 128 chunks fail, and one bad donor blocks the others |
| R169 | `asupersync-bi2462.268` | feature | P2 | atpd receives one QUIC transfer at a time and binds its socket again after each: one stalled client blocks everyone |
| R170 | `asupersync-bi2462.269` | bug | P0 | The cached receiver waker of #101 loses a wake_receiver() during registration and keeps the task's waker alive after the receive has ended |
| R171 | `asupersync-bi2462.270` | bug | P1 | A changed copy of a Cx escapes revocation: after its holder has ended it can still register obligations, and it no longer shares clock and diagnostics (#101) |
| R172 | `asupersync-bi2462.271` | bug | P1 | Native scheduler after #101: a batch of admitted tasks wakes no other worker, and a cancel before a masked first poll is lost |
| R173 | `asupersync-bi2462.272` | bug | P0 | All wasm32 builds fail since 9be1b2d64 (#102): the browser profiles now enable `native-runtime`, which src/lib.rs forbids there |
| R174 | `asupersync-bi2462.273` | bug | P0 | The lib test binary has not compiled since e6f99040f (#101): one test helper builds the old type, so none of about 29,800 lib tests can run |

Without a new bead: R79 (comments on `bi2462.11` and `.12`), R81 (inside R92), R86 (comment on `kpmoy5.4.4`).

---

*The September 23, September 22, September 15 and September 4 sections below are retained as history. Where they
conflict with the December 21 section above, the December 21 section governs.*

## September 23 assessment: execution capacity and landing now limit delivery

**Verdict: the code moved a little and mostly in the right direction, but the plan did not execute.** In the
29 hours after the September 22 refresh, 7 commits changed Rust. All 7 came through the GitHub API identity and
all 7 said in their own messages that nobody had compiled them. Five landed after the owner decision that forbids
exactly that (AGENTS.md "Validation Path", rule 3), each "at the user's explicit request". When the root
finally ran them at `f4423fcf0`:
- the default build compiles;
- the native cancellation contract is still 42/42;
- the R37 factory races are 8/8 and the R26a signal fix passes all 3 of its process-isolated tests on first run.

The same run found two new defects:
- the drain-correct race engine behind hedge, `race_drained_with`, `race!` and blocking `select!` ignores its owner's cancellation while every branch is parked (the owner's abort never reaches them);
- the new SWIM driver panics a runtime worker on two threads.

It also found two gates red again:
- the all-features build (an API-landed HTTP/2 test target that never compiled);
- the default clippy gate (an API-landed lint).

Meanwhile the agents that do validate spent most of the window waiting for build capacity. Their proven fixes are stranded in the shared tree: R16 committed on a local `main` that has not reached origin for
32 hours, and R29a uncommitted. Of the 80 beads created on
September 22, four closed (all governance). None of the six decisions recorded on September 23 has an
implementation. The limiting factors are no longer mainly knowledge of what is broken; they are (1) the cost of
validation on the fleet that exists, (2) a code-producing lane that cannot validate and is not being healed on a
schedule, and (3) validated work that cannot reach origin.

### Assessment basis and limits

- Read AGENTS.md (1,479 lines) and README.md (2,722 lines, including the uncommitted README/AGENTS edits another
  session is preparing for `bi2462.138`) in full, and this plan's September 22 section.
- Pinned tip: `f4423fcf0` (origin/main at 22:05 EDT 09-23). Delta base: `9e73ae2d9` (the September 22 push).
- Code-level review by the root of every Rust change since September 22 (`src/cx/race_factory.rs`, the `race!`/
  `select!` macros, `src/signal/signal.rs`, the gRPC native-stream predicate, the SWIM driver) and of the kernel
  join/race engine behind the new hedge failure. One read-only auditor re-verified the ATP, RaptorQ, browser,
  release and public-docs findings against `f4423fcf0` (report `/data/tmp/rc_20260923/audit_atp_browser_release_docs.md`).
  Two further auditors (kernel; network/data/distributed) stopped at the API session limit before writing reports.
  Their areas were covered by the root instead: zero commits since September 22 touched `src/runtime`, `src/lab`, `src/trace`,
  `formal/`, `src/obligation`, `src/channel`, `src/sync`, ATP, RaptorQ, browser, `src/web`, `src/http`, QUIC,
  `src/database` or `src/remote.rs`. Every September 22 defect in those files is therefore still present by
  construction (byte-identical source), and each keeps its existing bead.
- All execution used `RCH_REQUIRE_REMOTE=1 rch exec --base <sha> --clean-overlay --no-overlay` on the exact
  committed tree. Probes and heal candidates ran on dangling commit objects built with a temporary index and
  `commit-tree` (no ref, no working-tree change, never pushed unless landed as a heal). Logs: `/data/tmp/rc_20260923/lanes/`.
- The shared working tree was not used as evidence: its `main` is 16 commits behind origin and carries 4 unpushed
  commits plus uncommitted peer work.

### Fresh execution evidence (pinned `f4423fcf0`)

| Lane | Result |
|---|---|
| `cargo check --all-targets --keep-going` (default) | exit 0, 0 errors, **0 warnings**, 24 m 40 s on vmi1227854 at `-j 3` |
| Native parked-task cancellation contract | **42 passed, 0 failed, 0 ignored, 0 filtered** |
| `race_factory_native` (R37, API-landed) | 8/8 |
| `signal_subscription_isolation` (R26a fix e1df06645, first run) | **3/3**; `e2e_signal` 21/21 |
| `supervision_regression` | 6/6 |
| `replay_connect_native` | 2/2 (+ two child processes 1/1) |
| `hedge_factory_native` (R37b, API-landed, first run) | **13/14**: `cancellation_during_backup_delay_stops_primary_and_never_launches_backup` hangs until its 10 s watchdog |
| `swim_driver_native` (API-landed, first run) | **2/3**: two-worker case panics a runtime worker, `Sleep polled after completion` |
| `cargo check --all-targets --all-features --keep-going` | **exit 101**: only `tests/http2_listener_streaming.rs`, 9 × E0277 (non-`Send` futures) |
| `cargo clippy --all-targets --keep-going -- -D warnings` (default) | **exit 101, exactly one lint**: `tests/signal_subscription_isolation.rs:208` `needless_collect` (from e1df06645); every other target clean |
| Owner-abort probe (`68c38a1f4`, `race_drained_with`, two branches parked on never-sent receives) | **Defect confirmed.** Positive control (release one branch) passes on 1 and 2 workers. After an owner abort, the owner is **not joined within 3 s and 0 of 2 branches observe cancellation**. It ends `Cancelled(owner reason)` only after the test releases the branches |
| HTTP/2 streaming probe with the peer's one-line fix (`171aa186f`) | **10/10 on first execution.** The listener's streaming path works; only its test harness failed to compile |
| Gated suites (`http3,tls,test-internals`) | `initialized_supervisor_native` 8/8; `remote_owned_native` 11/11. **`quic_h3_listener_streaming` 9/16 on first execution**: six listener-originated error/reset paths leave the graceful-shutdown drain timing out, and one reset case hangs (R67, `bi2462.167`). A first attempt lost its output stream (inconclusive) and was rerun |
| I/O replay suites (G2.5 first execution, `--features test-internals`) | **All green, 21/21 parent tests**: `io_capture_replay` 7, `ordered_replay_native_http` 3, `poll_aware_replay_native` 3, `polled_replay_native_tcp` 2, `replay_archive_native` 2, `replay_group_native` 2, `replay_group_session_native` 2, plus child processes. This is I/O replay, not schedule capture |
| Full lib suite (`--features test-internals`, on the landed tip `73638f012`) | **23,635 passed, 6 failed, 23 ignored** (09-22: 23,562 / 17). The 4 RaptorQ goldens now pass (`.145` closed). The 6 remaining are all carry-overs; 3 sit in files that CopperOak's stranded `83c2c52af` repairs |
| Contract lanes | Green: proof-status snapshot 22/22 (time-bomb fix holds), orphan census 6/6, error-code registry 6/6, phase-6 gates 11/11. Still red: API surface map 5/6 (R39), supply chain 8/10 (`.136`), Kafka journey inventory 3/11 (pin drift; owner `sarszu.2.14.1`). **Newly red:** proof-lane manifest 14/16. The release-blocking native-cancellation sentinel list misses `local_abort_before_first_poll_keeps_task_level_cancellation_attribution`, added by 30d07d1cc (R66, `bi2462.166`), and the manifest projection golden was rewritten by the 09-21 JSON restyle (R62) |

### Systemic findings added on September 23 (S1-S6 from September 22 still hold)

- **S7. Validation capacity is now the binding constraint.**
  - Test shape:
    - The crate has 1,507 integration-test targets at the tip, each a separate binary linking an 84 MB-source library.
    - 397 of them are `*_contract.rs`. 553 never reference the `asupersync` crate at all.
    - 110 carry a file-level feature `cfg`, but only 15 have a `[[test]]` entry.
    - GitHub issue #72 (open since 09-19) measured cold workspace clippy at 48 m 12 s. A cold `cargo test --workspace` was killed at 3,600 s still compiling, zero test binaries run, with 120-150 GiB of artifacts.
  - Fleet state:
    - hz3 has 0 slots at 5.5 % free disk; hz4 has 3 slots at 9 %; the other Linux workers have 2-3 slots.
    - No Linux worker admits `-j 8`, and `.rch/config.toml` prefers the two disk-critical hosts.
    - RCH recorded **319 asupersync admission refusals in about 25 hours** (09-23 01:00Z → 09-24 02:30Z), 80 % of all refusals fleet-wide: 173 RCH-I003 (no free slot), 100 RCH-I006 (toolchain inventory lock), 46 RCH-I001 (queue timeout).
    - RCH maps distinct `CARGO_TARGET_DIR` requests onto one pooled remote target, so concurrent lanes serialize on a Cargo lock. Its stuck detector cancelled a 33-minute all-targets job.
  - Effect: the most disciplined agent needed about 16 hours to take a three-file R16 patch through its gates, and the patch is still not on origin.
  - Bead `bi2462.82` (build budget, P1) describes this problem exactly but has been idle since 09-21.
- **S8. The code-producing lane with the most throughput cannot compile, and no one heals it on a schedule.**
  - All 7 Rust-changing commits since September 22 came from the API identity: +3,137 lines, every one self-declared uncompiled.
  - Five came after rule 3 of the validation decision, 18 minutes to 25 hours after it, citing the user's explicit request.
  - The code is good more often than not. Everything compiled under default features.
  - API-landed test targets executed so far:
    - `race_factory_native` 8/8 after a compile repair;
    - `signal_subscription_isolation` 3/3;
    - `http2_listener_streaming` 10/10 once its harness compiled;
    - `hedge_factory_native` 13/14 and `swim_driver_native` 2/3, which exposed real defects.
  - The defects it carried (owner-abort propagation, the SWIM re-poll panic, a never-compiled test harness, a clippy lint) sat on main until this assessment ran them.
  - The watchdog that rule 2 names as the check (`bi2462.147`) is not on origin yet. It exists as untracked files in the shared tree, prepared by another session.
  - The owner's instruction and the owner's rule now conflict. Only the owner can settle which governs, and on what terms.
- **S9. Validated work is stranded, and fixes are being written twice.**
  - The shared tree's `main` last synced with origin at 16:13 EDT on 09-22. Since then it has 4 commits origin lacks:
    - 83c2c52af / 4aab18400 (yhueis);
    - acea99849 / eed45db24 (R16, with RCH receipts: native contract 42/42, `remote_owned_native` 13/13, `replay_connect_native` 2/2, default all-targets check green).
  - The R29a fix (old-red 2 failures / new-green 3/3) and the one-line HTTP/2 test fix are uncommitted in the same tree.
  - A read-only `git merge-tree` shows three conflicts:
    - the R22a gRPC predicate, fixed twice (origin 409a695d8 by the API lane, local 4aab18400 by CopperOak). The two predicates are identical, so the conflict is textual only;
    - `tests/replay_connect_native.rs`, whose compile break was repaired twice (root a01270e7a; CopperOak locally).
  - A third duplicate is in flight: a local alternate R26a signal patch overlaps origin's e1df06645.
  - Every agent working in the shared tree tests against code 16 commits old. The coordination channel is degraded: this session's Agent Mail MCP client could not connect (the daemon is up), and there were no active reservations.
- **S10. Decisions without execution; tracker frozen.**
  - The six decisions recorded under the owner's delegation on 09-23 (.85, .126, .129, .134, .137, .139) produced zero implementation commits.
  - RC3 exit metrics at origin:
    - 446 P0/P1 unfinished (target ≤ 60; baseline 408);
    - 110 in-progress beads untouched for 30 days (target ≤ 10; unchanged);
    - 30 of 31 blocked beads with no blocking edge (target 0).
  - 9 beads were touched in 24 hours.
  - G2 receipts exist only from the September 22 root lanes; G2.5 and G2.7 have none.
  - The root cause for one of the September 22 reds (`bi2462.145`) turned out to be a formatting commit, not the decoder (below). That class of cause is invisible to a tracker that only records symptoms.

### Phase 1 answers (September 23)

1. **What works now, with fresh evidence at `f4423fcf0`:**
   - the default build, all targets, with zero warnings;
   - the native cancellation contract 42/42;
   - the R37 child-context race factories and their macro forms (8/8);
   - the R26a signal repair (3/3 real-signal subprocess tests, plus `e2e_signal` 21/21);
   - ManagedSupervisor journeys (6/6).
   
   Everything recorded as working on September 22 in unchanged files still stands.
2. **What does not work:**
   - every September 22 defect in untouched code (listed by bead in the September 22 section; none fixed on origin);
   - the drain-correct race engine ignores its owner's cancellation while every branch is parked (new R56);
   - the release-blocking native-cancellation sentinel census is red (new R66);
   - the native SWIM driver crashes a worker (new R57);
   - main's all-features and default-clippy gates are red again (new R58);
   - the RaptorQ golden reds are a formatting regression (R38b root cause);
   - the browser glue/wasm mismatch has a known byte-exact repair (R33a root cause).
3. **What blocks progress:**
   - validation capacity (S7);
   - an unhealed uncompiled-landing lane (S8);
   - stranded work, duplicated effort and a stale shared tree (S9);
   - decisions and beads that nobody executes (S10).
   
   None of these is a missing design.
4. **Would finishing every open bead close the gap? No.**
   - No bead reconciles the stranded local `main` or detects duplicate fixes.
   - No bead decides how the API lane lands code.
   - `bi2462.82` is the right bead for S7 but has no children, owner time or priority to match its impact.
   - The two new kernel/distributed defects had no bead.
5. **Vision goals with no covering bead before this refresh:**
   - owner-abort propagation into drain-correct race branches;
   - a working native SWIM driver;
   - stranded-work and duplicate-fix detection;
   - a sanctioned landing protocol for the API lane;
   - the blast radius of the 09-21 JSON restyle;
   - the frozen GitHub Pages demo, which the first redeploy will break (.131 + .132);
   - README steering new users to install from `main`, which carries uncompiled code.

### Vision crosswalk: changes since September 22

Only rows whose status or evidence changed are listed; every other row keeps its September 22 status.

| # | Goal | September 23 reality | Owner (existing / new) |
|---|---|---|---|
| 1 | Cooperative cancellation preserves typed results and cleanup | WORKING_SCOPED: 42/42 at `f4423fcf0`. The R16 teardown fix exists with old-red/new-green receipts but is **not on origin** (stranded, S9). | `bi2462.91`; NEW R61 |
| 11 | HTTP/body/WS/gRPC/H3 against independent peers | PARTIAL. R22a gRPC native admission fixed on origin (409a695d8); an identical local fix conflicts textually. The `http2-streaming` test harness did not compile under its feature at the tip (E0277). With the one-line fix the suite passes 10/10 on its first execution (probe `171aa186f`), so README's "unverified" line can become a measured result. The opt-in H3 live request-body path ran for the first time: 9/16, with error/reset-path drain failures (R67). | `bi2462.104`, `.86.4`; NEW R58 |
| 12 | Files, databases, telemetry for consumers | PARTIAL, improved: R26a fixed on origin (e1df06645) and green on first execution (3/3). Minor window: the delivery cursor is read after registration. PostgreSQL/MySQL/Kafka/OTLP unchanged. | `bi2462.113` (ready to close on receipts) |
| 15 | Membership drives discovery and revocation | PARTIAL: SWIM now has a caller-driven native UDP driver (`new_trusted_network`, honestly labelled unauthenticated). It **crashes a runtime worker** in its two-worker test and still has no consumer. | NEW R57; `bi2462.11`, `e6drlx` |
| 16 | Supervisor trees restart and escalate | WORKING_SCOPED on origin (6/6). The R29a fail-open fix is proven old-red/new-green but uncommitted, and its last edit is uncompiled. | `bi2462.99`; NEW R61 |
| 20 | Browser users run, cancel, ship | REGRESSED packaging, root causes now exact: a675a26cb restored 09-03 glue over the 09-09 wasm; 3ae3f7b70's glue matches the binary. The live demo is frozen at a coherent 09-03 build and cannot redeploy while Actions is off. The first redeploy would ship both R33a and R33b breakage. | `bi2462.131/.132`; NEW R63 |
| 24 | Release consumers receive proved source | REGRESSED, unchanged: no v0.5.1 despite the decision; 645 commits since v0.5.0; README's recommended install is `main`. | `bi2462.137/.139`; `.138` (scope extended to the install guidance) |
| 25 | Examples/docs/gates describe reachable behavior | PARTIAL: CHANGELOG v0.6.0 label fixed (1ee6672aa); README fix exists only off-origin; RaptorQ golden reds traced to the 09-21 JSON restyle, which rewrote 350 files. | `bi2462.138`, `.145`; NEW R62 |
| 29 | Managed QUIC progresses on packets/deadlines | unchanged | `bi2462.76/.107` |
| 31 | A validation path runs for every landed change | BROKEN, differently: the path is decided (RCH), but it is too slow for the fleet (S7), the API lane bypasses it (S8), and the watchdog is not landed. | `bi2462.82`, `.147`; NEW R59, R60 |
| 32 | Every source file is compiled or deliberately archived | Orphan ratchet landed (≤ 230). | `bi2462.141` |
| 33 | The tracker reflects the work | BROKEN, unchanged (S10). | `bi2462.88` |
| 34 | NEW: validated work reaches origin promptly and once | BROKEN (S9). | NEW R61, R60 |
| 35 | NEW: hedged and raced work is cancellable by its owner | BROKEN in the shared engine: hedge 13/14, and the probe shows `race_drained_with` ignores an owner abort while branches are parked. `race!`, blocking `select!` and nested races inherit it. | NEW R56 (`bi2462.165`) |

### Bridge order (supersedes September 22 where they conflict)

1. **Unblock landing before anything else.** In order:
   - land the stranded, receipted work and reconcile the duplicate fixes (R61);
   - heal the two red gates (R58);
   - land the watchdog (`.147`) with stranded-work and duplicate-fix detection (R60).
2. **Owner decision on the API lane (R59).** Until it is made, every API commit that changes Rust gets a watchdog receipt within 2 hours and a named heal owner.
3. **Make validation affordable (R65 under `bi2462.82`):**
   - measure first;
   - move the 553 crate-independent targets out of the per-binary link path;
   - define L0/L1/L2 lanes with explicit time budgets;
   - hand the RCH-side asks to the RCH maintainer.
   
   This is the lever that makes every other bead cheaper.
4. **Fix the new kernel and distributed defects (R56, R57)** with old-red/new-green receipts, then resume the September 22 order (R37-class kernel defects, R16/R17, R29a, the P1 network, data and remote defects).
5. **Execute the September 23 decisions** (.126, .129, .134, .137, .139). Each is a bounded task that no longer needs a decision.

### New work packages (September 23)

Keys continue from September 22. "Done" keeps the September 22 meaning: landed code plus a terminal RCH receipt
with positive selected/passed counts and zero ignored/filtered for the named tests, bound to a commit SHA.
Public API changes stay additive unless the owner approves a break.

- **R56 — Owner cancellation must reach parked branches of drain-correct races (P1 bug).**
  - The failure: `Cx::hedge_drained_with` inside a task that is aborted while its primary is parked on a never-sent receive and its backup waits out an hour-long delay. The owner never finishes; the test's 10 s watchdog fires (`hedge_factory_native`, 13/14).
  - Mechanism, read at `f4423fcf0`: `Scope::race_all` (`src/cx/scope.rs:1213`) waits only on the branches' `join_with_drop_reason` futures. `JoinFuture` (`src/runtime/task_handle.rs:1026`) wraps an uninterruptible receive and never observes the joiner's cancellation. The branches are spawned into the owner's *region* (`spawn_in(&self.scope())`), not beneath the owner *task*, so aborting the task cancels nothing below it. The same engine sits behind `race_drained_with`, `race!` and blocking `select!`. The probe (`68c38a1f4`) confirmed the defect is general: `race_drained_with` with two parked branches ignored an owner abort (not joined in 3 s, 0 branches cancelled), while the positive control passed on 1 and 2 workers. Consequences: `TaskHandle::abort`, `Scope::timeout` and `JoinSet::cancel_all` on a racing task hang until a branch finishes naturally, and nested races do not drain promptly. Region-level cancellation still reaches the branches, which is why region-close tests did not catch it.
  - Fix direction, to be chosen with a compatibility note: while waiting, race the join set against the owner's `cancelled()`; on owner cancellation, abort every unfinished branch with the owner's reason, drain them all, preserve panic precedence, and return the owner's cancellation. The alternative, spawning branches into a child region of the racing task, needs a design review. Documented behavior ("request propagates down the tree") supports the fix; state the change in the CHANGELOG.
  - Proof:
    - native current-thread and multi-worker tests with never-waking parked branches, for hedge, `race_drained_with`, `race!` and blocking `select!`;
    - a masked owner and a nested race;
    - a mutation control: removing the propagation must turn the tests red.
- **R57 — Native SWIM driver re-polls a completed `Sleep` and kills a runtime worker (P1 bug).**
  - `src/distributed/membership/driver.rs:346-349` re-arms the tick with a fresh `Sleep` and polls it once. If that sleep is already due, it completes and the task self-wakes. The next pass polls the same completed sleep at `:329`, and `Sleep`'s assertion (`src/time/sleep.rs:744`) panics the worker; the driver ends `Dropped`.
  - Observed on the first execution of `swim_driver_native` (two-worker case, 2/3).
  - Fix: carry the "already due" state instead of re-polling a completed timer.
  - Proof:
    - a deterministic reproduction that makes the re-armed deadline already due (a lab clock advanced during the engine turn, or an injected slow turn);
    - the existing native test 3/3 on both runtimes;
    - a census of other `Sleep` re-arm-then-poll loops in `src/`, fixing any that share the pattern.
- **R58 — Heal main's red gates at `f4423fcf0` (P0 bug).**
  - `cargo check --all-targets --all-features` fails only in `tests/http2_listener_streaming.rs`: `run()` demands `Send`, but `Runtime::block_on` does not require it. CopperOak's uncommitted one-line fix drops the bound.
  - Default clippy fails on exactly one lint: `tests/signal_subscription_isolation.rs:208` (`needless_collect`). The suggested fix is wrong: the collect gathers 8 thread handles that rendezvous on `Barrier::new(8)`, so spawning and joining lazily would deadlock the child. Use a targeted `allow` with the reason, or restructure the spawn loop.
  - Heal both by hand, then run the `http2-streaming` suite. That run is its first execution; the README currently calls it "unverified".
  - Proof: default check, default clippy and all-features check at the heal SHA, plus the suite counts.
- **R59 — OWNER: how may the API/web lane land Rust? (P0 decision; DECIDED 2026-09-24: land-then-heal for all).**
  - Rule 3 forbids uncompiled Rust from that lane; the owner has overridden it five times since it was written.
  - Options:
    - (a) enforce rule 3: the API lane lands a patch file under a docs-only path, and an RCH agent validates and lands it;
    - (b) sanctioned land-then-heal: allowed only with a cited bead; new modules and new test targets gated behind a non-default `unverified` feature until their first green receipt; a watchdog receipt within 2 h; a named heal owner; the gate removed only by the healing commit;
    - (c) status quo, with AGENTS.md amended to say so.
  - Recommendation: (b) for new files, (a) for edits to existing kernel files. The measured record supports keeping the lane's speed while bounding its blast radius:
    - everything compiled under default features;
    - three executed targets were green (one after a compile repair, one after a one-line harness fix);
    - two real defects were caught only by execution.
- **R60 — Watchdog detects stranded work, duplicate fixes and heal latency (P1; child of `bi2462.147`).**
  - Report, on each run:
    - how far the shared tree's `main` is ahead of and behind origin, and the age of its oldest unpushed commit;
    - pairs of commits or uncommitted diffs on different histories that cite the same bead or touch the same hunk;
    - for every API-lane commit, the time to its first green receipt;
    - for every new `tests/*.rs` target, whether it has ever run.
  - Alert, via bead comment and Agent Mail when reachable, when stranded work is older than 2 hours.
- **R61 — Land the stranded, receipted work and reconcile the duplicates (P0).**
  - Rebase 83c2c52af, 4aab18400, acea99849 and eed45db24, plus the R29a and HTTP/2 fixes, onto origin.
  - R22a: keep origin's source (the predicates are identical) and take the union of both test additions.
  - `replay_connect_native`: keep one digest encoding.
  - The local alternate R26a patch is not published; origin's e1df06645 is canonical.
  - Re-run the recorded receipts at the merged SHA, push, and sync `master`.
  - CopperOak owns `.91`/`.99`. If that agent has been inactive for more than 4 hours, another agent may land the committed, receipted commits, citing CopperOak's receipts.
- **R62 — Audit the 09-21 JSON restyle (7056d5a93) for byte-exact and hash consumers (P2).**
  - The commit reformatted 350 JSON files: 273 under `tests/`, 10 golden-named, about 11 apparently sha-pinned.
  - The four RaptorQ decoder golden failures (`bi2462.145`) compare `serde_json::to_string_pretty` output byte-for-byte with files that commit rewrote. `insufficient_symbols_failure` changed only by its trailing newline, and it fails too.
  - Restore those files' pre-7056d5a93 bytes, or compare parsed JSON. Never regenerate with `UPDATE_GOLDENS`.
  - Inventory every other consumer and repair each the same way.
  - Add a census that lists byte-exact golden files, and exclude them from JSON formatters.
- **R63 — GitHub Pages demo: record the frozen state and gate the next redeploy (P2).**
  - The live demo serves the coherent 09-03 build and cannot redeploy while Actions is off.
  - The committed glue/wasm pair is inconsistent (R33a; exact repair: restore 3ae3f7b70's glue), and `pages.yml` omits `webtransport-streams.js` (R33b). The first redeploy would break the demo.
  - Add a glue-to-wasm export consistency check and make the next redeploy depend on it.
- **R65 — Make validation affordable (P0; children of `bi2462.82`, which is raised to P0).**
  - R65a: measure `cargo check --all-targets` and `cargo test --no-run` with `--timings` at a pinned SHA on a named worker. Split library codegen, per-target check, and linking; record retained disk per target class, cold and warm.
  - R65b: move the 553 crate-independent targets out of the per-binary link path. Either one harness binary with `#[path]` modules, or a workspace member that does not depend on the runtime crate. Produce an exact test-identity inventory and a command map for every manifest, script and doc reference, with before/after timing receipts.
  - R65c: tiered lanes with budgets wired into `scripts/run_proof_checks.sh` and the watchdog:
    - L0, at most 10 minutes warm: library check plus the native contract;
    - L1, at most 30 minutes: touched-area targets;
    - L2: full, nightly.
    
    Every lane rejects zero-selection.
  - R65d: artifact and disk budget: measure the debuginfo and split-debuginfo effects for test lanes and set lane defaults from the measurement.
  - R65e: hand the RCH-side findings to the RCH maintainer, as an external dependency recorded here:
    - pooled-target lock sharing across different `CARGO_TARGET_DIR` requests;
    - no warm cache across successive base SHAs;
    - RCH-I006 inventory-lock refusals;
    - a mac-mini request rerouted onto a full hz3.
  - R65f (ambition pass 1): regression test selection for L1.

Existing beads amended rather than duplicated:
- `bi2462.138`: scope extended to README's "From Git (Recommended)" install, which points new users at `main`.
- `bi2462.126`: the 0.6.0 CHANGELOG must carry the promised CLI break.
- `bi2462.131`/`.132`: exact repair and redeploy hazard.
- `bi2462.145`: root cause.
- `bi2462.104`/`.113`: receipts and close conditions.
- `bi2462.89`/`.90`: receipts, plus R56.
- `bi2462.86`: G2 receipts.

### Ambition pass 1: treat validation as a queue with a budget, not as a courtesy

September 22 asked for "a receipt for every main commit within 2 hours". That target is arithmetic, not intent:
- λ is commits per day that need validation: about 68 in the week to September 22, about 12 since.
- S is lane-minutes per full gate set, measured on this run at `-j 3`:
  - default check 25 min;
  - all-features check 33 min;
  - clippy about 25 min;
  - native tests 6 min warm.
  
  That is about 90 lane-minutes, before admission retries.
- c is concurrently admissible asupersync lanes: 2-3 on a fleet shared with other projects.

Utilization ρ = λ·S / (c·1440) is 1.4 at last week's rate, so per-commit validation was impossible and the queue
grew without bound. It is 0.25 today. Job times vary from 6 to 50 minutes, and refusals and stuck-detector kills
make them vary more; Kingman's approximation then gives queueing delays of hours even at ρ ≈ 0.7. Three levers,
each with a measured acceptance:
- **Cut S.**
  - Move the 553 crate-independent targets out of the per-binary link path (R65b).
  - An L0 lane of at most 10 minutes (R65c).
  - A warm per-worker cache across successive base SHAs (R65e, RCH side).
  
  Target: L0 + L1 ≤ 20 lane-minutes per batch.
- **Cut variance.** Many small, uniform lanes beat one large lane. `--keep-going` stays mandatory so that one red does not hide the next layer.
- **Batch and bisect adaptively.** The watchdog validates the newest commit of a batch and bisects only on red. Adaptive group testing (binary splitting) needs about d·log2(n/d) + d runs for d reds among n commits, instead of n.
- **R65f — regression test selection (RTS) for L1 (P2).** Record, per test target:
  - the Rust source files its tests execute (coverage);
  - the files it embeds (`include_str!`/`include_bytes!`, from Cargo dep-info);
  - the files it opens at run time.
  
  Select the targets whose recorded set intersects the diff. The selection is safe in the Rothermel–Harrold sense when all three sources are captured. Acceptance: planted edits in five areas each select every target that a full run shows turning red, and the selected-target count and time saved are recorded.

### Ambition pass 2: a landing protocol that cannot strand, duplicate or silently break

- **Quarantine-then-promote** (R59 option b):
  - New modules land behind a non-default `unverified-api-lane` feature; new test files get the matching file-level `cfg` and a `[[test]] required-features` entry, which the G3 census enforces.
  - The healing commit removes the gate and cites its receipt.
  - A census test fails if the feature ever enters `default`. The watchdog lists gated items older than 48 hours.
  - The fleet-critical default build can then never be broken by uncompiled new code. Edits to existing files still rely on the 2-hour heal SLA.
- **Stranded-work and duplicate-fix detection** (R60) turns S9 from an audit finding into a same-day alarm.
- **One fix per defect.** Before starting a bead, an agent checks origin (`git log origin/main --grep=<bead>`), the stranded-work report and the reservation list. The watchdog flags two histories carrying the same bead's fix.
- **Decisions carry their implementation bead** at the moment they are recorded, with an owner and a due date. A decision with no implementation after 48 hours appears in the watchdog summary (S10).

### Ambition pass 3: make the two new defect classes structurally impossible

- **Cancellation must reach every child the owner is waiting for.**
  - R56 is a refinement gap between the design and the runtime. The design bible and the small-step semantics (CANCEL-REQUEST propagates to descendants) assume race branches sit beneath the racing task; the runtime spawns them as siblings in the task's region.
  - R52's model-based conformance must include "cancel a task that is joining children", so the model catches the divergence on every lab run.
  - R47's mutation controls must include deleting the owner-cancellation arm.
  - A lab/native differential (R45) must run the owner-abort scenario on all three runtimes.
- **A completed future is never polled again.**
  - R57's pattern (re-arm, poll, self-wake, re-poll) is a general hazard of hand-written `poll_fn` select loops.
  - Add a debug-build guard wrapper for timers and joins used in such loops. Add a census of `poll_fn` loops that poll `Sleep` or `JoinFuture` without replacing a completed instance, with a planted-violation test.
  - `Sleep`'s assertion is the oracle; the census makes the pattern visible before it panics a worker.
- **Flaky-versus-fixed verdicts by sequential evidence.** The SWIM two-worker failure depends on timing. "Fixed" is decided with the anytime-valid e-value rule from September 22 over repeated two-worker runs, not by one green run.

### Phase execution record (September 23)

- **Phase 1:**
  - Read AGENTS.md and README.md in full.
  - Measured the delta since `9e73ae2d9`: commits by identity and validation claim, per-area commit counts, tracker metrics, RCH incidents, and the test-target shape.
  - Ran nine pinned RCH lanes at `f4423fcf0` plus two probes on dangling commits (table above).
  - One auditor re-verified ATP/browser/release/docs. Two auditors hit the API session limit; the root covered their scope by the zero-change argument plus a code review of every changed Rust file.
- **Phase 2:** this section, written in place.
- **Phase 3a:**
  - 16 beads created under `bi2462` using the frozen generation instructions and only `br`: `.159`-`.167`, `.147.1`, `.82.1`-`.82.6`.
  - `bi2462.82` raised to P0.
  - 17 evidence comments on 15 existing beads (`.82`, `.86`, `.88`, `.89` ×2, `.90` ×2, `.91`, `.99`, `.104`, `.113`, `.126`, `.131`, `.132`, `.138`, `.145`, `.147`).
  - 23 dependency edges: 5 blocking (`.82.2/.3/.4` after `.82.1`, `.82.6` after `.82.3`, `.90` after `.165`), the rest `related`.
- **Phase 4:** three ambition passes: validation as a queue with a budget; a landing protocol that cannot strand or duplicate; making the two new defect classes structurally impossible. Their additions went into `.165` (model, mutation and differential hooks), `.161` (poll-after-completion census and guard), `.162` (quarantine-then-promote), `.147.1` (decision ledger) and `.82.6` (RTS).
- **Phase 5:** four refinement passes.
  - Pass 1: scope and ordering fixes on six beads (Option A for target consolidation, legacy `master` sync, heal-versus-landing ordering, deterministic SWIM reproduction, a cheaper one-variable control for the restyle cause, AGENTS example for the API lane).
  - Pass 2: `bv` ranking and the structural guard on `.161`.
  - Pass 3: overlap search against open beads found no duplicates.
  - Pass 4: `br dep cycles` reports none; `bv --robot-insights --label reality-check-20260923` reports no cycles.
  - No further changes (convergence).

### Follow-through (September 24, 01:00-02:30 EDT)

Three heals were built as dangling candidates, validated on RCH against the exact tree that landed, and pushed to
`main` and `master`:
- **`a1bf751b1` (R58, `bi2462.160`)** heals the all-features and default-clippy gates.
  - The `http2_listener_streaming` harness no longer requires `Send` of a root future that `block_on` polls in place. This is CopperOak's one-liner, verbatim.
  - The thread-handle `collect` in `signal_subscription_isolation` became a spawn loop into a pre-sized `Vec`. Clippy's suggested rewrite would deadlock on the `Barrier(8)`.
  - Receipts: default check 0 warnings; all-features check 0 warnings; targeted clippy clean; `http2_listener_streaming` 10/10 on first execution; signal 3/3.
- **`e13811792` (R66 closed; R62 instances)** adds the missing native-cancellation sentinel to all three lists and restores six goldens to their exact pre-restyle blobs.
  - Proof-lane manifest contract: 16/16 (was 14/16).
  - `atp_raptorq_repair_e2e`: old-red at the parent, new-green with only the golden bytes changed.
  - The restored projection golden re-matches a drifted Kafka inventory pin.
- **`73638f012` (R33a/R33b closed; R63 check)** restores the browser-core bindgen outputs that match the committed wasm.
  - These are the bytes the GA signoff, SBOM and provenance already pin; the old glue called 3 missing exports.
  - `pages.yml` now copies `webtransport-streams.js`.
  - A permanent glue-to-wasm export test was added. It is old-red on the old glue and new-green on the landed pair.
  - The remaining browser-contract reds are package release drift (0.4.11 vs 0.6.0), recorded on R33d.

New from execution: **R67 (`bi2462.167`)**. The opt-in H3 live request-body path ran for the first time: 9/16. Six
listener-originated error/reset paths leave the shutdown drain timing out, and one reset case hangs.

Other G2 receipts:
- G2.5 I/O replay: 21/21 on first execution.
- `initialized_supervisor_native` 8/8.
- `remote_owned_native` 11/11.

The R56 design (insertion points in `Scope::race_all` and `Scope::race`, plus a no-winner loser-drain history record)
is posted on `bi2462.165`.

Tracker hygiene:
- The 30 edge-less blocked beads are classified on `bi2462.88`.
- `qoir1r` now depends on the watchdog and on R59.

Final receipts on the landed tip `73638f012`:
- default `clippy --all-targets -D warnings` is clean (27 min), closing `.160`;
- the lib suite is 23,635/6/23, with the RaptorQ goldens green, closing `.145`.

Owner decision R59 (`bi2462.162`, closed): **land-then-heal for all**, now AGENTS.md "Validation Path" rule 3 (`a4703693f`):
- API-lane Rust may land directly, with a cited bead and a plain not-compiled statement;
- the watchdog posts a receipt within 2 hours;
- a red receipt, or no green receipt after 6 hours, files a P0 bead;
- the cited bead's assignee, or else the watchdog operator, heals forward.

Enforcement is `bi2462.147.1`.

### Created task index (September 23)

| Key | Bead | Type | Priority | Title |
|---|---|---|---|---|
| R56 | `asupersync-bi2462.165` | bug | P1 | Owner cancellation never reaches parked branches of drain-correct races (race_drained_with, race!, select!, hedge) |
| R57 | `asupersync-bi2462.161` | bug | P1 | Native SWIM driver re-polls a completed Sleep and panics a runtime worker |
| R58 | `asupersync-bi2462.160` | bug | P0 | Main gates red again at f4423fcf0: all-features check (http2_listener_streaming E0277) and default clippy (one lint) |
| R59 | `asupersync-bi2462.162` | task | P0 | OWNER: how may the API/web lane land Rust? |
| R60 | `asupersync-bi2462.147.1` | task | P1 | Watchdog: stranded-work alarm, duplicate-fix detector, API-lane heal latency, first-run ledger, decision ledger |
| R61 | `asupersync-bi2462.159` | task | P0 | Land the stranded RCH-receipted local work and reconcile duplicate fixes |
| R62 | `asupersync-bi2462.163` | bug | P2 | JSON restyle 7056d5a93 broke byte-exact goldens (root cause of .145); inventory and repair every byte/hash consumer |
| R66 | `asupersync-bi2462.166` | bug | P1 | Release-blocking native-cancellation sentinel census red (a native test added without updating run_proof_checks.sh) |
| R67 | `asupersync-bi2462.167` | bug | P2 | NativeH3Listener streaming request path: listener-originated error/reset paths leave the shutdown drain timing out (9/16 on first run) |
| R63 | `asupersync-bi2462.164` | task | P2 | Pages demo frozen at the coherent 09-03 build; gate the next redeploy on a glue-wasm consistency check |
| R65a | `asupersync-bi2462.82.1` | task | P0 | Measure where validation time goes (--timings, cold/warm, per target class, capacity model) |
| R65b | `asupersync-bi2462.82.2` | task | P1 | Move the 553 crate-independent test targets off the per-binary link path with an exact identity inventory |
| R65c | `asupersync-bi2462.82.3` | task | P0 | Tiered validation lanes with budgets (L0 ≤ 10 min, L1 ≤ 30 min, L2 nightly) |
| R65d | `asupersync-bi2462.82.4` | task | P2 | Artifact and disk budget for validation lanes |
| R65e | `asupersync-bi2462.82.5` | task | P1 | Hand the RCH-side findings to the RCH maintainer |
| R65f | `asupersync-bi2462.82.6` | task | P2 | Regression test selection for L1 with a planted-edit safety check |

---

*The September 22, September 15 and September 4 sections below are retained as history. Where they conflict
with the September 23 section above, the September 23 section governs.*

## September 22 assessment: validation debt now dominates delivery

**Verdict: the kernel's release-blocking native cancellation contract is green, and the entire
workspace compiles cleanly under default and all features. But implementation volume has outrun
execution by roughly an order of magnitude, and the September 15 instruction to restore trustworthy
execution first was not followed.** In the seven days after the September 15 refresh, 98,389 lines
were added to `src/` (the crate is now 2.27M lines of Rust plus 1.05M lines of tests). 61,060 of
those lines (62%) arrived in commits whose own messages say the code and tests were never compiled or
executed. 64% of non-tracker commits cite no bead. GitHub Actions is disabled at the repository level,
and one agent classified RCH itself as a no-deletion violation (`bi2462.81`), so much of the swarm had
no sanctioned validation path and kept landing source anyway. The heal commits made that code compile;
execution is a separate, still-missing step. When the never-run suites were finally executed (the
09-22 remote suites; the 09-22 root lib run), they came up red, and several of the reds are real
production defects, two of them already shipped in v0.5.0.

The vision itself has not moved backwards: Phase 0 (deterministic kernel) and Phase 1 (parallel
scheduler) are real; the core `Cx`/region/cancellation/obligation machinery works on the paths the
native contract exercises. What is missing is the same thing the last two refreshes found, now larger:
proof of the new surfaces, closure of the kernel's default-path gaps, and honest public documentation.
This refresh therefore puts an execution gate in front of all further feature work and converts every
concrete defect found into a bead.

### Assessment basis and limits

- Read AGENTS.md (1,439 lines) and README.md (2,626 lines) completely, the v4 design bible, the
  formal-semantics outline, and this plan's September 4 and September 15 sections.
- Ten read-only subsystem audits (kernel; scheduler/lab/replay/formal; combinators/supervision/AppSpec;
  network/server; data/IO/observability; distributed/remote; ATP/RaptorQ; Browser Edition;
  governance/CI/release/tracker; docs/examples/dependencies) traced implementation and tests against
  README/plan claims. Reports: `/data/tmp/rc_20260922/audit_*.md`. The root personally re-read the
  source at `8525d7055` for these claims: `race!`/`select!` loser cancellation; the remote silent-peer
  wait and uninterruptible close; the supervisor dependency `continue`; the `atp send` plaintext default;
  the browser glue/wasm export mismatch; process-wide signal registration; the gRPC `has_io()` predicate;
  the undeclared strict replay driver; the frozen `RuntimeState::now` in the scheduler reward; peer
  transport-parameter application (partially refuted, now R23d); orphaned source files; commit identity
  and "not compiled" counts; the Actions state; versions and releases; the proof-freshness time bomb.
  Everything else (for example the H2/H1/QUIC DoS paths, PostgreSQL/MySQL/Kafka/OTLP defects, DPOR and
  Lean vacuity, distributed ownership details) was verified by an auditor reading the cited code and is
  recorded with file:line in its bead. It still needs the bead's own old-red receipt before being
  treated as executed fact.
- Audit base: `8525d70554dd7cb7ab02ea16b461c5a6767e9e01` (main at session start). Main advanced
  during the session (runtime retirement-barrier fixes, HTTP/3 streaming bodies, replay capture); tip
  re-runs are labelled with their own SHA.
- All execution used `RCH_REQUIRE_REMOTE=1 rch exec --base <sha> --clean-overlay --no-overlay`:
  the exact committed tree, no working-tree overlay, no local fallback. Logs are retained under
  `/data/tmp/rc_20260922/lanes/`.

### Fresh execution evidence (pristine `8525d7055`, worker hz3)

| Lane | Result |
|---|---|
| Native parked-task cancellation contract (`--test runtime_abort_vs_cancel_semantics_audit`) | **42 passed, 0 failed, 0 ignored, 0 filtered**, exit 0 |
| `cargo check --all-targets --keep-going` (default features) | exit 0, 0 errors, **0 warnings** |
| `cargo check --all-targets --all-features --keep-going` | exit 0, 0 errors, **0 warnings** |
| `cargo test -p asupersync --lib --features test-internals` | 23,602 tests: **23,562 passed, 17 failed**, 23 ignored |
| `cargo run --example onramp_level0` | printed `hello from asupersync`, remote exit 0 (RCH then returned 102 = RCH-E309 artifact-retrieval timeout after success) |

The 17 lib failures classify as: one real runtime regression (retirement barrier installed after
inheritance overlay, fixed on main by `094bbe890`; a filtered re-run at `021cdecaf` confirms it passes, and
the native contract is 42/42 there too); three runtime test drifts;
one real native gRPC defect behind three failures (`cx.has_io()` checks a virtual IoCap native tasks
never carry, so native `connect_tcp`/`connect_tls` always refuse); one gRPC test bug (lossless
`grpc-timeout` unit); one stale QUIC test plus an encoder-validation gap; one resource-bracket
contract disagreement in never-run code; two never-root-caused worker-readiness failures; four RaptorQ
decoder golden-transcript mismatches in a module unchanged since 09-08 (root-cause required; no
reflexive regeneration); and ambient-authority inventory drift from new test threads.

(Feature-gated suite lanes F1-F5 and tip re-runs are recorded in the phase execution record below.)

### Systemic findings (these explain most of the product gaps below)

- **S1. No working validation path for much of the swarm.** GitHub Actions is disabled at the
  repository level (`actions/permissions` → `enabled:false`); the last run of any workflow was
  2026-09-07 and the `CI` workflow has zero successful runs in its history. README/AGENTS text that
  cites CI jobs (`lint-build`, `lean-build`, `tla-tlc`, real-server services, Phase-6 PR gates) describes
  gates that do not currently execute. `bi2462.81` (P0, blocked since 09-15) records one agent's position
  that RCH's own worker-cache pruning violates the no-deletion rule; the owner granted a local `-j2`
  exception to that agent only. Other agents ran RCH normally. This split is an owner decision, not an
  engineering one. The concrete mechanism: 157 of the 161 self-declared-uncompiled commits come from the
  `…@users.noreply.github.com` identity (commits created through GitHub's API/web by an agent with no
  compile path). They bypass `.githooks/pre-push` entirely, and with Actions disabled nothing else checks
  them. The suite-level `/data/projects/AGENTS.md` that RULE 0.5 cites does not exist.
- **S2. Source-only landing became normal.** 161 of 474 non-merge commits since 09-15 state that their
  code/tests were not compiled or executed; they carry 61,060 of 98,389 added `src/` lines (62%). Heal
  commits restored compilation (the pristine default and all-features checks are now clean), but most of
  the new feature-gated suites have no terminal run. First runs so far were mostly red (remote 0/8, 0/4,
  0/2, 0/4 on 09-22; seven lib failures in new modules), and two of the defects they exposed shipped in
  v0.5.0. Feature-gated tests have no `[[test]]` entry, so a default `cargo test` silently selects zero
  of them and passes.
- **S3. The work graph and the code stream decoupled.** 259 of 404 non-tracker commits since 09-15 cite no
  bead. Whole subsystems landed without any bead (`atpd-live` 7.6k lines, `cx::worker_readiness`
  2.6k, dynamic supervision/services ~4.5k, browser-core Rust executor). Meanwhile the beads that do
  describe this work were not updated: every distributed bead (`bi2462.10/.11/.12/.16/.48-.50/.77/.78`)
  still shows its 09-04 state despite ~60 commits; `bi2462.51/.57/.59` likewise. In-progress beads
  untouched for >30 days: 110 of 171. 408 of 635 unfinished beads are P0/P1, so priority no longer ranks.
- **S4. Proof artifacts that cannot fail.** 231 of 317 top-level `src/*.rs` files (~257k lines, 225 named
  `real_*_e2e_tests.rs`) are declared as a module nowhere and never compile; root hardening reports mark
  many of them passing. Further examples: the fail-closed production replay driver exists only as an
  undeclared file plus a `wiring.patch`; `run_raptorq_e2e.sh` records PASS for a scenario that selected zero
  tests; the TLC end-to-end test passes by printing SKIP when the jar is absent and two of its three
  invariants are vacuous; a libraptorq "differential" compares a fixture with itself; the ATP CLI journey
  test simulates the daemon with `cp`/`mv`; five of eight WebSocket RFC 6455 conformance submodules return
  `Ok(())`; `examples/macros_{basic,nested,race}.rs` use fake `Cx`/`Scope` types yet README cites them for
  loser drain.
- **S5. Public truth drifted in both directions.** The CHANGELOG labels v0.6.0 a published "Release"
  although it was never tagged, released or published (crates.io and GitHub latest = 0.5.0). README tells
  users `asupersync = "0.5.0"`, lists the pre-09-14 default feature set, and ships Rust samples that do not
  compile against current signatures (LabConfig builder methods, `join!` over `TaskHandle`, un-awaited
  async `BondedTransfer` calls, `cx.sleep_until`, a six-variant `CancelKind`). In the other direction it
  still says tree-level supervisor restart is pending (ManagedSupervisor exists) and that no Rust future is
  polled in wasm (a wasm32 executor exists in the core crate).
- **S6. Kernel promises still have default-path holes.** The checked obligation APIs admit before
  success, but the default APIs the README teaches (`reserve`, `acquire`) still post a Reserve and return
  the permit first; a later refusal only increments a counter, so the permit is untracked and the quota
  unenforced. Outside the entry macros, `block_on`, `Runtime` drop and `shutdown_timeout` still never
  cancel or drain the root region. `race!`/blocking `select!` spawn each prebuilt branch and discard the
  child `Cx`, so a branch written with the caller's `cx` (the natural style) never observes loser
  cancellation and the drain waits for natural completion or forever. These are exactly the headline
  guarantees (no orphans, losers drained, no obligation leaks) on the paths a first-time user takes.

### Phase 1 answers

1. **What works now, with fresh evidence:** the native parked-task cancellation contract (42/42); a clean
   compile of every target under default and all features with zero warnings; 23,562 of 23,602 lib tests;
   the `#[main]` on-ramp program. By code reading plus older receipts: executing pipeline/map-reduce,
   ManagedSupervisor live restart trees, quorum/first_ok loser drain, gRPC server streaming (its 20 lib tests
   passed in this run), RFC-exact RaptorQ encoding byte-matched against an independent crate to K=2048,
   canonical ATP frames, native ATP CLI transfer over TCP/RQ/QUIC loopback, the V3 mTLS remote service
   (08-31 two-host receipt), h2spec 147/147 on 09-06.
2. **What does not work or is not implemented:** the crosswalk rows marked PARTIAL/STUB/REGRESSED/
   UNPROVEN above, most sharply: loser cancellation for naturally written `race!`/`select!` branches;
   default-path obligation admission; root drain outside the entry macros; production schedule capture;
   native gRPC streaming connect; PostgreSQL server-side cancel; process-wide signal takeover; a coherent
   browser package; the tracked ATP SDK API and 13 CLI commands; AppSpec enforcement; bounded remote
   liveness; and every feature-gated suite that has never run.
3. **What blocks progress:** no sanctioned validation path for a large part of the swarm (S1/S2), a work
   graph no longer attached to the work (S3), proof artifacts that cannot fail (S4), and pending owner
   decisions (G1 validation path, R30 default transport, R31 `atpd-live`, R33 browser GA label, R35 0.5.1
   and compatibility policy, R36 orphan sources).
4. **Would finishing every open and in-progress bead close the gap? No.** Dozens of the defects found here
   had no bead (below). Several beads' acceptance requires GitHub Actions runs that current policy forbids
   (`aoovsx`, `gxv3dy`, `48ukyp`, `qoir1r`), so they cannot close as written. And nothing in the backlog
   addressed the validation path, the uncompiled-landing mechanism or the orphaned source.
5. **Vision goals with no covering bead before this refresh:** loser cancellation for caller-`cx` branches;
   retirement-barrier liveness after teardown; explicit-runtime root drain; the frozen production clock in
   the default scheduler reward; Poll/Wake emission for replay; vacuous formal theorems and TLC skips; H2/H1
   bounded waits; QUIC Retry and queue caps; native gRPC admission; PostgreSQL cancel; MySQL TLS/full auth;
   signal dispositions; zombie reaping; OTLP composition; remote silent-peer bounds and lease renewal;
   supervisor dependency fail-open; ATP plaintext default and legacy fake successes; `atpd-live`; browser
   glue/binary integrity and the Pages module; supply-chain lane drift; the Tokio carve-out in
   `benchmark-adapters`; 0.5.1 and the false 0.6.0 release label; the real 0.5.0 compatibility break; the
   proof-freshness time bomb; 231 orphaned source files; and a validation gate for API-created commits.

### Vision crosswalk: changes since September 15

Rows keep the September 4 numbering. Status words: WORKING_SCOPED (a real journey has a fresh receipt),
PARTIAL, STUB, UNPROVEN (code exists; no execution), REGRESSED, DOC_STALE (code ahead of docs).

| # | Goal | September 22 reality | Owner (existing / new) |
|---|---|---|---|
| 1 | Cooperative cancellation preserves typed results and cleanup | WORKING_SCOPED: 42/42 native contract at `8525d7055`. New risk: a `TaskHandle` that outlives its runtime can hang because teardown never opens the retirement barrier (auditor-reported, suspected). | native lane; NEW R16 |
| 2 | Root closure drains children/finalizers/obligations | PARTIAL: `#[main]` drains but discards the result and skips the drain on panic; `block_on`, `Runtime` drop and `shutdown_timeout` remain abort-by-drop; `spawn_with_cx` docs promise shutdown cancellation that never happens; `0sd3cp` acceptance (drain outcome in trace/report; handles observe `CancelReason::shutdown()`) not met. | NEW R17 |
| 3 | Stock permits obey obligation admission | PARTIAL, unchanged since 09-05: checked APIs correct; default APIs return untracked success on refusal. | `bi2462.28/.29` (revise) |
| 4 | Cleanup bounds inspectable for stock primitives | PARTIAL: `ResponsivenessRegistry` is a declared table (44 entries, finite ones hard-coded `polls: 1`), consulted by no primitive; its native conformance test has no receipt. | `bi2462.30/.31` |
| 5 | Pipeline/map-reduce execute structured work | PARTIAL: real executors, bounded and drained; `e2e_stream_pipeline` ran 20/21 at `8525d7055`. On the native multi-worker runtime a stage panic yields `Panicked` but also a stage error in the report, and a map error is still reported as `Cancelled` (`04jqgn`). | `bi2462.32/.33`, `04jqgn` |
| 6 | Region heap has a runtime consumer | PARTIAL, unchanged. | `bi2462.39-.41` |
| 7 | Scheduler scaling with fairness | PARTIAL: README's "slot within `limit+1` = 17 steps" is wrong under the default adaptive selector (limit reaches 64); the default-on UCB1 reward reads `RuntimeState::now`, which production never advances, so its deadline/age terms are inert. | NEW R18; sharding beads |
| 8 | Production failures replay in the lab | NOT DELIVERED: production emits no Poll/Wake events, so `ProductionSchedule::from_runtime_trace` yields zero steps; exhausted replay silently falls back; the strict driver is an undeclared file. New `io::replay_session*` code is I/O replay, not schedule capture. | `bi2462.8/.9` (revise); NEW R19 |
| 9 | DPOR explores distinct schedules | PARTIAL: lab forces Lamport clocks, so every cross-task conflicting pair is reported as a race; `estimated_classes` over-counts. | `vemwug`, `bi2462.44/.45`; NEW R19 |
| 10 | Formal claims match executable assumptions | PARTIAL: Lean has 189 theorems, 0 `sorry`, but some are vacuous (holder authority holds for any committer; propagation proves `n < n+1`); TLC e2e is vacuous for two invariants and false-green on skip; no CI job runs either. | NEW R20; `bi2462.37` |
| 11 | HTTP/body/WS/gRPC/H3 against independent peers | PARTIAL: h2spec 147/147 on 09-06 (receipts not retained; six H2 commits since). H2 has DoS/drain gaps (no preface timeout, unbounded `pump_writes`, detached handlers not cancelled on RST, unbounded shutdown wait); H1 streaming responses have no write timeout; native gRPC streaming connect refuses on every native call; gRPC client-/bidi-streaming unimplemented on real transports; QUIC has no Retry, so 16 spoofed Initials exhaust H3 handshake slots. | `bi2462.36`; NEW R21-R23 |
| 12 | Files, databases, telemetry for consumers | PARTIAL / REGRESSED: PostgreSQL cancellation of a query parked on the socket never sends CancelRequest (server keeps running it); MySQL has no TLS and no caching_sha2 full auth, and its KILL-on-drop can never run; Kafka teardown hangs in ~half of CI runs; OTLP `export` always errors so `MultiExporter` cannot compose it; production poll counts are always 0; one `ctrl_c()` call disables default termination for all signals process-wide. Real-server evidence ends 09-07. | NEW R24-R26; `bi2462.19` |
| 13 | Remote handles follow region ownership | PARTIAL: default `spawn_remote` is not region-owned; opt-in `run_remote` is, but a silent peer hangs region close (no deadline/keepalive; uninterruptible close) and the origin never renews leases (30 s default). v0.5.0 shipped two remote defects (V3 reply decode; `RemoteCap` lost across `open_child_region`), fixed on main, unreleased. | `bi2462.16`; NEW R27; NEW R35 patch release |
| 14 | Snapshot distribution survives failed peers | PARTIAL: first runs at `8525d7055`. `distribution_hedge_process` 2/2 and `symbol_service_native` 5/5; `symbol_durable_process` 6/7, where continuation restore fails with `HolderNotLive`. The acceptance scale (4 MiB, symbol loss) is still not met. | `bi2462.10`; G2.2 first execution |
| 15 | Membership drives discovery and revocation | PARTIAL: SWIM still an island; authenticated authority path opt-in and unexecuted. | `bi2462.11/.12` |
| 16 | Supervisor trees restart and escalate | WORKING_SCOPED: `supervision_regression` 6/6 at `8525d7055` (ManagedSupervisor public lab, native and SIGTERM journeys); DOC_STALE in README/rustdoc; new fail-open: a required Permanent child whose dependency is gone is silently never restarted and the report ends `Ok`; named children refused; AppSpec still uses the legacy non-restarting supervisor. | `bi2462.34/.35/.46`; NEW R29 |
| 17 | Secure ATP moves real files with bounded resources | PARTIAL: `atp send` defaults to plaintext unauthenticated TCP; RQ control transcript and NeedMore frames unauthenticated; `e880xo` (P0) has had no implementation since 06-15. | `e880xo`; NEW R30 |
| 18 | ATP SDK and CLI expose the promised workflows | STUB for the tracked API: legacy `AtpSession` methods still `NotImplemented`, the older `crate::atp::sdk` fakes success and its `verify_object` never reads content; a parallel native SDK plus `atpd-live` (~21k lines, no bead for `atpd-live`) moves data but has not executed since 09-19; 13 `asupersync atp` commands refuse with E701. | `bi2462.51-.74`; NEW R31 |
| 19 | ATP performance measured honestly | UNPROVEN/STALE: no re-measure since 09-04; `bi2462.4` closed without HyStart++/BDP credit or a WAN receipt; README quotes only the better WAN path; possible tree_small/bad regression (5.9 s → 32-41 s, different host, uninvestigated); scorecards do not bind the measured binary. | `bi2462.5`, `et48up`; NEW R32 |
| 20 | Browser users run, cancel, ship | REGRESSED packaging: committed JS glue calls wasm exports the committed binary lacks (callbacks throw); Pages workflow omits a newly imported module (next deploy breaks the demo); "GA" label contradicted by the artifact's own `RELEASE_CANDIDATE_NOT_GA_SIGNOFF` and 58-day-stale readiness rows; nothing on npm; no browser engine or browser-core compile in any gate; WebTransport datagram queues unbounded. A real wasm32 executor exists in the core crate but is neither exported nor run. | `94g51y`, `yxwno1`; NEW R33 |
| 21 | Dependency sovereignty loses no capability | STALLED (identical counts since 09-04); supply-chain contract lane red on HEAD (hash-pinned manifest drifted); undocumented `benchmark-adapters` Tokio edge inside core `src/`. | `ir2uf0`/`62jqi3`; NEW R34 |
| 22 | RABS consumes a sound substrate | PARTIAL: §44.1 done; 44.2/44.5 partial; 44.4 not started. | unchanged |
| 23 | Default/stable/feature/platform promises compile | Compile GREEN at `8525d7055` for default and all-features (first fresh evidence in weeks); stable, non-Linux and browser-core remain unproven; no CI. | `bi2462.19-.21`; S1 decision |
| 24 | Release consumers receive proved source | REGRESSED: v0.5.0 carries two remote defects fixed only on main; 0.6.0 is unpublished but documented as released; compatibility policy text covers 0.4.x only; 615 commits since v0.5.0. | `yqlhh7`; NEW R35 |
| 25 | Examples/docs/gates describe reachable behavior | PARTIAL, worse: non-compiling README samples; fake-type macro examples cited as proof; 231 never-compiled src files; feature table covers 26 of 64 features. | `bi2462.37/.38`; NEW R36 |
| 26 | Canonical ATP frames | WORKING_SCOPED (unit). | closed `.42/.43` |
| 27 | AppSpec enacts services and authority | STUB: metadata only; legacy supervisor. | `bi2462.46/.47` |
| 28 | Snapshot restore resumes supported work | PARTIAL, narrow, unexecuted. | `bi2462.48-.50` |
| 29 | Managed QUIC progresses on packets/deadlines | PARTIAL: `.75` closed; `.76` proof open; plus uncapped PATH_CHALLENGE/DATAGRAM queues and no Retry (row 11). | `bi2462.76`; NEW R23 |
| 30 | Remote admission protects peers | PARTIAL: opt-in executors ran 10/10 locally before HEAD; not integrated into `NativeRemoteRuntime`. | `bi2462.77/.78` |
| 31 | NEW: a validation path runs for every landed change | BROKEN (S1/S2). | NEW G1-G3 |
| 32 | NEW: every source file is compiled or deliberately archived | BROKEN: 231 orphan files. | NEW R36 |
| 33 | NEW: the tracker reflects the work | BROKEN (S3). | NEW G4 |

### Bridge order (supersedes the September 15 order where they conflict)

1. **Gate: one validation path for every agent (G1), then pay the execution debt (G2) before new
   feature families land.** New beadless subsystems are paused until their first terminal run exists.
   This is not ceremony: first runs of the September code found shipped defects.
2. **Fix the defects that break headline guarantees or ship to users:** `race!`/`select!` loser
   cancellation (R37), default-path obligation admission (`bi2462.28`), retirement-barrier liveness
   (R16), silent-peer remote hangs and lease renewal (R27), supervisor dependency fail-open (R29),
   process-wide signal takeover (R26a), PostgreSQL cancel (R24), native gRPC connect (R22a), browser
   package integrity (R33a/b), HTTP/2 and HTTP/1 slot/shutdown DoS (R21), QUIC queue caps and handshake
   exhaustion (R23a), ATP plaintext default and legacy fake successes (R30).
3. **Release hygiene:** decide and cut a 0.5.1 carrying the remote fixes, correct the false 0.6.0
   release claim, and state the compatibility boundary for 0.5/0.6 (R35).
4. **Make proof unable to lie:** zero-selection and vacuous-lane fixes, orphan-source disposition,
   README samples compiled as doctests (G3, R36, R38, R20).
5. **Then resume vision work** through the existing pairs (`bi2462.8` replay, `.10-.12` distributed,
   `.51-.74` ATP SDK/CLI, `.39-.41` heap, `.44-.50`), now with honest prerequisites (R19, R31).

### New work packages

Every implementation package names its independent proof; "done" means landed code plus a terminal
receipt with positive selected/passed counts and zero ignored/filtered for the named tests, bound to a
commit SHA. Public API changes stay additive unless the owner approves a break (AGENTS compatibility gate).

- **G1 — OWNER: authorize one validation path for all agents (P0 decision).** Decide whether RCH's
  worker-side cache pruning is acceptable under the no-deletion rule (then `bi2462.81` closes as
  "authorized"), or require the retained-artifact route `bi2462.81` describes. Decide whether GitHub
  Actions stays disabled; if so, README/AGENTS must stop citing CI jobs as enforcement and name the RCH
  lanes instead. Until decided, agents without a path must not land code (G3).
- **G2 — Execution-debt burn-down (P0 epic).** One child per area; each runs the exact targets with the
  features they require, records counts, files one bug per red, and treats a zero-test selection as a
  failure: G2.1 runtime/cx additions (resource bracket, worker readiness, dynamic supervision/services,
  `channel::ack`, JoinSet drain) including the seven lib failures in new modules; G2.2 distributed
  (remote_owned, symbol service, two-process distribution/durability, membership authority/owned/scoped/
  persistent, admission, continuation, PBFT); G2.3 ATP native SDK, `atp-live/1` profile and `atpd-live`
  subprocess suites; G2.4 network (gRPC native streams incl. TLS, H3 live UDP, H3 streaming bodies, h2spec
  rerun at HEAD); G2.5 I/O replay sessions and native journeys; G2.6 browser-core Rust (local executor,
  fetch client) plus wasm32 check; G2.7 data (OTLP sender change, SQLite additions) plus the full
  real-server suite at HEAD.
- **G3 — Make never-run code visible and unmergeable (P1).** Every file-level `#![cfg(feature=…)]` test gets
  a `[[test]] required-features` entry; a census test fails on any gated test file without one; the proof
  wrappers reject zero-selection; the pre-push hook refuses pushes whose touched feature-gated targets were
  not checked (via RCH) with an explicit, logged override. No new signoff artifacts.
- **G4 — Tracker truth reconciliation (P1).** Record landed-but-unrecorded work on its beads, attach
  receipts before closing shipped-unclosed beads, open follow-ups for false-closed beads with unmet
  acceptance, clear stale `blocked`/obsolete P0s, and re-rank: at most a few dozen P0/P1 should remain.

- **R16 — Retirement barrier never strands a join (P1 bug).** Teardown (`RuntimeInner::drop`, scheduler
  shutdown) must open or poison every pending barrier so a `TaskHandle` that outlives its runtime resolves
  `JoinError::Cancelled` as documented; add a census of completion paths that must open the barrier.
  Proof: native test that drops runtime A and joins its handle from runtime B under a timeout; a
  never-waking parked task variant; `try_join`/`is_finished` semantics documented.
- **R17 — Explicit runtime lifecycle drains the root region (P1).** Additive `Runtime` shutdown API that
  cancels and drains the root with a budget and returns a drain report; `#[main]` surfaces its drain result
  and drains on the panic path; `spawn_with_cx` docs corrected; `0sd3cp`'s unmet acceptance (drain outcome
  in trace/report, handles observe `CancelReason::shutdown()`) delivered or re-scoped with the owner.
- **R18 — Scheduler reward uses a real clock; fairness bound stated correctly (P1 bug + doc).** The
  Lyapunov snapshot must read the timer-driver time in production; add a test that the deadline/age terms
  move on the native runtime. Replace README's "limit+1 = 17 steps" with the adaptive worst case and add a
  native test measuring `max_cancel_streak` under the default selector.
- **R19 — Production schedule capture prerequisites for `bi2462.8` (P1).** R19a: opt-in production
  emission of Poll/Wake/CancelAck events with bounded overhead; R19b: declare and review the strict replay
  driver (`production_strict.rs` + `wiring.patch`), exhaustion fails closed; R19c: lab DPOR uses vector
  clocks with per-task identities, and `estimated_classes` becomes a true lower bound. Proofs: a
  multi-thread native capture replayed in the lab with an injected divergence caught; a truncated trace
  rejected; a counterexample for the class estimate.
- **R20 — Formal claims that can fail (P2).** Strengthen or reclassify the vacuous Lean theorems
  (`commit_holder_authority`, `cancel_propagation_bounded`, `cancel_protocol_terminates`) in the coverage
  inventory; make the TLC e2e check obligations and region close and fail (not SKIP) inside proof lanes.
- **R21 — HTTP/2 and HTTP/1 servers bound every wait (P1 bugs).** H2: preface timeout, bounded
  `pump_writes` with force-close race, handlers cancelled on RST, an in-flight admission cap, server-
  generated stream errors counted by the reset limiter, bounded shutdown join (N1-N3). H1: streaming
  response write timeout and bounded error-path flushes (N4-N5; `hw83se` was closed on an unmet fix).
  Proof: slow-reader, partial-preface, rapid-reset and shutdown-under-stall tests on real sockets.
- **R22 — gRPC native truth (P1/P2).** R22a: `NativeStreamEndpoint` admits on the real I/O driver
  capability, not the virtual `IoCap` (same predicate audit for ATP rendezvous); R22b: native
  client-streaming/bidi on real transports and hostname dialing; R22c: `Server::serve` probe is clearly
  labelled and the real serving entry point documented. Proof: native plaintext and TLS dial tests.
- **R23 — QUIC/H3 resource and protocol hardening (P1/P2).** R23a (P1): address validation/Retry for the
  managed endpoint, PATH_CHALLENGE and DATAGRAM caps, DATAGRAM rejected unless negotiated (N6, N10,
  N11); R23b (P2): managed key-update initiation and AES-GCM limit, received MAX_STREAMS honored, idle
  timeout in the UDP driver, client Retry handling, encoder-side parameter validation (N12-N15, N23);
  R23c (P2): one request's finalizer failure must not stop the H3 listener (N7).
- **R24 — PostgreSQL cancellation reaches the server (P1 bug, regression).** Send CancelRequest when a
  query parked on the socket is cancelled; real-server test asserts via `pg_stat_activity` that the backend
  stopped. Also TLS trust options (`sslrootcert`, verify-ca/full) and a handshake timeout (P2).
- **R25 — MySQL authentication, TLS and KILL (P2).** TLS and caching_sha2 full authentication so a cold
  MySQL 8 server works; fix the unsatisfiable KILL-on-drop predicate and bound its join.
- **R26 — Process, signal and observability correctness.** R26a (P1): register only requested signals and
  preserve default dispositions for the rest; R26b (P2): reap dropped still-running children; R26c (P1):
  root-cause the Kafka consumer teardown hang; R26d (P2): production poll counts and a correct
  `find_leaked_obligations`; R26e (P2): OTLP exporter composable in `MultiExporter`; R26f (P2): file poll
  traits and `write_atomic` never block a worker under a SPAWN-restricted context.
- **R27 — Remote liveness bounded by leases (P1, children of `bi2462.16`).** A silent peer after `Accepted`
  cannot hang region close: deadline/keepalive, interruptible close bounded by lease plus drain budget;
  origins renew leases automatically; the server echoes the clamped lease. Proof: a TLS listener that
  accepts then goes silent, driven by `run_remote` inside a closing parent region.
- **R29 — Supervision correctness (P1/P2).** Required dependents whose dependency is unavailable escalate
  or fail instead of being silently dropped (P1); managed supervisors support registered names (P2); lab and
  native agree on panic-path loser drain (P2); README/rustdoc describe ManagedSupervisor.
- **R30 — ATP secure and truthful defaults (P1).** Owner decision on the `atp send` default transport
  (authenticated default with explicit plaintext opt-in versus loud refusal off-loopback); remove fake
  successes and the tautological/false-failing `verify_object` in both legacy SDK surfaces; report
  cancellation as cancellation; fix the literal `./~/.atp` path. Compatibility-preserving where public.
- **R31 — `atpd-live` scope decision and SDK convergence (P1).** Decide whether `atpd-live` is a supported
  product, how it relates to `atpd` and SDK daemon delegation (`bi2462.61`), and whether the native SDK
  replaces the legacy `AtpSession` surface; record it before more parallel surfaces land.
- **R32 — ATP measurement honesty (P2).** Scorecards bind the measured binary SHA; investigate the
  tree_small/bad 5.9 s → 32-41 s result; README quotes both WAN paths; reopen `bi2462.4`'s unmet
  HyStart++/BDP/WAN acceptance as a follow-up.
- **R33 — Browser package integrity (P1).** R33a: rebuild and commit matching glue and wasm, plus a check
  that every glue import exists in the binary; R33b: Pages ships every module `index.js` imports; R33c:
  bounded WebTransport queues; R33d: demote the GA label to what the artifact supports (owner via
  `94g51y`); R33e: browser-core compiled in the validation lanes.
- **R34 — Supply-chain lane and Tokio carve-outs truthful (P2).** Refresh the fingerprint contract through
  its reviewed path; document or relocate the `benchmark-adapters` Tokio edge in core `src/`.
- **R35 — Release truth (P1).** Owner decision on a 0.5.1 patch carrying `7883e09ee`/`479d67ed6`; fix the
  CHANGELOG's false v0.6.0 release label, its empty `[Unreleased]` section and the README version lines
  (the git snippet `version = "0.5.0"` cannot resolve against 0.6.0 main); state the compatibility
  boundary policy for 0.5.x/0.6.x; correct README's "all four Phase 6 gates are live" and CI-job claims
  (16 flamegraph-triggering and 8 unsafe-touching commits since 09-15 produced no flamegraph or proof
  note).
- **R36 — Source and sample hygiene (P2).** Owner disposition for the 231 never-compiled `src/*.rs` files
  (wire, archive outside `src/`, or delete with permission); compile README Rust samples as doctests;
  rewrite the fake-type macro examples against the real API.
- **R37 — `race!`/`select!` losers observe cancellation (P1 bug).** Branches built on the caller's `cx`
  must be cancellable when they lose: additive closure form that hands each branch its child `Cx`, a
  migration note, and detection of the hazardous form; drain-correct `Cx`-level hedge; `timeout!`
  rustdoc corrected. Proof: native current-thread and multi-worker tests with a never-waking caller-cx
  `recv` loser and a long `sleep` loser, each under a wall-clock bound.
- **R39 — Find the real 0.5.0 compatibility break (P1, escaped-defect protocol).** The CHANGELOG blames
  `Outcome`'s conditional `Debug` for a downstream break, but that derive is identical at v0.4.3, so the
  true cause is unknown and an unapproved v0.4.3-surface break may be live in 0.5.0. Diff rustdoc JSON of
  v0.4.3, v0.4.11, v0.5.0 and HEAD; reproduce the consumer failure through the same public API; follow
  AGENTS' escaped-defect protocol (old-red/new-green receipt, census, gap analysis); add a public-surface
  diff lane (the root-export-name map alone cannot detect signature breaks) and repair the red
  `api_surface_map_contract`.
- **R40 — Proof-status freshness time bomb (P1, due 2026-09-23 00:00 UTC).** The two remaining `fresh`
  rows (dated 08-23) exceed the 30-day window tonight, failing `proof_status_snapshot_contract`; demoting
  them trips hard-coded `fresh-rch-pass` assertions in two other contracts (the `bi2462.80` trap, fixed
  only for the native row). Either rerun those lanes on RCH and record honest new receipts, or generalize
  the `.80` demotion fix. Also stop wall-clock-dependent contract tests from turning red by date alone.
- **R38 — Proof lanes that cannot report false green (P2).** `run_raptorq_e2e.sh` rejects zero-test
  scenarios; replace the self-comparing libraptorq differential; replace the `cp`/`mv` ATP journey test;
  fill or unregister hollow WebSocket/TLS/DNS conformance modules; root-cause the four RaptorQ decoder
  golden mismatches before any regeneration.


### Ambition pass 1: kill the test-blindness classes, not just the instances

The defects above were not random. Almost every one survived because the test suite has a structural
blind spot of one of six kinds. Fixing the instances without the classes guarantees recurrence, so each
class gets a mechanical detector and a replacement pattern.

| Class | Instances found on 09-22 | Detector (fails CI-equivalent lanes) | Replacement pattern |
|---|---|---|---|
| B1. Self-waking or caller-measured cancellation tests | `race!`/`select!` drain tests use `Cx::current()` losers; PostgreSQL cancel test measures only client wait time; `pc_03_wait_async_cancel_safe` never cancels | A census keyed by the `ResponsivenessRegistry` entries: every cancel-aware stock primitive must have at least one native test whose waiter is a never-waking parked future and whose assertion observes the *remote/owned side effect* (server backend stopped, waiter queue empty), not just the caller's return | Parked-state witness plus side-effect oracle; this also makes the registry consulted by tests instead of decorative |
| B2. Lab-only proof of native behavior | Panic-path loser drain (lab records a drain that never happened), the frozen production scheduler clock, schedule replay | A lab/native differential harness (new R45): each kernel scenario runs on LabRuntime, native current-thread and native multi-worker; outcome kinds and cleanup counts must agree | Metamorphic relation "same program, different runtime ⇒ same outcome class" |
| B3. Tests that are never selected | Every whole-file feature-gated suite without a `[[test]]` entry; 231 orphan `src/*.rs` files; the `run_raptorq_e2e.sh` 0-test PASS | G3 census plus zero-selection refusal plus the orphan census (R36a) | Registered required-features; ratchet on orphan count |
| B4. Tests that assert text instead of behavior | 274 of 397 contract tests never import the crate; README samples never compiled; hollow conformance modules | Freeze (holding: one contract added since 09-01) and compile README as doctests (R36b) | Behavior-first tests; meta tests excluded from any count used as evidence |
| B5. Goldens and oracles without a failure control | UCB1 "determinism golden" with no frozen values; vacuous Lean theorems; TLC invariants over traces with no obligations | Mutation controls (new R47): for kernel hot spots, a mutant must be killed by the named test before the test counts as proof | Mutation-backed acceptance on R16, R37, R29a, `bi2462.28`, R24, R26a |
| B6. Tests whose verdict depends on the calendar or host | Proof-status freshness contracts (R40); host-dependent benchmark deltas (R32) | "now" and host identity are explicit inputs; freshness is a separate named lane | Deterministic verdicts, with dated evidence judged by an explicit as-of input |

Added packages from this pass:
- **R45 — Lab/native differential harness for kernel semantics (P1).** A table of kernel scenarios (spawn/join,
  race/select with parked losers, quorum, hedge, pipeline, map-reduce, region close with finalizers and
  obligations, panic in winner/loser, cancel before first poll) run on all three runtimes with a comparison of
  terminal outcome kinds, cancellation attributions, finalizer counts and obligation conservation. Divergence
  is a failure. Seeds are logged; native runs repeat N times to expose schedule sensitivity.
- **R46 — Main watchdog as the CI substitute (P0).** Until G1 settles CI, an agent-run loop checks every new
  `main` commit on the authorized path (default check, all-features check, the native cancellation contract,
  and the targeted tests of the touched area), posts a receipt on the owning bead, and on red files a P0 bead
  naming the commit and author identity and pings Agent Mail. It is the only mechanism that also covers
  API-created commits.
- **R47 — Mutation-backed proof for kernel hot spots (P2).** Install `cargo-mutants` on a worker (dev tool,
  not a crate dependency) and run it restricted to `Cx::race_drained`, `Scope::race_all`, the obligation
  mailbox admission path, the retirement barrier, the ManagedSupervisor restart loop and the signal
  dispatcher, against their named tests. Surviving mutants become test gaps with beads.

Upgraded acceptance on existing packages from this pass: R16, R37, R29a, R24, R26a and `bi2462.28/.29` each
require one B1-style never-waking side-effect test and one B5 mutation kill; R19a/R19b require a B2
differential run once capture exists.


### Ambition pass 2: measurable exit, parallel tracks, islands and duplicate surfaces

**Exit criteria for this refresh.** R46 (the main watchdog) records each metric, and each has a number:
- Zero self-declared-uncompiled code commits on `main` for 7 consecutive days. At least 95% of `main` commits
  get a green watchdog receipt within 2 hours.
- All seven G2 areas have receipts; every red from them has a bead with a root-cause verdict.
- Every P1 defect in this refresh (R16, R17, R18a, R21a, R21b, R22a, R23a, R24, R26a, R26c, R27a, R27b, R29a,
  R30b, R33a, R33b, R37, R38b, R39, R40) is closed with old-red plus new-green receipts, or explicitly
  re-prioritized by the owner.
- P0 plus P1 unfinished beads fall to 60 or fewer; in-progress beads untouched for more than 30 days fall
  to 10 or fewer; the count of blocked beads with no blocking edge is 0.
- The orphan-source count never increases (ratchet), and the owner decision R36a is executed.
- Vision rows 1, 2, 3, 13, 16 and 20 reach WORKING_SCOPED with receipts.

**Parallel tracks for the swarm.** Each track has an internal order; tracks do not block each other except
where marked.
- T1 Validation: G1 → R46 → G3 → R33e/R38/R47. Everything else consumes its receipts.
- T2 Kernel: R37 → R37b → R36c; R16; R17; `bi2462.28` → `.29`; R29a → `bi2462.34/.35/.46`; R29c; R18a → R18b; R45.
- T3 Network: R22a (G2.4 old-red first); R21a; R21b; R23a → R23b/R23c; R41a-c.
- T4 Data and process: R26a; R24 → R24b; R26c (needs G2.7 services); R25; R26b/d/e/f.
- T5 Distributed: G2.2 → R27a → R27b → `bi2462.16`; `.10/.11/.77` receipts; R42; R43.
- T6 ATP: G2.3; R31 (owner) → `bi2462.51-.74` re-targeting; R30a (owner) and R30b; R32 → `bi2462.5`.
- T7 Browser: R33a → R33b; R33c; R33d (owner via `94g51y`).
- T8 Release and truth: R40 (due now); R39 → R35a; R35b; R34; R36a (owner) / R36b; R44; G4.

**Islands (new R48).** Four audits independently found public machinery with no runtime consumer: the lab
e-process monitor (created, never fed); conformal calibration unused by oracles; evidence ledger and sheaf
checks used only by tests; SWIM; PBFT; the region heap; the plan rewrite engine; the hardened ATP journal;
`MultiExporter`; `TaskInspector` poll counts; the session-typed remote protocol state machines. An island is
fine when labelled; it is a defect when the README describes it as working. R48 produces a census and a
verdict for each island: wire it, label it experimental, or retire it (with owner permission).

**Duplicate surfaces (new R49).** Parallel surfaces that must each be canonicalized or explicitly deprecated
(deprecation allowed, removal not without owner approval): two ATP SDK sessions (one refusing, one faking
success) plus the native SDK; `atpd` and `atpd-live`; three journal implementations; legacy
`CompiledSupervisor::spawn` and `ManagedSupervisor`; standalone `hedge()`, `Scope::hedge` and the proposed
Cx hedge; `Cx::race*` (drop) and `race_drained` (drain). R31 covers the ATP pieces; R49 covers the runtime
pieces and states the migration story for each pair in README.

**Release gates.** `yqlhh7` gets these concrete gates for the next release: an exact candidate SHA; the
native cancellation contract at that SHA; G2 receipts for any area touched since the last release; the
public-surface diff (R39) against the previous release; downstream canaries; CHANGELOG truth (R35b).


### Ambition pass 3: make the design bible's mathematics check the implementation

The v4 design bible already specifies the right mathematics: obligations as a Petri net/VASS (§8.7), schedules
up to Mazurkiewicz equivalence with optimal DPOR as the target (§3.2, §18), and small-step semantics as the
normative model (§19, `asupersync_v4_formal_semantics.md`). Today these are mostly descriptions or islands.
This pass turns each into a checker that runs against the real runtime, where it would have caught a defect
found on 09-22.

- **R51 — Obligation conservation as an online place invariant (P1).** Per region, maintain the P-invariant
  `reserved = committed + aborted + leaked + live` over the obligation mailbox *and* the runtime table,
  including queued admission credits and generation identity. Enforce it at every mailbox drain and at region
  close: always in lab, and in production behind a cheap debug/opt-in flag (atomic counters; benchmark-gated).
  A refused-after-success reservation (the `bi2462.28` default-path defect) violates the invariant at the
  first drain, so the defect class becomes self-reporting instead of silent. Proof: the invariant fires on
  the planted default-path refusal at 8525d7055 (old-red) and holds after the fix; a property test
  (proptest state machine) generates reserve/commit/abort/cancel/close interleavings on lab and native.
- **R52 — Model-based conformance to the operational semantics (P2).** Encode the normative rules (SPAWN,
  SCHEDULE, COMPLETE-*, CANCEL-REQUEST/ACKNOWLEDGE/DRAIN/FINALIZE, CLOSE-*, RESERVE/COMMIT/ABORT/LEAK) as a
  small pure Rust reference state machine. Replay LabRuntime traces, and native traces once R19a capture
  exists, through it in lockstep: any transition the model forbids is a refinement violation with the exact
  event. This is the practical bridge between the Lean-checked model and the Rust runtime that README
  explicitly says does not exist, and it replaces "the Lean model is proved" with "the runtime is checked
  against the model on every lab run". The model is test-only code; it must not become another island
  (it runs in the default lab test lane).
- **Optimal DPOR as the concrete target for R19c/`bi2462.44`.** Use source-set DPOR with wakeup trees
  (Abdulla, Aronis, Jonsson, Sagonas, 2014) over vector-clock happens-before with per-task identities.
  Validate against exhaustive enumeration of Mazurkiewicz classes on small programs, where each class must be
  explored exactly once. An early stop reports `incomplete`, never "exhaustive".
- **Resource-bounded protocol state (R21a/R23a acceptance upgrade).** Give each connection an explicit
  potential function Φ (buffered bytes + queued control frames + live handlers + pending handshakes) with a
  configured bound. Add a stateful fuzz harness (adversarial frame sequences: rapid reset, PING/PATH_CHALLENGE
  floods, window games, partial prefaces, spoofed Initials) whose oracle asserts `Φ ≤ bound` after every
  step and that shutdown completes. This proves the DoS fixes as a class, not per exploit.
- **Anytime-valid flake verdicts (R26c, NATS flake, any intermittent red).** Instead of "run it N times",
  decide "fixed" with a sequential e-value test (the runtime's own `eprocess` machinery). Accept at α = 0.01
  once the product of per-run likelihood ratios against the observed pre-fix hang rate exceeds 100; reject
  at the first hang. This makes the machinery dogfood itself and bounds the false-"fixed" rate.
- **Mutation score as the evidence weight (R47).** A test counts as proof of a kernel property only if it
  kills the relevant mutants (e.g. delete the barrier open on teardown; skip the RST handler cancel;
  `continue` → escalate). Record survivors as gaps.

None of these add a new public API or a new signoff artifact. Each runs in an existing test lane, and each
has a planted defect it must catch.


### Packages added during refinement (not listed above)

- **R41a-c (P2):** DNS in connect is uncancellable and `connect_timeout` spends its budget on the first
  address; WebSocket `ping_interval` is dead config, the handshake read is unbounded and an extension is
  echoed that cannot be implemented; `DesktopRuntimeProfile` installs `BrowserReactor` on native and reactor
  poll errors are swallowed.
- **R42 (P2):** PBFT src docs claim Byzantine-fault-tolerant safety while view change and checkpoints are
  missing and the deprecated `submit` returns a hardcoded result. **R43 (P3):** restart-durable remote
  idempotency. **R44 (P2):** AGENTS RULE 0.5 cites a file that does not exist.
- **R53 (P2):** data-layer batch (NATS lone-subscriber progress and flake, PostgreSQL LISTEN receive API,
  pool outcome mapping, ambient-`Cx` cancel wakers). **R54 (P2):** our RaptorQ decoder on reference packets
  at K ≥ 2048 in default builds, plus a full Table 2 check. **R55 (P2):** runtime-level `spawn_blocking` has no
  owning region. **R23d (P2):** verify the production handshake applies every peer transport parameter that
  the test-only `apply_peer_transport_parameters` handles.

### Phase execution record (September 22)

- Phase 1 (reality check): ten subsystem audits plus root verification of every high-severity claim, and
  eight pinned RCH lanes: the native contract at `8525d7055` (42/42) and at `021cdecaf` (42/42);
  default and all-features checks (clean, 0 warnings); the full lib suite (23,562/23,602, 17 failures
  classified); a filtered tip re-run (16 failures, the real runtime regression confirmed fixed); the on-ramp
  example (ran). The feature-gated suite lanes (tls/test-internals/http3/remote-service; default-feature
  integration; atp-cli; browser-core; rustfmt) were queued behind these and report into G2.
- First-execution lane F1 (pristine `8525d7055`; `tls,test-internals,http3,remote-service`;
  `--test-threads=1`; hz3). 116 tests ran across 14 of 17 targets: 110 passed, 6 failed, plus 1 hang.
  - Green on their first-ever run: `atp_live_stream` 22/22; `remote_owned_native` 11/11; remote
    queue/priority/admission 10/10; membership authority/owned/scoped 10/10; dynamic supervisor service
    2/2; two-process `distribution_hedge_process` 2/2; 22 of the remote lifecycle contract's 39 tests,
    including the cross-process CLI host and probe.
  - Red: `atp_native_sdk_transfer` 19/20, where the 09-22 writer's shutdown hits a 20 s QUIC handshake
    timeout; `membership_persistent_native` 1 failure, `AttemptTimeout` after a process restart;
    `quic_h3_live_udp` 11/15, where two failures are a test-harness executable-size bound and two are
    request deadlines not attributed to `CancelKind::Deadline`.
  - Hang: `remote_tls_listener_parent_cancellation_interrupts_stalled_handshake` sat at 0% CPU in a
    futex wait for more than 12 minutes, so the lane was cancelled; the targets it did not reach were
    re-queued.
  - A future-incompatibility lint (`recursion_depth_exceeding_limit`, "will become a hard error") fires
    in `symbol_service_native`.
  - Receipts are posted on G2.2/G2.3/G2.4 and R27a. The README's "execution of the new Rust
    regressions remains unverified" for NativeH3Listener is now answered: 11 of 15 green.
- First-execution lane F2 (pristine `8525d7055`, default features).
  - Green: `supervision_regression` 6/6; `dynamic_supervision_native` 2/2 and `resource_bracket_native` 4/4
    (both first runs); `atp_rq_symbol_auth_e2e_contract` 4/4; RaptorQ K=2048 encoder differential 1/1 and
    reference vectors 3/3.
  - Red: `e2e_stream_pipeline` 20/21 (native stage-panic attribution); `browser_ga_final_signoff_contract`
    6/8 and `wasm_supply_chain_controls` 5/10, both exactly as predicted by the browser audit.
- Remaining lanes (pristine `8525d7055`).
  - F1b: the remote lifecycle contract 38/38 with the hanging test skipped; `symbol_service_native` 5/5;
    `worker_readiness_native` 6/6; `symbol_durable_process` 6/7, where continuation restore fails with
    `Lease(Admission(HolderNotLive))`.
  - Contracts with as-of 2026-09-23: the proof-freshness time bomb, the red `api_surface_map_contract` and
    the red supply-chain fingerprint contract are all confirmed by execution.
  - `atpd_live_cli` 33/39: the headline multi-file commit fails on the first allowed send, and child stderr
    is not captured.
  - `asupersync-browser-core` lib 59/60, with one refusal-classification mismatch.
  - `cargo fmt --all --check` fails: 3,425 hunks in 187 files, concentrated in the source-only families.
  - Totals across F1, F1b, F2, the contract lane, F3 and F4: 368 tests ran, 342 passed, 26 failed, plus
    1 hang. Each failure has a receipt on its owning bead.
  - A peer had already landed the fix for R22a (`409a695d8`, citing `bi2462.104`) within 90 minutes of that
    bead's creation.
- Phase 2: this section, written in place.
- Phase 3a: 69 beads created under `bi2462` using the frozen generation instructions and only `br`. 24 existing
  beads received evidence comments (landed-but-unrecorded work, unmet acceptance, new prerequisites), and 27
  dependency/related edges were added.
- Phase 4: three ambition passes (test-blindness classes; exit metrics, tracks, islands, duplicate surfaces;
  online invariants, model-based conformance, optimal DPOR, resource-bounded protocol state, sequential flake
  verdicts, mutation-backed proof), then Phase 3a again: 7 more beads (R45-R49, R51, R52) and acceptance
  upgrades on 13 beads.
- Phase 5: five refinement passes. Pass 1 relaxed nine over-strict blocking edges so that execution-debt,
  watchdog and census work does not wait on owner decisions, added four beads for audit gaps that had been
  missed (R53-R55, R23d), and added scope and test-runner requirements to 25 beads. Pass 2 linked four overlaps
  with open beads (`eeexl1.11`, `eeexl1.10`, `qoir1r`, `43zovx`) instead of duplicating them. Pass 3 confirmed
  71 of the 80 new beads are dependency-ready and the other nine are blocked only by deliberate prerequisites.
  Pass 4 corrected R37's deliberate-failure control and attached the tip receipts. Pass 5 found no further
  bead changes (convergence).
- Validation: `br dep cycles` reports 0 active cycles; `bv --robot-insights --label reality-check-20260922`
  computed its cycle metric and found 0.
- Follow-through on 2026-09-23, under the owner's delegation of the open decisions:
  - R40 (`bi2462.140`): the two expiring rows were demoted to `rerun-required` because their lanes are
    red at HEAD (bi2462.136 drift). The two contracts that hard-coded `fresh-rch-pass` now accept any
    known status. The snapshot contract passes 22/22 after the expiry. A deliberate-failure control
    (demoted row, pristine tests) turns exactly the two edited tests red.
  - R36a (`bi2462.141`): option (d). Nothing moves or is deleted. A census in
    `tests/dormant_e2e_inventory_contract.rs` fails if the top-level orphan count rises above 230, and
    the `e2e_hardening_*` reports carry a banner saying that their checkmarks for orphan files are not
    test results. Wiring valuable orphans into real targets stays open on that bead.

### Created task index (September 22)

| Key | Bead | Type | Priority | Title |
|---|---|---|---|---|
| G1 | `asupersync-bi2462.85` | task | P0 | OWNER: authorize one validation path that every agent (including API-created commits) can use |
| G2 | `asupersync-bi2462.86` | epic | P0 | Execution-debt burn-down: first terminal run of every suite landed without execution since 2026-09-15 |
| G2.1 | `asupersync-bi2462.86.1` | task | P0 | Execution debt: runtime/cx additions (resource bracket, worker readiness, dynamic supervision, channel ack, Jo |
| G2.2 | `asupersync-bi2462.86.2` | task | P0 | Execution debt: distributed suites (remote_owned, symbol service, two-process distribution/durability, members |
| G2.3 | `asupersync-bi2462.86.3` | task | P0 | Execution debt: ATP native SDK, atp-live/1 profile and atpd-live subprocess suites |
| G2.4 | `asupersync-bi2462.86.4` | task | P1 | Execution debt: network suites (gRPC native streams incl. TLS, H3 live UDP, H3 streaming bodies, h2spec rerun  |
| G2.5 | `asupersync-bi2462.86.5` | task | P1 | Execution debt: I/O replay sessions (io::replay_session, replay_group, replay_group_session) and their native  |
| G2.6 | `asupersync-bi2462.86.6` | task | P1 | Execution debt: browser-core Rust (local executor, fetch client) and wasm32 build of the core crate |
| G2.7 | `asupersync-bi2462.86.7` | task | P1 | Execution debt: data layer (OTLP sender change, SQLite additions) and the full real-server suite at HEAD |
| G3 | `asupersync-bi2462.87` | task | P1 | Make never-run code visible and unmergeable: required-features registration census, zero-selection refusal, fe |
| G4 | `asupersync-bi2462.88` | task | P1 | Tracker truth reconciliation after the 2026-09-22 reality check (record landed work, fix false/stale states, r |
| R16 | `asupersync-bi2462.91` | bug | P1 | Retirement barrier can strand TaskHandle join forever when a runtime is torn down before the task completes |
| R17 | `asupersync-bi2462.92` | feature | P1 | Explicit Runtime lifecycle drains the root region; #[main] surfaces its drain result and drains on panic |
| R18a | `asupersync-bi2462.93` | bug | P1 | Default-on UCB1/Lyapunov scheduler reward reads RuntimeState::now, which production never advances |
| R18b | `asupersync-bi2462.94` | task | P2 | State the real cancel-preemption fairness bound under the default adaptive selector and measure it on native |
| R19a | `asupersync-bi2462.95` | feature | P1 | Opt-in production emission of Poll/Wake/CancelAck trace events so production schedules can be captured |
| R19b | `asupersync-bi2462.96` | task | P1 | Wire (or retire with owner approval) the fail-closed production replay driver; replay exhaustion must not sile |
| R19c | `asupersync-bi2462.97` | bug | P2 | DPOR race detection degenerate under the lab's forced Lamport clocks; estimated_classes over-counts |
| R20 | `asupersync-bi2462.98` | task | P2 | Formal claims that can fail: strengthen or reclassify vacuous Lean theorems; TLC e2e checks real invariants an |
| R21a | `asupersync-bi2462.102` | bug | P1 | HTTP/2 listener: unbounded preface read and pump_writes, handlers orphaned on RST (Rapid-Reset amplification), |
| R21b | `asupersync-bi2462.103` | bug | P1 | HTTP/1 streaming responses and buffered error-path flushes have no write timeout (slot pinned, shutdown join h |
| R22a | `asupersync-bi2462.104` | bug | P1 | Native gRPC streaming connect_tcp/connect_tls always refuse on the native runtime (wrong capability predicate  |
| R22b | `asupersync-bi2462.105` | feature | P2 | gRPC client-streaming and bidi on real transports; Channel dials hostnames |
| R22c | `asupersync-bi2462.106` | docs | P3 | grpc::Server::serve is a legacy probe that binds and returns Ok without serving; make the real serving entry p |
| R23a | `asupersync-bi2462.107` | bug | P1 | QUIC/H3 remote resource exhaustion: no Retry/address validation, uncapped PATH_CHALLENGE queue, un-negotiated  |
| R23b | `asupersync-bi2462.108` | bug | P2 | QUIC protocol correctness gaps: managed key update/AES-GCM limit, MAX_STREAMS ignored, UDP-driver idle timeout |
| R23c | `asupersync-bi2462.109` | bug | P2 | One request's finalizer/cleanup failure stops the whole NativeH3Listener for every peer |
| R23d | `asupersync-bi2462.157` | bug | P2 | QUIC: verify production applies every peer transport parameter that apply_peer_transport_parameters handles (D |
| R24 | `asupersync-bi2462.110` | bug | P1 | PostgreSQL: cancelling a query parked on the socket never sends CancelRequest (server keeps executing and hold |
| R24b | `asupersync-bi2462.111` | task | P2 | PostgreSQL TLS trust options (sslrootcert, verify-ca/verify-full) and a TLS handshake timeout |
| R25 | `asupersync-bi2462.112` | feature | P2 | MySQL: TLS, caching_sha2 full authentication (cold MySQL 8 login), working KILL-on-drop, less brittle SQL heur |
| R26a | `asupersync-bi2462.113` | bug | P1 | First ctrl_c()/signal() call installs handlers for all ten signals, disabling default termination process-wide |
| R26b | `asupersync-bi2462.114` | bug | P2 | Dropped still-running child processes without kill_on_drop become unreaped zombies; wait_async cancel path unt |
| R26c | `asupersync-bi2462.115` | bug | P1 | Kafka consumer teardown hangs in about half of CI runs after the test body passes |
| R26d | `asupersync-bi2462.116` | bug | P2 | Observability truth: production poll counts always 0; find_leaked_obligations reports healthy obligations and  |
| R26e | `asupersync-bi2462.117` | bug | P2 | OTLP exporters cannot compose in MultiExporter (export always errors); MultiExporter has no production caller |
| R26f | `asupersync-bi2462.118` | bug | P2 | File poll traits and write_atomic block an async worker when the Cx lacks SPAWN or no blocking pool exists |
| R27a | `asupersync-bi2462.122` | bug | P1 | Remote: a silent peer after Accepted hangs region close (no deadline/keepalive; uninterruptible RemoteHandle c |
| R27b | `asupersync-bi2462.123` | bug | P1 | Remote origins never renew leases; any native remote computation over 30 s ends LeaseExpired |
| R29a | `asupersync-bi2462.99` | bug | P1 | ManagedSupervisor silently never restarts a required child whose dependency is unavailable (report ends Ok) |
| R29b | `asupersync-bi2462.100` | feature | P2 | ManagedSupervisor supports registered (named) children |
| R29c | `asupersync-bi2462.101` | bug | P2 | Lab and native disagree on panic-path loser drain in Scope::race/race_all/hedge (lab records a drain that did  |
| R30a | `asupersync-bi2462.126` | task | P1 | ATP: decide and implement secure defaults (atp send defaults to plaintext unauthenticated TCP) |
| R30b | `asupersync-bi2462.127` | bug | P1 | ATP legacy SDK surfaces fake success and give false integrity verdicts (send_object no I/O, verify_object taut |
| R30c | `asupersync-bi2462.128` | bug | P2 | asupersync atp serve writes to a literal ./~/.atp/inbox (no tilde expansion) |
| R31 | `asupersync-bi2462.129` | task | P1 | ATP: decide the canonical SDK/daemon surface (legacy AtpSession vs native SDK vs atpd-live) before more parall |
| R32 | `asupersync-bi2462.130` | task | P2 | ATP measurement honesty: bind scorecards to the measured binary, investigate tree_small/bad 5.9s→32-41s, quote |
| R33a | `asupersync-bi2462.131` | bug | P1 | Browser: committed JS glue calls wasm exports the committed binary does not have (callbacks throw TypeError) |
| R33b | `asupersync-bi2462.132` | bug | P1 | Browser: Pages workflow does not ship webtransport-streams.js, which index.js now imports (next deploy breaks  |
| R33c | `asupersync-bi2462.133` | bug | P2 | Browser WebTransport datagram inbox and pending-write queues are unbounded |
| R33d | `asupersync-bi2462.134` | docs | P1 | Browser: the README "GA" label contradicts its own signoff artifact and 58-day-stale readiness rows; demote to |
| R33e | `asupersync-bi2462.135` | task | P2 | Browser: compile and test asupersync-browser-core and the wasm32 builds in the validation lanes |
| R34 | `asupersync-bi2462.136` | task | P2 | Supply-chain contract lane red on HEAD; undocumented Tokio edge in core src via benchmark-adapters |
| R35a | `asupersync-bi2462.137` | task | P1 | Release decision: publish a 0.5.1 carrying the remote defects fixed only on main (V3 reply decode, RemoteCap a |
| R35b | `asupersync-bi2462.138` | docs | P1 | Release truth: CHANGELOG labels unpublished v0.6.0 a "Release"; README version lines and the git snippet do no |
| R36a | `asupersync-bi2462.141` | task | P2 | OWNER: disposition for 231 never-compiled top-level src/*.rs files (~257k lines, 225 real_*_e2e_tests.rs) |
| R36b | `asupersync-bi2462.142` | task | P2 | Compile README Rust samples as doctests; fix the ones that do not compile against current signatures |
| R36c | `asupersync-bi2462.143` | task | P2 | Rewrite fake-type macro examples cited as proof (macros_basic/nested/race use fake Cx/Scope and drop futures u |
| R37 | `asupersync-bi2462.89` | bug | P1 | race!/select! losers built on the caller's cx never observe loser cancellation (drain hangs or stalls) |
| R37b | `asupersync-bi2462.90` | task | P2 | Drain-correct hedge usable from a real runtime task; timeout! rustdoc no longer claims drain |
| R38 | `asupersync-bi2462.144` | task | P2 | Proof lanes that cannot report false green (zero-test PASS, self-comparing differential, cp/mv journey, hollow |
| R38b | `asupersync-bi2462.145` | bug | P1 | RaptorQ decoder golden-transcript mismatches (4 lib tests) in a module unchanged since 09-08: root-cause befor |
| R39 | `asupersync-bi2462.139` | bug | P1 | Escaped defect: identify the real 0.5.0 public-API/behavior break (CHANGELOG blames an unchanged Outcome Debug |
| R40 | `asupersync-bi2462.140` | bug | P1 | Proof-status freshness time bomb: two fresh rows expire 2026-09-23 00:00 UTC; demotion trips hard-coded fresh- |
| R41a | `asupersync-bi2462.119` | bug | P2 | DNS in connect is uncancellable and untimed; connect_timeout spends its whole budget on the first address |
| R41b | `asupersync-bi2462.120` | bug | P2 | WebSocket ping_interval is dead config (30 s default never read); client handshake response read has no timeou |
| R41c | `asupersync-bi2462.121` | bug | P2 | Reactor fail-open: DesktopRuntimeProfile installs BrowserReactor on native (sockets park forever); reactor pol |
| R42 | `asupersync-bi2462.124` | docs | P2 | PBFT: src docs claim Byzantine-fault-tolerant safety; exported deprecated submit returns hardcoded "consensus  |
| R43 | `asupersync-bi2462.125` | feature | P3 | Restart-durable remote idempotency (dedup survives service restart) |
| R44 | `asupersync-bi2462.146` | docs | P2 | AGENTS.md RULE 0.5 cites /data/projects/AGENTS.md, which does not exist |
| R45 | `asupersync-bi2462.148` | task | P1 | Lab/native differential harness for kernel semantics (same program, three runtimes, same outcome class) |
| R46 | `asupersync-bi2462.147` | task | P0 | Main watchdog: every new main commit gets an authorized-path check and targeted tests; red files a P0 naming c |
| R47 | `asupersync-bi2462.149` | task | P2 | Mutation-backed proof for kernel hot spots (cargo-mutants restricted to named functions and their tests) |
| R48 | `asupersync-bi2462.150` | task | P2 | Island census: public machinery with no runtime consumer — wire, label experimental, or retire (with owner per |
| R49 | `asupersync-bi2462.151` | task | P2 | Canonicalize duplicate runtime surfaces (supervisor spawn vs managed, hedge variants, race vs race_drained) wi |
| R51 | `asupersync-bi2462.152` | feature | P1 | Obligation conservation as an online place invariant (reserved = committed + aborted + leaked + live) in lab a |
| R52 | `asupersync-bi2462.153` | task | P2 | Model-based conformance: executable reference model of the small-step semantics checked against lab (and captu |
| R53 | `asupersync-bi2462.154` | bug | P2 | Data-layer correctness batch: NATS Subscription::next socket reads, PostgreSQL LISTEN receive API, DB pool out |
| R54 | `asupersync-bi2462.155` | task | P2 | RaptorQ: prove our decoder on reference-encoder packets at K ≥ 2048 in default builds (and fix the gated/ignor |
| R55 | `asupersync-bi2462.156` | bug | P2 | Runtime-level spawn_blocking work has no owning region (outside structured concurrency) |

---

*The September 15 and September 4 sections below are retained as history. Where they conflict
with the September 22 section above, the September 22 section governs.*

## September 15 assessment: implementation ahead of validated delivery

**Verdict: substantial runtime implementation and a published 0.5.0 release;
the complete native, distributed, browser, and performance vision remains
partial. Current main is not established as release-ready by this assessment.**
The September 4 work packages below remain the implementation map, except where
this update corrects current state or execution policy. No GitHub Actions are
authorized: all release validation uses the user-required RCH/DSR route. Preserve
public APIs and behavior; neither pre-1.0 status nor an old plan authorizes breaks.

### Assessment basis and limits

- Read AGENTS.md (1,393 lines) and README.md (2,545 lines) completely, plus the
  complete core v4 plan. Revisited the existing bridge plan, formal posture,
  testing guidance, proof artifacts, selected implementation paths and existing
  task descriptions. This refresh is not a new exhaustive line-by-line audit of
  every auxiliary plan/specification or every runtime module. The broader
  September 4 archaeology is historical context, not fresh execution evidence.
- Source checkpoint: `c506c04d6b37c861fb794fa6ef44cdb49d60efbb`. Shared main also
  had uncommitted QUIC transport/UDP and audit-index changes. This is a moving
  shared tree, not an immutable tested candidate.
- Fresh anonymous GitHub/crates.io API checks: v0.5.0 is the latest release,
  published September 12; GitHub points at
  `78b64636e99fea4ea2d868096576021dd3b8e519` with 11 assets. crates.io reports
  0.5.0 unyanked. No open GitHub issues/PRs were returned. These metadata checks
  do not revalidate downloaded binaries, signatures, platform execution or all
  nine published crates. Recent fixes on main are not thereby shipped.
- Initial export census, corroborated by BV: 434 open, 153 in progress, 31
  blocked = 618 unfinished; 11,186 closed and 906 tombstones. There were 57
  non-closed bugs, including three P0s. Counts are not progress percentages.
  This refresh adds one bug and one prerequisite task, so those initial counts
  are intentionally not a claim about the final live tracker.
- CASS release search timed out after 20 seconds. Current source, tracker,
  existing bridge history and fresh registry metadata supply the assessment;
  no successful CASS retrieval is claimed.
- **No fresh Rust build, native test, application E2E, benchmark or Lean build
  ran in this refresh.** Installed RCH 2.0.0 (`3289f5e4e977`) still generates
  automatic scratch/cache deletion in `rch/src/transfer.rs:247` of the RCH
  project. That conflicts with the explicit no-deletion rule. This is an
  execution-policy blocker, not evidence that Asupersync failed compilation.
  No local Cargo fallback is authorized.

### Current vision-to-delivery crosswalk

Here IMPLEMENTED/UNPROVEN means real source exists but this refresh did not
execute the required current-source proof. PARTIAL means the promised workflow
still has a concrete implementation or integration gap. A narrower documented
boundary is not automatically a defect or completion of the broader goal.

| Goal | Current reality and remaining acceptance | Existing work |
|---|---|---|
| Owned tasks, cancellation, region drain | IMPLEMENTED/UNPROVEN at current main. Keep native parked cancellation, exact outcome, callback reentrancy, finalizer and obligation accounting tests first. Three P0 bug tasks remain nonterminal. | `909482`, `runtime-cancel-waker-outer-lock-118ayd`, `bi2462.28/.29`, bug campaign |
| Cancel-correct composition | Scoped pipeline and executing map-reduce now exist; the old "folds only" diagnosis is obsolete. Error attribution fixes and native/public journey proof remain. | `bi2462.32/.33`, `04jqgn` |
| Supervision | `ManagedSupervisor::run/spawn` executes a real region-owned controller; it is no longer correct to say no live controller exists. Native generation/finalizer/signal proof and broader dynamic integration remain separate. | `bi2462.34/.35`, OTP completeness |
| Region allocation | Generation-safe heap machinery is real; runtime-owned placement and workload benefit still require the existing design/implementation/test sequence. | `bi2462.39/.40/.41` |
| Production-to-lab replay | PARTIAL. Seed replay and trace tooling exist; full production capture, fail-closed replay exhaustion and exact alternative prefixes remain open. Default production adaptation versus fixed lab policy needs explicit trace coverage. | `bi2462.8/.9/.44/.45`, `ro6zzy`, `vemwug` |
| Formal guarantees | Six abstract core invariants are represented in Lean; this is not proof of all production Rust, adapters, protocols or arbitrary-future termination. | Existing formal/refinement lanes; `bi2462.37/.38` |
| Native network/server stack | Real reactor, HTTP and QUIC code exists. External H2 conformance, QUIC close/handshake/partial-send behavior and non-Linux execution are still material gates. | `bi2462.36/.76`, `kixe4i`, `nys7lr`, `x2r9zf`, `y1jsbw` |
| Data clients and telemetry | Real clients exist, but current service integration and sparse-feature consumer proof are not supplied by metadata contracts. Preserve typed SQLite diagnostics and bounded resource/cancellation behavior. | `bi2462.19`, `if3ji9`, `p1aa7g`, existing service tasks |
| Distributed ownership and recovery | mTLS named computation transport is a real scoped capability. Snapshot transport, membership generations, region-owned remote leases, per-peer admission and supported continuation restore remain separate unfinished work. | `bi2462.10/.11/.12/.16/.48-.50/.77/.78` |
| ATP native transfer | Real data plane; complete RQ control authentication, resync reliability, incremental efficiency and comparable encrypted/WAN benchmarks remain. Symbol authentication is not transcript authentication. | `e880xo`, `2qas9c`, `sizeku`, `bi2462.5` |
| ATP SDK/CLI | PARTIAL. SDK `send_object` constructs a local actor/handle without sending to a peer; `sync_tree` explicitly refuses. Native CLI transfer capability cannot establish SDK completion. | `bi2462.51-.74` |
| Browser Edition | JS/host-backed boundary and handle ledger exist. Package-integrity status does not establish a Rust-future executor, fresh browser-engine acceptance or npm delivery. Retained `asupersync-wasm` is explicitly a scaffold. | `94g51y`, `yxwno1`, browser storage/stream bugs |
| Platform/default/stable profiles | UNPROVEN as an aggregate. Workspace integration feature unification cannot stand in for independently resolved default production consumers; non-Linux failures require current reproduction. | `z2kt29`, `bi2462.19-.21`, `gxv3dy`, stable lane |
| Performance | UNPROVEN for recent fixes. Dated ATP comparisons include both wins and losses; new congestion/waker changes need paired measurements, not extrapolation. | `8ykza1`, scheduler performance work, `nys7lr`, `bi2462.5` |
| Shipped consumer compatibility | v0.5.0 is publicly listed. Main-only fixes, updated dependency versions and successful metadata checks do not prove downstream applications or a new release. | `nmg80j` consumer migration, `yqlhh7` release gate |

### Concrete new findings and coverage

1. **Expired evidence and an obstructed demotion path:** the snapshot has 37
   claim rows: 27 rerun-required, seven blocked, three labelled fresh. Its native
   cancellation row is dated August 12: 34 days old against a 30-day limit.
   `fresh_claim_evidence_has_a_bounded_structured_date` rejects that date, while
   `native_cancellation_receipt_is_attributed_only_to_its_focused_claim` requires
   the old fresh status and exact old job/count/durations. This is a static
   diagnosis of a deterministic stale-date failure, not an executed Rust RED.
   New bug `bi2462.80` separates historical provenance from current freshness;
   it must not fabricate a rerun, change the clock or discard the old receipt.
2. **Executable validation prerequisite lacked a bounded owner task:** the bug
   campaign already named the no-deletion-safe RCH requirement, but it was only
   a checklist item. New P0 task `bi2462.81` supplies installed-capability,
   lifecycle-retention and native-canary acceptance. It does not duplicate the
   runtime bugs or authorize changes to another agent's work.
3. **Older acceptance text points at forbidden Actions:** `yqlhh7` still names
   publish.yml/workflow_dispatch as the enforcement route. Its source/package/
   lock/profile/terminal-result predicate remains valuable, but must be executed
   by the authorized DSR/RCH release path. Correct this in the existing bead.
4. **Existing tasks cover the major product gaps:** preserve the SDK, replay,
   distributed, browser, heap and platform implementation/proof pairs. No new
   umbrella program is needed. This sampled crosswalk does not prove that every
   auxiliary aspiration has a bead; do not claim complete corpus coverage.

### Bridge order and review refinements

**First: restore trustworthy execution.** Resolve `bi2462.81`; repair honest
freshness handling under `.80`; rerun the native cancellation canary and smallest
prepared regressions on identified source. Code diagnosis can continue while
blocked, but another source-only fix is not a validation milestone. Keep one
coordinated remote build lane and retained first-failure logs.

**Second: close safety defects and consumer regressions.** Prioritize the three
P0s, callback-under-lock/panic fanout, admission bypass, unsent QUIC ownership and
database/browser cancellation or quota bugs. Lift compiler blockers needed to
test those repairs. Every hot-path change gets comparable pre/post measurements;
every affected public API gets an independent downstream canary. Do not close
the 52-consumer migration merely because manifests and lockfiles were updated.

**Third: complete integrated user journeys.** Reuse existing pairs to demonstrate
native root/supervisor drain; production failure capture and lab reproduction;
authenticated ATP SDK two-process transfer, interruption and resume; remote
region ownership under partition and lease expiry; then platform/browser lanes.
An absent-peer SDK test must not pass because a local handle was constructed.
Each journey records admitted work, terminal outcomes, byte/resource bounds and
cleanup, with deliberate negative controls and secrets redacted.

**Fourth: promote an exact candidate.** DSR and RCH only; bind source, lockfile,
toolchain, targets/features, actual package bytes, required native/service/
platform tests, compatibility and performance evidence before publication.
Reject missing, stale, skipped, zero-test, failed and mismatched evidence.
Published download/signature/checksum and consumer smoke checks follow upload.
A focused bug-fix release need not wait for every research extension, but cannot
claim unsupported capabilities or bypass required release gates.

Two deepening passes improved the plan: (1) replace isolated feature completion
with causal public-user journeys; (2) add fault composition at cancellation,
backpressure, authentication, generation replacement and lease boundaries.
Four refinement checks retained distinct concerns: implementation versus proof
coverage; API/wire and ownership preservation; unit/native/process negative
controls and performance comparability; acyclic dependencies and publication
provenance. These checks do not constitute an exhaustive review of all 618
unfinished tasks. Existing implementation/proof pairs remain intact; no feature
is closed by relabelling it, no arbitrary schedule/size target is invented, and
no document/test-count reduction substitutes for product progress.

The pre-update graph check reported zero active cycles; BV found 225 actionable
items and ranked scheduler sharding, SDK admission and production replay highest.
Those graph scores do not override the safety and validation prerequisites above.
The assessment/plan phase can be delivered now; the skill's fresh execution and
whole-project acceptance phases remain blocked or unfinished as stated.

## Current assessment and execution plan

**Verdict: substantial working runtime, incomplete end-to-end vision.** The
kernel, transports, and protocol clients contain real implementations. Recent
root draining, channel obligation registration, production trace projection,
platform repairs, and real-server CI wiring are substantive progress. They do
not establish complete production replay, distributed structured concurrency,
Browser Edition scheduling, universal cleanup bounds, or an aggregate green
release. Finishing the pre-existing backlog would still leave uncovered goals
and several incorrectly specified acceptance criteria.

This refresh governs execution. Sections 0–15 below preserve the September 1
baseline for comparison, **not executable marching orders**. In particular,
their deletion quotas, branch/PR examples, automatic dependency removals,
warning-only API breaks, default-state flip, and relabel-as-feature-completion
alternatives are superseded. No deletion, feature removal, public compatibility
break, or owner decision is authorized by this assessment. Work stays on shared
`main` with exact reservations. Existing passing implementations are retained.

### Evidence and scope

- Root read the complete AGENTS.md and README.md, core v4 plan, existing bridge
  plan, and testing guides. Three read-only archaeology lanes read the formal,
  distributed, browser/server/ATP, dependency, and RABS plans and specifications
  in full, then traced implementation and test call sites. RABS is a separate
  build-system design: its CAS, action cache, and build scheduler are not missing
  Asupersync runtime features. Authored plan/spec/design documents were included;
  deliberately stale fixtures are test inputs, not competing specifications.
- Initial source baseline: `4d1981015cd496b42e6dca90a98443ecc52343d4`.
  Shared `main` subsequently advanced to `b442149fcb6ee2e989e5fc02d7b814566e1d62fc`.
  Findings are static source observations unless a specific execution is cited.
  A source file, closed bead, compiled target, model test, admission receipt, and
  terminal native test are different evidence classes.
- Fresh strict-remote proof on the initial baseline: installed RCH supported
  `--base`, `--clean-overlay`, `--overlay-path`, and `--no-overlay`; the native
  `runtime_abort_vs_cancel_semantics_audit` executed on `hz3`, **34 passed,
  0 failed, 0 ignored, 0 filtered**, exit 0 at 2026-09-04 21:53:38 UTC.
  Log: `/tmp/asupersync-reality-native-20260904.log`. This proves the selected
  native parked-task cancellation contract, not subsequent commits or the whole
  runtime. The deliberate panic sentinel is an expected test input.
- Actual application runs on the same baseline also exited 0 remotely:
  `onramp_level0` printed `hello from asupersync` at 22:00:17 UTC;
  `onramp_level3` completed at 22:08:46 UTC. Logs are
  `/tmp/asupersync-reality-onramp0-20260904.log` and
  `/tmp/asupersync-reality-onramp3-20260904.log`. Level 3 currently injects a
  manual RuntimeState obligation and forces a closed region; it proves that
  illustrative assertion, not the new automatic-permit admission requirement.
- Inspected GitHub CI run `33908913396`, source
  `ead00ca8b4f3920e1802939a9204fd712f99ea34`,
  has actual failures, not merely a dispatch problem: Check/no-mock, lint,
  Linux/Windows tests, full Lean profile, and additional gates. `lake build` and
  TLC passed. Real-server logs show PostgreSQL, MySQL, Redis, NATS, and JetStream
  successes and the intended wrong-password refusal; Kafka times out without a
  terminal suite result. The success-filtered CI API returned zero runs. Later
  pending/cancelled runs are not evidence that these failures remain at HEAD or
  have been fixed. Reproduce each against the revision being promoted.
  At final refresh, CI `33925726681` on `583c44e51cb52c90afc967e4afe29571ca165d74`
  was pending; the separate parity-dashboard drift run `33925726676` had failed.
  The earlier `b442149f` CI run was canceled. None supplies an aggregate green
  result for the completed assessment or a release candidate.
- Shipped: crates.io `0.4.10`, published 2026-09-01 19:08:29 UTC, checksum
  `7e8b505d6aadb778c9c4b0ae174966641f11d578d253b7786f2407b17d5045ec`.
  The release-train bead records its source tag at `997e8d116ae864789f2cb47be90bfd4be5985c4f`.
  GitHub Releases still lists `v0.4.9` as latest. September 4 runtime changes are
  source progress, not a new published crate. Browser package integrity is not
  proof of a running Rust-future scheduler or a current browser-engine run.
- Initial `br` inventory: 11,103 closed, 376 open, 142 in progress, 31 blocked;
  549 unfinished. `bv` found 228 actionable. These are inventory counts, not a
  completion percentage. Deduplication searched the full titles/descriptions/
  notes/acceptance of unfinished issues and inspected relevant closed issues.

### Vision checklist and gap coverage

`PARTIAL` means meaningful implementation with remaining scope; `UNPROVEN`
means the stated claim lacks adequate execution evidence here; `STUB` means
the named public path deliberately refuses or does no requested work.
`WORKING_SCOPED` is reserved for an actual exercised journey. `NO_BEAD` records
coverage before this refresh and is resolved by the new tasks below.

| Goal and measuring stick | Reality and concrete remaining gap | Execution owner |
|---|---|---|
| 1. Cooperative cancellation preserves typed results and cleanup (README §§Cancellation; AGENTS native contract) | WORKING_SCOPED: fresh 34-case native audit; arbitrary non-cooperative code remains outside bounds | Keep native contract first in every runtime-changing lane |
| 2. Root closure drains children/finalizers/obligations (v4 §§6–9) | PARTIAL: explicit root drain and entry macros landed; `block_on`/explicit Runtime Drop retain compatibility; teardown timeout is not quiescence | Existing `0sd3cp` implementation retained; obligation and remote follow-through below |
| 3. Stock permits obey runtime obligation admission (v4 §8) | PARTIAL: channel gateway exists; it returns tickets before `create_obligation` can reject limits/closed regions; refused posts only increment a counter | NEW R1 admission + R1T tests; existing `cv5sqe`, `bi2462.15/.16/.17` |
| 4. Cleanup bounds are inspectable for stock primitives (v4 §7.6; README:249) | PARTIAL / NO_BEAD: no complete primitive responsiveness registry; fairness alone cannot bound arbitrary futures | NEW R2 bounds + R2T tests |
| 5. Pipeline/map-reduce execute structured work (v4 §12) | PARTIAL / NO_BEAD: modules reduce already-collected outcomes; no stage executor/backpressure or spawned map phase | NEW R3 execution + R3T tests; retain existing folds |
| 6. Region allocation has a real runtime consumer (v4 §10) | PARTIAL / NO_BEAD: generation-safe heap/RRef exist; observed heap allocations are examples/tests, not task placement | NEW R4 design, implementation, and lifetime/performance tests |
| 7. Scheduler scaling preserves fairness and cancellation (v4 §11) | PARTIAL / UNPROVEN: unified remains default; current scheduler work is benchmark-gated; a lab policy is not native parallel proof | `sched-hot-path-perf-bt4y5f`, `m9wsza`, their existing benchmark/test children |
| 8. Production failures replay locally (v4 §18) | PARTIAL: projection/driver landed; end-to-end production capture absent; exhausted replay falls back to normal scheduling | Strengthen `bi2462.8`, then `.9`; retain `.6/.7` work |
| 9. DPOR explores causally distinct schedules (v4 §18) | PARTIAL: clock merge exists; seed derivation does not force an exact alternative prefix or prove completeness | NEW R11/R11T; verify original `vemwug` scope separately; preserve `lab-dx-v2-n2v2fi.7` forensic journey |
| 10. Formal claims match executable assumptions (formal semantics §§6,8) | PARTIAL: Lean model/TLC lanes exist; fairness-only termination and exact lab-refinement wording overclaim | NEW R9 reconciliation; actual proof extension remains separate from wording |
| 11. HTTP/body/WS/gRPC/H3 work against independent peers (README network sections) | PARTIAL: real listeners and streaming paths exist; external h2spec result absent, several protocol/CI gates red | Existing `server-stack-hardening-eeexl1`; NEW R8 external HTTP/2 proof |
| 12. File/database clients and telemetry work for consumers (README IO/data) | PARTIAL: blocking/file/client/exporter implementations exist; five real service families ran successfully in inspected CI, Kafka did not terminate | `bi2462.19`, existing data/OTLP/Kafka children; no duplicate service harness |
| 13. Remote handles follow region ownership (v4 §8.4/§16) | PARTIAL: real mTLS named-computation transport; parent region does not yet own every remote lease/drain | Strengthen `bi2462.16`; preserve strict V1–V3 wire |
| 14. Snapshot distribution survives failed peers (v4 §16) | PARTIAL: encode/assign/recover model; only test-double DistributorTransport; sequential waits ignore timeout/concurrency knobs | Strengthen `bi2462.10`, native two-process faults and bounds |
| 15. Membership drives discovery and lease revocation (v4 §16) | PARTIAL: lease-reactor logic is called by manager sync; production orchestration and incarnation-aware rejoin remain | Correct `bi2462.11`, integrate in `.12` |
| 16. Supervisor trees restart and escalate (v4 §14/AppSpec) | PARTIAL / NO_BEAD prerequisite: per-actor loops exist; compiled tree driver missing; dynamic-child bead assumes a running supervisor | NEW R5 driver + R5T; then `dist-otp-completeness-8y37kz.2` |
| 17. Secure ATP moves real files with bounded resources (ATP architecture) | PARTIAL: native transfer exists; WAN performance, bounded memory, incremental/multi-donor behavior still have open acceptance | Existing `bi2462.5`, ATP data-plane/bonding/RaptorQ roots and children |
| 18. ATP SDK and CLI expose the promised workflows (ATP CLI/architecture) | STUB / NO_BEAD: closed SDK/CLI feature tasks coexist with explicit NotImplemented send/receive/resume/cancel/stream and sync/mirror/share/watch paths | NEW R6 SDK + R6T; R7 CLI + R7T; do not reopen the successful fake-success refusal fix |
| 19. ATP performance promises are measured and mathematically justified (ATP adaptive/matrix specs) | UNPROVEN in this audit: no fresh benchmark; adaptive regret example is vacuous at its given horizon; dynamic-reset claim lacks its stated theorem | Existing `j91wza`, `bi2462.5`, adaptive-control and benchmark children |
| 20. Browser users run, cancel, and ship supported workloads (browser plan/WASM) | PARTIAL: shipped ABI manages handles; it does not itself poll Rust futures; browser-engine/package publication freshness missing | Existing decision `94g51y` and publication `yxwno1`; retain feature goal until owner chooses |
| 21. Dependency sovereignty loses no capability (dependency plan/ADRs) | PARTIAL: KEEP/additive decisions and substantial owned components; old removal paragraphs conflict with current parity-gated DAG | `ir2uf0` and existing Rev-5 children; NEW R9 doc reconciliation |
| 22. RABS can consume a sound generic substrate (RABS master plan §44) | PARTIAL / external acceptance: ATP framing, managed QUIC, backpressure, timer regression matter; CAS/action/build ownership belongs to RABS | R10/R10T, R14/R14T, R15/R15T; retain existing nested-timer test; RABS owner runs adapter acceptance |
| 23. Default, stable, feature and platform promises compile independently (AGENTS profiles) | UNPROVEN as an aggregate; integration dev-dep cycle contaminates feature proof; platform CI still has failures | `z2kt29`, stable track, `bi2462.19/.20/.21` |
| 24. Release consumers receive the proved source (release checklist) | PARTIAL: package/source tag repair done; publish workflow depends only on planning, not aggregate behavioral/compatibility gates | Strengthen `yqlhh7` with next-release enforcement and packaged canaries |
| 25. Examples/docs/gates describe reachable behavior (README/testing/plan corpus) | PARTIAL / NO_BEAD for cross-document reconciliation: stale untracked-permit statements, infallible-send prose, unregistered supervision E2Es, strict-JSON/CBOR contradictions | NEW R9 + R9T; use existing docs/tests, no new dashboard |
| 26. Canonical ATP frames bind reproducible transcripts (ATP codec/RABS substrate) | REGRESSED contract / uncovered follow-up: extension HashMap is emitted unsorted and duplicate decoded IDs overwrite; closed `ovjee1` promised canonical/reject-duplicate behavior | NEW R10 fix + R10T; preserve public HashMap type |
| 27. AppSpec manifests enact services and resource authority (AppSpec compiler/reference docs) | PARTIAL / uncovered execution: compiler stores metadata, factories supply empty demo tasks; no actual route/budget/capability enforcement | NEW R12 runtime binding + R12T after live supervision |
| 28. Snapshot restore resumes supported work, not only metadata (snapshot-restore design) | PARTIAL / uncovered execution: proof sketch names absent restore API; suspended arbitrary Rust futures are not serializable | NEW R13 explicit supported-continuation design/implementation + R13T; reject unsupported futures |
| 29. Managed QUIC progresses on packets, deadlines and cancellation (RABS §44.5/QUIC design) | PARTIAL / NO_BEAD: serial receive/timer waits and 1ms polling; remaining duration is passed as an absolute Sleep deadline | NEW R14/R14T; retain engine/Initial-reroute work |
| 30. Remote admission protects peers and lifecycle control (RABS §44.4/v4 admission) | PARTIAL / NO_BEAD: global max-in-flight and coalesced control exist; generic per-peer byte/message/priority/async admission is missing | NEW R15/R15T, distinct from snapshot credit and region-lease tasks |

### Bridge work packages

Each package is a bounded feature or defect with a separate test companion when
it changes runtime behavior. IDs are recorded below after Phase 3a. No package
may close by deleting a promise or changing a test into a source-string check.
No source change is performed by this reality-check session.
Implementation closure means landed code and focused unit/compatibility evidence.
Its independent behavior-test companion runs afterward; the feature pair and
product parent require both. There is no reciprocal implementation-to-test edge.
Design tasks close only their reviewed design and concrete owned prerequisites.

- **R1 — Admit obligations before publishing success (P1, 3–5 days, high risk).**
  `obligation_mailbox.rs:252–278,384–410` mints/posts before admission;
  `state.rs:5018–5044` can reject region/holder/limit. Design a bounded,
  lock-order-safe admission permit or equivalent acknowledgement with rollback;
  retain pending-post credit until resolution, safe state-less Cx behavior, and
  existing channel signatures. Accepted tokens must always resolve exactly once;
  rejected admission must not silently become an untracked success. Explicitly
  settle cross-task holder transfer, late resolution, region close, zero permits,
  queue pressure and runtime teardown. Normal SendPermit drop aborts, it is not
  a planted leak. R1T drives native and lab limits 0/1/N, reserve-vs-close and
  cancel-vs-commit schedules with exact counts, reclamation and deadlock checks.
- **R2 — Publish justified responsiveness bounds (P2, 3–5 days, medium risk).**
  Inventory stock await/commit/mask surfaces with preconditions, unit (polls vs
  time), blocking/IO assumptions, budget composition and explicit unbounded cases.
  Connect real primitive implementations to those bounds; do not infer a time
  bound from scheduler fairness. R2T tests boundaries and deliberately withheld
  progress, including genuinely parked native cancellation and mask-depth cases.
- **R3 — Execute pipeline and map-reduce additively (P2, 4–7 days, medium risk).**
  Preserve fold APIs; add Scope-based execution with bounded interstage capacity,
  deterministic output ordering, four-way Outcome aggregation, loser cancellation
  and drain. No task detachment. R3T covers slow consumers, errors/panics/cancel at
  each stage, empty input, noncommutative reducers, exact cleanup, and a public
  consumer with queue high-water marks and reproducible failure logs.
- **R4 — Give the region heap a safe real consumer (P2, design before code).**
  First settle Pin/address stability, destructor ordering, escaped-handle refusal,
  generation reuse, finalizer/obligation relationships and task/region ownership.
  Keep the current allocator/default untouched. An additive opt-in implementation
  must actually place runtime-owned work/data in the heap, then prove quiescent
  reclamation through public APIs. Separate tests use drop counters, stale handles,
  cancellation, panic and failed admission; compare allocation counts and latency
  against the current path before any default proposal. No automatic unsafe waiver.
- **R5 — Run compiled supervisor trees (P1, 5–8 days, high risk).**
  Consume CompiledSupervisor plans in a region-owned live driver; preserve each
  child's restart policy, topology, intensity window, backoff, and parent escalation.
  Start with a complete bounded static-tree slice; publish which strategies are
  supported, retain unimplemented strategy tasks, and do not call dynamic child
  management complete. R5T covers child panic, sibling restart sets, escalation,
  cancellation during restart/backoff and stable child order in both lab and native
  runs. Dynamic supervision depends on this driver and its behavioral proof.
- **R6/R7 — Finish actual ATP SDK/CLI workflows (P2, decompose by operation).**
  SDK methods must delegate to the maintained native transfer engine through Cx,
  with authenticated transport, progress/backpressure, cancellation and resumable
  session ownership. CLI sync/mirror/share/watch must preserve their documented
  semantics and use that same engine. Mirror planning is read-only by default;
  destructive application requires the existing explicit operator policy. Retain
  the existing typed refusal for unsupported cases. Test companions exercise real
  two-process transfer, byte hashes, interruption/resume, wrong peer/auth, slow
  readers, finite retry budgets and no silent partial-file success. Per-operation
  implementation and tests are split into the following bounded pairs:
  R6A authenticated real-peer session admission (the current helper constructs
  both negotiators locally); R6B file/directory/object transfer with verified
  publication; R6C progress/terminal handle state; R6D streaming; R6E durable
  checkpoint/resume/cancel; R6F authenticated daemon IPC and restart reconciliation.
  Temporary queue emptiness is neither completion nor EOF. `is_complete` must not
  consume progress. Stream close waits for verified final acknowledgement before
  commit and drains its worker; a full queue applies backpressure. R6B/D/E depend
  on admitted sessions and corrected handle lifecycle, not socket reachability.
  R7A covers get/inbox/status/resume/cancel/serve and the existing send routes;
  R7B covers genuinely bidirectional sync/conflicts; R7C mirror plan/apply;
  R7D redeemable share/pairing with expiry/revocation; R7E watch with overflow
  recovery; R7F covers the remaining advertised seed/bench/diagnostic/config/proof
  commands by a complete command-to-handler inventory, reusing working handlers.
  Preserve `ProtocolError::NotImplemented`, `ASUP-E701`, validation precedence,
  exit codes, JSON schemas and old signatures on still-unavailable paths. Each
  operation's proof uses delayed progress/data, lost acknowledgement, wrong peer,
  stale checkpoint, destination conflict and cancel-at-commit where applicable.
- **R8 — Independent HTTP/2 conformance (P1, 2–4 days, proof-first).**
  Existing internal frame assertions and a blocked build did not execute h2spec.
  Pin an independent h2spec binary/version, start the real native H2 listener,
  run the required suite, retain exact failures and fix them in the owning code.
  Empty selection, listener startup failure or harness-only assertions cannot
  pass. Include a known-invalid listener/response negative control and cancellation/
  teardown evidence. This does not prove HTTP/3, browser behavior or all RFCs.
- **R9 — Reconcile the controlling docs with reachable examples (P1, 2–3 days).**
  Revise existing docs in place: permit registration versus no-Cx try paths;
  send-disconnect outcomes; root drain versus teardown; strict JSON V1–V3 versus
  aspirational CBOR; formal fairness/progress assumptions; WASM ledger scope;
  dependency KEEP/parity decisions; ATP mathematical assumptions. Register/fix or
  explicitly mark unreachable channel/signal supervision recipes; the signal
  sketch's Tokio sleep must not be wired into core. R9T compiles/runs the real
  examples with nonzero selection, validates advertised invocation paths, and
  plants a disconnect and missing-test selection. Text agreement alone is not
  behavioral proof. Keep unsupported goals visible and linked to implementation.

### Corrections to existing work, without duplicate feature epics

- `bi2462.8`: distinguish complete replay from an explicitly requested prefix;
  validate trace identity, coverage/gaps and terminal outcomes. Reject tail and
  interior truncation, extra unrecorded work and outcome drift. Do not silently
  switch to normal scheduling and report success. Capture from real production
  workers, then replay the same workload in the lab; handcrafted lab traces do
  not satisfy this acceptance. `.9` waits for this proof before widening claims.
- `bi2462.10`: preserve V1–V3 tags/fields/goldens. Prefer a versioned named
  snapshot computation within the existing envelope; any new transport message
  requires a deliberately versioned negotiated protocol. Honor ack_timeout,
  max_concurrent, hedging, quorum cancellation and parent Cx; a blocked first peer
  must not serialize every replica. Test two actual processes and failed peers.
- `bi2462.11`: MembershipLeaseManager already calls the reactor. Connect real
  discovery events, authenticate membership authority and reject stale incarnation
  replay. A revoked lease stays revoked; higher-incarnation rejoin requires fresh
  lease identity. `.12` composes transport/discovery/lease ownership only after
  their individual tests, then proves restart/partition/heal with public APIs.
- `bi2462.16`: bind remote spawn/lease/result/cancel to the owning region; never
  forge success from transport loss. Preserve JSON compatibility; documentation
  reconciliation is not a substitute for region-close/lease-expiry execution.
- `bi2462.19/.20/.21`: use actual CI failures and platform receipts, not the old
  no-runners premise. Kafka timed out in the inspected run. Required service tests
  must have terminal nonzero results; wrong-password rejection is expected evidence.
  Fix root causes on the selected revision, preserve old failures and first-attempt
  results, and distinguish quarantine/advisory jobs from enforced gates.
- `vemwug`: current source merges vector clocks, so do not implement that obsolete
  fix again. Audit the original synchronization coverage and its test receipt
  before deciding closure. NEW R11/R11T separately owns exact-prefix backtracking;
  it must not silently convert the old clock bug into a different algorithm task.
- `yqlhh7`: enforce release checklist before publishing, including v0.4.3 API/
  behavior comparison, independently resolved default/stable/feature canaries,
  packaged artifact/source/lockfile identity, native cancellation and required CI
  results. A green package dry-run is not a green runtime. Existing `pzpol4` tag
  repair stays closed; its expressly deferred workflow work remains here.
- `ir2uf0`/`62jqi3`: current Rev-5 is no-loss/parity-gated. KEEP and additive
  implementations are valid dispositions; do not automatically remove hex,
  base64, Kafka, SQLite, TOML, YAML, generic Protobuf, regex or CLI dependencies.
  Full generic/public interoperability remains a prerequisite to any cutover.

### Original-workstream coverage and completion rule

| September 1 items | Current disposition |
|---|---|
| A1–A3 | Preserve evidence-based tracker and ownership correction; remove count/one-epic quotas; retain unique ATP acceptance when linking roots |
| A4–A6 | R9/R9T plus existing proof freshness `iwwj4z` and release `yqlhh7`; no separate dashboard required |
| B1–B3 | Retain root drain and channel work; R1/R1T, `.15–.17`, R9; no new warning behavior under 0.4.x |
| B4 | R3/R3T plus existing cancel/drain combinator and plan-rewrite work; low-level drop semantics remain explicit |
| B5–B7 | Retain UCB1 fixes; replay `.8`; existing scheduler performance gates; R4 heap consumer |
| C1–C6 | `.19/.20/.21/.24`, `z2kt29`, `yqlhh7`; actual failed stages and skip refusal, not recreated harnesses |
| D1–D6 | Retain trace export, TLC and oracle improvements; `.8/.9`, corrected `vemwug`, existing adaptive-control/forensics work; R9 proof scope |
| F1–F6 | Existing server-stack implementation and tests; R8 independent H2; R9 current DNS/TLS/WS/H3 scope |
| G1–G6 | Existing file/data/telemetry work, `.19`, Rev-5 dependency tasks; no self-referential conformance promoted as interoperability |
| H1–H4 | `.10/.11/.12/.16`, R5/R5T, R9 strict wire reconciliation |
| I1–I5 | Existing WAN/bonding/RaptorQ proof tasks; R6/R7 implementations; no unapproved file/subcommand removal |
| E1–E5 | Existing browser owner decision and npm publication tasks; retain rebuild, engine CI and Rust IO reachability acceptance |
| J1–J6 | Correct misleading/stale consumers and ship useful proof; do not optimize LOC ratios or delete artifacts as a proxy for product progress |
| K1–K2 | Retain complete Rev-5 capability/parity DAG, strengthen doc joins; no automatic dependency exit |
| L1–L3 | Existing release hardening and canary tasks; no 0.5 default/API decision implied by this plan |

The finish line is a user journey at a named source/package revision with its
failure path, cleanup, compatibility and performance evidence. A documented
limitation is honest communication; it does not complete the original feature.
Unbounded external behavior must produce a scoped refusal/timeout with retained
ownership, not a fabricated bounded-completion claim. Implementation agents pick
up dependency-ready slices via `br ready`; this session supplies the revised plan
and executable backlog, not an assertion that those features have been built.

### Cross-component acceptance added by ambition pass 2

The following boundaries are feature work with companion tests, not additional
signoff metadata. No green component substitutes for a missing join:

- **R10:** serialize ATP extension entries in stable ID order without changing
  `FrameHeader.extensions: HashMap`; reject duplicate IDs under the existing
  canonical-frame contract. Test insertion-order permutations, malformed duplicate
  bytes, transcript equality, round trips and interoperability with old valid
  frames. Closed `ovjee1` is provenance for the promised behavior, not fresh proof.
- **R11:** extend the explorer with opt-in exact-prefix execution and an enabled
  alternative transition. Reuse ForcedSchedule and proven synchronization edges;
  preserve current seeded exploration. Compare explored equivalence classes to
  an exhaustive tiny-state oracle; report unsupported effects and search limits.
- **R12:** bind AppSpec factories to real capability/budget authority and route/
  trigger/service lifecycle, including nested groups through the managed supervisor.
  One real HTTP route, actor and trigger must produce outputs and refuse missing
  capabilities/expired budgets. Empty factories plus quiescence are not acceptance.
  Preserve the existing pure-data compiler and its honest unsupported cases.
- **R13:** specify a versioned workload factory/continuation codec for the finite
  set of supported restorable tasks; validate source/workload/state identity and
  restore resumed effects, outcomes and obligations. Reject arbitrary futures,
  stale generations and unsupported external effects. Metadata validation alone
  remains useful but is not continuation execution. The design is a prerequisite;
  no unsafe rehydration or universal crash-recovery guarantee is implied.
- **R14:** replace the managed QUIC fixed-poll/serial-wait loop with competition
  between actual socket readiness, due deadlines and cancellation. Preserve
  public Instant-taking APIs through a checked same-clock mapping; a relative
  duration is not an absolute runtime Time. Test nonzero epochs, overdue/earlier/
  removed timers, no lost wake, idle-to-burst transitions, saturated send/cancel
  and cross-connection fairness against the actual managed endpoint over UDP.
- **R15:** provide additive per-peer/global message, byte and waiter admission,
  cancellation-aware local reserve/commit, bounded retry-owned state and protected
  authenticated lifecycle-control capacity. Retain current max_in_flight and
  coalesced controls. Two independently controlled remote peers prove isolation,
  bounded memory and cancel/renew/drain progress under data saturation. No user
  priority can impersonate control authority; local commit is not remote
  exactly-once execution. Mixed legacy/admitted callers must either share the
  enforced envelope through a compatible internal path or use genuinely isolated
  transport/driver/queue domains with separately stated bounds. Excluding legacy
  buffers from a counter in the same unbounded queue is not isolation. Test mixed
  saturation and lifecycle controls while preserving existing default behavior.
  Shared remote.rs work requires exact reservations.

Snapshot transport receipts must bind object digest, attempt, replica and peer
authority; wrong-object/stale acknowledgements cannot satisfy quorum. Complete
production replay must prove outcomes and event coverage as well as poll order,
and preserve legacy prefix replay as an explicit compatibility mode. Membership
cannot promote unauthenticated UDP observations into TLS/capability authority.
The integration tests connect these exact boundaries rather than constructing
matching structs on both sides.

### Quantitative and proof discipline added by ambition pass 3

- Use obligation conservation as the R1 oracle: admitted reservations equal
  committed + aborted + explicitly leaked + still-live records; queued admission
  credits and generation identity must prevent an apparent zero during handoff.
  Rejected admission consumes neither capacity nor an accepted-token claim.
  Exercise the actual queue/state boundary with a finite state-machine model and
  native schedules; a model theorem alone does not prove the implementation.
- R11 compares Mazurkiewicz equivalence classes only for a declared finite
  transition system with sound dependency edges. Include a planted missing
  happens-before edge and a spurious independence edge. A search budget ending
  early is `incomplete`, not exhaustive success or a probabilistic guarantee.
- R2 composes only justified finite bounds and explicit environmental premises.
  An infinite cooperative loop is a counterexample to fairness-only termination;
  a thread stuck inside one poll is a counterexample to universal cleanup time.
  Formal docs must distinguish safety, conditional liveness and Rust refinement.
- The ATP adaptive-design regret expression yields about 324 loss units for
  T=200, where normalized cumulative loss is at most 200. That instance is a
  vacuous bound, not evidence of a few-percent overhead. A reset detector does
  not by itself establish the stated dynamic-regret theorem. Existing `j91wza`
  work must define loss/units, admissible process, change budget, tuning and
  finite-horizon comparator, then show paired real goodput/repair/latency/memory
  results. Retain current safe fallback if either assumptions or measurements fail.
- Performance remains a distinct acceptance dimension: reuse the maintained
  benchmark gates, hold payload/security/feature/hardware/worker count fixed,
  record raw before/after distributions and allocation/queue/byte high-water
  marks. Do not substitute a clean-link win for WAN/loss/multi-file behavior or
  silently relax the existing regression threshold. No fresh performance result
  was produced in this assessment. Heap/default/codec/SDK optimizations do not
  ship solely because their design sounds mathematically attractive.
- Release acceptance consumes the actual tested package and exact source/lockfile
  identity, not an independently regenerated lockfile or green metadata job.
  Reuse existing compatibility and consumer gates; test a deliberately mismatched
  package/source identity and a required-stage skip. No new release ceremony is
  needed beyond enforcing those existing conditions on the publishing path.

### Phase execution record

Phase 1 source/vision/coverage audit and Phase 2 bridge revision are complete.
Phase 3a created R1/R1T, R2/R2T, R3/R3T, R5/R5T, R8, R9/R9T as
`bi2462.28–.38`, using the frozen generation instructions and only `br` writes.
Ambition pass 1 expanded feature completion into full SDK/CLI operation pairs,
exposing session self-negotiation, destructive progress peeks, early EOF and
premature stream commit as prerequisites. It preserved the original eleven CLI
workflows and their routing/security modes instead of reducing the goal to send.
Further ambition/refinement and graph results are recorded as they execute.
Ambition pass 2 added canonical ATP transcript repair, exact-prefix DPOR,
AppSpec runtime enforcement and supported continuation restoration, with causal
cross-component proofs and explicit compatibility boundaries. Existing closed
schema/honesty work is preserved; missing execution is tracked separately.
Ambition pass 3 added conservation/generation oracles, exhaustive finite DPOR
comparison, conditional-liveness counterexamples, non-vacuous adaptive-FEC
acceptance and paired performance/package-identity gates. These are concrete
test obligations; no new theorem, benchmark win or release readiness is claimed.
Phase 3a regeneration created 36 more tasks, `bi2462.39–.74`: 47 new tasks
total at this checkpoint. Seventeen existing issues were revised with current
evidence/scope; conflicting original descriptions were retained as explicitly
historical context rather than discarded.
Refinement pass 1 reviewed every core work package and changed nine boundaries:
no denial-to-untracked fallback; complete stock wait inventory; bounded retained
ordered outputs; explicit task-placement ownership; late-generation fencing;
authenticated old/new codec compatibility; fresh-workload prefix reconstruction;
AppSpec authority/budget attenuation; coordinated snapshot cuts and single-owner
recovery. These are recorded in the affected beads' acceptance criteria.
Refinement pass 2 reviewed all 24 SDK/CLI tasks and actual graph edges. It split
implementation closure (code plus focused unit evidence) from feature-pair
completion (implementation plus independent behavior proof), avoiding procedural
cycles. It added missing real-engine/stream/command-proof prerequisites, bounded
optional progress, precise publication granularity, source-aware resume fencing,
complete delegated API/authority coverage, causal relay/mailbox tests, shared sync
semantics and persistent revocation. Unsupported command rows need named children
before the inventory can close; they do not pass the final product gate.
Refinement pass 3 found that generic transport epics did not own managed QUIC
wake/deadline correctness or generic per-peer remote admission. R14/R14T and
R15/R15T became `bi2462.75–.78`, bringing new tasks to **51**. It also corrected
four active dependency API/cutover instructions and strengthened the existing
release task: immutable dispatched candidate, tested lockfile/archive identity,
required terminal stage provenance, and refusal before any registry write.
Refinement pass 4 corrected five additional acceptance boundaries: documentation
implementation versus its later executable proof; stale acceptance fields in the
replay/distributed/CI children; gap roots waiting for their finishing children
without requiring parent closure first; positive selected/passed counts with
explicit failed/ignored/filtered counts; and mixed legacy/admitted remote credit
accounting. Governing compatibility/release requirements now lead the five
affected dependency/release descriptions, with contrary instructions retained
only as marked historical context. No feature was dropped to resolve a cycle.
Refinement pass 5 reread all 51 new tasks, 25 revised tasks, current AGENTS and
the governing plan. It found one acceptance-order deadlock despite a structurally
acyclic graph: Windows repair `.20` waited for aggregate CI `.19`, which now
requires Windows success. The edge is reversed: `.19` waits for `.20`, alongside
macOS `.21`. Windows repair starts from the selected revision's actual failure
and retains two successful native suite runs; it does not wait for a completed
aggregate. A sixth review is required because pass 5 made a substantive change.
Refinement pass 6 reached **no-change convergence**. It compared all 76 reviewed
tasks with pass 5, confirmed only the two Windows/aggregate records changed,
rechecked their actual prerequisite direction and found no further substantive
scope, acceptance or dependency correction. All three ambition passes, bead
generation/regeneration and six refinement passes are complete.

Final validation: `br dep cycles --json` found **zero active cycles**;
`bv --robot-insights --label reality-check-20260904` actually computed its cycle
metric and found **zero cycles**. Full-graph `bv` skips that metric above its
size threshold, so its empty cycle list is not used as proof. Final
`bv --robot-triage` reports 427 open, 142 in progress, 31 blocked: **600 unfinished**,
including the 51 new open tasks. Its actionable count is 206; `br ready` returns
27 under its own readiness/defer rules, including corrected Windows `.20`.
Twenty-five existing tasks had their scope, acceptance or prerequisites revised.
No existing issue changed status and no implementation gap was closed by this
assessment. All new dependency references resolve.

### Execution priorities after this assessment

1. Take the bounded, dependency-ready correctness repairs first: R1 obligation
   admission (`.28`), R10 canonical ATP extensions (`.42`) and R14 managed QUIC
   readiness/deadlines (`.75`), each with its independent behavior companion.
   Reserve exact paths; their readiness is not permission to cross peer ownership.
2. Complete the existing real capture/replay path (`.8/.9`) and live supervisor
   foundation (`.34/.35`). The latter unlocks actual dynamic supervision and
   AppSpec services; a computed restart plan is insufficient.
3. Progress SDK session/handle/transfer prerequisites into the operation-specific
   CLI journeys; retain the independent route, interruption, authority and
   restart tests. R15 admission and existing distributed `.10/.11/.16/.12`
   remain separate correctness joins rather than one generic transport epic.
4. Repair actual required CI/platform/service failures and rerun them on the
   candidate being promoted. Existing `yqlhh7` must enforce that candidate's
   compatibility, package and terminal proof identity before publication.
5. Use the existing Browser and dependency-scope decision tasks for genuine
   owner decisions. Continue compatible, useful work independently; KEEP/DEFER
   evidence and honest limitations do not erase unimplemented product goals.

### Created task index

All IDs below have prefix `asupersync-bi2462.`. Implementations include focused
unit tests; the paired proof task is independently required for product completion.

| Work package | Implementation/design | Independent proof |
|---|---|---|
| R1 obligation admission | 28 | 29 |
| R2 responsiveness bounds | 30 | 31 |
| R3 executing combinators | 32 | 33 |
| R5 live supervisor | 34 | 35 |
| R8 external h2spec | 36 (proof and discovered fixes) | 36 |
| R9 controlling docs/recipes | 37 | 38 |
| R4 safe runtime heap | 39 design, 40 implementation | 41 |
| R10 canonical ATP extensions | 42 | 43 |
| R11 exact-prefix DPOR | 44 | 45 |
| R12 AppSpec runtime bindings | 46 | 47 |
| R13 supported continuation restore | 48 design, 49 implementation | 50 |
| R6A real peer session | 51 | 52 |
| R6C progress/terminal lifecycle | 53 | 54 |
| R6B file/directory/object transfer | 55 | 56 |
| R6D streaming | 57 | 58 |
| R6E checkpoint/resume/cancel | 59 | 60 |
| R6F daemon IPC | 61 | 62 |
| R7A persistent control/routes | 63 | 64 |
| R7B bidirectional sync | 65 | 66 |
| R7C mirror plan/application | 67 | 68 |
| R7D share/pairing | 69 | 70 |
| R7E watch | 71 | 72 |
| R7F remaining command coverage | 73 | 74 |
| R14 managed QUIC wake/deadline | 75 | 76 |
| R15 protected peer admission | 77 | 78 |

---

## September 1 historical baseline (superseded execution instructions)

**Purpose.** This is the Phase 2 deliverable of the reality check run on
2026-09-01: a complete, granular plan to close every gap between what
README.md promises and what the code delivers, so that the README becomes
literally true and the project reaches its stated goals with the highest
quality, reliability, and performance. It is written so that Phase 3a can
turn it into beads without consulting any other document: every item carries
its own WHY (the observed gap with file:line evidence), WHAT (the change),
HOW (design constraints), ACCEPTANCE (a positive observable, a planted
negative, and a no-claim line), DEPENDS, SIZE, and RISK.

**How this plan was grounded.** Eleven read-only auditors covered every
README section with file:line citations; pristine-HEAD lanes ran on the rch
fleet; the tracker (12,506 beads) was analysed in full; crates.io, npm,
GitHub Pages, and CI were checked. The Phase 1 report is at
`/data/tmp/asupersync_reality_check_2026-09-01.md`. Beads already filed from
Phase 1 are referenced by id where an item maps to one.

**Binding rules for anyone executing this plan.**
- Real code + real tests in the same unit of work. No `todo!()`, no
  weakened assertions, no golden regeneration to force green, no
  fixtures/mocks presented as live proof. Every test names its planted
  negative and its no-claim line.
- No new process artifacts (contracts, ledgers, signoff packets, dashboards)
  unless the item names the feature they gate, their consumer, the observed
  defect class, and their deletion condition. Workstream J is a deletion
  workstream, not an authoring one.
- Additive public API only until a deliberate semver boundary; v0.4.3
  compatibility is a hard gate (AGENTS.md). Items that need a break say so
  and are parked behind the 0.5 boundary (Workstream L).
- Closure comes from an independent verifier citing green evidence bound to
  an exact revision. Beads whose owner has left are closed by the verifier
  or reopened with an incident comment, never by the author.
- Commit rate is not a KPI. Land coherent, verified units.

---

## 0. Ground truth at the start of this plan

Verified on pristine HEAD on 2026-09-01 (rch, clean overlay, remote required):

| Lane | Result |
|---|---|
| `onramp_level0`, `onramp_level3` | pass |
| `runtime_abort_vs_cancel_semantics_audit` | 34/34 |
| `e2e_web` | 40/40 behavioral rows; the one README-marker row fixed |
| `cargo check --all-targets` (default features) | clean except the lib-test target, healed in `b5dd9f8aa` |
| `cargo test --lib --features test-internals` (in-source unit tests) | 22,197 passed, 4 failed, 24 ignored (first full run in weeks) |

The four lib-test failures at HEAD `b5dd9f8aa`: two ambient-audit governance
drifts (`audit::ambient::tests::{known_findings_reference_real_code,
ambient_authority_does_not_regress}`), and two body-lifecycle tests in the
active server-stack area
(`http::h1::server::tests::streaming_server_refuses_actual_chunked_bytes_over_limit`,
`web::multipart::tests::streaming_multipart_refuses_metadata_before_body_ownership_and_observes_cancellation`).

Landed on 2026-09-01 during the follow-through (all with behavioral tests):
entry-macro runtime defaults (`#[main]` multi-thread + on-demand blocking
pool), `Runtime::task_inspector`/`Runtime::diagnostics` +
`Diagnostics::explain_cancellation`, executable `Scope::quorum` and
`Scope::first_ok`, MySQL `mysql_native_password` behind the existing opt-in,
`HttpClientBuilder::add_root_certificate` so the pooled client can do HTTPS
against a private root, README/WASM doc truth corrections, the lib-test
target heal, 15 lib clippy lints for the CI lint job.

Shipped reality: crates.io 0.4.10 (published 2026-09-01), 68 reverse
dependencies, about 30 sibling consumers on the development host, almost all
with `default-features = false`.

---

## 1. Program structure

Twelve workstreams, ordered by leverage. A and C are prerequisites for
trusting anything else. B, D, F, G are the product core. E, H, I are
decisions first, then work. J is deletion. K and L are governance of the
program itself.

| WS | Name | Why it comes where it does |
|---|---|---|
| A | Truth reset (tracker + docs) | Without it nobody can see what is undone |
| C | One green pipeline | Without it regressions are invisible |
| B | Kernel promises made structural | The README's headline guarantees |
| D | Lab and production converge | "Deterministic testing is default" |
| F | Server stack | Where most consumers live |
| G | Data and observability | Second-most used surfaces |
| H | Distributed and actors | Phase 4 of the roadmap |
| I | ATP and RaptorQ | The largest sub-project by LOC |
| E | Browser Edition | Decision-gated; wrong claims today |
| J | Governance diet | Reclaim effort; keep only gates that gate |
| K | Dependency Sovereignty decision | Half the backlog |
| L | Release train and semver boundary | Where breaks and tags live |

Dependency graph (coarse): A.1 -> everything (tracker legible); C.1 -> C.2..C.6
and every "green in CI" acceptance; B.1 -> B.4 (shutdown drain uses root
cancel); B.2 -> D.6 (obligations visible to oracles); D.2 -> D.3 (replay
needs the production scheduler in lab); E.1 decision -> E.2..E.5; K decision
-> J.3; L.1 -> every future release.

---

## 2. Workstream A: truth reset (tracker and docs)

### A.1 Close landed-but-open beads with evidence
- WHY: 161 of 177 in-progress beads have a landing commit on main; 113 carry a "shipped <hash>" comment; 98 belong to agents unseen for 45+ days. The tracker hygiene pass on 2026-09-01 closed only 2 under a strict protocol and classified 84 as SHIPPED_PARTIAL and 48 as "code on main, proof never ran" (BronzeHill's July 15 sync-primitive fixes). The full lib-test run at HEAD now provides that proof for the in-source tests.
- WHAT: for each of the 48 "proof never ran" beads, map the bead to the in-source tests its landing commit added (`git show --stat <hash>`), confirm those tests are in the 22,197 passing set of the 2026-09-01 lib-test run (or rerun the target), and close with reason "shipped at <hash>; <test names> green in lib-test run <log>". For the 84 SHIPPED_PARTIAL, split: close those whose remaining note is only "pending proof" once the proof exists; leave those with real remaining scope open but re-assign to nobody with a dated note.
- HOW: no closes without a test name and a run receipt; a close comment must cite both.
- ACCEPTANCE: in-progress count drops below 60; every remaining in-progress bead has an assignee active in the last 14 days or is unassigned with a dated "why still open" comment. Planted negative: a bead whose landing commit's tests are not in the passing set must not be closed by this pass.
- DEPENDS: none. SIZE: 1 day. RISK: low. BEAD: none yet (filed as part of Phase 3a).

### A.2 Blocked labels and orphan epics
- WHY: all 31 "blocked" beads have zero blocking edges (the 2026-08-10 DB recovery pruned 264 edges); 294 non-blocked beads have open blockers; `asupersync-ir2uf0` (Dependency Sovereignty root) has zero children; `asupersync-86fe9v` has all children closed but sits blocked under a signoff artifact that says `parent_close_allowed=false`.
- WHAT: for each blocked bead, either add the real blocking edge or flip to open with a note; parent the dep-plan phase epics under `ir2uf0` or delete the empty root (Workstream K decides); close `86fe9v` once its signoff artifact is either refreshed or retired (J.5).
- ACCEPTANCE: `bv --robot-alerts` shows zero blocked beads without an edge; no epic with zero children.
- DEPENDS: K.1 for the dep-plan epics. SIZE: half a day. RISK: low.

### A.3 Merge the three rsync-killer roots
- WHY: `rmk81s` (open), `arq-quic-epic-b0k8qo` (in progress, no assignee, 76 days), `317hxr` (open) are three competing roots for the same goal ("atp beats rsync"), each with its own done-criteria; bv flags the missing links.
- WHAT: one root with one done-criterion per tier (nocrypto, auth, encrypted), children re-parented, the other two closed as superseded with pointers.
- ACCEPTANCE: exactly one open epic titled with "rsync" and one dependency chain; the encrypted-tier criterion names the exact cell table it must win.
- DEPENDS: none. SIZE: half a day.

### A.4 README one-page truth block
- WHY: README is 189 KB with 36 lines over 600 characters; the Limitations and Roadmap tables are the closest thing to "what works" and they were wrong in six places until 2026-09-01. Newcomers and agents need one screen.
- WHAT: a "What works, what does not, what is next" block of at most 40 lines at the top of the Limitations section, regenerated from a checked list (not prose): each row = surface, status word (WORKING/PARTIAL/PREVIEW/NOT_STARTED), the single test or lane that proves it, and the bead if open. Keep the long no-claim prose below it.
- HOW: the block is checked by an existing contract test only if that test also fails when the named proof lane is red (otherwise it is ceremony; see J.1). Prefer a script that generates the block from a small JSON list committed next to the README and a test that the generated bytes match.
- ACCEPTANCE: block present; every WORKING row names a test file that exists and ran green in the latest CI run; a planted stale row (test file removed) fails the check.
- DEPENDS: C.1 (so "ran green in CI" is meaningful). SIZE: 1 day.

### A.5 Remaining README corrections
- WHY: after the 2026-09-01 doc batch, these remain wrong or stale: the FAQ "Is this production-ready?" still describes browser and RFC6455 coverage in older terms; the Documentation table lists `docs/api_audit.md` which is at "Version 0.1" from January and lists ~45 modules against 121 `pub mod` today; `docs/replay-debugging.md` claims "Production debugging: Yes" with a `regression_issue_123` placeholder; `docs/WASM.md` still contains the "cooperative scheduler" paragraph at lines 661-676 in older copies of the doc (corrected 2026-09-01 at the Runtime Model heading; re-check the whole file); TESTING.md lists 11 oracles where the code has 26 modules and contradicts itself on obligation_leak test counts (823 vs 754).
- WHAT: correct each; delete `docs/api_audit.md` content that is stale in favor of `artifacts/api_surface_map_v1.json` (or regenerate it from the map).
- ACCEPTANCE: a grep for `regression_issue_123` returns nothing; TESTING.md oracle list equals `ls src/lab/oracle`; api_audit is either regenerated with a date or reduced to a pointer.
- SIZE: half a day.

### A.6 CHANGELOG and version drift guard
- WHY: README said 0.4.9 while crates.io had 0.4.10; CHANGELOG dated v0.4.10 to 08-30 with no tag; the Version Timeline lacked the bullet until 2026-09-01.
- WHAT: a release-time check (part of L.1) that README's crates.io snippet, Cargo.toml version, the CHANGELOG timeline, and the git tag agree.
- ACCEPTANCE: running the check at HEAD passes; bumping Cargo.toml without the others fails it.
- DEPENDS: L.1. SIZE: hours.

---

## 3. Workstream B: kernel promises made structural

### B.1 Root region closes to quiescence on entry-future return
- BEAD: asupersync-gap-root-region-quiescence-0sd3cp (P1).
- WHY: `block_on` returns as soon as the main future completes (src/runtime/builder.rs ~3520-3535) and `RuntimeInner::drop` (~4862-4915) joins workers and drops state without cancelling or draining the root region; `shutdown_timeout` is a teardown bound only. Tasks that outlive `main` are abort-by-dropped: finalizers, cleanup budgets, and the request/drain/finalize protocol never run for them. This is the README's headline "no orphan tasks / cancellation is a protocol" not holding at the top of the tree.
- WHAT: (1) `Runtime::shutdown_with_drain(bound)`: request cancellation on the root region, drive the scheduler until the root region reports quiescence (no live tasks in unified state and dispatch table, no pending obligations, finalizers done) or the bound elapses, then perform today's teardown. (2) The entry macros call it after `block_on` returns with a default bound (2 s, configurable via a new `drain = "2s"` macro argument; `drain = "0"` restores drop). (3) `Runtime` drop for explicit `RuntimeBuilder` users is unchanged (compat) until the 0.5 boundary (L.3), where drain-by-default becomes the rule.
- HOW: reuse `cancel_request` on the root region and the existing `advance_region_state` machinery; the wait loop must yield the state lock between checks (never hold B across a park); non-cooperative tasks are dropped at the bound and their handles observe `CancelReason::shutdown()`; record `drain_completed`/`drain_timed_out` in trace and in the runtime's terminal report.
- ACCEPTANCE: native-runtime test: a task that checkpoints in a loop with a cleanup counter must have its cleanup run before the process reaches the end of `main` (counter == 1 observed after `main` returns through the macro); a planted non-cooperative task (never checkpoints) is dropped only after the bound elapses and the report says `drain_timed_out`; LabRuntime oracle shows no obligation leak in the cooperative case. No-claim: non-cooperative code is not bounded; LabRuntime semantics unchanged.
- DEPENDS: none. SIZE: 3-4 days. RISK: medium (shutdown paths are the most hardened code in the crate; every step needs the abort-vs-cancel contract green).

### B.2 Stock permits are runtime obligations
- BEAD: asupersync-gap-permits-as-obligations-cv5sqe (P1).
- WHY: mpsc/oneshot/broadcast `SendPermit`s and `SemaphorePermit`s never register an `ObligationKind` record (zero references in src/channel/{mpsc,oneshot,broadcast}.rs and src/sync/semaphore.rs); only session-tracked permits and `IoOp` do. The lab futurelock and leak oracles are blind to the most common permits, and the README says they are tracked.
- WHAT: when a permit is reserved through a `Cx` that carries runtime state, mint an obligation id from the existing arena and resolve it on send/abort/drop; a state-less `Cx` keeps today's untracked behaviour. Same for `Semaphore::acquire`. Public signatures unchanged.
- HOW: no allocation on the fast path (obligation ids are indices; the record lives in the existing table); the mpsc reserve/send benchmark rows in `methodology_baselines` must not regress beyond the gate; obligations resolved on the send path must not take the state lock inside the channel's own lock (lock order C after A/B).
- ACCEPTANCE: LabRuntime test: reserve an mpsc permit inside a task, complete the task without sending, and the obligation-leak oracle names the permit kind; a semaphore permit held across a task that stops being polled triggers futurelock; planted negative: a permit that is sent is never reported; baseline bench rows within the gate.
- DEPENDS: none. SIZE: 3 days. RISK: medium (hot path).

### B.3 `Outcome` misuse guard
- WHY: `mpsc::SendPermit::send` returns `Outcome<(), SendError<T>>` and `Outcome` has no `#[must_use]`, so the README's own `permit.send(i);` silently drops `Disconnected`.
- WHAT: `#[must_use]` on `SendPermit::send` (and the oneshot/broadcast equivalents), not on `Outcome` itself (which would warn in every consumer). Update the README examples to `let _ = permit.send(i);` where ignoring is intended, or to handle the outcome.
- ACCEPTANCE: a doc-test or UI test shows the warning fires for an ignored send; consumers using `default-features = false` compile without new warnings for other `Outcome` uses. No-claim: does not make loss impossible, only visible.
- SIZE: hours. RISK: low (warning only; a consumer with `deny(warnings)` and an ignored send would break, so note it in CHANGELOG).

### B.4 Executable pipeline and map_reduce, drain-correct hedge and timeout
- BEAD: asupersync-gap-loser-drop-combinators-1pupkj (P2) covers hedge/timeout.
- WHY: after 2026-09-01, quorum and first_ok execute (`Scope::quorum`, `Scope::first_ok`); pipeline and map_reduce are still folders only; `hedge()` (src/combinator/hedge.rs:19-21) and `time::timeout` (src/time/timeout_future.rs ~278-296) drop losers while docs claim drain; plan-execute race nodes drop (~781).
- WHAT: `Scope::pipeline(stages)` with bounded channels between stages and cancel/drain of downstream stages; `Scope::map_reduce(inputs, map, monoid)` spawning the map phase and folding; `hedge()` and plan-execute race nodes protocol-cancel and join losers when a spawn-capable `Cx` is available, else document drop explicitly; fix the src/combinator/timeout.rs header to describe what `time::timeout` does.
- ACCEPTANCE: tests mirroring the quorum/first_ok suite: losers' cleanup counters equal the loser count immediately after return; pipeline backpressure test proves a slow stage bounds the fast producer (queue depth never exceeds capacity); planted negative: a loser that ignores cancellation is reported after the bound rather than silently dropped.
- DEPENDS: none. SIZE: 3 days.

### B.5 UCB1 policy in lab replay and the ignored determinism golden
- BEAD: asupersync-gap-ucb1-lab-replay-my2vov (P2).
- WHY: README says the default-on discounted-UCB1 policy is "part of replay"; LabRuntime uses a fixed limit (src/lab/runtime.rs ~5221-5251); the only replay-determinism golden has been `#[ignore]` since 2026-04-22 (three_lane_tests.rs ~9737); the surviving test ignores its seed.
- WHAT: either carry adaptive policy state through the lab scheduler (D.2 makes this natural) or state in README that the policy is production-only; repair and un-ignore the golden or replace it with a same-seed-twice diff of the arm-choice trace.
- ACCEPTANCE: the golden runs (not ignored) in `cargo test --lib`; a one-line perturbation of the discount factor makes it fail.
- DEPENDS: D.2 preferred. SIZE: 1-2 days.

### B.6 State shape default
- WHY: README describes sharded state as the runtime's structure; the default is `StateShape::Unified` (src/runtime/config.rs ~2238); the flip is gated on the E1.3 perf dossier (bt4y5f.2.3, m9wsza, both stale).
- WHAT: finish the dossier (rerun the four lever benches with the Phase 6 gate) and flip the default, or keep Unified and reword README's "Sharded Runtime State" section to "available shape".
- ACCEPTANCE: either the default is Sharded with the bench gate green and the abort-vs-cancel contract green on both shapes, or README no longer implies sharding is the default.
- DEPENDS: C.1. SIZE: 2 days (bench time dominated).

### B.7 Region heap consumer or relabel
- WHY: `RegionHeap`/`RRef` is real and tested but nothing outside `src/types/rref.rs` tests allocates into it (`RegionRecord::heap_alloc` has no runtime caller).
- WHAT: decide: wire region-scoped allocation for task futures (a real design, several weeks) or mark the README section "implemented, not yet used by the runtime". Recommendation: relabel now, open a design bead for the wiring.
- ACCEPTANCE: README sentence matches; a bead exists with the design sketch.
- SIZE: hours (relabel).

---

## 4. Workstream C: one green pipeline

### C.1 `ci.yml` green on ubuntu
- WHY: the CI workflow has never had a green run. Last completed run: the lint job failed inside the lib (12 clippy errors, fixed 2026-09-01 in the working tree along with 3 newer ones and 4 in files outside the helper's scope), the Check job failed on rustfmt of a governance test (fixed), the Test job was killed at 7 minutes (runner shutdown mid-compile).
- WHAT: land the lint fixes; split the test job into shards (lib tests; integration tests by name prefix) each under the runner limit; cache the target directory; make the workflow required.
- ACCEPTANCE: three consecutive green runs on main; a planted failing test in a PR turns the run red.
- DEPENDS: none. SIZE: 2 days. BEAD: none yet.

### C.2 Non-Linux jobs
- BEAD: asupersync-gap-nonlinux-reactor-ci-gxv3dy (P1).
- WHY: Windows rustc crashed compiling the lib; macOS lib suite had 234 failures (net socket-option and GSO/sendmmsg "supported targets" rows, tls::acceptor, runtime); kqueue "conformance" runs a Linux-side model.
- WHAT: required `cargo check --lib` and `cargo test --lib` on macos-latest and windows-latest; triage the Windows crash (toolchain/target-feature) and gate Linux-only assertions with cfg.
- ACCEPTANCE: both jobs green three times; README platform matrix updated to the exact status.
- SIZE: 3-5 days. RISK: medium (unknown platform bugs).

### C.3 Real-server services in CI
- BEAD: asupersync-gap-real-server-ci-aoovsx (P1).
- WHY: no workflow sets REAL_POSTGRES_TESTS / REAL_MYSQL_TESTS / REAL_KAFKA_TESTS / REDIS_URL; NATS tests skip without a server; drift against real servers is undetectable.
- WHAT: a job with `services:` containers (postgres, mysql, redis, nats, redpanda) running those exact suites with the matching features.
- ACCEPTANCE: all five suites report nonzero tests and pass; a planted wrong password fails.
- SIZE: 2 days.

### C.4 Remote, chaos, and Lean lanes in CI
- BEAD: asupersync-gap-lean-tla-receipts-48ukyp (P2) for Lean.
- WHY: the 38-test remote-transport lifecycle suite runs only under a script outside CI; the server-stack chaos e2e (`examples/production_service.rs` + `scripts/run_server_stack_e2e.sh`) is in no workflow; `lake build` never runs in CI.
- WHAT: add the three as jobs (the Lean job caches the toolchain and uploads the build log).
- ACCEPTANCE: green jobs with artifacts; a planted `sorry` fails the Lean job.
- SIZE: 1-2 days.

### C.5 Fix the four lib-test failures at HEAD
- WHY: see section 0. Two are server-stack tests in FuchsiaSnow's active area (body-lifecycle diagnostics changed the error text and the chunked-limit accounting on 2026-09-01); two are ambient-audit drift (a KNOWN_FINDINGS line reference at metadata.rs:2546 and an insta inventory snapshot).
- WHAT: coordinate with the server-stack owner for the two behavioral tests; update the ambient-audit entry and accept the snapshot only after reviewing the diff (new TcpListener/TcpStream sites in h1/h2 listener and grpc client are real ambient-authority additions and must be justified or capability-routed).
- ACCEPTANCE: `cargo test --lib --features test-internals` fully green at HEAD.
- SIZE: 1 day.

### C.6 Stub and no-mock gates trusted again
- WHY: `check_no_mock_policy.py` and `scan_stubs.sh` are both red on false positives (a variable named `placeholder`, a gRPC status constructor, a doc comment); a `#[path = "mo\u{63}k.rs"]` escape hides "mock" from the scanner (src/transport/mod.rs:8).
- WHAT: rename the variable, allowlist the constructor by symbol not by substring, remove the unicode escape and register the test double honestly in the policy.
- ACCEPTANCE: both gates exit 0 at HEAD; a planted `todo!()` in src fails them.
- SIZE: hours.

---

## 5. Workstream D: lab and production converge

### D.1 Production trace export
- BEAD: asupersync-gap-prod-trace-export-ro6zzy (P1).
- WHY: "debug production issues locally" has no path: no public runtime trace export (`RuntimeState::trace_handle` is internal); `LabConfig::replay_trace(path)` is a metadata string; docs/replay-debugging.md example is a placeholder.
- WHAT: `RuntimeBuilder::trace_sink(sink)` and `Runtime::export_trace() -> Trace` writing the canonical event schema the lab records; a `LabRuntime::analyze_trace(trace)` entry that runs canonicalization, the DPOR race report, and crashpack assembly on an imported trace.
- ACCEPTANCE: e2e: production runtime with sink -> export -> lab analysis reports the same task/region events; docs example uses real APIs; planted negative: a truncated trace is rejected with a typed error.
- SIZE: 3 days.

### D.2 The production scheduler under lab control
- WHY: `LabScheduler` is a separate single-threaded model (src/lab/runtime.rs ~5234-5246); production is `ThreeLaneScheduler`. "Same seed, same behavior holds end-to-end, not just for a demo scheduler" is true only for the lab model. Lab-vs-live differential tests run the live side as `current_thread` only.
- WHAT: a deterministic driver mode for `ThreeLaneScheduler` (single OS thread, seeded tie-breaks, virtual time) usable by LabRuntime, so lab schedules exercise the production dispatch, steal, cancel-lane, and UCB1 code; keep `LabScheduler` as a policy until parity is proven, then retire it.
- ACCEPTANCE: the lab determinism suite passes with the three-lane driver; a deliberately injected nondeterministic tie-break makes the same-seed test fail; the lab-vs-live differential adds a multi-worker live side.
- DEPENDS: none hard; enables B.5 and D.3. SIZE: 2 weeks. RISK: high (core).

### D.3 Replay re-execution
- WHY: replay today is same-seed rerun plus diff; an exported production trace cannot be re-executed.
- WHAT: forced-schedule replay from a trace (`ForcedSchedule` receipts exist as lab-only; extend to imported traces) using D.2's driver.
- ACCEPTANCE: import a production trace of a real race, replay it in the lab, observe the same interleaving (event sequence equality) and the same outcome.
- DEPENDS: D.1, D.2. SIZE: 1 week.

### D.4 DPOR race detection stops over-reporting
- WHY: LabRuntime hardcodes `LogicalClockMode::Lamport` (src/lab/runtime.rs ~2075) while `dpor.rs:183-185` accepts only vector clocks as happens-before evidence, so every conflicting cross-task pair is a race; `from_trace` is O(n^2). Bead vemwug is blocked on a TraceEvent schema break.
- WHAT: vector clocks in LabRuntime (or Lamport-aware happens-before), the schema change behind a versioned trace format, and an O(n log n) race extraction.
- ACCEPTANCE: a trace with two independent tasks reports zero races; a real race is reported; explorer seed count for a known-race scenario drops (recorded before/after).
- DEPENDS: trace schema version (D.1). SIZE: 1 week.

### D.5 Inert statistical machinery: feed it or delete it
- WHY: `OracleSuite::report_and_observe` (e-process monitor) has zero callers; `ConformalCalibrator` is used by no oracle; `LabRunReport::export_tla` has zero callers and no exported trace has ever been fed to TLC; `check_sheaf_consistency` is uncalled outside its test. About 5.7k LOC of README-advertised machinery with no runtime consumer.
- WHAT: e-process: LabRuntime calls `report_and_observe` after each oracle evaluation and the explorer stops early when the e-process rejects (the actual README claim); conformal: calibrate the futurelock idle threshold from prior seeds (one real consumer); TLA+: one e2e that exports and runs TLC in CI (C.4); sheaf: wire into the saga runner's consistency check or delete the module and the README section.
- ACCEPTANCE: each mechanism has one production or lab call site with a test that fails when the mechanism is disabled; README table "Current status" column updated per mechanism.
- SIZE: 1 week.

### D.6 Oracle determinism in user builds
- WHY: four oracles stamp `SystemTime::now()` into `detected_at` unless `cfg(test)`/`deterministic-mode`, so violation records are not byte-stable in user builds; `VirtualTimerWheel` is advertised "in the hot path" but unwired (LabReactor uses a BinaryHeap).
- WHAT: stamp lab virtual time; either wire `VirtualTimerWheel` into LabReactor or delete the README sentence.
- ACCEPTANCE: two runs of the same seed produce byte-identical crashpacks in a plain release build.
- SIZE: 1-2 days.

---

## 6. Workstream F: server stack

### F.1 Per-request child region with body obligation
- BEAD: asupersync-server-stack-hardening-eeexl1.6.10 (P1, open, claimed 2026-09-01).
- WHY: handlers run under a clone of the connection Cx; the epic's headline "client disconnect -> 499 + DB cancel + obligation-clean region close" depends on a real request region.
- WHAT/ACCEPTANCE: as the bead states; the acceptance must include a real-socket test where the client disconnects mid-handler and the handler's DB-style obligation is aborted and the region closes clean.
- SIZE: 1 week (owner active).

### F.2 HTTPS client proof and H2 client
- WHY: the pooled `HttpClient` could not trust any root until 2026-09-01 (fixed: `add_root_certificate`); there is no general HTTP/2 client (gRPC owns a private channel); pooling is H1-client only.
- WHAT: (done) HTTPS through the pooled client with an installed root; (todo) HTTPS with the `tls-webpki-roots` feature against a public host in an opt-in network test; an `Http2Client` built on the gRPC channel's H2 framing with the same fluent API, or an explicit README line that H2 is server-only.
- ACCEPTANCE: HTTPS e2e green under `tls` and under `tls-webpki-roots`; H2 client fetches a body from the in-repo H2 listener with flow control exercised (body larger than the initial window).
- SIZE: 1 week for the H2 client.

### F.3 WebSocket production gaps
- BEADS: eeexl1.11 (blocked 79 days), it4lr2 (parser bug, in progress 6 weeks).
- WHAT: keepalive (ping/pong timers), permessage-deflate, write backpressure; land the parser fix with the RFC6455 registry green.
- ACCEPTANCE: autobahn-style fragmentation and close cases in the registry plus a keepalive timeout test and a backpressure test (slow reader bounds writer memory).
- SIZE: 1 week.

### F.4 gRPC server streaming over real H2 and the H2 recv-window bug
- BEADS: eeexl1.10 (stale), v1fa8y (in progress since 06-18).
- ACCEPTANCE: server-streaming call over a real socket delivers N messages with flow control; the recv-window regression test from v1fa8y passes.
- SIZE: 1 week.

### F.5 Multi-connection H3 listener
- BEAD: eeexl1.23 (filed 2026-09-01), after the cwnd fix (bi6url, landed ccb5af622).
- ACCEPTANCE: two concurrent QUIC clients complete requests against one listener; a third client's handshake failure does not affect the first two.
- SIZE: 1-2 weeks.

### F.6 DNS truth
- WHY: "async DNS with address-family selection" is a blocking std UDP query on a spawned thread with post-hoc family filtering; `tests/dns_real_upstream.rs` hits public resolvers with no env gate.
- WHAT: either a reactor-driven UDP resolver or a README sentence saying it is blocking-pool-backed; gate the upstream test behind an env var.
- SIZE: hours (docs + gate) or 1 week (async resolver).

---

## 7. Workstream G: data and observability

### G.1 `File` poll traits through the blocking pool
- BEAD: asupersync-gap-file-poll-blocks-executor-lop0ul (P2).
- ACCEPTANCE: on a current-thread runtime a large `BufReader<File>` read must not stall a second task's checkpoint counter.
- SIZE: 3 days.

### G.2 Inspector reachability (done) and poll accounting
- WHY: done 2026-09-01: `Runtime::task_inspector`/`diagnostics`, `explain_cancellation`. Finding while doing it: `TaskRecord::total_polls` is not advanced on the production dispatch path, so the inspector's `poll_count` is 0 in production.
- WHAT: either advance the counter on the hot path (one relaxed increment per poll; benchmark it) or document `poll_count` as lab-only in `TaskDetails`.
- ACCEPTANCE: inspector e2e asserts `poll_count >= 1` after the task ran (if advanced) and the baseline bench gate is green; or the doc states the limitation and the e2e keeps the flag-based liveness proof.
- SIZE: hours.

### G.3 OTLP exporter composable in `MultiExporter`
- WHY: `impl MetricsExporter for OtlpHttpExporter::export()` always returns Err (src/observability/otel.rs ~7134), so OTLP cannot join the composition the README describes.
- WHAT: an async `MetricsExporter` path or a blocking bridge that submits to the blocking pool with a bounded queue.
- ACCEPTANCE: a `MultiExporter` of in-memory + OTLP delivers to a loopback OTLP listener (the existing prost-decoding test pattern) and the in-memory exporter simultaneously.
- SIZE: 2 days.

### G.4 Real-server suites green and MySQL native auth (done)
- WHY: MySQL native auth landed 2026-09-01 behind the opt-in with KATs; real-server proof depends on C.3.
- ACCEPTANCE: C.3's job green; `tests/integration/mysql_real_server.rs` gains a native-password case against a server configured for it.
- SIZE: with C.3.

### G.5 Self-referential conformance suites
- WHY: `tests/nats_core_protocol.rs`, `tests/conformance/postgres_logical_replication.rs`, `postgres_extended_query.rs`, `tests/conformance/kafka_record_batch_v2/*` import nothing from the crate (about 4.3k LOC testing local reimplementations); PostgreSQL has no logical-replication implementation in src while README claims coverage.
- WHAT: point each suite at the crate's codec (or delete the suite and the README bullet); implement logical replication or remove the claim.
- ACCEPTANCE: each surviving suite has at least one `asupersync::` import and fails when the crate codec is sabotaged.
- SIZE: 2-3 days.

### G.6 Kafka: decide native vs rdkafka (see K)
- WHY: zero native wire code in src; 13 epics and 91 tasks open; ADR-009 says KEEP rdkafka.
- WHAT: K.1 decides; if native proceeds, the first deliverable is a real broker round-trip in C.3's job, not a plan.

---

## 8. Workstream H: distributed and actors

### H.1 Remote handles region-owned; leases as obligations
- BEAD: asupersync-gap-remote-handles-region-owned-udjmtx (P2).
- ACCEPTANCE: region close drains a running remote computation (cancel/terminal exchange observed) with no obligation leak; a never-answering remote is reported lease-expired at the bound.
- SIZE: 1 week.

### H.2 Snapshot distribution transport, SWIM wiring, PBFT stub
- BEAD: asupersync-gap-snapshot-transport-swim-pbft-e6drlx (P2).
- ACCEPTANCE: two-process snapshot distribute/recover with one peer down; SWIM-driven route refresh on loopback; PBFT unreachable from the default public API or marked experimental.
- SIZE: 2 weeks.

### H.3 Spork tree-level restart
- BEAD: asupersync-dist-otp-completeness-8y37kz.2 (blocked, stale owner).
- WHAT: the live restart loop over `CompiledSupervisor` plans (one-for-one first), with intensity/backoff, wired to actor failures.
- ACCEPTANCE: a supervised child that panics is restarted according to the compiled plan; exceeding intensity escalates to the parent; the minimal Spork example demonstrates a restart (today it uses `SupervisionStrategy::Stop`).
- SIZE: 1 week.

### H.4 Wire format decision (JSON vs CBOR)
- WHY: the design bible mandates canonical CBOR; the code ships strict JSON with goldens.
- WHAT: record the decision in asupersync_plan_v4.md (JSON kept, or CBOR at the 0.5 boundary).
- SIZE: hours.

---

## 9. Workstream I: ATP and RaptorQ

### I.1 Bench receipts in git and an honest encrypted-tier table
- BEAD: asupersync-gap-atp-bench-receipts-xwyrr2 (P2).
- ACCEPTANCE: `git ls-files artifacts/atp_bench_matrix` nonempty; ledger entry dated; README cell table equals the committed scorecard.
- SIZE: 1 day plus bench time.

### I.2 Cross-machine QUIC receipt
- WHY: no QUIC or bonded transfer has ever been recorded between two real hosts (only atp-tcp plaintext 2026-06-13).
- ACCEPTANCE: one dated Hetzner-to-Contabo QUIC transfer with SHA-256 verification committed under artifacts.
- SIZE: 1 day (fleet access exists).

### I.3 Encrypted tier beats rsync on clean links, or the claim is retired
- WHY: encrypted tier loses 50M/perfect 1.48x and tree_big/perfect 2.46x; the MATRIX-235 lever claims were never banked.
- WHAT: profile the encrypted sender duty cycle on a perfect link (the ledger's own diagnosis was sender-side), land the pipeline lever, re-run the matrix; if it still loses, the merged epic (A.3) states the loss explicitly and the "beats rsync" phrase is qualified to the tiers where it holds.
- ACCEPTANCE: committed scorecard; README/ledger match; the epic's done criterion is met or rewritten.
- SIZE: 1-2 weeks.

### I.4 RaptorQ K=2048 interop and independent vectors
- BEAD: asupersync-gap-raptorq-k2048-interop-creh6g (P2).
- ACCEPTANCE: the K=2048 encoder differential passes un-ignored; independent vectors for K in {10, 100, 1000, 2048, 10000}; a planted single-byte vector corruption fails.
- SIZE: 3 days.

### I.5 ATP dead code
- WHY: 3.7k LOC unreachable files (src/net/atp/bonding.rs shadowed, compress/, sink/, src/atp/{adaptive_raptorq,cas,telemetry}.rs), 1.2k LOC `cfg(any())` tombstones, 14 `atp` CLI subcommands returning not-implemented, 8 `doctor` subcommands emitting constant JSON.
- WHAT: with owner permission (AGENTS.md forbids agent-initiated deletion) wire or delete the unreachable files; remove tombstones; either implement or remove the placeholder CLI subcommands from the help text (a subcommand that cannot work must not be listed as available).
- ACCEPTANCE: no `.rs` file under src is unreachable from the module tree (a script enumerates and the count is zero); `atp --help` lists only working subcommands.
- SIZE: 2 days after permission.

---

## 10. Workstream E: Browser Edition

### E.1 Decision: real scheduler or ledger
- BEAD: asupersync-decision-browser-scheduler-or-ledger-94g51y (P1).
- WHY: the wasm ABI is a handle ledger (`task_spawn` takes no future); README was corrected on 2026-09-01; the served wasm is from 06-19 and predates security fixes; last browser-engine runs were March; npm publish never succeeded.
- WHAT: owner chooses (A) a wasm-side scheduler polling Rust futures via a microtask/MessageChannel pump with the single-threaded three-lane policy, or (B) keep the ledger and remove "runtime/scheduler" language from packages, docs, and the demo.
- SIZE: decision: hours; (A) 3-4 weeks; (B) 2 days.

### E.2 Rebuild and pin the wasm from HEAD
- ACCEPTANCE: `packages/browser-core/asupersync_bg.wasm` hash equals a reproducible build from HEAD; the GA signoff hash follows the build; Pages serves the new binary.
- SIZE: 1 day.

### E.3 Browser-engine tests in CI
- ACCEPTANCE: the existing Playwright fixtures run headless in a workflow on push; dedicated-worker, native-stream, react, next rows get their first recorded runs.
- SIZE: 2 days.

### E.4 npm publish
- BEAD: yxwno1 (blocked, P1).
- ACCEPTANCE: `@asupersync/browser` resolves on the registry or a dated manual publish receipt is committed.
- SIZE: 1 day.

### E.5 Fix or drop the Rust browser modules nobody reaches
- WHY: `src/io/browser_storage.rs` and `browser_stream.rs` are unreachable from the exported ABI; four open BrowserStorage bugs fix code no consumer can call.
- WHAT: after E.1, either export them through the ABI (A) or close the bugs as unreachable (B).
- SIZE: with E.1.

---

## 11. Workstream J: governance diet

### J.1 Freeze and audit contract tests
- WHY: 306 of 396 `*_contract.rs` files never import the crate; 521 of 1,431 test files never import asupersync; 44.5% of test LOC is meta; zero commits show a contract failure leading to a runtime fix.
- WHAT: freeze creation of new contract tests and artifact JSON; audit each existing contract test against the creation gate (consumer, feature gated, defect class, deletion condition) and delete those that fail it (with owner permission per AGENTS.md); keep the unsafe ledger and the no-stub discipline (the two with a record of catching real drift).
- ACCEPTANCE: test LOC that never touches the runtime falls below 20%; every surviving contract test names in its module doc the feature it gates.
- SIZE: 1 week (mostly deletion review).

### J.2 Proof snapshot replaced by CI receipts
- WHY: 27 of 37 proof claims are rerun-required; 41 of 64 lanes have no dated evidence; the snapshot's fresh rows expire on 2026-09-22.
- WHAT: generate the claim dashboard from CI job results (job name = lane id) instead of hand-maintained JSON; delete claims nobody re-runs.
- ACCEPTANCE: the dashboard is a build artifact of C.1, not a tracked JSON; README links to it.
- SIZE: 2 days after C.1.

### J.3 Retire obsolete program artifacts
- WHY: swarm-governor, proof-traffic, clean-overlay, memory-residency contracts and runbooks describe swarm process, not the runtime, and consume README space (three H2 sections are pure governance).
- WHAT: move their README sections to docs/proof/ with one index line in README; retire artifacts whose lanes never ran.
- ACCEPTANCE: README under 120 KB; no README H2 section whose only subject is agent process.
- SIZE: 1 day.

### J.4 Unsafe ledger regenerated in CI
- WHY: complete (40/40 files) but 574 commits stale with 18 stale locators.
- WHAT: regenerate on a clean tree in a CI job; fail on drift.
- ACCEPTANCE: contract green at HEAD; a planted unsafe block without a row fails.
- SIZE: hours.

### J.5 Signoff artifacts that block closure
- WHY: `86fe9v` is held blocked by `parent_close_allowed=false` in a signoff JSON nobody refreshes.
- WHAT: refresh or retire; closure decisions live in beads, not in JSON.
- SIZE: hours.

### J.6 `rch exec` strings in the shipped crate
- WHY: 49 src files embed the literal `rch exec` (the private build fleet) in doc/help strings shipped to consumers.
- WHAT: move operator hints to docs; keep the crate free of fleet-specific text.
- SIZE: half a day.

---

## 12. Workstream K: Dependency Sovereignty decision

### K.1 Decide the program against its ADRs
- BEAD: asupersync-decision-dependency-sovereignty-62jqi3 (P1).
- WHY: 217 of 565 open beads; all 12 ADRs terminal KEEP; 3 crates cut over, 4 owned-alongside, about 25 untouched; native Kafka has zero src code against 13 epics.
- OPTIONS: close as superseded; re-scope to cutovers with measured benefit (hex/base64 owned engines exist: remove the crates; decide sqlite/fsqlite); or keep the status quo.
- ACCEPTANCE: a decision comment on the bead; A.2 executes the parenting/closing that follows.

### K.2 If re-scoped: the two cheap cutovers
- WHAT: replace `hex` and `base64` crate usage (45 and 18 src files) with the owned codecs; measure binary size and compile time before/after.
- ACCEPTANCE: crates removed from Cargo.toml; all tests green; numbers recorded in the ADR.
- SIZE: 2 days.

---

## 13. Workstream L: release train and semver boundary

### L.1 Every release is a bead with receipts
- BEAD: asupersync-gap-release-train-pzpol4 (P1).
- WHAT: tag v0.4.10 on the published commit (verify with `cargo package --list` against the crates.io tarball); a release checklist bead template: compat comparison against v0.4.3, `cargo publish --dry-run`, tag, CHANGELOG bullet, downstream canary result; fix or retire publish.yml.
- ACCEPTANCE: `git tag -l v0.4.10` nonempty on the right commit; the next release uses the template.
- SIZE: 1 day.

### L.2 Downstream canary
- WHY: AGENTS.md requires an opted-in consumer canary; ~30 local consumers exist and most pin `default-features = false`.
- WHAT: a job that builds three representative consumers (one `default-features = false`, one with `proc-macros`, one with `tls`) against HEAD.
- ACCEPTANCE: job green; a planted public-API removal fails it.
- SIZE: 1 day.

### L.3 The 0.5 boundary list
- WHY: several truths need a break: drain-by-default on `Runtime` drop (B.1), `#[must_use]` on `Outcome` (B.3 wider form), CBOR (H.4), removal of the not-implemented CLI subcommands (I.5), retiring `LabScheduler` (D.2).
- WHAT: a single tracked list with migration notes; nothing on it ships in 0.4.x.
- SIZE: hours to start; maintained.

---

## 14. Milestones

| Milestone | Contents | Exit criterion |
|---|---|---|
| M1 Truth and green (2 weeks) | A.1-A.6, C.1, C.5, C.6, J.4, J.5, L.1 | CI green three times; tracker in-progress < 60; README one-page block present and checked |
| M2 Kernel promises (3 weeks) | B.1-B.4, G.2, G.3 | headline README guarantees each have a native-runtime test with a planted negative |
| M3 Lab/prod convergence (4 weeks) | D.1-D.6, B.5 | a production trace replays in the lab; DPOR reports zero races on independent tasks |
| M4 Platforms and data (2 weeks) | C.2, C.3, C.4, G.1, G.4, G.5 | non-Linux and real-server jobs green |
| M5 Server stack (3 weeks) | F.1-F.6 | request region real; HTTPS/H2 client; WS gaps closed; multi-connection H3 |
| M6 Distributed (3 weeks) | H.1-H.4 | remote work region-owned; snapshot distribution across two processes; tree restart |
| M7 ATP honesty (2 weeks) | I.1-I.5 | committed receipts; cross-machine QUIC; encrypted claim true or retired |
| M8 Browser (decision + 1-4 weeks) | E.1-E.5 | per decision |
| M9 Diet and decisions (1 week, parallel) | J.1-J.3, J.6, K.1-K.2, L.2, L.3 | meta test LOC < 20%; program decision recorded |

Total: roughly 20 engineer-weeks of product work plus decisions, with M1 and
M9 runnable by a small number of agents in parallel with M2.

---

## 15. Definition of done for the whole plan

The plan is done when every row of the Phase 1 vision checklist is WORKING
or carries an explicit PARTIAL/PREVIEW label in the README one-page block
with a named test, the CI workflow has been green for a month, the tracker's
open beads are all either actively owned or explicitly parked with a date,
and a fresh reality check by an auditor who has not read this plan finds no
README claim without a behavioral test behind it.
