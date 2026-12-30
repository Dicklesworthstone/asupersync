# Unsafe Boundary Ledger

`artifacts/unsafe_boundary_ledger_v1.json` is the canonical inventory of
unsafe-code boundaries in the committed source tree. The ledger exists because
the workspace denies unsafe code by default, but still has legitimate narrow
exceptions for OS FFI, platform probes, target-specific SIMD, interior-mutability
primitives, test harnesses, fuzz targets, and satellite compatibility crates.

The ledger is an inventory and schema baseline. It is not a claim that every
platform-specific unsafe path was freshly executed on every host. UNSAFE-2 is
responsible for turning this baseline into a live-source contract test that
fails on unledgered unsafe additions or stale rows.

## Generation Scope

The v1 baseline was generated from committed `HEAD`, not from the dirty working
tree. That keeps the artifact reproducible from the commit that adds it and
avoids absorbing peer-owned uncommitted source edits into a tracker/artifact
commit.

The recorded scan ignores comments and string literals for unsafe syntax
matches. It records these site kinds:

- `allow_unsafe_code`
- `unsafe_block`
- `unsafe_fn`
- `unsafe_impl`
- `unsafe_trait`

UNSAFE-2 catch-up on 2026-06-18 refreshed the ledger against committed
`195add219024f19e5be0696e7aa6da5452b282ce`. That pass updated drifted
line-number locators for existing rows and added rows for the standalone
`atp` fd-limit resource boundary plus the Unix stream ancillary integration
test. The worktree was dirty with peer-owned files, so the artifact again
records committed `HEAD` only.

The 0.4.11 package-size change (`asupersync-0mhe1w`) moves complete test
modules without changing their bytes. The existing MPSC and oneshot raw-waker
probes, PostgreSQL environment fixture, and pool test allow scope now live in
`src/channel/mpsc_tests.rs`, `src/channel/oneshot_tests.rs`,
`src/database/postgres_tests.rs`, and `src/sync/pool_tests.rs`. Their ledger
rows retain the existing site IDs, categories, invariants, and evidence
requirements; only physical paths and the 33 operation locators change.
Each parent includes its test file under `cfg(test)`. This relocation adds no
unsafe operation and makes no new runtime or platform safety claim.

The remaining 0.4.11 locator reconciliation uses committed
`227451925b014cd3a47c351d204a401b82d633d8`. Existing unsafe statements were
matched through unchanged source spans from the 0.4.9 release, including
the allocation fixture and environment guards whose surrounding tests grew.
The epoll deregistration locator also names the existing `raw_fd` operand
correctly. Site IDs, categories, invariants, evidence requirements, and the
100-row/892-operation inventory remain unchanged. The exact syntax scan
must still pass; these location updates establish no new platform or runtime
safety result.

The September 9 release review at `754bbed5ee379e9efe278e343b79acbc29984134`
moves 20 existing locators after the driverless socket and runtime test changes.
All matched unsafe statements are unchanged: 13 TCP test calls, two Unix
ancillary locators, four runtime environment locators, and one pool test allow.
The 100 rows and 892 operations retain their categories, safety invariants,
evidence requirements, and platform coverage limits. This is source alignment,
not new unsafe code or additional platform execution evidence.

The September 11 reconciliation (`asupersync-8ktzrj`) moves 56 existing
locators after safe-only source changes: two ATP fd-limit locators, 13 TCP
test calls, two Unix ancillary locators, 35 process operations, and four
runtime environment locators. The first four paths match shared `main` at
`40af2f196b64a8ababf0be339749c6002f795271`; the runtime row includes the
coordinated `asupersync-a18rx3` builder overlay, SHA-256
`ea6c501fe7b4a1e165c2f35522729f5c861b5ecec5964cdf1187d0ac2da17fb1`.
The artifact records that overlay explicitly instead of describing this
reconciliation as committed-source-only. Matching each operation's source
preserves both Windows attribute-list entries even though the relocated
delete operation occupies the update operation's former line. The inventory
remains 100 rows and 892 operations, with unchanged safety invariants,
category evidence, and platform coverage limits. The focused RCH contract
must validate the resulting source/ledger alignment before this bead closes.

The September 27 reconciliation (`asupersync-31jdkv`) runs against
`93ded6fe73136947a65d938637570ad5e0b2c469`. It follows the
`asupersync-koo7j0` process row, which added the parent-death `prctl`,
`getppid` and `_exit` operations.
- It re-locates 39 locators in eight rows after safe-only line shifts
  (TCP stream, ATPD, OTel, signal, builder, MySQL, ATP journal sparse writer
  and ATP CLI).
- It ledgers the io_uring `fstat` descriptor-identity operations and the
  reused-descriptor test operations added by `746367874`, after review. That
  test now replaces its duplicated descriptor with one atomic `dup2`, so it no
  longer exposes a freed descriptor number to concurrent tests.
- It drops the two removed io_uring `fcntl(F_GETFD)` operations.
- It removes the `asupersync-tokio-compat/src/cancel.rs` row, whose only unsafe
  block was deleted by `7fb2cbb68`.
The inventory is now 99 rows and 895 operations. The categories, other safety
invariants, category evidence and platform coverage limits are unchanged.

On September 28, 2026 (`asupersync-bi2462.113`) one `test-or-lab-harness` row
was added for `tests/signal_subscription_isolation.rs`: one `allow(unsafe_code)`
scope and one `unsafe` block that restore `SIG_DFL` for the single signal a
re-executed child raises, before any asupersync registration. A nohup-style
launcher (RCH workers included) starts the test with `SIGHUP` ignored, and
`std::process::Command` cannot reset inherited dispositions. The inventory is
now 100 rows and 897 operations. The same change re-locates four
`src/runtime/builder.rs` locators that `d2322f15a` shifted by 36 lines
(`allow(unsafe_code)` and three test env-var mutations); their text and
reasoning are unchanged.

On November 7, 2026 one `test-or-lab-harness` row was added for
`tests/blocking_byte_reservation_allocator.rs`, the allocator canary of the
byte-bounded blocking pool: a counting `#[global_allocator]` that forwards to
`System` and counts live allocations of one watched size. `GlobalAlloc` is an
unsafe trait with unsafe methods, so safe Rust cannot express it. The
`allow(unsafe_code)` is scoped to that one `unsafe impl`, not to the file, and
the row lists it with the impl, its two methods and the two forwarding
`unsafe` blocks. The row is an inventory entry: it claims nothing about
`System`'s own correctness or about any production allocation path. The
inventory JSON now records 103 rows and 909 operations.

On December 24, 2026 (`asupersync-bi2462.180`) the row of `src/signal/signal.rs`
gained its first Unix operations: a `sigaction(2)` query that reads a signal's
disposition, and `signal_hook::low_level::register` for the action that reports
a signal to the dispatcher thread. The action only stores to an atomic and calls
`send(2)`. The row also has its present Windows lines again. In the row of
`tests/signal_subscription_isolation.rs` the one `unsafe` block now sets
`SIG_DFL` or `SIG_IGN`. This change adds 5 operations to the inventory. The tests
for it are `a_dispatcher_that_lost_its_pipe_gives_the_signals_back` and
E2E-RT-09; they say nothing about the Windows half.

`asupersync-bi2462.281` gave `tests/native_runtime_e2e.rs` a waker made by hand,
because no other one reports when it is cloned. Its row is new, with 2 operations.

On December 25, 2026 (`asupersync-bi2462.194`) every locator was matched again,
by exact statement text and order: 416 positions were stale. 121 operations had
moved unchanged with test modules that were split into 14 files; those files
have rows now. The 150 operations without a row were read one by one: 26 files
with the hand-written pin projections that `7ea11dd6a` put in place of
`pin-project`, the CPU affinity calls of `src/runtime/per_core.rs`, two test
wakers and one benchmark allocator. The projections have their own category,
`pin-projection`. Reading them showed that `pin-project` had also generated the
`Unpin` impls: 21 public types had lost `Unpin` for callers whose closures,
items or state are not `Unpin` (`asupersync-bi2462.300`). They have explicit
impls again, each bounded by exactly the pinned fields. The inventory now has
149 rows and 1,099 operations.

`asupersync-bi2462.250.1` added 2 operations to the row of `src/fs/uring.rs`. A
worker that waits for a pipe or a terminal now calls `libc::poll` on the
descriptor of the ring, in short steps, and pushes a cancel entry when nobody
wants the result any more. The `pollfd` is a local variable, and the entry names
its target by number and points at no memory. The buffer of the cancelled
request stays borrowed until the ring has reported its terminal completion.

`asupersync-builtin-quic-db-i74f9h.6` removed the row of `src/database/mysql.rs`.
The MySQL client overwrites password-derived buffers with `zeroize::Zeroizing`
now, like the PostgreSQL client, instead of volatile writes of its own. The
inventory has 148 rows and 1,099 operations.

`asupersync-builtin-quic-db-i74f9h.2` removed the row of
`src/database/postgres_tests.rs`. The test of an invalid `SSL_CERT_FILE` changed
the environment of the whole test process, which other tests read at the same
time. It gives the variable to a process of its own now and needs no `unsafe`.
The inventory has 147 rows and 1,095 operations.

## Row Schema

Each `sites[]` row must include:

- `site_id`: Stable identifier derived from the source path.
- `path`: Repository-relative Rust source path.
- `category`: Safety boundary class from the category table.
- `scope`: Current row granularity. The v1 rows are file-or-item boundaries.
- `feature_or_platform_gate`: Relevant `cfg` or Cargo feature context.
- `why_safe_rust_is_insufficient`: Why this boundary exists.
- `safety_invariant`: The invariant reviewers must preserve.
- `expected_evidence`: The evidence class required before relying on the row.
- `explicit_no_claims`: Boundaries that must not be inferred from this row.
- `operation_locators`: The unsafe/allow sites found in the path.

The top-level `category_evidence` object is the machine-readable review policy
for category-specific evidence. Every key in `categories` must have a matching
`category_evidence` entry with nonempty `required_evidence`,
`review_workflow`, and `explicit_no_claims` lists. Each site row cross-references
that policy through its `category`; reviewers should treat the row-level
`expected_evidence` as the local pointer and the category entry as the concrete
evidence checklist.

UNSAFE-2 may split broad file rows into narrower item rows when enforcement
needs per-block precision. If it does, it must keep stable identifiers or record
the migration in the child bead closeout.

## Category Evidence

| Category | Boundary | Expected evidence |
| --- | --- | --- |
| `reactor-ffi` | epoll, kqueue, io_uring, IOCP, and raw OS handles | RCH cargo checks/tests for the target-gated module plus focused reactor tests; platform-specific rows must state which hosts were not executed. |
| `filesystem-ffi` | raw file descriptors and platform filesystem handles | Focused filesystem tests plus ownership/drop assertions; no double-close or stale-handle reuse. |
| `process-signal-ffi` | PIDs, process groups, signals, waits, Windows events | Process lifecycle tests that tolerate exit races and do not assume global process state is stable. |
| `env-var-mutation` | process-global environment changes | Test isolation proof or serialized setup/restore; never cite as production runtime safety proof. |
| `platform-resource-metrics` | OS resource/load/socket table APIs | Bounds checks around returned sizes and focused metric parser/probe tests. |
| `simd-kernel` | target-feature-gated GF(256) kernels | Scalar parity tests, feature-gate proof, and architecture-specific RCH or documented no-host boundary. |
| `sync-internal-cell` | manual Send/Sync and interior mutable primitives | Loom, lab, or deterministic concurrency tests covering aliasing, drop, and wake protocol invariants. |
| `secret-memory-security` | zeroization and timing-security operations | Tests that prove the unsafe exists for security semantics and does not expose invalid references. |
| `database-test-or-ffi-boundary` | database protocol audit or invalid-data construction | Test-only confinement and sanitization/rejection assertions. |
| `network-ffi` | sockets, raw streams, and Unix ancillary control buffers | Socket ownership, nonblocking setup, and descriptor ownership/truncation tests. |
| `browser-boundary` | browser/wasm interop | Wasm/browser boundary tests or documented host limitation. |
| `compat-boundary` | satellite compatibility crate shims | Opt-in compatibility tests; must not weaken core runtime no-Tokio claims. |
| `conformance-boundary` | conformance binaries and vendor comparison helpers | Conformance-only tests; must not be cited as default production proof. |
| `fuzz-target` | fuzz harness raw wakers, pinning, or allocators | Fuzz harness build/smoke evidence; outside production runtime proof. |
| `test-or-lab-harness` | raw-waker and deterministic fixture helpers | Focused unit/lab tests; no production API claim. |
| `channel-test-boundary` | channel fixture extraction | Single-owner/drop invariant test for the fixture. |
| `stream-test-boundary` | stream fixture pinning or state access | Pin/ownership assertion in the fixture test. |
| `observability-test-boundary` | invalid telemetry/resource data construction | Sanitization/rejection tests only. |
| `atp-platform-boundary` | ATP platform capability or journal probes | Platform-gated RCH command or explicit no-host boundary. |
| `pin-projection` | hand-written structural pin projections of futures and streams | Tests that poll to completion and drop early; for public types, a compile-time test that `Unpin` depends on the pinned parts only. |

The Darwin UDP receive-interface boundary installs packet-info reporting on a
borrowed socket. It reads one nonblocking datagram and accepts only the exact
destination and receiving interface. The payload and ancillary buffers have
independent bounds, and truncation or ambiguous metadata discards the packet.
Native IPv4 and IPv6 loopback tests exercise the socket and batch limits. The
application still owns authorization and the lifetime of its interface proof.

The `src/runtime/reactor/io_uring.rs` row includes the capability probes' unsafe
submission helper and the fixed-buffer registration call. Fixed and provided
probe backing allocations and nonblocking Unix stream pairs live through every
terminal completion and cleanup attempt; each temporary ring drops before the
backing on every error path. The requested-only SQPOLL probe references no
external descriptor or buffer, completes its NOP, and drops its temporary ring
and polling thread before returning. An io_uring-feature RCH compile checks this
source boundary, but a nonterminal executable attempt proves neither live-host
support nor cleanup behavior.

The same row covers the runtime poll submission repair for
`asupersync-46kfli`. Its narrow `F_DUPFD_CLOEXEC` helper receives a raw descriptor
from `Source`, creates one owned duplicate without closing the original, and
checks the duplicate against the registration's captured file identity. The thread
that runs `poll` does this, not the one that registers (`asupersync-2mc31r`): a
request waits by descriptor number and identity until then, and a request withdrawn
before that never reaches the kernel. A queued
poll keeps that duplicate even if submission fails. The runtime ring has no
SQPOLL and uses plain PollAdd without ASYNC, LINK or DRAIN flags: after a submit
syscall returns with an empty SQ, the kernel has resolved every submitted file
reference, so the duplicate can close. At most one unconsumed poll retains a
duplicate; later arms must first make progress on it. Ring teardown precedes
dropping any retained duplicate.

Cancellation intent stays in the retry queue until its SQE is actually pushed,
then belongs to the SQ across syscall failures. Plain PollAdd installs a live
poll in the kernel cancellation hash before a following cancellation is issued;
future changes to submission flags must re-establish this ordering. Native
regressions must show that failed registration tolerates exact descriptor reuse,
failed replacement keeps the registration and loses no readiness, rearm and deregistration
failures eventually release kernel-held socket references, and a queued wake
poll is not duplicated. Source review and locator checks do not execute these
proofs. This repair adds duplication, identity `fstat`, and close work per arm;
it claims neither a performance gain nor completion-queue overflow recovery.

The `src/runtime/reactor/completion.rs` row
(`unsafe-src-runtime-reactor-completion-rs`, `asupersync-bi2462.177`) covers the
Linux/Android `io-uring` completion-reactor backend. Every pushed SQE retains
ownership of its `Box<[u8]>` buffer and `F_DUPFD_CLOEXEC` duplicate descriptor
in `Queued`/`InFlight` slot state across `ring.submit()` errors until a terminal
CQE is reaped or a bounded `Drop` (2s deadline via `submit_with_args(1, 50ms)`)
intentionally leaks the buffers of still-active operations via
`std::mem::forget` while incrementing `leaked_completion_buffers()`. Their
duplicated descriptors are closed, because the kernel holds a file reference of
its own for every entry that it has taken. The caller's descriptor number never
enters an SQE: a number that is not open becomes -1, and an operation whose
descriptor cannot be duplicated is refused with its buffer. Blocking `reap`
waits and the lazy autonomous CQE pump watcher poll owned
`EFD_NONBLOCK | EFD_CLOEXEC` eventfds strictly outside the reactor mutex, and
`Drop` stops and joins the watcher. When the pump waker itself drops the last
reference, the watcher ends after the callback and takes the ring down on its
own thread; it holds the ring and the eventfds through `Arc`s until then. Live
Linux regressions in `E2E-RT-17`
(`tests/native_runtime_e2e.rs`) and the exhaustive 3-slot state-machine model
(`tests/ucr02_completion_reactor.rs`) validate these invariants on kernels with
`IORING_FEAT_EXT_ARG`; kernels without `IORING_FEAT_EXT_ARG` return
`Unsupported`, and Linux proof does not cover Android or other platforms.

## Review Rules

New unsafe code is acceptable only when all of these are true:

1. The safe-Rust alternative was considered and is insufficient for the local
   boundary.
2. The new site has a ledger row with a concrete safety invariant.
3. The row names the evidence needed for its category.
4. The implementation uses the narrowest practical `#[allow(unsafe_code)]`
   scope. Prefer item-scope allows over file-scope allows when the boundary is
   narrow.
5. The proof lane or test evidence does not overclaim. Test-only, fuzz,
   conformance, compat, and platform-specific rows must say what they do not
   prove.

MPSC RawWaker clone-probe note for `src/channel/mpsc.rs`: the private
`cfg(test)` fixture exists because safe `Arc<impl Wake>` construction cannot
observe an executor's RawWaker clone callback. Every fixture data pointer owns
one `Arc<RawWakerProbe>` strong reference: clone borrows it with
`ManuallyDrop` and returns one newly owned raw Arc, by-value wake and drop each
consume one raw Arc, and wake-by-reference borrows without consuming. The
focused MPSC tests must show that clone callbacks observe the channel mutex
available, locked head/batch snapshots clone only `Arc<RegisteredWaker>`, a
`wake_receiver()` edge raised from the clone callback is replayed, and final
waker destruction occurs after unlock. This test-only evidence does not prove
arbitrary executor waker correctness, every channel implementation, broad
runtime health, performance, or release readiness.

Oneshot RawWaker clone-probe note for `src/channel/oneshot.rs`: the private
`cfg(test)` fixture exists because safe `Arc<impl Wake>` construction cannot
observe an executor's RawWaker clone callback. Every fixture data pointer owns
one `Arc<RawWakerProbe>` strong reference: clone borrows it with
`ManuallyDrop` and returns one newly owned raw Arc, by-value wake and drop each
consume one raw Arc, and wake-by-reference borrows without consuming. The
focused oneshot tests must show that clone callbacks observe the channel mutex
available, a pre-cancelled receive invokes no clone callback, clone-triggered
terminal and cancellation changes are rechecked before `Pending`, and the
future owns and clears exactly one cancellation-Waker registration. This
test-only evidence does not prove arbitrary executor waker correctness, every
channel implementation, broad runtime health, performance, or release
readiness.

Network FFI note for `src/net/unix/stream.rs`: the
`unsafe-src-net-unix-stream-rs-recvmsg-ancillary` row covers the raw `recvmsg`
control-buffer parser used to avoid leaking kernel-installed `SCM_RIGHTS` file
descriptors when `MSG_CTRUNC` is set. Review must verify that parsing is bounded
by kernel-reported `msg_controllen`, every parsed fd is surfaced exactly once to
`SocketAncillary`, and truncation remains visible to callers. The focused
regression evidence is
`recv_with_ancillary_surfaces_partial_truncation_fds_without_leak`; syntax-only
`cargo check -p asupersync` does not execute it, and Linux evidence does not
prove every Unix CMSG layout.

Exact-image process FFI note for `src/process.rs`: the
`unsafe-src-process-rs` row also covers the Windows-only exact-image spawn
boundary. Three inheritable pipe ends are created for child stdio while the
parent ends have inheritance cleared; `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
restricts inheritance to those three handles, and
`PROC_THREAD_ATTRIBUTE_JOB_LIST` atomically places the child in a
kill-on-close Job Object before it can execute. Every successful raw handle is
immediately transferred to one `OwnedHandle`, the initialized attribute-list
allocation outlives `CreateProcessW`, and the application path is passed
explicitly rather than resolved or interpreted. Native Unix lifecycle tests
and a Windows cross-target check do not execute these Win32 calls; a native
Windows lifecycle lane is required before claiming runtime coverage.

A child with `OwnedProcessConfig::with_linux_cgroup` enters its cgroup in the
same pre-exec hook as the process group: one `write(2)` of a static byte string
to a descriptor opened before the fork, with no allocation and no lock.

Owned process-group cleanup note for `src/process.rs` (`asupersync-bi2462.251`):
the `unsafe-src-process-rs` row also covers two append-only Unix FFI calls at
the end of `src/process.rs`: `libc::waitid(P_PID, pid, &mut info, WEXITED |
WNOHANG | WNOWAIT)` (used on macOS, BSD, and non-`full-platform` Linux builds;
`full-platform` Linux uses safe `nix::sys::wait::waitid`; without `WNOHANG` when
the caller waits for the exit) and macOS
`libc::proc_listpids(PROC_PGRP_ONLY = 2, pgid, ...)` to enumerate live members
of an owned process group while the exited leader remains an unreaped zombie
reserving its PGID. Both calls operate only on stack-zeroed `siginfo_t` or
length-checked `Vec<libc::pid_t>` buffers for direct owned children; Linux tests
and macOS cross-target checks do not execute the macOS `proc_listpids` path
natively.

`ExactImageChild` and the cancel drain of `Child` use the same `waitid` call
(`asupersync-7tg3di`): each kills its process group while the exited leader is
still unreaped, and reaps it after that.

breakage rehearsal for unsafe review changes:

1. Add a temporary unledgered unsafe site in a local throwaway edit.
2. Run the focused contract command with `RCH_REQUIRE_REMOTE=1 rch exec`.
3. Confirm the failure reports the path, line, site kind, nearby context, and
   suggested site-id skeleton.
4. Remove the temporary edit before committing. Never commit the rehearsal
   breakage.

## Follow-Up Contract

UNSAFE-2 adds `tests/unsafe_boundary_ledger_contract.rs`, wired through the
`unsafe-boundary-ledger-contract` lane in
`artifacts/proof_lane_manifest_v1.json` and the matching row in
`artifacts/proof_status_snapshot_v1.json`.

The canonical proof command is:

```bash
RCH_REQUIRE_REMOTE=1 rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_unsafe_boundary_ledger_contract CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 RUSTFLAGS='-D warnings -C debuginfo=0' cargo test -p asupersync --test unsafe_boundary_ledger_contract -- --nocapture
```

The scanner is lexical: it masks comments, string literals, character literals,
and raw strings before searching for active unsafe syntax. It detects unsafe
blocks, unsafe functions, unsafe impls, unsafe traits, and unsafe-code allow
scopes, including unsafe blocks inside macro bodies. It is not a Rust type
checker or safety proof.

The contract fails when:

- a new unsafe block, unsafe fn, unsafe impl, unsafe trait, or unsafe-code allow
  scope appears without a row;
- a row points at a removed or changed site;
- a broad allow scope has no child-site list or explicit local justification;
- diagnostics cannot identify the path, line, site kind, and suggested row
  skeleton.

Passing this lane proves only that the ledger and source locators are aligned.
It does not prove unsafe correctness, execute platform-specific FFI paths, prove
every cfg-gated host path, or replace the category-specific evidence listed
above.
