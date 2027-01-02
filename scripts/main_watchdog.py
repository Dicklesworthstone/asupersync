#!/usr/bin/env python3
"""Main watchdog: verify every new `origin/main` commit through RCH (asupersync-bi2462.147).

GitHub Actions is disabled for this repository and web/API commits bypass the
local pre-push hook, so nothing checks what lands on main. This helper is the
detection half of that gap: it is an agent-run loop, not enforcement. It never
reverts, edits, or pushes anyone's code.

Modes:
  plan      List commits since the last covered SHA (or --since), with per-commit
            flags and the lanes and targeted tests a batch needs. Read-only git.
  run       Execute the plan's lanes through `rch exec --base <sha> --clean-overlay
            --no-overlay`, classify each log fail-closed, bisect a new red to its
            first commit, append receipts, and (with --file-beads) file one P0 bead
            per new red signature. After that it runs the periodic lanes that are due,
            also when there is no new commit (at most --max-periodic of them, all with
            --all-periodic). State lives outside the repository.
  evaluate  Run the same engine against a JSON scenario of commits and raw lane
            logs. Nothing is executed and no bead is filed; bead payloads are
            printed. This is the dry-run the planted-red acceptance check uses.
  summary   Daily summary and exit metrics from receipts, git, and the tracker, with
            the ledgers of asupersync-bi2462.147.1: rule-3 receipt latency per
            no-compile-path commit (overdue after 2 h, escalated after 6 h), test
            targets added in the window that no lane has executed, stranded or
            stale work in the shared checkout, and duplicate-fix leads (same bead,
            or overlapping lines from different bases: a lead, not proof). `run`
            files the 6 h escalations for commits after `--ledger-since`: a P0 for each
            commit, or a single one when more than ten are due at once. It also lists
            owner decisions recorded in bead comments (explicit markers only) that no
            later commit cites after 48 h. With --limits it ends with 1 and names each
            lane whose newest receipt is too old: 24 h for a lane of every batch, its
            interval and another 24 h for a periodic one. --limits-from TIME also
            refuses every gap of that length since TIME.

A lane is green only when the remote exit is 0, cargo reached `Finished`, nothing
failed to compile, and (for test lanes) every expected target ran at least one
test and none failed. Admission refusals, RCH false greens (E412/E504), missing
remote exits, and zero-test runs are never green. A lane that left something out on
purpose is "partial". One that RCH ended at its time limit proves nothing, unless a
test was still running then.

A run closes the escalation bead of a commit only if it executed what that commit
owes: the default check, a check with the features of its gated modules, its test
targets, and the unit tests of its modules. Otherwise it leaves a comment that names
what is missing, and the next run includes those paths. A failure is known only if it
is the recorded one, compared by the messages of all its panics or by the text of the
compiler error: a test that fails for another reason, or a second lint, is new.

Changed `src/` files are mapped through the module tree (`mod` declarations,
`#[path]`, `include!`) to their lib module path and the `cfg` features on their
chain and on the modules written out inside them. Touched feature-gated modules add a
`check-features` all-targets check and
run the lib lane with those features, as one union: a break that shows only under
a subset of them is not detected (`--with-all-features` checks the full set). A
`clippy-features` lane lints every target under that union plus the required
features of touched test targets, which no default lane builds. A
changed file no crate root reaches is reported as unmapped: nothing compiles it.
A touched workspace member crate (for example asupersync-macros) gets its own
`cargo test -p <crate>` lane; `clippy-members` lints all of them in every batch. A change
under `src/` also runs `asupersync lab differential` in the `lab-differential` lane. Every
batch runs the whole library suite with `test-internals` (`lib-all`). Head lanes run
`--parallel` at a time; bisection is serial.

Periodic lanes (`PERIODIC_LANES`, one library run with every optional feature, and a row for
each Cargo feature with and without the default ones) cover what no batch touches. They have
their own interval, file one P1 bead for lanes that fail together, and say nothing about a
single commit. A suite among them goes through `scripts/run_all_e2e.sh` and is judged by the
summary of that run.
"""

from __future__ import annotations

import argparse
import datetime as dt
import functools
import hashlib
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, NamedTuple

SCHEMA_VERSION = "main-watchdog-v1"
WATCHDOG_BEAD = "asupersync-bi2462.147"
DEFAULT_STATE_DIR = Path(os.environ.get("RCH_TARGET_BASE", "/data/tmp")) / "asupersync_main_watchdog"
WEB_API_IDENTITY_SUFFIX = "@users.noreply.github.com"
# Tracker writes go straight to .beads/issues.jsonl, as the shared checkout's agents write it.
# In DB mode the local beads.db falls behind that JSONL and br then refuses every export, so
# beads filed here stayed DB-only: bi2462.147.103-.122 reached the JSONL a day late (435d9811e).
BR = ["br", "--no-db"]

VERDICT_GREEN = "green"
VERDICT_PARTIAL = "partial"  # nothing failed, but the lane left out what its skip list names
VERDICT_RED = "red"
VERDICT_DEFERRED = "deferred"  # admission refused; retry later
VERDICT_NO_EVIDENCE = "no-evidence"  # ran, but proves nothing (false green, zero tests, no exit)

FLAMEGRAPH_DIRS = ("src/runtime/scheduler/", "src/channel/", "src/obligation/", "src/cancel/", "src/sync/")
PROOF_NOTE_DIRS = ("src/obligation/", "src/safety/")
MAX_LIB_FILTERS = 40

# Self-declared absence of compilation or execution, as web/API commits phrase it
# ("Tests have NOT been compiled or executed", "compilation and Rust tests have NOT
# run", "Rust/Cargo/RCH are unavailable", "rch not found, exit 127"). A commit that
# merely describes someone else's code as "never compiled" must not match.
NOT_COMPILED_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\b(?:not|none)\s+(?:been\s+|yet\s+)?(?:compiled|executed|run)\s+(?:or|nor|and)\s+(?:compiled|executed|run|tested)\b",
        r"\b(?:compilation|tests?)\b[^.\n]{0,80}\b(?:have|has)\s+not\s+(?:been\s+)?run\b",
        r"\b(?:compilation|tests?|rustfmt)\b[^.\n]{0,80}\b(?:are|is|were|was)\s+not\s+run\b",
        r"\bremains?\s+not\s+run\b",
        r"\b(?:rust|cargo|rustc|rch)\b[^.\n]{0,40}\b(?:are|is)\s+(?:absent|unavailable)\b",
        r"\brch\s+not\s+found\b",
        r"\bnot\s+(?:rust\s+)?execution(?:\s+evidence)?\b",
        r"\b(?:compilation|execution|compiler|tests?)\b[^.\n]{0,60}\bremains?\s+unverified\b",
        r"\bnot\s+executed\s+proof\b",
        r"\bno\s+compilation\b",
    )
]
BEAD_ID_RE = re.compile(r"\b(?:br-)?asupersync-[a-z0-9]+(?:[.-][a-z0-9]+)*\b|\bbr-[a-z0-9]+(?:[.-][a-z0-9]+)*\b")
WORKSPACE_CRATES = {
    "asupersync-macros",
    "asupersync-conformance",
    "asupersync-browser-core",
    "asupersync-tokio-compat",
    "asupersync-wasm",
    "asupersync-zstd",
}
UNSAFE_BLOCK_RE = re.compile(r"\bunsafe\s*\{")
INNER_CFG_RE = re.compile(r"#!\[cfg\(")
CFG_TOKEN_RE = re.compile(r'\s*(?:([A-Za-z_][A-Za-z0-9_]*)|("[^"]*")|([(),=]))')
# A `mod x;` at column 0 (the tree has no indented or macro-wrapped file modules).
MOD_DECL_RE = re.compile(r"^(?:pub(?:\([^)\n]*\))?[ \t]+)?mod[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*;", re.MULTILINE)
INLINE_MOD_RE = re.compile(MOD_DECL_RE.pattern.removesuffix(";") + r"\{", re.MULTILINE)
INCLUDE_RE = re.compile(r'\binclude!\(\s*"([^"]+)"\s*\)')
ENV_GATE_RE = re.compile(r'"REAL_[A-Z0-9_]+"')
# `env!` alone: a test that looks the variable up at run time reports a missing binary itself.
STARTED_BINARY_RE = re.compile(r'\benv!\(\s*"CARGO_BIN_EXE_([A-Za-z0-9_\-]+)"')
TEST_ATTR_RE = re.compile(r"^\s*#\[(?:\w+::)*test\b", re.MULTILINE)
IGNORE_ATTR_RE = re.compile(r"^\s*#\[ignore\b", re.MULTILINE)
MORE_TESTS_RE = re.compile(r"^\s*(?:pub\s+)?mod\s+\w+\s*;|\binclude!|^\s*\w+!\s*[({]", re.MULTILINE)
COMMENT_LINE_RE = re.compile(r"^\s*(?://.*)?$")
PATH_ATTR_RE = re.compile(r'^path\s*=\s*"([^"]+)"$')
RUST_TOKEN_RE = re.compile(r"""//[^\n]*|/\*.*?\*/|\bb?r(#*)".*?"\1|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\\n])'""", re.DOTALL)
INLINE_TESTS_RE = re.compile(r"#\[cfg\((?:test|all\(test\b[^\]]*)\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))? )?mod \w+ \{")
REEXPORT_RE = re.compile(r"\bpub(?:\([^)]*\))? use [^;]+;")
TOP_LEVEL_PUB_RE = re.compile(r"^pub (?:async |const |unsafe )*(?:struct|enum|trait|fn|type|const|static|union) (\w+)", re.MULTILINE)
ITEM_RE = re.compile(r"\b(?:struct|enum|trait|type|union|fn|const|static) (\w+)")
USE_TREE_RE = re.compile(r"(\w+)::\{([^;]*)")
EXPERIMENTAL = "//! Experimental:"
WORKSPACE_SOURCES = ("frankenlab/src", "asupersync-browser-core/src", "asupersync-tokio-compat/src", "asupersync-wasm/src")
# Public modules that no other production code used on 2026-12-22, without a label. Most are for
# callers of the library; asupersync-bi2462.150 has the verdicts on the others. A module that is
# connected, labelled or removed leaves the list. Add one only if callers alone are meant to use it.
UNUSED_PUBLIC_MODULES = frozenset(
    """
    agent_swarm::control_plane atp::adapter::tcptls atp::atpd::state atp::benchmark::suite atp::cache::policy atp::cache::storage atp::diagnostics
    atp::governance::config atp::grant::manager atp::grant::pairing atp::journal::delta_cas atp::journal::recovery atp::mailbox::client
    atp::mailbox::storage atp::planner atp::reconcile atp::repair_receiver atp::slepian_wolf atp::swarm::coordinator atp::timing_security
    atp::transfer_actor atp::upgrade_integration audit::blocker_receipt audit::meta_audit audit::proof_traffic_blocked_loop_e2e bytes::profiling
    cancel::symbol_cancel channel::clock_skew channel::crash channel::fault channel::partition cli::atp_user_journey cli::atp_workflows
    cli::completion cli::first_run cli::progress cli::upgrade codec::bytes_codec codec::lines combinator::laws combinator::race
    combinator::stream_send compression::zstd cx::capacity_ticket cx::dynamic_service cx::policy_region cx::resource_bracket::saga cx::scoped_hedge
    cx::scoped_join cx::scoped_quorum cx::scoped_race_all cx::scoped_retry cx::supervisor_service cx::wrappers desktop_samples
    distributed::adaptive_layout distributed::anti_entropy::native distributed::consensus::udp distributed::global_names::native
    distributed::membership::cluster distributed::node error::recovery fs::uring fs::vfs grpc::native_streaming grpc::native_upload grpc::web_client
    grpc::web_handler http::auto http::trace_client io::browser_storage io::browser_stream io::copy_session io::replay_archive lab::atp_path::harness
    lab::benchmark_cartel lab::crashpack::agent_proof lab::deadlock_radar lab::exact_dpor lab::fixtures::repair_roi_e2e lab::forensics
    lab::network::harness lab::numa lab::opportunity lab::oracle::priority_inversion lab::replay_minimization lab::snapshot_restore lab::swarm_replay
    lab::virtual_time_wheel messaging::capability::routing messaging::federation messaging::protocol messaging::session::conformance
    messaging::session::obligation messaging::session::synthesis messaging::snapshot messaging_primitives_conformance_tests migration
    net::atp::chunk::change_detect net::atp::datagram::probes net::atp::discovery net::atp::handshake::key_schedule net::atp::handshake::retry
    net::atp::handshake::traces net::atp::loss::persistent_congestion net::atp::protocol::byzantine_defense net::atp::protocol::packet_assembly
    net::atp::quic::connection net::atp::quic::recovery net::atp::quic::transfer_brain net::atp::sdk::diagnostics
    net::atp::sdk::native_auth::live::pull net::atp::sdk::native_auth::live::reader net::atp::sdk::native_auth::live::writer net::atp::sdk::session
    net::atp::test_utils net::atp::transport_common::multisource net::quic_native::forensic_log net::sys::windows net::tcp::socket
    net::tcp::virtual_tcp net::unix::datagram obligation::choreography::pipeline obligation::conformance_runner obligation::guarded
    obligation::metamorphic_tests obligation::no_leak_proof obligation::recovery obligation::separation_logic observability::analyzer_plugin
    observability::async_export observability::debt_runtime_integration observability::network_diagnostics observability::otel_structured_concurrency
    observability::otlp_dst_clock_jump_audit_test observability::otlp_trace_exporter observability::performance_budget_monitor
    observability::resource_accounting observability::runtime_integration observability::structured_cancellation_analyzer plan::execute plan::fixtures
    plan::latency_algebra raptorq::builder raptorq::regression raptorq::test_log_schema real_obligation_leak_check_e2e_tests
    record::symbol_obligation_tracker record::symbolic_obligation runtime::effects::atp_stream_example runtime::effects::network
    runtime::effects::send_permit runtime::epoch_gc_integration runtime::epoch_tracking runtime::kernel runtime::legacy_profile
    runtime::reactor::source runtime::resource_cleanup_verifier runtime::scheduler::intrusive runtime::scheduler::intrusive_heap
    runtime::scheduler::priority_inversion_oracle runtime::scheduler::state_backing runtime::scheduler::stream_priority
    runtime::scheduler::work_stealing_checker runtime::task_local runtime::timer service::buffer service::filter service::reconnect service::steer
    spork::event_manager time::intrusive_wheel trace::causality trace::compat trace::compression trace::delta_debug trace::distributed::collector
    trace::filter trace::format trace::recovery trace::streaming transport::half_close_conformance_tests transport::multipath_stream transport::router
    transport::udp web::debug web::health web::negotiate web::nextjs_bootstrap web::security web::session web::static_files
    """.split()
)
# Public modules that neither README.md nor docs/ named on 2026-12-23 (asupersync-bi2462.282). A module
# that gets a document, a label or loses its `pub` leaves the list; add none. The list and its check
# go when it is empty.
UNDOCUMENTED_MODULES = frozenset(
    """
    adapter_certification agent_swarm agent_swarm::handoff_verifier agent_swarm::release_proof_aggregator atp::directory_reconcile audit
    audit::meta_audit bytes::buf bytes::profiling cancel::protocol_state_machines channel::clock_skew channel::crash channel::flow_control_monitor
    channel::partition cli::completion cli::error cli::first_run cli::progress cli::upgrade codec::base64 codec::bytes_codec codec::decoder
    codec::encoder codec::lines codec::raptorq combinator::join_set combinator::stream_collect combinator::stream_control combinator::stream_send
    compression compression::zstd conformance conformance::traceability cx::cancelled cx::child_region cx::policy_region cx::scoped_cpu cx::scoped_fs
    cx::scoped_hedge cx::scoped_join cx::scoped_race cx::scoped_race_all cx::scoped_timeout desktop_profile desktop_samples
    distributed::adaptive_layout distributed::computation_schema distributed::consensus distributed::consensus::authenticated
    distributed::consensus::pbft distributed::consensus::types distributed::consensus::udp distributed::node error::recovery evidence fs::platform
    fs::scoped grpc::health_rpc grpc::interceptor grpc::native_stream grpc::native_streaming grpc::native_upload grpc::reflection_descriptor
    grpc::reflection_rpc grpc::service grpc::status grpc::streaming grpc::web_client grpc::web_handler http::auto http::client http::sse
    http::trace_client io::replay_session io::replay_session::ordered io::replay_session::ordered::poll io::transfer_session lab::atp_path
    lab::atp_path::harness lab::benchmark_cartel lab::crashpack lab::crashpack::agent_proof lab::crashpack::evidence_ledger lab::crashpack::oracle
    lab::crashpack::replay lab::deadlock_radar lab::exact_dpor lab::exact_explorer lab::exploration_budget lab::fixtures lab::fixtures::repair_roi_e2e
    lab::forensics lab::http lab::meta lab::meta::mutation lab::meta::runner lab::network lab::numa lab::opportunity lab::replay_minimization
    lab::schedule_minimizer lab::schedule_minimizer::reproducer lab::util lab::util::stack_trace link messaging::resp3_nested_conformance
    messaging_primitives_conformance_tests net::happy_eyeballs net::stun net::sys net::sys::windows obligation::calm obligation::choreography
    obligation::choreography::codegen obligation::choreography::pipeline obligation::conformance_runner obligation::crdt
    obligation::graded_conformance obligation::guarded obligation::leak_check_conformance observability::async_export
    observability::cancellation_analyzer observability::cancellation_debt_monitor observability::cancellation_tracer observability::collector
    observability::context observability::debt_runtime_integration observability::histogram_conformance observability::level
    observability::network_diagnostics observability::network_truth observability::otlp_dst_clock_jump_audit_test
    observability::performance_budget_monitor observability::pressure_governor observability::runtime_integration
    observability::structured_cancellation_analyzer observability::swarm_pressure_governor plan::extractor plan::fixtures plan::latency_algebra
    prelude protocol_serialization_golden_tests raptorq::offline_tuner raptorq::regression real_channel_mpsc_combinator_select_integration_e2e_tests
    real_obligation_leak_check_e2e_tests record::distributed_region record::symbol_obligation_tracker record::symbolic_obligation runtime::changepoint
    runtime::effects runtime::effects::atp_stream_example runtime::effects::network runtime::effects::send_permit runtime::epoch_gc
    runtime::epoch_gc_integration runtime::epoch_tracker runtime::epoch_tracking runtime::legacy_profile runtime::local
    runtime::obligation_conservation runtime::obligation_mailbox runtime::panic_isolation runtime::reactor_model runtime::resource_cleanup_verifier
    runtime::spawn_mailbox runtime::state_verifier runtime::stored_task runtime::task_local security::authenticated security::context security::error
    security::secret service::buffer service::circuit_breaker service::concurrency_limit service::filter service::hedge service::load_shed
    service::reconnect service::retry service::steer sync::atomic sync::pl test_ndjson test_utils time::delay_queue time::intrusive_wheel time::replay
    time::utc trace::certificate trace::compat trace::compression trace::filter trace::incident trace::integrity trace::lifecycle
    trace::raptorq_journal trace::raptorq_journal_writer trace::recovery trace::refinement_firewall trace::streaming trace::verified transport::error
    transport::framed transport::half_close_conformance_tests transport::multipath_stream transport::udp types::builder types::id types::policy
    types::pressure types::resource types::rref types::symbol_set util::cache util::det_hash util::det_rng util::entropy_replay util::path_security
    util::pool util::resource util::stack_trace web::handler web::health web::nextjs_bootstrap web::sse
    """.split()
)
# A cfg requirement lists the alternative feature sets that make a predicate hold in a
# watchdog build (Linux RCH worker, default features on). TRUE holds as is; NEVER has no
# alternative (nothing the watchdog runs compiles it); None is not understood.
TRUE: frozenset[frozenset[str]] = frozenset({frozenset()})
NEVER: frozenset[frozenset[str]] = frozenset()
REMOTE_EXIT_RE = re.compile(r"Remote command finished: exit=(\d+)")
# rch refuses the base commit's own Cargo manifests (for example a nested workspace
# fixture with a missing member). That is a property of the commit, so it is
# refused again on every retry: nothing ran, and nothing will.
DEPENDENCY_PREFLIGHT_RE = re.compile(r"\bRCH-E413\b")
DEPENDENCY_PREFLIGHT_REASON = "rch dependency preflight refused this commit's tree (RCH-E413): nothing ran"
# rch transport failures (RCH-E1xx: an SSH timeout or a refused connection) that end an
# invocation before any remote result. On 2026-10-12 `SSH command timed out after 20s`
# on hz4 (RCH-E104) left a run's check-features lane without evidence, and one such lane
# keeps the whole batch uncovered, so a quick one is retried. A long one (a build that
# used up its whole timeout, also RCH-E104) is not.
RCH_TRANSPORT_RE = re.compile(r"\bRCH-E1\d\d\b")
TRANSPORT_RETRIES = 2
TRANSPORT_RETRY_MAX_SECONDS = 600
# A lane the worker left undecided (rustc killed for memory, or a run whose completion
# rch could not confirm) is retried once, on WATCHDOG_RETRY_WORKERS (default: the clippy
# workers), unless it already ran this long.
NO_EVIDENCE_RETRY_MAX_SECONDS = 7200


def rch_transport_retryable(text: str, code: int, elapsed: float) -> bool:
    """True when this rch invocation failed in transport, quickly, before any remote result."""
    return (
        code != 0
        and elapsed < TRANSPORT_RETRY_MAX_SECONDS
        and not REMOTE_EXIT_RE.search(text)
        and bool(RCH_TRANSPORT_RE.search(text))
    )
WORKER_RE = re.compile(r"Selected worker: (\S+)")
EXECUTED_TEST_RE = re.compile(r"^test (\S+)(?: - should panic)? \.\.\. (ok|FAILED)$")
TEST_RESULT_RE = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out"
)
# The binary in parentheses carries the target's name; a target at a nested path
# (tests/atp/per_module/logging_redaction_contract.rs) is not named by its file stem.
RUNNING_TARGET_RE = re.compile(
    r"^\s*Running (?:tests|benches|examples)/([A-Za-z0-9_\-/]+)\.rs\b(?: \((?:[^()\s]*/)?([A-Za-z0-9_]+)-[0-9a-f]+\))?"
)
RUNNING_UNITTESTS_RE = re.compile(r"^\s*Running unittests (\S+)")
DOC_TESTS_RE = re.compile(r"^\s*Doc-tests (\S+)")
LIBTEST_BLOCK_RE = re.compile(r"^running (\d+) tests?$")
IGNORED_TEST_RE = re.compile(r"^test (.+?) \.\.\. ignored(?:,.*)?$")
# cargo names each failed test binary: "error: test failed, to rerun pass `-p asupersync
# --test x`", and under --no-fail-fast a closing "N targets failed:" list of the same form.
CARGO_FAILED_TARGET_RE = re.compile(
    r"^(?:error: (?:test|doctest) failed, to rerun pass |\s+)`(?:-p \S+ )?--(?:(lib|doc)|(?:test|bench|example|bin) ([A-Za-z0-9_\-]+))`\s*$",
    re.MULTILINE,
)
COULD_NOT_COMPILE_RE = re.compile(r"error: could not compile `([^`]+)`(?: \(([^)]*)\))?")
FIRST_ERROR_RE = re.compile(r"^(?:\S+\.rs:\d+:\d+: error(?:\[E\d+\])?:.*|error(?:\[E\d+\])?: (?!could not compile|aborting).*)$")
# A doctest's name has spaces: `src/x.rs - item (line 3)`.
FAILED_TEST_RE = re.compile(r"^test (.+?)(?: - should panic)? \.\.\. FAILED$")
DIAGNOSTIC_RE = re.compile(r"^(?:(\S+\.rs):\d+:\d+: )?error(\[E\d+\])?: (?!aborting due to|test failed, to rerun|build failed|\d+ targets? failed)(.+)$")
DIAGNOSTIC_PLACE_RE = re.compile(r"^\s*--> (\S+?):\d+:\d+$")
TEST_OUTPUT_RE = re.compile(r"^---- (.+?) stdout ----$")
PANIC_RE = re.compile(r"^thread '.*' (?:\(\d+\) )?panicked at (.+?):\d+:\d+:$")
# What libtest prints for a test that failed without a panic of its own.
NO_PANIC_RE = re.compile(r"^(?:Error: |note: test did not panic as expected|note: panic did not contain expected string)")
# A panic message ends at the backtrace note, or where a trace line of the test follows.
MESSAGE_END_RE = re.compile(r"^(?:note: |stack backtrace:|\d{4}-\d\d-\d\dT\d\d:\d\d)")
CRASH_RE = re.compile(r"^(?:thread '(.+)' (?:\(\d+\) )?has overflowed its stack|process didn't exit successfully: `.*` \((.+)\))$")
SLOW_TEST_RE = re.compile(r"^test (\S+) has been running for over 60 seconds$")
# What differs between two runs of the same failure.
VOLATILE = [
    (re.compile(r"\S*/registry/src/[^/\s]+/"), ""),  # each worker has its own cargo cache
    (re.compile(r"(?:/[^\s/:\"'`]+)+/(?=(?:src|tests|benches|examples|docs|artifacts|scripts|fuzz)/)"), ""),  # and checkout
    (re.compile(r"\b0x[0-9a-fA-F]+\b"), "<address>"),
    (re.compile(r"(?<=[\d\]]):\d{2,5}\b(?!:)"), ":<port>"),
    (re.compile(r"\b(?=[0-9a-f]*\d)[0-9a-f]{12,}\b"), "<hash>"),
    (re.compile(r"\.tmp\w{6}\b"), ".tmp<random>"),
    (re.compile(r"(\.(?:rs|toml|json|md|py|sh|ya?ml)):\d+(?::\d+)?(?:: \d+:\d+)?"), r"\1"),
    (re.compile(r"\bline \d+"), "line <n>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:ns|µs|us|ms|s|secs?|seconds?|minutes?)\b"), "<time>"),
]
MAX_FORM = 240
NO_TARGET_RE = re.compile(r"error: no (?:test|bin|example|bench) target named `([^`]+)`")
# rustc itself was killed (the worker ran out of memory): it never reached a verdict.
# Under clippy the killed command is `clippy-driver <path>/rustc ...` (bi2462.147.65).
COMPILER_KILLED_RE = re.compile(
    r"process didn't exit successfully: `(?:[^`\s]*/)?(?:clippy-driver\s+(?:[^`\s]*/)?)?rustc [^`]*` "
    r"\(signal: 9, SIGKILL: kill\)"
)
# The worker lost files a dependency build needed (a registry cache pruned mid-build,
# a rustc it could not start, a failed download), or lacks the rustup target a
# cross-target lane builds for. No commit here can cause these.
WORKER_FAULT_RE = re.compile(
    r"could not execute process `[^`]*rustc"
    r"|could not parse/generate dep info"
    r"|failed to download `"
    r"|couldn't read `[^`]*/registry/src/[^`]*`: No such file or directory"
    r"|target may not be installed"
    # Under --message-format=short rustc drops the "target may not be installed" note, so
    # the missing sysroot crate is the only signal (check-wasm32 on ovh-a, 2026-10-01,
    # filed as the false P0 bi2462.147.71).
    r"|can't find crate for `(?:core|std|alloc)`"
)
# A crate built from a local path ("Checking franken-kernel v0.1.0 (/…/franken_kernel)")
# belongs to this repository; registry and git dependencies carry no absolute path.
LOCAL_CRATE_RE = re.compile(r"^\s*(?:Compiling|Checking) (\S+) v\S+ \(/", re.MULTILINE)


def is_worker_fault(clean: str) -> bool:
    """A worker fault while only third-party crates failed: nothing of this repository ran."""
    failing_crates = [match.group(1) for match in COULD_NOT_COMPILE_RE.finditer(clean)]
    local_crates = set(LOCAL_CRATE_RE.findall(clean))
    return bool(WORKER_FAULT_RE.search(clean)) and not any(
        name.startswith("asupersync") or name in local_crates for name in failing_crates
    )


KILLED_REASON = "rustc was killed on the worker (signal 9, out of memory): nothing was compiled or tested"
NO_REMOTE_EXIT_REASON = "no remote exit in log"
# The OS text for ENOSPC. Tests that synthesize io::ErrorKind::StorageFull print
# "storage full", so only a real full disk matches.
DISK_FULL_RE = re.compile(r"No space left on device")
DISK_FULL_REASON = "the worker ran out of disk space (ENOSPC): the run proves nothing"
# RCH ends a command at its own limit with exit 137, like a killed process.
TIME_LIMIT_RE = re.compile(r"^\[RCH\] remote \S+ exceeded its configured deadline", re.MULTILINE)
TIME_LIMIT_REASON = "RCH ended the lane at its time limit: the run proves nothing"
HUNG = "still running when the lane was ended at its time limit"
REMOTE_TIME_RE = re.compile(r"Remote command finished: exit=\d+ in (\d+)ms")
WALL_TIME_RE = re.compile(r"^\[main-watchdog\] lane took (\d+) s$", re.MULTILINE)


def worker_side_no_evidence(outcome: dict[str, Any]) -> bool:
    """A no-evidence verdict the worker caused, which a run on another worker can decide.

    One undecided lane keeps the whole batch uncovered (`last_covered` stays put). The
    10-13 01:17Z run lost check-default, check-features and clippy-default to rustc
    killed for memory on vmi workers. On 10-12 native-cancel-contract printed 43 passed on
    hz4, then rch could not confirm completion. `last_covered` stayed at 8f72be32a from
    10-10, so every run rebatched about 620 commits and posted its receipt on every bead
    they cite. A full disk on the worker is the same kind of fault.
    """
    return outcome["verdict"] == VERDICT_NO_EVIDENCE and (
        outcome["reason"] in (KILLED_REASON, DISK_FULL_REASON)
        or outcome["reason"].startswith(NO_REMOTE_EXIT_REASON)
    )
COMPILE_TARGET_RE = re.compile(r'\((?:test|bin|example|bench) "([^"]+)"\)')
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
# The browser SDK's Node suites read the TypeScript sources through Node's own type
# stripping: no install, no build, and no Cargo, so they run on the watchdog host.
NODE_SUITE_RE = re.compile(r"^scripts/test_browser_[A-Za-z0-9_]+\.mjs$")
NODE_TRIGGER_PREFIXES = ("packages/browser/", "packages/browser-core/", "scripts/test_browser_")
NODE_MARKER_RE = re.compile(r"^=== node-suite (\S+) exit=(\S+)$", re.MULTILINE)
SUITE_RESULT_RE = re.compile(r"^=== suite-result (\{.*\})$", re.MULTILINE)
NODE_STAT_RE = re.compile(r"^ℹ (tests|pass|fail) (\d+)$", re.MULTILINE)
NODE_FAILED_TEST_RE = re.compile(r"^\s*✖ (.+?) \(\d[\d.]*m?s\)$", re.MULTILINE)
# The artifact-transaction suite fails closed without its pinned reference implementation.
NODE_REFERENCE_MISSING = "require fake-indexeddb"


# ---------------------------------------------------------------------------
# Pure helpers (exercised by tests/main_watchdog_contract.rs through `evaluate`)
# ---------------------------------------------------------------------------


QUOTED_RE = re.compile(r'"[^"\n]*"|`[^`\n]*`')


def declares_not_compiled(message: str) -> bool:
    """True when a commit message declares its own change was not compiled or executed.

    Quoted text is ignored: a message that quotes another commit's declaration
    (for example to describe the predicate itself) is not declaring anything.
    """
    unquoted = QUOTED_RE.sub(" ", message)
    return any(p.search(unquoted) for p in NOT_COMPILED_PATTERNS)


def bead_ids(message: str, known: set[str] | None = None) -> list[str]:
    """Bead ids a commit message cites, normalized to `asupersync-...`.

    Workspace crate names are not bead ids. When the tracker's ids are known, only
    real ids count, so a hyphenated word cannot pass for a citation.
    """
    ids = set()
    for raw in BEAD_ID_RE.findall(message):
        bead = raw.removeprefix("br-")
        if not bead.startswith("asupersync-"):
            bead = "asupersync-" + bead
        bead = bead.rstrip(".")
        if bead in WORKSPACE_CRATES:
            continue
        if known is not None and bead not in known:
            continue
        ids.add(bead)
    return sorted(ids)


def tracker_ids(issues_path: Path = Path(".beads/issues.jsonl")) -> set[str] | None:
    try:
        text = issues_path.read_text()
    except FileNotFoundError:
        return None
    ids = set()
    for line in text.splitlines():
        try:
            ids.add(json.loads(line)["id"])
        except (json.JSONDecodeError, KeyError, TypeError):
            continue
    return ids


def is_code_path(path: str) -> bool:
    """Rust sources, manifests, lockfiles and build scripts anywhere in the workspace."""
    return path.endswith(".rs") or Path(path).name in ("Cargo.toml", "Cargo.lock")


def is_web_api_identity(email: str) -> bool:
    return email.lower().endswith(WEB_API_IDENTITY_SUFFIX)


Requirement = Any  # frozenset[frozenset[str]] (TRUE, NEVER, alternatives) or None


def _cfg_tokens(expr: str) -> list[str] | None:
    tokens: list[str] = []
    pos = 0
    while expr[pos:].strip():
        match = CFG_TOKEN_RE.match(expr, pos)
        if not match:
            return None
        tokens.append(next(group for group in match.groups() if group is not None))
        pos = match.end()
    return tokens


def _cfg_parse(tokens: list[str], i: int) -> tuple[tuple[Any, ...], int]:
    head = tokens[i]
    if head in ("all", "any", "not") and tokens[i + 1] == "(":
        args = []
        i += 2
        while tokens[i] != ")":
            node, i = _cfg_parse(tokens, i)
            args.append(node)
            if tokens[i] == ",":
                i += 1
        return (head, args), i + 1
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", head):
        raise ValueError(head)
    if i + 1 < len(tokens) and tokens[i + 1] == "=":
        if not tokens[i + 2].startswith('"'):
            raise ValueError(tokens[i + 2])
        return ("kv", head, tokens[i + 2].strip('"')), i + 3
    return ("flag", head), i + 1


def _alternatives(sets: Any) -> frozenset[frozenset[str]]:
    """Minimal alternatives only (a superset of another alternative adds nothing)."""
    pool = set(sets)
    minimal = sorted((s for s in pool if not any(o < s for o in pool)), key=lambda s: (len(s), sorted(s)))
    return frozenset(minimal[:64])


def _cfg_eval(node: tuple[Any, ...], defaults: frozenset[str]) -> Requirement:
    kind = node[0]
    if kind == "kv":
        key, value = node[1], node[2]
        if key == "feature":
            return TRUE if value in defaults else frozenset({frozenset({value})})
        if key == "target_os":
            return TRUE if value == "linux" else NEVER
        if key == "target_family":
            return TRUE if value == "unix" else NEVER
        if key == "target_arch" and value.startswith("wasm"):
            return NEVER
        return None
    if kind == "flag":
        if node[1] in ("unix", "test", "debug_assertions"):
            return TRUE
        if node[1] in ("windows", "miri"):
            return NEVER
        return None
    args = [_cfg_eval(arg, defaults) for arg in node[1]]
    if kind == "all":
        return combine_requirements(args)
    if kind == "any":
        alternatives = [s for arg in args if arg is not None for s in arg]
        if alternatives:
            return _alternatives(alternatives)
        return None if None in args else NEVER
    # not(...) holds without extra features exactly when its operand needs some (or never
    # holds), and never holds when its operand already holds in every watchdog build.
    if len(args) != 1 or args[0] is None:
        return None
    return NEVER if frozenset() in args[0] else TRUE


def cfg_requirement(expr: str, defaults: frozenset[str] = frozenset()) -> Requirement:
    """What the predicate of `cfg(<expr>)` needs to hold on a Linux RCH worker."""
    tokens = _cfg_tokens(expr)
    if not tokens:
        return None
    try:
        node, end = _cfg_parse(tokens, 0)
    except (IndexError, ValueError):
        return None
    return _cfg_eval(node, defaults) if end == len(tokens) else None


def combine_requirements(reqs: list[Requirement]) -> Requirement:
    """Conjunction: NEVER dominates, then not-understood, else pairwise unions of alternatives."""
    if any(req is not None and not req for req in reqs):
        return NEVER
    if None in reqs:
        return None
    result = TRUE
    for req in reqs:
        result = _alternatives(a | b for a in result for b in req)
    return result


def chosen_features(req: Requirement) -> frozenset[str] | None:
    """The smallest feature set that satisfies `req`; None when none is known to."""
    if not req:
        return None
    return min(req, key=lambda s: (len(s), sorted(s)))


def requirement_json(req: Requirement) -> Any:
    if req is None:
        return None
    return sorted(chosen_features(req)) if req else "never"


def _balanced_end(text: str, start: int) -> int:
    """Index just past the bracket closing the one at `start` (strings skipped), or -1."""
    depth, i, in_string = 0, start, False
    while i < len(text):
        c = text[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return -1


def inner_cfg_requirement(source: str, defaults: frozenset[str] = frozenset()) -> Requirement:
    """Conjunction of a file's leading inner `#![cfg(...)]` attributes (single- or multi-line)."""
    reqs: list[Requirement] = []
    for match in INNER_CFG_RE.finditer(source):
        if source.count("\n", 0, match.start()) > 80:
            break
        line_start = source.rfind("\n", 0, match.start()) + 1
        if source[line_start : match.start()].strip():
            continue
        end = _balanced_end(source, match.end() - 1)
        if end < 0:
            return None
        reqs.append(cfg_requirement(source[match.end() : end - 1], defaults))
    return combine_requirements(reqs)


def file_cfg_features(source: str, defaults: frozenset[str] = frozenset()) -> tuple[list[str], bool]:
    """Features a test file's crate-level `#![cfg(...)]` requires, as (features, understood).

    A cfg that never holds on the Linux fleet (wasm-only, windows-only) or that is not
    understood is reported as not understood, so the caller marks the mapping instead of
    running a target that compiles to nothing.
    """
    chosen = chosen_features(inner_cfg_requirement(source, defaults))
    return (sorted(chosen), True) if chosen is not None else ([], False)


def default_features(manifest: dict[str, Any]) -> frozenset[str]:
    """Every feature a default build has. `default` names a few that turn on others:
    `service-protocols` alone brings `full-runtime` and the five sets behind it, so the
    literal list calls default-on tests gated (bi2462.184)."""
    features = manifest.get("features", {})
    return feature_closure(features, set(features.get("default", [])))


def test_registration_census(root: Path) -> dict[str, Any]:
    """Top-level integration tests gated on non-default features, checked against Cargo.toml.

    A gated file with no `[[test]]` entry compiles to an empty crate under default features,
    and `cargo test` reports it as passing (bi2462.87). `required-features` makes cargo skip
    it explicitly and refuse `--test <name>` without them. An entry must list every feature
    the gate needs; a missing one builds the empty crate again. An `any(...)` gate cannot be
    written as `required-features`, so it is reported as exempt, as is a cfg that never holds
    on the Linux fleet or is not understood. Such a file still passes empty, so a lane that
    names it is green only when it ran a test (classify_lane_output).

    `binary_not_built` lists the tests that start a binary of this package although neither
    their entry nor any cfg in them names the features that binary needs. Cargo compiles
    such a test and leaves the binary out: the test fails, or starts an old build of it.
    """
    manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    features = manifest.get("features", {})
    defaults = default_features(manifest)
    binaries = {entry["name"]: feature_closure(features, set(entry.get("required-features", []))) for entry in manifest.get("bin", [])}
    registered = {
        entry.get("path", f"tests/{entry['name']}.rs"): set(entry.get("required-features", []))
        for entry in manifest.get("test", [])
    }
    unregistered: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    exempt: list[dict[str, str]] = []
    binary_not_built: list[dict[str, Any]] = []
    for file in sorted((root / "tests").glob("*.rs")):
        path = f"tests/{file.name}"
        source = file.read_text(encoding="utf-8", errors="replace")
        if started := sorted(set(STARTED_BINARY_RE.findall(source))):
            built = feature_closure(features, set(defaults) | registered.get(path, set()) | cfg_feature_mentions(source))
            for binary in started:
                if lacking := binaries.get(binary, frozenset()) - built:
                    binary_not_built.append({"path": path, "binary": binary, "features": sorted(lacking)})
        req = inner_cfg_requirement(source, defaults)
        if req == TRUE:
            continue
        if req is None:
            exempt.append({"path": path, "reason": "crate cfg not understood"})
            continue
        if not req:
            exempt.append({"path": path, "reason": "cfg never holds on the Linux fleet"})
            continue
        if len(req) != 1:
            exempt.append({"path": path, "reason": "alternative feature sets (any): not expressible"})
            continue
        needed = set(next(iter(req)))
        if not needed:
            continue
        if path not in registered:
            unregistered.append({"path": path, "features": sorted(needed)})
        elif not needed <= registered[path]:
            missing.append({"path": path, "features": sorted(needed - registered[path])})
    return {"unregistered": unregistered, "missing_features": missing, "exempt": exempt, "binary_not_built": binary_not_built}


def _attrs_before(text: str, pos: int) -> list[str]:
    """Bodies of the outer attributes stacked directly above `pos` (comments skipped)."""
    attrs: list[str] = []
    end = pos
    while True:
        j = end
        while j > 0 and text[j - 1].isspace():
            j -= 1
        line_start = text.rfind("\n", 0, j) + 1
        if j > line_start and text[line_start:j].lstrip().startswith("//"):
            end = line_start
            continue
        if j == 0 or text[j - 1] != "]":
            return attrs
        depth, k = 0, j - 1
        while k >= 0:
            if text[k] == "]":
                depth += 1
            elif text[k] == "[":
                depth -= 1
                if depth == 0:
                    break
            k -= 1
        if k < 1 or text[k - 1] != "#":
            return attrs
        attrs.append(text[k + 1 : j - 1].strip())
        end = k - 1


def module_tree(
    sources: dict[str, str], roots: dict[str, Requirement], defaults: frozenset[str] = frozenset()
) -> dict[str, tuple[str | None, Requirement]]:
    """Map every source file a crate root reaches to (lib module path, cfg requirement).

    Follows column-0 `mod x;` declarations (with `#[path]`) and `include!`, conjoining
    every `cfg` on the way. `src/lib.rs` yields lib module paths; other roots (binaries)
    yield None. A file missing from the result is compiled by nothing.
    """
    tree: dict[str, tuple[str | None, Requirement]] = {}

    def rank(modpath: str | None, req: Requirement) -> tuple[bool, bool, int]:
        chosen = chosen_features(req)
        return (modpath is None, chosen is None, len(chosen) if chosen is not None else 0)

    def walk(path: str, modpath: str | None, req: Requirement, mod_rs: bool) -> None:
        text = sources.get(path)
        if text is None:
            return
        req = combine_requirements([req, inner_cfg_requirement(text, defaults)])
        if path in tree and rank(*tree[path]) <= rank(modpath, req):
            return
        tree[path] = (modpath, req)
        directory = posixpath.dirname(path)
        child_dir = directory if mod_rs else posixpath.join(directory, posixpath.basename(path)[: -len(".rs")])
        for match in MOD_DECL_RE.finditer(text):
            name = match.group(1)
            attrs = _attrs_before(text, match.start())
            cfgs = [cfg_requirement(a[len("cfg(") : -1], defaults) for a in attrs if a.startswith("cfg(") and a.endswith(")")]
            child_req = combine_requirements([req, *cfgs])
            child_mod = None if modpath is None else (f"{modpath}::{name}" if modpath else name)
            explicit = next((m.group(1) for a in attrs if (m := PATH_ATTR_RE.match(a))), None)
            if explicit:
                walk(posixpath.normpath(posixpath.join(directory, explicit)), child_mod, child_req, True)
                continue
            for candidate, child_mod_rs in ((f"{child_dir}/{name}.rs", False), (f"{child_dir}/{name}/mod.rs", True)):
                if candidate in sources:
                    walk(candidate, child_mod, child_req, child_mod_rs)
                    break
        for match in INCLUDE_RE.finditer(text):
            walk(posixpath.normpath(posixpath.join(directory, match.group(1))), modpath, req, mod_rs)

    for root, req in sorted(roots.items()):
        walk(root, "" if root == "src/lib.rs" else None, req, True)
    return tree


def inline_module_features(source: str, req: Requirement, defaults: frozenset[str] = frozenset()) -> frozenset[str]:
    """The features of the gated `mod x { .. }` inside a source file that itself needs `req`.

    The tree has only the modules with a file of their own. src/runtime/reactor/io_uring.rs holds
    the reactor in such a block and a stub in its twin, and a batch that touched the reactor built
    and tested the stub alone (46kfli)."""
    found: set[str] = set()
    for match in INLINE_MOD_RE.finditer(source):
        attrs = _attrs_before(source, match.start())
        cfgs = [cfg_requirement(a[len("cfg(") : -1], defaults) for a in attrs if a.startswith("cfg(") and a.endswith(")")]
        features = chosen_features(combine_requirements([req, *cfgs])) or frozenset()
        if not features & LIB_FEATURE_EXCEPTIONS.keys():
            found |= features
    return frozenset(found)


def _without_tests(source: str) -> str:
    """`source` without comments, string contents, `#[cfg(test)] mod x { .. }` and re-exports."""
    text = RUST_TOKEN_RE.sub(lambda m: "" if m.group().startswith("/") else '""', source)
    kept, pos = [], 0
    for match in INLINE_TESTS_RE.finditer(text):
        if match.start() < pos:
            continue
        depth, end = 1, match.end()
        while depth and (brace := re.compile(r"[{}]").search(text, end)):
            depth += 1 if brace.group() == "{" else -1
            end = brace.end()
        kept.append(text[pos : match.start()])
        pos = end
    return REEXPORT_RE.sub("", "".join([*kept, text[pos:]]))


@functools.cache
def library_modules(root: Path) -> tuple[dict[str, str], dict[str, str], dict[str, str], set[str]]:
    """Sources and production code by file, public modules of the library by name, and parents of modules."""
    sources = {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8", errors="replace")
        for folder in ("src", *WORKSPACE_SOURCES)
        for path in (root / folder).rglob("*.rs")
    }
    code: dict[str, str] = {}
    public: dict[str, str] = {}
    parents: set[str] = set()

    def walk(path: str, trail: str | None, mod_rs: bool) -> None:
        if path in code or path not in sources:
            return
        code[path] = _without_tests(sources[path])
        folder = posixpath.dirname(path) if mod_rs else path[: -len(".rs")]
        for match in MOD_DECL_RE.finditer(sources[path]):
            attrs = _attrs_before(sources[path], match.start())
            if any(re.match(r"cfg\((?:test\b|all\(.*\btest\b)", attr) for attr in attrs):
                continue
            name = match.group(1)
            child = None
            if trail is not None and match.group().startswith("pub mod"):
                child = f"{trail}::{name}" if trail else name
                parents.add(trail)
            explicit = next((m.group(1) for attr in attrs if (m := PATH_ATTR_RE.match(attr))), None)
            if explicit:
                file, is_mod_rs = posixpath.normpath(posixpath.join(posixpath.dirname(path), explicit)), True
            else:
                file, is_mod_rs = f"{folder}/{name}.rs", False
                if file not in sources:
                    file, is_mod_rs = f"{folder}/{name}/mod.rs", True
            if child and file in sources:
                public[child] = file
            walk(file, child, is_mod_rs)

    walk("src/lib.rs", "", True)
    for path in sorted(sources):
        if re.fullmatch(r"src/bin/[^/]+(?:/main)?\.rs", path) or re.fullmatch(r".+/src/(?:lib|main)\.rs", path):
            walk(path, None, True)
    return sources, code, public, parents


def unused_public_modules(root: Path) -> dict[str, str]:
    """Public library modules that no other production code of the workspace uses: {module: file}.

    A user names the module behind its parent (`atp::adapter::live`), names it at all from
    inside the parent, or names a public item of it. An item whose name exists elsewhere too
    counts only behind one of the module's parents (`runtime::CompletionEvent`). Tests, comments,
    strings and re-exports do not count, nor does a module that is marked experimental itself.
    A module without public items, for example one that adds methods to a type, is left out.
    """
    sources, code, public, parents = library_modules(root)
    marked = {
        file for file in public.values()
        if next((line for line in sources[file].splitlines() if line.startswith("//!")), "").startswith(EXPERIMENTAL)
    }
    words = {path: set(re.findall(r"\w+", text)) for path, text in code.items()}
    behind = {path: set(re.findall(r"(\w+)::(?=(\w+))", text)) for path, text in code.items()}
    for path, text in code.items():
        for outer, tree in USE_TREE_RE.findall(text):
            behind[path].update((outer, name) for name in re.findall(r"\w+", tree))
    defined = Counter(name for text in code.values() for name in set(ITEM_RE.findall(text)))
    unused: dict[str, str] = {}
    for module, file in public.items():
        if module in parents:
            continue
        above, _, name = module.rpartition("::")
        parent = above.rpartition("::")[2] or "crate"
        own = file[: -len("/mod.rs")] if file.endswith("/mod.rs") else file[: -len(".rs")]
        inside = "src/" + "".join(f"{part}/" for part in above.split("::") if part)
        items = set(TOP_LEVEL_PUB_RE.findall(code[file]))
        unique = {item for item in items if defined[item] == 1}
        shared = {(outer, item) for outer in ("crate", "asupersync", *module.split("::")) for item in items - unique}
        if items and not any(
            unique & words[user]
            or shared & behind[user]
            or (parent, name) in behind[user]
            or ((user.startswith(inside) or user == f"{inside[:-1]}.rs") and any(first == name for first, _ in behind[user]))
            for user in code
            if user != file and not user.startswith(f"{own}/") and user not in marked
        ):
            unused[module] = file
    return unused


def unused_module_census(root: Path) -> dict[str, Any]:
    """New public modules that nothing uses, and entries of `UNUSED_PUBLIC_MODULES` that are out of date.

    Seven modules landed as delivered after v0.7.0 although nothing in the runtime used them
    (asupersync-bi2462.150.4). Such a module begins its documentation with `Experimental:` and
    names the bead that will connect or repair it, so that nobody builds on it unwarned.
    """
    unused = unused_public_modules(root)
    return {
        "unlabelled": [
            {"module": module, "path": file}
            for module, file in sorted(unused.items())
            if module not in UNUSED_PUBLIC_MODULES and not is_labelled_experimental(root / file)
        ],
        "no_longer_unused": sorted(UNUSED_PUBLIC_MODULES - unused.keys()),
    }


def is_labelled_experimental(file: Path) -> bool:
    """The first paragraph of the module's documentation says so and names a bead."""
    docs = [line for line in file.read_text(encoding="utf-8").splitlines() if line.startswith("//!")]
    first = " ".join(docs[: docs.index("//!")] if "//!" in docs else docs)
    return first.startswith(EXPERIMENTAL) and BEAD_ID_RE.search(first) is not None


def undocumented_module_census(root: Path) -> dict[str, Any]:
    """New public modules that README.md and docs/ do not name, and entries of `UNDOCUMENTED_MODULES`
    that are out of date.

    A document names a module by path (`cx::supervisor_service`, `src/cx/supervisor_service.rs`) or
    names the module around it. A top-level name covers only itself: a document that mentions
    `runtime` does not lead a reader to `runtime::per_core`.
    """
    _, _, public, _ = library_modules(root)
    documents = [file for file in (root / "README.md", *(root / "docs").rglob("*.md")) if file.is_file()]
    text = "\n".join(file.read_text(encoding="utf-8", errors="replace") for file in documents)

    def stem(file: str) -> str:
        return file.removesuffix(".rs").removesuffix("/mod")

    files = {stem(file.rstrip("/")) for file in re.findall(r"\bsrc/[\w/]+(?:\.rs\b)?", text)}
    paths: set[str] = set()
    for path in set(re.findall(r"\b(?:\w+::)+\w+", text)):
        parts = path.split("::")
        parts = parts[1:] if parts[0] in ("asupersync", "crate") else parts
        paths.update("::".join(parts[:length]) for length in range(1, len(parts) + 1))

    def is_documented(module: str) -> bool:
        parts = module.split("::")
        around = ["::".join(parts[:length]) for length in range(min(2, len(parts)), len(parts) + 1)]
        return any(name in paths or (name in public and stem(public[name]) in files) for name in around)

    silent = {module: file for module, file in public.items() if not is_documented(module)}
    return {
        "new": [
            {"module": module, "path": file}
            for module, file in sorted(silent.items())
            if module not in UNDOCUMENTED_MODULES and not is_labelled_experimental(root / file)
        ],
        "now_documented": sorted(UNDOCUMENTED_MODULES - silent.keys()),
    }


def lib_filter_for(path: str) -> str | None:
    """`src/a/b/c.rs` -> `a::b::c`; `src/a/b/mod.rs` -> `a::b`; roots and bins -> None."""
    if not path.startswith("src/") or not path.endswith(".rs"):
        return None
    rel = path[len("src/") : -len(".rs")]
    if rel in ("lib", "main") or rel.startswith("bin/"):
        return None
    parts = rel.split("/")
    if parts[-1] == "mod":
        parts = parts[:-1]
    return "::".join(parts) if parts else None


def is_under(module: str, parent: str) -> bool:
    return module == parent or module.startswith(parent + "::")


def compress_lib_filters(filters: list[str], limit: int = MAX_LIB_FILTERS) -> list[str]:
    """Drop filters covered by a shorter prefix; widen to top-level modules past `limit`."""
    unique = sorted(set(filters))
    kept: list[str] = []
    for item in unique:
        if not any(item == k or item.startswith(k + "::") for k in kept):
            kept.append(item)
    if len(kept) > limit:
        kept = sorted({item.split("::")[0] for item in kept})
    return kept


def classify_node_suites(clean: str, result: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed verdict for a node lane (node_suites_run output).

    A failing test is keyed `<suite>::<test>`; a suite that failed without naming a
    test (an import error, a timeout) is keyed `<suite>::(suite failed)`. A missing
    fake-indexeddb reference is the host's gap, not the code's: that suite proves
    nothing, and the lane is undecided unless another suite is red.
    """
    counts = result["counts"]
    failing: list[str] = []
    seen: list[str] = []
    executed: list[str] = []
    unproven: list[str] = []
    start = 0
    for marker in NODE_MARKER_RE.finditer(clean):
        suite, code = marker.group(1), marker.group(2)
        section = clean[start : marker.start()]
        start = marker.end()
        if code == "absent":
            continue  # not at this commit (a bisect probe before the suite existed)
        seen.append(suite)
        if code == "no-node":
            unproven.append(f"{suite} (no node binary: set WATCHDOG_NODE to Node 24)")
            continue
        if NODE_REFERENCE_MISSING in section:
            unproven.append(f"{suite} (fake-indexeddb reference missing: set WATCHDOG_FAKE_INDEXEDDB_SOURCE)")
            continue
        stats = {key: int(value) for key, value in NODE_STAT_RE.findall(section)}
        counts["results"] += 1
        counts["passed"] += stats.get("pass", 0)
        counts["failed"] += stats.get("fail", 0)
        if stats.get("pass", 0) + stats.get("fail", 0) > 0:
            executed.append(suite)
        # The file-level entry names the suite by its absolute path in a per-run temporary
        # snapshot: keying on it would make a persisting red look new on every run.
        named = sorted({f"{suite}::{name}" for name in NODE_FAILED_TEST_RE.findall(section) if not name.endswith(".mjs")})
        if code != "0" or stats.get("fail", 0):
            failing += named or [f"{suite}::(suite failed, exit {code})"]
        elif not stats.get("pass", 0):
            unproven.append(f"{suite} (zero tests passed)")
    result.update(targets_seen=sorted(seen), targets_executed=sorted(executed))
    if failing:
        result.update(
            verdict=VERDICT_RED, failing_targets=sorted(set(failing)), first_error=failing[0], reason="node suite failure",
            failures={key: ["failed"] for key in failing},  # known by name alone
        )
    elif not seen:
        result["reason"] = "no node suite ran"
    elif unproven:
        result["reason"] = "node suites proved nothing: " + "; ".join(unproven)
    else:
        result.update(verdict=VERDICT_GREEN, reason="every node suite passed")
    return result


def classify_suite(clean: str, result: dict[str, Any], lane: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed verdict for one suite of scripts/run_all_e2e.sh (`suite_run` output).

    The suite's summary decides, but only one of this run and of the commit under test. A suite
    that lacked a machine, a tool or an API is "partial": nothing failed, and no bead is filed.
    One that was ended at its time limit is red with or without a summary. Expected reds are
    listed and never count as passed.
    """
    suite = lane["argv"][-1]
    found = SUITE_RESULT_RE.search(clean)
    entry = json.loads(found.group(1)) if found else {}
    summary = entry.get("summary") or {}
    result["expected_red"] = [red["scenario_id"] for red in summary.get("expected_red") or []]
    result["counts"].update(passed=summary.get("tests_passed") or 0, failed=summary.get("tests_failed") or 0, results=int(bool(summary)))
    result["selected"] = result["counts"]["passed"] + result["counts"]["failed"] if summary else None
    failing: dict[str, list[str]] = {}
    if entry.get("result") == "TIMEOUT":
        failing = {f"{suite}::(ended at its time limit)": [HUNG]}
    elif not summary:
        result["reason"] = f"not run: {entry.get('reason') or 'the runner reported no result'}"
    elif summary.get("commit") != lane["commit"]:
        result["reason"] = f"not run: the suite tested {summary.get('commit') or 'no commit'}, not {lane['commit']}"
    elif summary.get("overlay_paths"):
        result["reason"] = f"not run: the suite tested files that are in no commit: {', '.join(summary['overlay_paths'])}"
    elif entry.get("result") == "PASS" and summary.get("status") == "passed":
        result.update(verdict=VERDICT_GREEN, reason=f"passed, {len(result['expected_red'])} expected red")
    elif entry.get("result") == "INCOMPLETE" and summary.get("failure_class") == "not_run":
        missing = "; ".join(f"{row['scenario_id']} ({row['reason']})" for row in summary.get("not_run") or [])
        result.update(verdict=VERDICT_PARTIAL, reason=f"0 failed, but not run: {missing}")
    else:
        errors = entry.get("errors") or {}
        scenarios = summary.get("failed_scenarios") or ["(suite failed)"]
        failing = {f"{suite}::{name}": sorted({failure_form("", text) for text in errors.get(name, [])}) or ["failed"] for name in scenarios}
    if failing:
        first = min(failing)
        result.update(
            verdict=VERDICT_RED, reason="suite failure", failing_targets=sorted(failing), failures=failing, first_error=f"{first}: {failing[first][0]}"
        )
    return result


def without_inner_runs(lines: list[str]) -> list[str]:
    """The output without the first and last line of each run that a test started.

    A test that starts its own binary prints a whole run inside the outer one, which then
    looked as if it had stopped early: a green run of the library was never green. A result
    line ends the newest open run that selected as many tests as it counts, and every run
    that began after that one is inside it. A run that no result ends stays: its binary
    crashed, or the output stops early.
    """
    runs: list[list[int]] = []  # first line, number of selected tests, last line or -1
    inner: set[int] = set()
    for index, line in enumerate(lines):
        stripped = line.strip()
        if started := LIBTEST_BLOCK_RE.match(stripped):
            runs.append([index, int(started.group(1)), -1])
        elif result := TEST_RESULT_RE.match(stripped):
            total = sum(int(result.group(part)) for part in (2, 3, 4, 5))
            outer = next((k for k in reversed(range(len(runs))) if runs[k][1:] == [total, -1]), None)
            if outer is not None:
                inner.update(place for first, _, last in runs[outer + 1 :] for place in (first, last))
                del runs[outer + 1 :]
                runs[outer][2] = index
    return [line for index, line in enumerate(lines) if index not in inner]


def libtest_blocks(lines: list[str]) -> list[dict[str, Any]]:
    """The counts of each `running N tests` block, in print order. `finished` is False when
    the output ends (or the next block starts) before the block's `test result:` line."""
    blocks: list[dict[str, Any]] = []
    for line in lines:
        stripped = line.strip()
        if started := LIBTEST_BLOCK_RE.match(stripped):
            blocks.append({"selected": int(started.group(1)), "passed": 0, "failed": 0, "ignored": 0, "filtered": 0, "finished": False})
        elif blocks and (tr := TEST_RESULT_RE.match(stripped)):
            blocks[-1].update(
                passed=int(tr.group(2)), failed=int(tr.group(3)), ignored=int(tr.group(4)), filtered=int(tr.group(6)), finished=True
            )
    return blocks


def target_counts(headers: list[str], blocks: list[dict[str, Any]]) -> dict[str, dict[str, Any]] | None:
    """The counts of each target, or None when the log does not say whose block is whose.

    The k-th block belongs to the k-th header. One lone target owns every block: rustdoc
    prints two under one `Doc-tests` header. Several binaries that share a name (`lib` is
    the unit tests of any library or binary) are added up.
    """
    if len(blocks) == len(headers):
        owners = headers
    elif len(set(headers)) == 1:
        owners = headers[:1] * len(blocks)
    else:
        return None
    counts: dict[str, dict[str, Any]] = {}
    for owner, block in zip(owners, blocks):
        total = counts.setdefault(owner, {**dict.fromkeys(("selected", "passed", "failed", "ignored", "filtered"), 0), "finished": True})
        for key in ("selected", "passed", "failed", "ignored", "filtered"):
            total[key] += block[key]
        total["finished"] = total["finished"] and block["finished"]
    return counts


def ran_to_the_end(outcome: dict[str, Any]) -> bool:
    """The lane says something about its commit: green, red, or complete with a target that
    ran no test. The last is not green, but the same commit gives the same answer on every
    run, so it must not hold the batch or the rotation back as an undecided lane does."""
    return outcome["verdict"] in (VERDICT_GREEN, VERDICT_PARTIAL, VERDICT_RED) or bool(outcome.get("not_run"))


def count_in_module(modules: dict[str, dict[str, int]], test: str, result: str) -> None:
    """Counts one unit test of the library under the path of its module."""
    module = modules.setdefault(test.rpartition("::")[0], {"passed": 0, "failed": 0, "ignored": 0})
    module[result] += 1


def failure_form(place: str, message: str) -> str:
    """How something fails: file and message, without what changes from run to run.

    Two long messages may differ only near their end, so a shortened one carries a digest.
    """
    text = f"{place}: {message}" if place else message
    for pattern, replacement in VOLATILE:
        text = pattern.sub(replacement, text)
    text = " ".join(text.split())
    return text if len(text) <= MAX_FORM else f"{text[:MAX_FORM]}... #{hashlib.sha256(text.encode()).hexdigest()[:12]}"


def test_failure_forms(lines: list[str], owner: Callable[[int], str]) -> dict[str, list[str]]:
    """The panics in the output block of each test, by `<target>::<test>`.

    All of them count, from every thread. The last is often an echo such as `Disconnected`,
    and the first can be one that the test plants. `owner` names the target of the k-th block.
    """
    forms: dict[str, set[str]] = {}
    block, test = -1, ""
    place: str | None = None
    message: list[str] = []

    def close() -> None:
        if place is not None:
            forms[test].add(failure_form(place, "\n".join(message)))

    for line in lines:
        text = line.rstrip()
        if LIBTEST_BLOCK_RE.match(text):
            block += 1
        output, panic = TEST_OUTPUT_RE.match(text), PANIC_RE.match(text)
        ends = output or panic or text in ("failures:", "successes:") or (message and not text) or MESSAGE_END_RE.match(text)
        if ends:
            close()
            place, message = None, []
        if output:
            test = f"{owner(block)}::{output.group(1)}"
            forms.setdefault(test, set())
        elif text in ("failures:", "successes:"):
            test = ""
        elif test and panic:
            place = panic.group(1)
        elif place is not None and text:
            message.append(text)
        elif test and NO_PANIC_RE.match(text):
            forms[test].add(failure_form("", text))
    close()
    return {name: sorted(found) for name, found in forms.items()}


def compile_failure_forms(lines: list[str]) -> dict[str, list[str]]:
    """File and error of each compiler or lint error, under the crate target whose failure is
    reported next.

    The short format names no lint, so its message stands for it. Cargo prints an error that
    two targets share once and mixes the output of targets that build at the same time, so the
    target is only a label: `compare_failures` looks at all errors of a lane together. A second
    place with the same error in the same file is a form of its own.
    """
    forms: dict[str, list[str]] = {}
    pending: list[str] = []
    places: set[str] = set()
    count: Counter[str] = Counter()
    for index, line in enumerate(lines):
        text = line.strip()
        if failed := COULD_NOT_COMPILE_RE.search(text):
            key = f"{failed.group(1)} ({failed.group(2)})" if failed.group(2) else failed.group(1)
            forms.setdefault(key, []).extend(pending)
            pending = []
            continue
        error = DIAGNOSTIC_RE.match(text)
        if not error:
            continue
        after = lines[index + 1] if index + 1 < len(lines) else ""
        # The long format has the place on the next line.
        place = error.group(1) or (at.group(1) if (at := DIAGNOSTIC_PLACE_RE.match(after)) else "")
        if text + after.strip() in places:
            continue
        places.add(text + after.strip())
        form = failure_form(place, f"error{error.group(2)}: {error.group(3)}" if error.group(2) else error.group(3))
        count[form] += 1
        pending.append(form if count[form] == 1 else f"{form} (place {count[form]})")
    if pending and forms:
        forms[next(reversed(forms))].extend(pending)
    return forms


def crash_forms(lines: list[str]) -> dict[str, list[str]]:
    """How each test binary died that ended without reporting its tests, by target."""
    forms: dict[str, set[str]] = {}
    target = "?"
    for line in lines:
        if running := RUNNING_TARGET_RE.match(line):
            target = running.group(2) or running.group(1).split("/")[-1]
        elif RUNNING_UNITTESTS_RE.match(line):
            target = "lib"
        elif crash := CRASH_RE.match(line.strip()):
            forms.setdefault(target, set()).add(f"{crash.group(1)} overflowed its stack" if crash.group(1) else crash.group(2))
    return {name: sorted(found) for name, found in forms.items()}


def classify_lane_output(text: str, client_exit: int, lane: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed verdict for one lane log.

    `lane["kind"]` is "build" (check/clippy), "test", "node" (classify_node_suites) or
    "suite" (classify_suite).
    Test lanes carry `expected_targets` (integration target names) and may set
    `lib_filters`. A test lane is green only when each expected target passed a test:
    `targets` holds the counts of every target, `lib_modules` those of every module with
    unit tests, and `not_run` names the expected targets that ran none. A lane with a skip
    list (`lib_skips`) is at best "partial". `failures` says how each failing target or test
    fails, `ran_s` how long the remote command took and `queued_s` how long it took to start.
    """
    clean = ANSI_RE.sub("", text)
    lines = without_inner_runs(clean.splitlines())
    remote_exits = [int(m.group(1)) for m in REMOTE_EXIT_RE.finditer(clean)]
    remote_exit = remote_exits[-1] if remote_exits else None
    remote_times, wall = REMOTE_TIME_RE.findall(clean), WALL_TIME_RE.search(clean)
    ran_s = round(int(remote_times[-1]) / 1000) if remote_times else None
    result: dict[str, Any] = {
        "verdict": VERDICT_NO_EVIDENCE,
        "reason": "",
        "remote_exit": remote_exit,
        "client_exit": client_exit,
        "worker": (workers[-1] if (workers := WORKER_RE.findall(clean)) else None),
        "queued_s": max(0, int(wall.group(1)) - (ran_s or 0)) if wall else None,
        "ran_s": ran_s,
        "selected": None,
        "failing_targets": [],
        "failures": {},
        "first_error": "",
        "counts": {"passed": 0, "failed": 0, "ignored": 0, "filtered": 0, "results": 0},
        "targets_seen": [],
        "unexercised_filters": [],
        "targets_executed": [],
        "targets": {},
        "lib_modules": {},
        "not_run": [],
        "ignored_tests": [],
        "env_gated_targets": list(lane.get("env_gated_targets", [])),
    }
    if lane["kind"] in ("node", "suite"):  # on this host, not through RCH
        result.update(queued_s=0, ran_s=int(wall.group(1)) if wall else None)
        return classify_node_suites(clean, result) if lane["kind"] == "node" else classify_suite(clean, result, lane)
    if remote_exit is None and DEPENDENCY_PREFLIGHT_RE.search(clean):
        result["reason"] = DEPENDENCY_PREFLIGHT_REASON
        return result
    if remote_exit is None and client_exit == 103:
        result.update(verdict=VERDICT_DEFERRED, reason="admission refused (exit 103)")
        return result
    if re.search(r"RCH-E(412|504)\b", clean):
        result["reason"] = "RCH false green marker (E412/E504): nothing ran"
        return result
    if remote_exit is None:
        result["reason"] = f"{NO_REMOTE_EXIT_REASON} (client exit {client_exit})"
        return result
    missing_target = NO_TARGET_RE.search(clean)
    if missing_target:
        # Cargo refused the target list itself (for example a bisect probe asked for a
        # target that does not exist yet at that commit): nothing was tested.
        result["reason"] = f"cargo has no target `{missing_target.group(1)}` at this commit"
        return result
    if DISK_FULL_RE.search(clean):
        # A full disk invalidates the whole run, whichever crate it hit. On 10-13 hz4 ran
        # out of space compiling the conformance test at 7816ce34f; that compile error
        # was read as a red and bisected for hours (br-asupersync-bi2462.147).
        result["reason"] = DISK_FULL_REASON
        return result
    ended_at_limit = bool(TIME_LIMIT_RE.search(clean))
    if ended_at_limit and lane["kind"] == "build":
        result["reason"] = TIME_LIMIT_REASON
        return result

    failing: list[str] = []
    for match in COULD_NOT_COMPILE_RE.finditer(clean):
        failing.append(f"{match.group(1)} ({match.group(2)})" if match.group(2) else match.group(1))
    first_error = next((line.strip() for line in lines if FIRST_ERROR_RE.match(line.strip())), "")
    finished = any(line.strip().startswith("Finished `") for line in lines)
    # A compiler killed on the worker proves nothing about the code. With no real
    # diagnostic beside it the lane is undecided, not red: such a red was once bisected
    # to an innocent commit (lib test, vmi workers, 2026-09-25).
    compiler_killed = bool(COMPILER_KILLED_RE.search(clean)) and not first_error
    killed_reason = KILLED_REASON
    # Likewise a worker fault while only third-party crates failed: such reds were
    # bisected across innocent commits on hz4 (2026-09-28). A workspace crate that
    # failed beside it is still red, including a member not named asupersync-*. A
    # dep-info fault can also stop cargo before any crate reports `could not compile`
    # (a syn build script on hz4, 2026-09-29, filed as false P0 bi2462.147.66): with no
    # failing crate at all, nothing of this repository ran either.
    worker_fault = is_worker_fault(clean)
    fault_reason = (
        "the worker could not build a third-party dependency (missing registry files, "
        "an unexecutable rustc, a failed download, or a missing rustup target): "
        "nothing of this repository was compiled or tested"
    )

    if lane["kind"] == "build":
        if compiler_killed or worker_fault:
            result["reason"] = killed_reason if compiler_killed else fault_reason
            return result
        if failing or remote_exit != 0:
            result.update(
                verdict=VERDICT_RED,
                failing_targets=sorted(set(failing)) or [f"remote exit {remote_exit}"],
                failures=compile_failure_forms(lines) or {f"remote exit {remote_exit}": [failure_form("", first_error)] if first_error else []},
                first_error=first_error or f"remote exit {remote_exit}",
                reason="compile or lint failure",
            )
        elif finished:
            result.update(verdict=VERDICT_GREEN, reason="Finished with remote exit 0")
        else:
            result["reason"] = "remote exit 0 without `Finished`"
        return result

    # Test lane. Failing tests are named `<target>::<test>` so a known red can later be
    # healed only by a run that actually executed its target.
    #
    # cargo prints a binary's `Running` header on stderr and libtest prints its `running N
    # tests` block on stdout. RCH delivers the two streams separately (the runner even
    # concatenates them), so a header need not sit above its block. Reading "the last
    # header seen" filed failures under the wrong target and recorded the failing one as
    # green (rotation, 2026-09-29). Each stream keeps its own order and cargo runs one
    # binary at a time, so the k-th block belongs to the k-th header.
    headers: list[str] = []
    for line in lines:
        if running := RUNNING_TARGET_RE.match(line):
            headers.append(running.group(2) or running.group(1).split("/")[-1])
        elif RUNNING_UNITTESTS_RE.match(line):
            headers.append("lib")
        elif DOC_TESTS_RE.match(line):
            headers.append("doc")
    blocks = libtest_blocks(lines)
    aligned = len(blocks) == len(headers)
    per_target = target_counts(headers, blocks)
    # When blocks and headers do not pair up, a target is named only if it ran alone, or by
    # cargo's own list of failed binaries, and then only when that names exactly one.
    cargo_failed = sorted({m.group(1) or m.group(2) for m in CARGO_FAILED_TARGET_RE.finditer(clean)})
    alone = {*headers, *cargo_failed}
    fallback = alone.pop() if len(alone) == 1 else cargo_failed[0] if len(cargo_failed) == 1 else "?"
    seen: list[str] = headers
    failed_tests: list[str] = []
    lib_tests: list[str] = []
    ignored_tests: set[str] = set()
    running_long: set[str] = set()

    def owner(block: int) -> str:
        return (headers[block] if 0 <= block < len(headers) else "?") if aligned else fallback

    block = -1
    for line in lines:
        stripped = line.strip()
        if LIBTEST_BLOCK_RE.match(stripped):
            block += 1
            continue
        current = owner(block)
        if slow := SLOW_TEST_RE.match(stripped):
            running_long.add(f"{current}::{slow.group(1)}")
        elif ended := EXECUTED_TEST_RE.match(stripped):
            running_long.discard(f"{current}::{ended.group(1)}")
        if failed := FAILED_TEST_RE.match(stripped):
            failed_tests.append(f"{current}::{failed.group(1)}")
        if current == "lib" and (executed := EXECUTED_TEST_RE.match(stripped)):
            lib_tests.append(executed.group(1))
            count_in_module(result["lib_modules"], executed.group(1), "passed" if executed.group(2) == "ok" else "failed")
        if ignored := IGNORED_TEST_RE.match(stripped):
            ignored_tests.add(f"{current}::{ignored.group(1)}")
            if current == "lib":
                count_in_module(result["lib_modules"], ignored.group(1), "ignored")
    # A binary that died without a FAILED line (killed, aborted) is still named by cargo.
    named = {key.split("::", 1)[0] for key in failed_tests}
    crashed = [f"{name}::(test binary failed)" for name in cargo_failed if name not in named]
    failures = {**compile_failure_forms(lines), **test_failure_forms(lines, owner)}
    failures.update({key: crash_forms(lines).get(key.split("::", 1)[0], []) for key in crashed})
    failed_tests += crashed
    if ended_at_limit:
        failures.update({test: [HUNG] for test in running_long})
        failed_tests += sorted(running_long)
    result["failures"] = {key: failures.get(key, []) for key in {*failing, *failed_tests}}
    result["selected"] = sum(b["selected"] for b in blocks)
    result["ignored_tests"] = sorted(ignored_tests)
    expected = lane.get("expected_targets", [])
    # An unpaired log still proves every target when no block is empty or cut off.
    all_blocks_passed = len(blocks) >= len(headers) and all(b["finished"] and b["passed"] for b in blocks)
    if per_target is not None:
        result["targets"] = per_target
        result["targets_executed"] = sorted(t for t, c in per_target.items() if c["passed"] + c["failed"])
        result["not_run"] = sorted({t for t in expected if (c := per_target.get(t)) and c["finished"] and not c["passed"] + c["failed"]})
    elif all_blocks_passed:
        result["targets_executed"] = sorted(set(headers))
    elif any(b["passed"] + b["failed"] for b in blocks):
        result["targets_executed"] = sorted({fallback} - {"?"})
    counts = result["counts"]
    for line in lines:
        tr = TEST_RESULT_RE.match(line.strip())
        if tr:
            counts["results"] += 1
            counts["passed"] += int(tr.group(2))
            counts["failed"] += int(tr.group(3))
            counts["ignored"] += int(tr.group(4))
            counts["filtered"] += int(tr.group(6))
    result["targets_seen"] = sorted(set(seen))
    # Informational: a changed module whose filter selected no executed test has no unit
    # test here; the lane still vouches only for what it ran.
    result["unexercised_filters"] = [f for f in lane.get("lib_filters", []) if not any(f in name for name in lib_tests)]
    if (compiler_killed or worker_fault) and not failed_tests and not counts["failed"]:
        result.update(reason=killed_reason if compiler_killed else fault_reason, not_run=[])
        return result
    if ended_at_limit and not failed_tests:
        result.update(reason=TIME_LIMIT_REASON, not_run=[])
        return result
    if failing or counts["failed"] or failed_tests or remote_exit != 0:
        result.update(
            verdict=VERDICT_RED,
            failing_targets=sorted(set(failing + failed_tests)) or [f"remote exit {remote_exit}"],
            failures=result["failures"] or {f"remote exit {remote_exit}": []},
            first_error=(f"test {failed_tests[0]} FAILED" if failed_tests else first_error) or f"remote exit {remote_exit}",
            reason="test or compile failure",
        )
        return result
    # From here on nothing failed, but only a lane whose every expected target passed a test
    # is green. One empty target among green ones used to pass with them (bi2462.184).
    missing = [t for t in expected if t not in seen]
    cut_off = sorted(t for t in expected if per_target and (c := per_target.get(t)) and not c["finished"])
    undecided = ""
    if missing:
        undecided = "expected targets did not run: " + ", ".join(missing)
    elif lane.get("lib_filters") and "lib" not in seen:
        undecided = "lib unit tests did not run"
    elif cut_off:
        undecided = "the output ends before the test summary of: " + ", ".join(cut_off)
    elif expected and per_target is None and not all_blocks_passed:
        undecided = (
            f"{len(headers)} test binaries but {len(blocks)} result blocks, one of them empty or cut off: "
            "the log does not say which target ran no test"
        )
    if undecided:
        result.update(reason=undecided, not_run=[])
        return result
    if result["not_run"]:
        result["reason"] = "zero tests passed (filtered, gated, or empty target): " + ", ".join(
            f"{t} ({per_target[t]['selected']} selected, {per_target[t]['ignored']} ignored)" for t in result["not_run"]
        )
        return result
    if counts["results"] == 0 or counts["passed"] == 0:
        result["reason"] = "zero tests passed (filtered, gated, or empty target)"
        return result
    if skips := lane.get("lib_skips"):
        skipped = "; ".join(f"{name} ({why})" for name, why in sorted(skips.items()))
        result.update(verdict=VERDICT_PARTIAL, reason=f"0 failed, but skipped: {skipped}")
        return result
    result.update(verdict=VERDICT_GREEN, reason="every expected target passed a test, 0 failed")
    return result


def red_targets(outcome: dict[str, Any]) -> set[str]:
    """What is red, per target; a red with no named target is keyed by its first error."""
    return set(outcome.get("failing_targets") or [outcome.get("first_error") or "unattributed red"])


class Red(NamedTuple):
    """A red to explain: a target or test that was not red before (no `form`), or a known one
    that now fails in another way (`form` is the new part)."""

    key: str
    form: str = ""

    @property
    def name(self) -> str:
        return f"{self.key} [{self.form}]" if self.form else self.key


def is_test_key(key: str) -> bool:
    """`target::test`, not a crate target that failed to build, such as `asupersync (lib)`."""
    return "::" in key


def shown(outcome: dict[str, Any], reds: set[Red]) -> set[Red]:
    """Those of `reds` that this outcome shows as well."""
    failing, failures = red_targets(outcome), outcome.get("failures", {})
    built = {form for key, forms in failures.items() if not is_test_key(key) for form in forms}
    return {
        red
        for red in reds
        if (red.form in (failures.get(red.key, []) if is_test_key(red.key) else built) if red.form else red.key in failing)
    }


def lints_hidden(outcome: dict[str, Any], reds: set[Red]) -> bool:
    """True when one of `reds` is a lint and its crate target had a coded error: rustc looks for
    lints only after type checking, so a commit without the lint in its log may have it."""
    return any(
        red.form
        and not is_test_key(red.key)
        and "error[E" not in red.form
        and any("error[E" in form for form in outcome.get("failures", {}).get(red.key, []))
        for red in reds
    )


def known_red(red: Red, outcome: dict[str, Any], **more: Any) -> dict[str, Any]:
    """The entry of a red in `state["known_reds"][lane]`, under `red.name`."""
    forms = [red.form] if red.form else sorted(outcome["failures"].get(red.key, []))
    return {"key": red.key, "forms": forms, "last_forms": forms, **more}


def compare_failures(lane_known: dict[str, Any], outcome: dict[str, Any]) -> tuple[set[Red], list[str], list[str]]:
    """What fails now against what is known: new reds, unidentified ones, and gone forms.

    A known red that shows a form it never had is new again: until bi2462.147.212.1 a second
    lint in a red library, or a second stale pin in a red test, counted as the known one and
    its commit as proven. A form stays known until its target or test is healed, because its
    bead stays open that long, and a flaky test takes turns. `gone` compares with the last run.
    Unidentified are known reds whose entry or log does not say how they fail (an entry
    from before forms were recorded, a log that was cut off): this run cannot tell if they are
    new, so it answers no commit. The entry learns the forms of this run.
    """
    failing, failures = red_targets(outcome), outcome["failures"]
    known_keys = {entry.get("key", name) for name, entry in lane_known.items()}
    new = {Red(key) for key in failing - known_keys}
    unidentified, gone = [], set()
    built = {form for key, forms in failures.items() if not is_test_key(key) for form in forms}
    for key in sorted(failing & known_keys):
        entries = {
            name: entry
            for name, entry in lane_known.items()
            if (entry.get("key", name) == key if is_test_key(key) else not is_test_key(entry.get("key", name)))
        }
        now = set(failures.get(key, []))
        visible = now if is_test_key(key) else built
        before = {form for entry in entries.values() for form in entry.get("forms", [])}
        if not visible or any("forms" not in entry for entry in entries.values()):
            unidentified.append(key)
            for name, entry in entries.items():
                if "forms" not in entry and entry.get("key", name) == key:
                    entry.update(key=key, forms=sorted(now))
        else:
            new |= {Red(key, form) for form in now - before}
        for entry in entries.values():
            gone |= set(entry.get("last_forms", [])) - visible
    for name, entry in lane_known.items():
        key = entry.get("key", name)
        visible = set(failures.get(key, [])) if is_test_key(key) else built
        entry["last_forms"] = [form for form in entry.get("forms", []) if form in visible]
    return new, unidentified, sorted(gone)


def red_signature(lane_id: str, targets: set[str]) -> str:
    material = lane_id + "\n" + "\n".join(sorted(targets))
    return hashlib.sha256(material.encode()).hexdigest()[:16]


def bead_payload(
    lane: dict[str, Any], commit: dict[str, Any], outcome: dict[str, Any], batch: list[str], reds: set[Red]
) -> dict[str, Any]:
    sha7 = commit["sha"][:9]
    new_targets = {red.name for red in reds}
    target, form = min(reds)
    first_error = " ".join((form or outcome.get("first_error", "")).split())[:110]
    ways = [
        f"- `{red.key}` was red before, but not like this: `{red.form}`" if red.form else f"- `{red.key}` fails with: `{form}`"
        for red in sorted(reds)
        for form in ([red.form] if red.form else outcome.get("failures", {}).get(red.key, []))
    ]
    identity = commit.get("author_email", "")
    title = f"[main-watchdog] RED {lane['id']} at {sha7}: {target} - {first_error} ({identity})"
    web_api = is_web_api_identity(identity)
    description = "\n".join(
        [
            "## What the main watchdog saw",
            f"- Commit: `{commit['sha']}` \"{commit.get('subject', '')}\"",
            f"- Author identity: `{commit.get('author_name', '')} <{identity}>`"
            + (" (GitHub web/API identity: bypasses the local pre-push hook)" if web_api else ""),
            f"- Batch checked: {batch[0][:9]}..{batch[-1][:9]} ({len(batch)} commit(s)); first red commit found by bisect: `{sha7}`",
            f"- Lane: `{lane['id']}`: `{lane['display_command']}`",
            f"- Remote exit: {outcome.get('remote_exit')}; client exit: {outcome.get('client_exit')}",
            f"- Newly red targets: {', '.join(sorted(new_targets))}",
            *ways[:10],
            f"- All failing targets at the batch head: {', '.join(outcome.get('failing_targets') or [])}",
            f"- Worker: {outcome.get('worker') or 'unknown'}",
            f"- First error: `{outcome.get('first_error', '')}`",
            f"- Commit message declares not compiled/executed: {declares_not_compiled(commit.get('message', ''))}",
            f"- Beads cited by the commit: {', '.join(commit.get('beads') or []) or 'none'}",
            "",
            "## Rules",
            "Filed automatically by `scripts/main_watchdog.py` (" + WATCHDOG_BEAD + "). The watchdog does not revert or",
            "edit anyone's code. Reproduce with the lane command via `rch exec --base <sha> --clean-overlay --no-overlay`,",
            "fix forward on main, and close this bead with the green receipt.",
        ]
    )
    return {
        "title": title,
        "type": "bug",
        "priority": 0,
        "labels": ["watchdog", "main-red", "validation"],
        "parent": WATCHDOG_BEAD,
        "description": description,
        "lane": lane["id"],
        "culprit": commit["sha"],
        "new_targets": sorted(new_targets),
        "signature": red_signature(lane["id"], new_targets),
    }


# ---------------------------------------------------------------------------
# Engine: batch -> lanes -> classify -> bisect -> receipts/beads
# ---------------------------------------------------------------------------

Runner = Callable[[dict[str, Any], str], tuple[str, int]]
TargetExists = Callable[[str, str], bool]  # (sha, test target name) -> exists at sha


def target_of(key: str) -> str | None:
    """The test target a red key belongs to: `target::test` or `pkg (test "target")`."""
    compile_target = COMPILE_TARGET_RE.search(key)
    if compile_target:
        return compile_target.group(1)
    return key.split("::", 1)[0] if "::" in key else None


def lane_scope(lane: dict[str, Any]) -> dict[str, Any]:
    """What the lane's command says about the reach of its result: its features, the services
    it was given, and which modules it selected or skipped if it ran the library's unit tests."""
    argv = lane.get("argv", [])
    features = {name for flag, value in zip(argv, argv[1:]) if flag == "--features" for name in value.split(",")}
    scope: dict[str, Any] = {
        "features": ["*"] if "--all-features" in argv else sorted(features),
        "services": sorted(arg.partition("=")[0] for arg in argv if arg.startswith("REAL_")),
    }
    if lane["kind"] == "test" and "--lib" in argv:
        scope["lib_filters"] = lane.get("lib_filters", [])
        scope["lib_skips"] = sorted(lane.get("lib_skips", {}))
    return scope


def lane_at_commit(lane: dict[str, Any], sha: str, target_exists: TargetExists | None) -> dict[str, Any]:
    """The lane as it can run at `sha`: `--test X` targets absent there are dropped.

    A bisect probe must not ask cargo for a target that a later commit added; cargo
    would refuse the whole invocation and the refusal would look like a red.
    """
    if lane["kind"] != "test" or target_exists is None:
        return lane
    argv: list[str] = []
    kept: list[str] = []
    source = lane["argv"]
    index = 0
    while index < len(source):
        if source[index] == "--test" and index + 1 < len(source):
            name = source[index + 1]
            if target_exists(sha, name):
                argv += ["--test", name]
                kept.append(name)
            index += 2
            continue
        argv.append(source[index])
        index += 1
    expected = [t for t in lane.get("expected_targets", []) if t in kept]
    return {**lane, "argv": argv, "expected_targets": expected, "display_command": " ".join(argv)}


def lane_for_red(lane: dict[str, Any], new_targets: set[str]) -> dict[str, Any]:
    """The lane a bisect probe runs: only the `--test X` targets that own `new_targets`.

    Each `--test X` is its own binary, so the red tests run exactly as in the full lane,
    while a probe builds one or two test binaries instead of every target the batch
    touched. On 10-11, each full-lane probe of a ~30-target lane took about 45 min, and
    one red stalled coverage for hours. A lib red runs only its own unit tests, by exact
    name. A red key no target owns, or a lane with no matching `--test`, keeps the
    whole lane.
    """
    if lane["kind"] != "test":
        return lane
    owners = {target_of(t) for t in new_targets}
    if None in owners:
        return lane
    # A crashed binary is keyed `lib::(test binary failed)`: no unit test has that name.
    named = all("(" not in t.split("::", 1)[1] for t in new_targets)
    if owners == {"lib"} and named and "--lib" in lane["argv"]:
        # Each probe of a full targeted-lib lane ran every unit test the batch touched
        # (25k tests); on 10-12 one probe took 8 h and the run held the lock for 16 h.
        cut = lane["argv"].index("--") if "--" in lane["argv"] else len(lane["argv"])
        names = sorted(t.split("::", 1)[1] for t in new_targets)
        argv = [*lane["argv"][:cut], "--", *names, "--exact"]
        return {**lane, "argv": argv, "lib_filters": names, "exact_lib_tests": True, "display_command": " ".join(argv)}
    argv: list[str] = []
    kept: list[str] = []
    source = lane["argv"]
    index = 0
    while index < len(source):
        if source[index] == "--test" and index + 1 < len(source):
            name = source[index + 1]
            if name in owners:
                argv += ["--test", name]
                kept.append(name)
            index += 2
            continue
        argv.append(source[index])
        index += 1
    if not kept:
        return lane
    expected = [t for t in lane.get("expected_targets", []) if t in kept]
    return {**lane, "argv": argv, "expected_targets": expected, "display_command": " ".join(argv)}


def red_can_exist_at(lane: dict[str, Any], sha: str, new_targets: set[str], target_exists: TargetExists | None) -> bool:
    """False when every newly red target's test target is absent at `sha`, so it cannot be red there."""
    if lane["kind"] != "test" or target_exists is None:
        return True
    owners = {target_of(t) for t in new_targets}
    if None in owners:
        return True
    return any(target_exists(sha, owner) for owner in owners if owner is not None)


def probe(
    lane: dict[str, Any], sha: str, runner: Runner, reds: set[Red], target_exists: TargetExists | None
) -> tuple[str, dict[str, Any] | None]:
    """Run one bisect probe. Returns (kind, outcome): kind is `red`, `clear` or `undecided`."""
    new_targets = {red.key for red in reds}
    if not red_can_exist_at(lane, sha, new_targets, target_exists):
        return "clear", None  # the failing target does not exist yet at this commit
    probe_lane = lane_at_commit(lane_for_red(lane, new_targets), sha, target_exists)
    text, exit_code = runner(probe_lane, sha)
    outcome = classify_lane_output(text, exit_code, probe_lane)
    outcome["command"] = probe_lane["display_command"]
    if outcome["verdict"] == VERDICT_RED and shown(outcome, reds):
        return "red", outcome
    if (
        probe_lane.get("exact_lib_tests")
        and outcome["verdict"] != VERDICT_RED
        and outcome.get("remote_exit") == 0
        and "lib" in outcome.get("targets_seen", [])
        and set(outcome.get("unexercised_filters", [])) >= set(probe_lane["lib_filters"])
    ):
        return "clear", outcome  # the unit tests ran and none of the red ones exist yet
    if outcome["verdict"] == VERDICT_RED and (
        uncompiled_owners(outcome) & owners_of({key for key in new_targets if is_test_key(key)}) or lints_hidden(outcome, reds)
    ):
        # The red test's own binary did not compile here, so its tests never ran.
        # Reading that as clear would blame whichever commit made it compile
        # (asupersync-bi2462.147.15).
        return "undecided", outcome
    if ran_to_the_end(outcome):
        return "clear", outcome  # green, red only for other targets, or no such test here yet
    return "undecided", outcome


def owners_of(targets: set[str]) -> set[str]:
    """Test targets owning red keys; lib unit tests (`lib::...`) belong to `lib`."""
    return {owner for owner in (target_of(key) for key in targets) if owner is not None}


def uncompiled_owners(outcome: dict[str, Any]) -> set[str]:
    """Test targets whose binary failed to compile in this outcome."""
    owners: set[str] = set()
    for key in red_targets(outcome):
        if "(lib test)" in key:
            owners.add("lib")
        elif compiled := COMPILE_TARGET_RE.search(key):
            owners.add(compiled.group(1))
    return owners


def bisect_first_red(
    lane: dict[str, Any], batch: list[str], runner: Runner, reds: set[Red], target_exists: TargetExists | None = None
) -> tuple[int, bool, list[dict[str, Any]], dict[str, Any] | None]:
    """Index in `batch` of the first commit that shows any of `reds`.

    Assumes they are red at the batch head. Returns (index, exact, probes, red_outcome).
    A probe that is not decisive (deferred or no evidence) stops the search; the answer
    is then the earliest index still known to be red and `exact` is False, so the bead
    names a range instead of claiming a single culprit. `red_outcome` is the probe
    outcome at that index, or None when the index was not probed (the batch head, where
    all of them are red).
    """
    probes: list[dict[str, Any]] = []
    lo, hi = 0, len(batch) - 1  # invariant: batch[hi] shows one of `reds`
    exact = True
    red_outcome: dict[str, Any] | None = None
    while lo < hi:
        mid = (lo + hi) // 2
        kind, outcome = probe(lane, batch[mid], runner, reds, target_exists)
        probes.append(
            {
                "sha": batch[mid],
                "verdict": outcome["verdict"] if outcome else "target-absent",
                "command": outcome["command"] if outcome else None,
            }
        )
        if kind == "red":
            hi = mid
            red_outcome = outcome
        elif kind == "clear":
            lo = mid + 1
        else:
            exact = False
            break
    return hi, exact and lo == hi, probes, red_outcome


def attribute_new_reds(
    lane: dict[str, Any],
    batch: list[str],
    runner: Runner,
    reds: set[Red],
    target_exists: TargetExists | None,
    base: str | None,
) -> list[dict[str, Any]]:
    """Group a lane's new reds by the commit that made each red, earliest first.

    One bisect finds the first commit at which any of them is red. A target that was
    not red there turned red later, so it is bisected again over the commits after that
    one. Before this, every new red in a lane got one culprit: on 10-12 the allocation
    red from d7ba86cfe and the fs red from f9a806fa2, both in targeted-tests[default],
    would both have been blamed on d7ba86cfe.

    Each group is {targets, index, exact, probes, pre_existing, not_reproduced}.
    """
    groups: list[dict[str, Any]] = []
    remaining = set(reds)
    start = 0
    while remaining and start < len(batch):
        index, exact, probes, at_index = bisect_first_red(lane, batch[start:], runner, remaining, target_exists)
        index += start
        group = set(remaining)
        if exact and at_index is not None:
            group = shown(at_index, remaining)
            # A target whose binary did not compile there never ran there: its first
            # red cannot be placed after this commit (asupersync-bi2462.147.15).
            unrun = {red for red in remaining - group if target_of(red.key) in uncompiled_owners(at_index)}
            if unrun:
                group |= unrun
                exact = False
        pre_existing = False
        not_reproduced = False
        split: set[str] = set()
        if exact and index == len(batch) - 1 and lane["kind"] == "test":
            # Every probe below the head was clear, so only the head run saw this red.
            # A test that fails once on a loaded worker lands here too (147.139 blamed
            # a beads-only commit), so the head is probed once more before it is named.
            kind, again = probe(lane, batch[index], runner, group, target_exists)
            probes.append(
                {
                    "sha": batch[index],
                    "verdict": again["verdict"] if again else "target-absent",
                    "command": again["command"] if again else None,
                    "confirm": True,
                }
            )
            if kind == "clear":
                not_reproduced = True
            elif kind == "undecided":
                exact = False
        if index == 0 and base and not not_reproduced:
            # Red at the first commit of the batch: it may predate the batch.
            kind, base_outcome = probe(lane, base, runner, group, target_exists)
            probes.append(
                {
                    "sha": base,
                    "verdict": base_outcome["verdict"] if base_outcome else "target-absent",
                    "command": base_outcome["command"] if base_outcome else None,
                    "batch_base": True,
                }
            )
            if kind == "red":
                pre_existing = True
                older = shown(base_outcome, group) if base_outcome else group
                # The others were clear at the base and red at the first commit.
                split = group - older
                group = older
            elif kind == "undecided":
                exact = False
        groups.append(
            {
                "targets": group,
                "index": index,
                "exact": exact,
                "probes": probes,
                "pre_existing": pre_existing,
                "not_reproduced": not_reproduced,
                "start": start,
            }
        )
        if split:
            groups.append(
                {
                    "targets": split,
                    "index": 0,
                    "exact": exact,
                    "probes": [],
                    "pre_existing": False,
                    "not_reproduced": False,
                    "start": 0,
                }
            )
        remaining -= group | split
        if not exact:
            # Without an exact first red, the rest cannot be ordered after it.
            if remaining:
                groups[-1]["targets"] = groups[-1]["targets"] | remaining
            break
        start = index + 1
    return groups


def record_heals(
    lane: dict[str, Any],
    lane_known: dict[str, Any],
    healed: list[str],
    head: str,
    outcome: dict[str, Any],
    receipt: dict[str, Any],
    notes: list[str],
    heals: list[dict[str, Any]],
) -> None:
    """Forget healed known reds; remember which bead (if already filed) each belonged to."""
    for target in healed:
        entry = lane_known.pop(target)
        heals.append(
            {"bead": entry.get("bead"), "lane": lane["id"], "target": target, "sha": head, "worker": outcome.get("worker")}
        )
    if healed:
        receipt["healed"] = healed
        notes.append(f"{lane['id']}: healed at {head[:9]}: {', '.join(healed)}")


def report_heals(
    heals: list[dict[str, Any]],
    open_issues: list[dict[str, Any]],
    run: Callable[..., Any] = subprocess.run,
) -> None:
    """Post each heal on its bead, and close a bead once nothing it tracks is red.

    Only an open, unassigned bead is closed: an owner working a bead keeps that
    decision and just gets the receipt. Beads already closed are left alone.
    """
    by_id = {issue.get("id"): issue for issue in open_issues}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for heal in heals:
        if heal["bead"]:
            grouped.setdefault(heal["bead"], []).append(heal)
    for bead, group in grouped.items():
        issue = by_id.get(bead)
        if issue is None:
            continue
        lines = [
            f"main-watchdog: healed at `{heal['sha']}` in lane `{heal['lane']}` "
            f"(worker {heal.get('worker') or 'unknown'}): `{heal['target']}` ran and passed."
            for heal in group
        ]
        closable = all(heal["close"] for heal in group)
        if not closable:
            lines.append("Other targets this bead tracks are still red; it stays open.")
        run([*BR, "comments", "add", bead, "-m", "\n".join(lines), "--author", "main-watchdog"], capture_output=True, check=False)
        if closable and issue.get("status") == "open" and not issue.get("assignee"):
            run(
                [*BR, "close", bead, "--reason", f"healed at {group[0]['sha'][:9]} (main watchdog)", "--actor", "main-watchdog"],
                capture_output=True,
                check=False,
            )


def payload_entries(payload: dict[str, Any]) -> list[tuple[Any, str]]:
    """(lane, name) of each known red that a payload is about."""
    return [(lane, name) for lane, name in payload.get("entries") or [(payload.get("lane"), t) for t in payload.get("new_targets", [])]]


def forget_healed_pending(state: dict[str, Any], heals: list[dict[str, Any]]) -> None:
    """Drop queued filings whose every target has healed: a P0 for a gone red is noise."""
    healed = {(heal["lane"], heal["target"]) for heal in heals}
    state["pending_beads"] = [
        payload
        for payload in state.get("pending_beads", [])
        if not all(entry in healed for entry in payload_entries(payload)) or not payload.get("new_targets")
    ]


def heal_candidates(lane: dict[str, Any], lane_known: dict[str, Any], failing: set[str], outcome: dict[str, Any]) -> list[str]:
    """Known reds this outcome proves healed.

    A build lane covers every target, so absence from its failures heals. A targeted
    test lane only covers the targets it ran, so a known red heals only when its own
    target ran and passed.
    """
    keys = {name: entry.get("key", name) for name, entry in lane_known.items()}
    if lane["kind"] == "build":
        return sorted(name for name, key in keys.items() if key not in failing)
    if any(target_of(key) in (None, "?") for key in failing):
        return []  # a failure no target owns could be any known red's: none is healed
    executed = set(outcome.get("targets_executed") or [])
    # A test that is now ignored did not pass; it was switched off.
    unproven = failing | set(outcome.get("ignored_tests") or [])
    filters = lane.get("lib_filters") or []

    def selected(key: str) -> bool:
        # A lib lane runs only the modules its filters name: a green run of `net` says
        # nothing about a known red in `sync`.
        test = key.split("::", 1)[-1]
        return target_of(key) != "lib" or not filters or "(" in test or any(f in test for f in filters)

    return sorted(name for name, key in keys.items() if key not in unproven and target_of(key) in executed and selected(key))


def lane_receipt(lane: dict[str, Any], outcome: dict[str, Any], batch: list[str], now: str) -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "recorded_at": now,
        "lane": lane["id"],
        "command": lane["display_command"],
        "sha": batch[-1],
        "batch": [batch[0], batch[-1]],
        "batch_size": len(batch),
        "scope": lane_scope(lane),
        **{
            k: outcome[k]
            for k in (
                "verdict", "reason", "remote_exit", "client_exit", "worker", "queued_s", "ran_s", "selected",
                "failing_targets", "failures", "first_error", "counts",
                "targets_seen", "unexercised_filters", "targets_executed", "targets", "lib_modules", "not_run", "env_gated_targets",
            )
        },
    }


def settle_known_reds(
    lane: dict[str, Any],
    lane_known: dict[str, Any],
    outcome: dict[str, Any],
    receipt: dict[str, Any],
    notes: list[str],
    heals: list[dict[str, Any]],
    open_issues: list[dict[str, Any]],
) -> set[Red]:
    """Compare a red lane with its known reds, write the result into the receipt, and return the
    reds that nothing explains yet."""
    head, now = receipt["sha"], receipt["recorded_at"]
    failing = red_targets(outcome)
    healed = heal_candidates(lane, lane_known, failing, outcome)
    record_heals(lane, lane_known, healed, head, outcome, receipt, notes, heals)
    still = sorted(name for name, entry in lane_known.items() if entry.get("key", name) in failing)
    if still:
        receipt["still_red"] = {t: lane_known[t].get("bead") for t in still}
        notes.append(f"{lane['id']}: still red: " + ", ".join(f"{t} (bead {lane_known[t].get('bead')})" for t in still))
    new_reds, unidentified, gone = compare_failures(lane_known, outcome)
    if unidentified:
        receipt["unidentified_red"] = unidentified
        notes.append(f"{lane['id']}: the log or the state does not say whether these fail as before: {', '.join(unidentified)}")
    if gone:
        receipt["gone"] = gone
    # A new red that an open bead already names is tracked there: attach it and
    # skip the bisect. On 10-12 a run's serial bisects would have spent about 30 h
    # re-deriving culprits that open beads already recorded.
    tracked = {red: bead for red in sorted(new_reds) if (bead := existing_bead_for([red.name], open_issues))}
    for red, bead in tracked.items():
        lane_known[red.name] = known_red(
            red, outcome, culprit=None, first_seen=now, bead=bead, signature=red_signature(lane["id"], {red.name})
        )
    if tracked:
        receipt["tracked_red"] = {red.name: bead for red, bead in tracked.items()}
        notes.append(f"{lane['id']}: tracked, not bisected: " + ", ".join(f"{r.name} (bead {b})" for r, b in tracked.items()))
    return new_reds - set(tracked)


def run_engine(
    plan: dict[str, Any],
    runner: Runner,
    state: dict[str, Any],
    now: str,
    target_exists: TargetExists | None = None,
    parallel: int = 1,
    open_issues: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    commits = {c["sha"]: c for c in plan["commits"]}
    batch = [c["sha"] for c in plan["commits"]]
    head = batch[-1]
    known = state.setdefault("known_reds", {})
    receipts: list[dict[str, Any]] = []
    payloads: list[dict[str, Any]] = []
    heals: list[dict[str, Any]] = []
    notes: list[str] = []
    all_green = True
    head_runs: list[tuple[str, int]] | None = None
    if parallel > 1 and len(plan["lanes"]) > 1:
        # Head lanes are independent; only wall clock changes. Bisection stays serial below.
        with ThreadPoolExecutor(max_workers=parallel) as pool:
            head_runs = list(pool.map(lambda lane: runner(lane, head), plan["lanes"]))
    for index, lane in enumerate(plan["lanes"]):
        text, exit_code = head_runs[index] if head_runs is not None else runner(lane, head)
        outcome = classify_lane_output(text, exit_code, lane)
        receipt = lane_receipt(lane, outcome, batch, now)
        if outcome["verdict"] != VERDICT_GREEN:
            all_green = False
        lane_known: dict[str, Any] = known.setdefault(lane["id"], {})
        if outcome["verdict"] == VERDICT_RED:
            new_reds = settle_known_reds(lane, lane_known, outcome, receipt, notes, heals, open_issues or [])
            if new_reds:
                base = plan.get("since")
                groups = attribute_new_reds(lane, batch, runner, new_reds, target_exists, base)
                for group in groups:
                    exact, pre_existing, not_reproduced = group["exact"], group["pre_existing"], group["not_reproduced"]
                    culprit = commits[batch[group["index"]]]
                    payload = bead_payload(lane, culprit, outcome, batch, group["targets"])
                    if not_reproduced:
                        payload["title"] = payload["title"].replace("[main-watchdog] RED ", "[main-watchdog] FLAKY ", 1)
                        payload["description"] = (
                            f"**Not reproduced:** red in the head run at `{head}`, but it passed when the head was probed "
                            "again, and every earlier probe was clear. No commit is blamed: the test depends on timing or "
                            "load. The commit named below is only where the red was seen.\n\n" + payload["description"]
                        )
                        payload["priority"] = 1
                        payload["labels"] = [*payload["labels"], "flaky"]
                        payload["culprit"] = None
                    elif pre_existing:
                        payload["title"] = payload["title"].replace(
                            f"at {culprit['sha'][:9]}", f"already red at batch base {base[:9]}"
                        )
                        payload["description"] = (
                            f"**Pre-existing:** already red at `{base}` (the last covered commit before this batch), so no commit in "
                            "this batch caused it. The commit named below is only the first one checked.\n\n" + payload["description"]
                        )
                        payload["culprit"] = None
                    elif not exact:
                        payload["title"] = payload["title"].replace(
                            f"at {culprit['sha'][:9]}", f"in {batch[group['start']][:9]}..{culprit['sha'][:9]}"
                        )
                        payload["description"] = payload["description"].replace(
                            f"first red commit found by bisect: `{culprit['sha'][:9]}`",
                            f"no single commit found (a bisect probe was undecided); earliest known red: `{culprit['sha'][:9]}`",
                        )
                    payloads.append(payload)
                    group["culprit"] = culprit["sha"] if not (pre_existing or not_reproduced) else None
                    for red in group["targets"]:
                        lane_known[red.name] = known_red(
                            red, outcome, culprit=group["culprit"], first_seen=now, bead=None, signature=payload["signature"]
                        )
                first = groups[0]
                receipt.update(
                    new_red=sorted(red.name for red in new_reds),
                    culprit=first["culprit"],
                    culprit_exact=first["exact"] and first["culprit"] is not None,
                    pre_existing=first["pre_existing"],
                    not_reproduced=first["not_reproduced"],
                    bisect_probes=[p for group in groups for p in group["probes"]],
                )
                if len(groups) > 1:
                    # Reds in one lane that different commits caused, each with its own bead.
                    receipt["red_groups"] = [
                        {
                            "targets": sorted(red.name for red in group["targets"]),
                            "culprit": group["culprit"],
                            "culprit_exact": group["exact"] and group["culprit"] is not None,
                            "pre_existing": group["pre_existing"],
                            "not_reproduced": group["not_reproduced"],
                        }
                        for group in groups
                    ]
        elif ran_to_the_end(outcome) and lane_known:
            healed = heal_candidates(lane, lane_known, set(), outcome)
            record_heals(lane, lane_known, healed, head, outcome, receipt, notes, heals)
        if not lane_known:
            known.pop(lane["id"], None)
        receipts.append(receipt)
    # A bead may track several targets, even across lanes: it is closable only
    # once none of them is still red.
    still_tracked = {entry.get("bead") for reds in known.values() for entry in reds.values()}
    for heal in heals:
        heal["close"] = heal["bead"] is not None and heal["bead"] not in still_tracked
    if all_green:
        state["last_green"] = head
    if all(ran_to_the_end(r) for r in receipts):
        # Decisive for every lane: green, attributed red, or a named target with no test to run.
        state["last_covered"] = head
    # A preflight refusal is a property of this head's tree, so the next plan must
    # move the head (select_batch); any other outcome releases that.
    if any(r.get("reason") == DEPENDENCY_PREFLIGHT_REASON for r in receipts):
        state["preflight_refused_head"] = head
    else:
        state.pop("preflight_refused_head", None)
    return {"receipts": receipts, "bead_payloads": payloads, "bead_heals": heals, "notes": notes, "state": state}


# ---------------------------------------------------------------------------
# Planning (read-only git)
# ---------------------------------------------------------------------------


def git(*args: str, check: bool = True) -> str:
    proc = subprocess.run(["git", *args], capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


_TRACKER_IDS: set[str] | None = None


def commit_record(sha: str, scan_unsafe: bool = True) -> dict[str, Any]:
    global _TRACKER_IDS
    if _TRACKER_IDS is None:
        _TRACKER_IDS = tracker_ids() or set()
    fields = git("show", "-s", "--format=%H%x00%an%x00%ae%x00%cI%x00%s%x00%B", sha).split("\x00")
    parents = git("rev-list", "--parents", "-n", "1", sha).split()[1:]
    base = parents[0] if parents else "4b825dc642cb6eb9a060e54bf8d69288fbee4904"  # empty tree
    paths = [p for p in git("diff", "--name-only", base, sha).splitlines() if p]
    message = fields[5]
    unsafe_paths = []
    for path in paths if scan_unsafe else []:
        if path.endswith(".rs"):
            body = git("show", f"{sha}:{path}", check=False)
            if UNSAFE_BLOCK_RE.search(body):
                unsafe_paths.append(path)
    return {
        "sha": fields[0],
        "author_name": fields[1],
        "author_email": fields[2],
        "committed_at": fields[3],
        "subject": fields[4],
        "message": message,
        "paths": paths,
        "is_merge": len(parents) > 1,
        "beads": bead_ids(message, _TRACKER_IDS or None),
        "unsafe_paths": unsafe_paths,
    }


def phase6_report(commit: dict[str, Any]) -> list[dict[str, Any]]:
    """README "Phase 6 Policy Gates" artifacts a direct-main commit should have committed (report only)."""
    keys = [commit["sha"][:7], commit["sha"][:9]] + [b.removeprefix("br-") for b in commit["beads"]]
    tree = set(git("ls-tree", "-r", "--name-only", commit["sha"], "--", "artifacts/flamegraphs", "artifacts/proof_notes").split())
    findings = []
    gates = [
        ("flamegraph", any(p.startswith(FLAMEGRAPH_DIRS) for p in commit["paths"]), "artifacts/flamegraphs/main-{}.svg"),
        (
            "proof-note",
            any(p.startswith(PROOF_NOTE_DIRS) for p in commit["paths"]) or bool(commit["unsafe_paths"]),
            "artifacts/proof_notes/main-{}.md",
        ),
    ]
    for gate, triggered, pattern in gates:
        if not triggered:
            continue
        candidates = [pattern.format(k) for k in keys]
        present = [c for c in candidates if c in tree]
        findings.append({"gate": gate, "present": present, "missing": not present, "expected_one_of": candidates})
    return findings


_TARGET_EXISTS_CACHE: dict[tuple[str, str], bool] = {}


def target_root_paths(name: str, registry: dict[str, dict[str, Any]]) -> list[str]:
    """Files whose presence means test target `name` exists.

    Failing tests are keyed `<target>::<test>`, where the lib unit-test target is `lib`:
    it exists wherever src/lib.rs does. Treating it like an integration target
    (tests/lib.rs) made every bisect probe read `target-absent` and blamed the head.
    """
    if name == "lib":
        return ["src/lib.rs"]
    return [path for path, entry in registry.items() if entry["name"] == name] or [f"tests/{name}.rs"]


def git_target_exists(sha: str, name: str) -> bool:
    """Whether test target `name` exists at `sha` (see `target_root_paths`)."""
    key = (sha, name)
    if key not in _TARGET_EXISTS_CACHE:
        paths = target_root_paths(name, cargo_test_registry(sha))
        _TARGET_EXISTS_CACHE[key] = any(
            subprocess.run(["git", "cat-file", "-e", f"{sha}:{path}"], capture_output=True, check=False).returncode == 0
            for path in paths
        )
    return _TARGET_EXISTS_CACHE[key]


def manifest_at(sha: str, folder: str = "") -> dict[str, Any]:
    return tomllib.loads(git("show", f"{sha}:{folder}Cargo.toml"))


def cargo_test_registry(sha: str) -> dict[str, dict[str, Any]]:
    registry = {}
    for entry in manifest_at(sha).get("test", []):
        path = entry.get("path", f"tests/{entry['name']}.rs")
        registry[path] = {"name": entry["name"], "features": sorted(entry.get("required-features", []))}
    return registry


def tree_sources(sha: str, prefix: str = "src/") -> dict[str, str]:
    """Every `.rs` blob under `prefix` at `sha`, read through one `git cat-file --batch`."""
    entries = []
    for line in git("ls-tree", "-r", sha, "--", prefix).splitlines():
        meta, path = line.split("\t", 1)
        _mode, kind, blob = meta.split()
        if kind == "blob" and path.endswith(".rs"):
            entries.append((path, blob))
    stdin = "".join(f"{blob}\n" for _, blob in entries).encode()
    out = subprocess.run(["git", "cat-file", "--batch"], input=stdin, capture_output=True, check=True).stdout
    sources, pos = {}, 0
    for path, _blob in entries:
        header_end = out.index(b"\n", pos)
        size = int(out[pos:header_end].split()[2])
        sources[path] = out[header_end + 1 : header_end + 1 + size].decode("utf-8", "replace")
        pos = header_end + 1 + size + 1
    return sources


def crate_roots(sources: dict[str, str], manifest: dict[str, Any], defaults: frozenset[str]) -> dict[str, Requirement]:
    """The library root plus every binary root, each with the features its target requires."""
    roots: dict[str, Requirement] = {"src/lib.rs": TRUE}
    for entry in manifest.get("bin", []):
        required = frozenset(entry.get("required-features", [])) - defaults
        roots[entry.get("path", f"src/bin/{entry['name']}.rs")] = frozenset({required})
    for path in sources:
        if path == "src/main.rs" or re.fullmatch(r"src/bin/[^/]+\.rs|src/bin/[^/]+/main\.rs", path):
            roots.setdefault(path, TRUE)
    return roots


def workspace_members(head: str, manifest: dict[str, Any]) -> dict[str, str]:
    """Member directory -> package name, for every workspace member except the root package."""
    members = {}
    for directory in manifest.get("workspace", {}).get("members", []):
        if directory in (".", ""):
            continue
        member = tomllib.loads(git("show", f"{head}:{directory}/Cargo.toml", check=False) or "")
        if name := member.get("package", {}).get("name"):
            members[directory.rstrip("/")] = name
    return members


REGISTRATION_CONTRACT = "test_target_registration_contract"
# It runs scripts/generate_api_surface_map.py, which reads all of these (bi2462.283).
API_MAP_CONTRACT = "api_surface_map_contract"
API_MAP_PATHS = re.compile(r"Cargo\.toml|(asupersync-macros/)?src/.+\.rs|examples/.+|artifacts/api_surface_map_v1\.json|scripts/(generate_)?api_surface_map.+")


def touches_test_registration(paths: list[str]) -> bool:
    """A change to Cargo.toml or a top-level integration test can leave a feature-gated
    test without its `[[test]]` required-features entry (bi2462.87). Commits that never
    ran `cargo test` must still get the registration contract, so the batch runs it."""
    return any(path == "Cargo.toml" or re.fullmatch(r"tests/[^/]+\.rs", path) for path in paths)


def touches_rustdoc(paths: list[str]) -> bool:
    """A change to crate source or the README can break a rustdoc example (the README
    compiles as a doctest, ReadmeDoctests), and no other lane runs them (asupersync-69l7je)."""
    return any(path == "README.md" or (path.startswith("src/") and path.endswith(".rs")) for path in paths)


# A program outside this workspace, whose doctests are the Rust samples of the guides for users (bi2462.256). The guides
# that need a feature are in groups: src/GROUP.rs, the Cargo feature GROUP, and how many samples pass at least.
GUIDE_CONSUMER = "tests/fixtures/ucr01-host-worker-pump-consumer"
GUIDE_GROUPS = {"databases": 50, "metrics": 3, "supervision": 6, "tls": 15}
# The files whose doctests are the Rust samples of guides, and the weekly row that compiles them.
GUIDE_LANES = {
    "src/lib.rs": "guide-doctests",
    f"{GUIDE_CONSUMER}/src/lib.rs": "user-guides",
    **{f"{GUIDE_CONSUMER}/src/{group}.rs": f"guides[{group}]" for group in GUIDE_GROUPS},
    "asupersync-tokio-compat/src/lib.rs": "tokio-bridge",
}
GUIDE_RE = re.compile(r'include_str!\("([^"]+\.md)"\)')


def guide_lanes(paths: list[str], source_of: Callable[[str], str]) -> list[str]:
    """The weekly rows that compile a touched guide: a sample that a commit breaks is red with that
    commit, not a week later. The `include_str!` lines are the list of guides, so none can be missing."""
    rows = []
    if not any(path.endswith(".md") for path in paths):
        return rows
    for crate, row in GUIDE_LANES.items():
        folder = posixpath.dirname(crate)
        guides = {posixpath.normpath(posixpath.join(folder, guide)) for guide in GUIDE_RE.findall(source_of(crate))}
        if crate == "src/lib.rs":
            guides.discard("README.md")  # The `doctests` lane has it.
        if guides.intersection(paths):
            rows.append(row)
    return rows


def nothing_to_run(source: str) -> str | None:
    """Why a test file has no test for a plain `cargo test`, or None when it may have one."""
    if all(COMMENT_LINE_RE.match(line) for line in source.splitlines()):
        return "it holds no code"
    tests = len(TEST_ATTR_RE.findall(source))
    if tests and len(IGNORE_ATTR_RE.findall(source)) >= tests and not MORE_TESTS_RE.search(source):
        return "every test in it is ignored: run it with `-- --ignored`"
    return None


@functools.lru_cache(maxsize=2)
def sources_at(head: str) -> tuple[dict[str, str], dict[str, tuple[str | None, Requirement]]]:
    """The library's sources and module tree at a commit; the ledger asks for one head many times."""
    manifest = manifest_at(head)
    defaults = default_features(manifest)
    sources = tree_sources(head)
    return sources, module_tree(sources, crate_roots(sources, manifest, defaults), defaults)


@functools.lru_cache(maxsize=2)
def test_layout_at(head: str) -> tuple[frozenset[str], dict[str, dict[str, Any]], dict[str, str], frozenset[str]]:
    """Default features, registered test targets, workspace members and files below tests/ at a commit."""
    manifest = manifest_at(head)
    files = git("ls-tree", "-r", "--name-only", head, "--", "tests").split()
    return default_features(manifest), cargo_test_registry(head), workspace_members(head, manifest), frozenset(files)


def targeted_tests(head: str, paths: list[str]) -> dict[str, Any]:
    """Map changed paths to integration targets grouped by feature set, lib filters, unmapped
    paths, the features gating the touched `src/` modules, and touched workspace member crates.

    `lib_untested` are the filters with no `#[test]` in the sources below them. `env_gated`
    has the REAL_* switches without which a target passes and tests nothing.
    """
    defaults, registry, members, existing = test_layout_at(head)
    groups: dict[str, set[str]] = {}
    lib_filters: list[str] = []
    unmapped: list[str] = []
    src_features: set[str] = set()
    crates: set[str] = set()
    env_gated: dict[str, list[str]] = {}
    sources: dict[str, str] = {}
    tree: dict[str, tuple[str | None, Requirement]] = {}
    if any(p.startswith("src/") and p.endswith(".rs") for p in paths):
        sources, tree = sources_at(head)
    for path in sorted(set(paths)):
        member = next((d for d in members if path.startswith(d + "/")), None)
        if member:
            # A root `cargo check --all-targets` builds a member only as a dependency,
            # never its own tests (for the macros crate: its trybuild compile-fail suite).
            crates.add(members[member])
            continue
        if path.startswith("src/"):
            if path not in sources:
                continue  # not Rust, or removed at head: check-default covers the crate
            entry = tree.get(path)
            if entry is None:
                unmapped.append(f"{path} (no crate root reaches it: nothing compiles it)")
            elif entry[1] is None:
                unmapped.append(f"{path} (cfg not understood)")
            elif not entry[1]:
                unmapped.append(f"{path} (its cfg never holds on a Linux worker)")
            else:
                src_features |= chosen_features(entry[1]) or frozenset()
                src_features |= inline_module_features(sources[path], entry[1], defaults)
                if entry[0]:
                    lib_filters.append(entry[0])
            continue
        if not path.startswith("tests/") or not path.endswith(".rs") or path not in existing:
            continue
        targets: list[tuple[str, list[str]]] = []
        if path in registry:
            features, understood = file_cfg_features(git("show", f"{head}:{path}", check=False), defaults)
            required = set(registry[path]["features"]) | (set(features) if understood else set())
            targets.append((registry[path]["name"], sorted(required)))
        elif path.count("/") == 1:
            source = git("show", f"{head}:{path}", check=False)
            features, understood = file_cfg_features(source, defaults)
            if not understood:
                unmapped.append(f"{path} (crate cfg not understood)")
                continue
            targets.append((Path(path).stem, features))
        else:
            top = path.split("/")[1]
            owners = [p for p in registry if p.startswith(f"tests/{top}/")]
            for owner in owners:
                features, understood = file_cfg_features(git("show", f"{head}:{owner}", check=False), defaults)
                required = set(registry[owner]["features"]) | (set(features) if understood else set())
                targets.append((registry[owner]["name"], sorted(required)))
            if not owners:
                hits = git("grep", "-lE", rf"^\s*(pub\s+)?mod\s+{re.escape(top)}\s*;", head, "--", "tests/*.rs", check=False)
                for hit in hits.split():
                    file = hit.split(":", 1)[1]
                    if file.count("/") == 1:
                        features, understood = file_cfg_features(git("show", f"{head}:{file}", check=False), defaults)
                        if understood:
                            targets.append((Path(file).stem, features))
            if not targets:
                unmapped.append(f"{path} (no owning test target found)")
        for name, features in targets:
            root = next((p for p, e in registry.items() if e["name"] == name), f"tests/{name}.rs")
            source = git("show", f"{head}:{root}", check=False)
            if reason := nothing_to_run(source):
                unmapped.append(f"{root} ({reason})")
                continue
            groups.setdefault(",".join(features), set()).add(name)
            if switches := {found.strip('"') for found in ENV_GATE_RE.findall(source)}:
                env_gated[name] = sorted(switches)
    # A change under src/ can add a public module that nothing uses (unused_module_census).
    in_src = any(path.startswith("src/") and path.endswith(".rs") for path in paths)
    if (in_src or touches_test_registration(paths)) and f"tests/{REGISTRATION_CONTRACT}.rs" in existing:
        groups.setdefault("", set()).add(REGISTRATION_CONTRACT)
    if any(map(API_MAP_PATHS.fullmatch, paths)) and f"tests/{API_MAP_CONTRACT}.rs" in existing:
        groups.setdefault("", set()).add(API_MAP_CONTRACT)
    filters = compress_lib_filters(lib_filters)
    return {
        "groups": {k: sorted(v) for k, v in groups.items()},
        "lib_filters": filters,
        "lib_untested": untested_modules(filters, sources, tree),
        "unmapped": unmapped,
        "src_features": sorted(src_features),
        "crates": sorted(crates),
        "env_gated": env_gated,
    }


def untested_modules(modules: list[str], sources: dict[str, str], tree: dict[str, tuple[str | None, Requirement]]) -> list[str]:
    """Those of `modules` with no `#[test]` in their own sources and in those of the modules below."""
    tested = {name for path, (name, _) in tree.items() if name and TEST_ATTR_RE.search(sources.get(path, ""))}
    return [module for module in modules if not any(is_under(name, module) for name in tested)]


# Test lanes build without debuginfo or incremental state. With full debuginfo the lib
# test's rustc was OOM-killed on the smaller workers (2026-09-25), and linking every
# test binary with it costs time on each bisect probe. What is tested does not change.
LEAN_TEST_ENV = ["env", "CARGO_INCREMENTAL=0", "CARGO_PROFILE_TEST_DEBUG=0"]
ZSTD_FUZZ_PREFIXES = ("asupersync-zstd/", "fuzz/zstd/")


def zstd_fuzz_lanes(paths: list[str], jobs: int) -> list[dict[str, Any]]:
    """A check of the zstd fuzz workspace when the codec or its fuzz targets change.

    fuzz/zstd is a workspace of its own (fuzz/Cargo.toml is whole-file hash-pinned), so
    check-fuzz never builds it (br-asupersync-t1fblr.11).
    """
    if not any(path.startswith(ZSTD_FUZZ_PREFIXES) for path in paths):
        return []
    return [
        {
            "id": "check-fuzz-zstd",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "--manifest-path", "fuzz/zstd/Cargo.toml", "--bins", "--keep-going", "--message-format=short"],
        }
    ]


def zstd_wasm_lanes(paths: list[str], jobs: int) -> list[dict[str, Any]]:
    """A wasm32 check of the zstd codec when it changes. The browser edition is to decode
    with it, and check-wasm32 never builds it: browser-core does not depend on the codec
    (br-asupersync-t1fblr.36)."""
    if not any(path.startswith("asupersync-zstd/") for path in paths):
        return []
    return [
        {
            "id": "check-wasm32-zstd",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "-p", "asupersync-zstd", "--target", "wasm32-unknown-unknown", "--keep-going", "--message-format=short"],
        }
    ]


def feature_lanes(src_features: list[str], test_features: list[str], jobs: int) -> list[dict[str, Any]]:
    """Lanes for what the default lanes never build. `check-features` compiles every
    target with the touched modules' features. `clippy-features` lints every target
    with those features and the required features of touched test targets (their
    group keys). A lint in a required-features test target otherwise stays red
    unseen: tests/quic_h3_listener_streaming.rs:534 (http3,tls) failed -D warnings
    from 7091e0415 until e22d652a3 (asupersync-bi2462.147)."""
    lanes: list[dict[str, Any]] = []
    if src_features:
        lanes.append(
            {
                "id": "check-features",
                "kind": "build",
                "argv": ["cargo", "check", "-j", str(jobs), "--all-targets", "--features", ",".join(src_features), "--keep-going", "--message-format=short"],
            }
        )
    lint_features = sorted(set(src_features) | {f for key in test_features for f in key.split(",") if f})
    if lint_features:
        lanes.append(
            {
                "id": "clippy-features",
                "kind": "build",
                "argv": [
                    "cargo", "clippy", "-j", str(jobs), "--all-targets", "--features", ",".join(lint_features),
                    "--keep-going", "--message-format=short", "--", "-D", "warnings",
                ],
                "needs_clippy_component": True,
            }
        )
    return lanes


# Unit tests that `lib-all` leaves out: a name filter as in `cargo test -- --skip`, and why, with a
# bead. While there is one, the lane is "partial" and answers no commit that touches its module.
LIB_SKIPS: dict[str, str] = {}


def lib_all_lane(jobs: int, skips: dict[str, str]) -> dict[str, Any]:
    """Every unit test of the library. `targeted-lib` asks only for the touched modules: the first
    full run in months found 40 failures and a hang (2026-12-21, asupersync-bi2462.204)."""
    skip_args = [arg for name in sorted(skips) for arg in ("--skip", name)]
    return {
        "id": "lib-all",
        "kind": "test",
        "argv": [
            *LEAN_TEST_ENV, "cargo", "test", "-j", str(jobs), "-p", "asupersync", "--features", "test-internals", "--lib",
            "--no-fail-fast", *(["--", *skip_args] if skips else []),
        ],
        "expected_targets": ["lib"],
        "lib_skips": skips,
    }


def every_batch_lanes(jobs: int) -> list[dict[str, Any]]:
    """The lanes of every run, whatever the batch touches. `summary --limits` expects each one daily."""
    return [
        {
            # GH #91 / br-asupersync-bi2462.147: compile the production library
            # before test/dev feature unification can change helper callers.
            "id": "check-lib-default",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "-p", "asupersync", "--lib", "--message-format=short"],
        },
        {
            # The standalone workspace uses a real path dependency, so Cargo
            # neither unifies root dev features nor caps the library's lints.
            "id": "check-downstream-default",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "--manifest-path", "tests/fixtures/downstream-consumer-proof/Cargo.toml", "--bin", "default_consumer", "--message-format=short"],
        },
        {"id": "check-default", "kind": "build", "argv": ["cargo", "check", "-j", str(jobs), "--all-targets", "--keep-going", "--message-format=short"]},
        {
            "id": "clippy-default",
            "kind": "build",
            "argv": ["cargo", "clippy", "-j", str(jobs), "--all-targets", "--keep-going", "--message-format=short", "--", "-D", "warnings"],
            "needs_clippy_component": True,
        },
        {
            "id": "native-cancel-contract",
            "kind": "test",
            "argv": [
                "env", "CARGO_INCREMENTAL=0", "CARGO_PROFILE_TEST_DEBUG=0", "RUSTFLAGS=-D warnings -C debuginfo=0",
                "cargo", "test", "-j", str(jobs), "-p", "asupersync", "--locked", "--test", "runtime_abort_vs_cancel_semantics_audit",
            ],
            "expected_targets": ["runtime_abort_vs_cancel_semantics_audit"],
        },
        {
            # The workspace has no default-members, so check-default builds the root package
            # alone: a root change that breaks another member stayed invisible unless the
            # batch also touched that member (asupersync-kh02d2).
            "id": "check-members",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "--workspace", "--exclude", "asupersync", "--all-targets", "--keep-going", "--message-format=short"],
        },
        {
            # For the same reason clippy-default lints the root package alone. v0.6.0 was tagged
            # with 31 findings in four other members, and no lane showed them (asupersync-slgzib).
            "id": "clippy-members",
            "kind": "build",
            "argv": [
                "cargo", "clippy", "-j", str(jobs), "--workspace", "--exclude", "asupersync", "--all-targets",
                "--keep-going", "--message-format=short", "--", "-D", "warnings",
            ],
            "needs_clippy_component": True,
        },
        {
            # Nothing else builds for the browser. The core crate stopped compiling for wasm32
            # (listener-only h2 items are dead there) and no lane saw it (bi2462.86.6).
            # Browser-core's default profile builds the core crate with wasm-browser-prod.
            "id": "check-wasm32",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "-p", "asupersync-browser-core", "--target", "wasm32-unknown-unknown", "--keep-going", "--message-format=short"],
        },
        {
            # Nothing else builds the default features for Windows: two commits of one morning
            # broke them there, and only a check by hand found it (bi2462.337). It shows that the
            # code compiles, not that it works. The weekly build-matrix has no default features.
            "id": "check-windows",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "-p", "asupersync", "--features", "atpd-daemon", "--lib", "--bin", "atpd", "--target", "x86_64-pc-windows-gnu", "--keep-going", "--message-format=short"],
        },
        {
            # Nothing else builds the excluded fuzz workspace: it stopped resolving at the
            # 0.5.0 bump and no fuzz target built for weeks unseen (asupersync-ned8po). No
            # --locked: a root dependency change re-locks fuzz/'s path packages, and this
            # lane is here to catch fuzz targets that stop compiling against the crate.
            "id": "check-fuzz",
            "kind": "build",
            "argv": ["cargo", "check", "-j", str(jobs), "--manifest-path", "fuzz/Cargo.toml", "--bins", "--keep-going", "--message-format=short"],
        },
        lib_all_lane(jobs, LIB_SKIPS),
    ]


def build_lanes(head: str, paths: list[str], jobs: int, with_all_features: bool) -> tuple[list[dict[str, Any]], list[str]]:
    lanes = [*every_batch_lanes(jobs), *zstd_fuzz_lanes(paths, jobs), *zstd_wasm_lanes(paths, jobs)]
    if with_all_features:
        lanes.insert(3, {"id": "check-all-features", "kind": "build", "argv": ["cargo", "check", "-j", str(jobs), "--all-targets", "--all-features", "--keep-going", "--message-format=short"]})
    mapped = targeted_tests(head, paths)
    groups, lib_filters, unmapped, src_features = mapped["groups"], mapped["lib_filters"], mapped["unmapped"], mapped["src_features"]
    # Asked only for modules without a test, the lib lane ran none and never let the batch go.
    lib_filters = [module for module in lib_filters if module not in mapped.get("lib_untested", [])]
    feature_args = ["--features", ",".join(src_features)] if src_features else []
    # Touched feature-gated modules are invisible to check-default: check every target
    # with the union of their features (a subset-only break needs --with-all-features),
    # and lint every target that union or a touched test target's features build.
    # Keep the two production-only checks ahead of every feature/test build.
    lanes[3:3] = feature_lanes(src_features, list(groups), jobs)
    for features, names in sorted(groups.items()):
        argv = [*LEAN_TEST_ENV, "cargo", "test", "-j", str(jobs), "-p", "asupersync", "--no-fail-fast"]
        if features:
            argv += ["--features", features]
        for name in names:
            argv += ["--test", name]
        suffix = features.replace(",", "+") or "default"
        lane = {"id": f"targeted-tests[{suffix}]", "kind": "test", "argv": argv, "expected_targets": names}
        if gated := sorted(set(names) & set(mapped["env_gated"])):
            # These skip their live bodies unless a REAL_* switch is set: green here is not
            # a live-service receipt.
            lane["env_gated_targets"] = gated
        lanes.append(lane)
    if lib_filters and set(src_features) - {"test-internals"}:
        # Without a touched feature-gated module, `lib-all` has run these already.
        lanes.append(
            {
                "id": "targeted-lib",
                "kind": "test",
                "argv": [*LEAN_TEST_ENV, "cargo", "test", "-j", str(jobs), "-p", "asupersync", *feature_args, "--lib", "--", *lib_filters],
                "expected_targets": [],
                "lib_filters": lib_filters,
            }
        )
    if any(path.startswith("src/") for path in paths):
        # GitHub Actions is disabled, so nothing else compares the lab with the live runtime
        # (bi2462.236). These tests run the command with `--profile phase1-core` (nine programs
        # on both runtimes) and `--profile calibration` (planted differences it must find).
        lanes.append(
            {
                "id": "lab-differential",
                "kind": "test",
                "argv": [
                    *LEAN_TEST_ENV, "cargo", "test", "-j", str(jobs), "-p", "asupersync", "--features", "cli",
                    "--bin", "asupersync", "--", "lab_differential",
                ],
                "expected_targets": ["lib"],
            }
        )
    if touches_rustdoc(paths):
        # One `Doc-tests` header can own two libtest blocks (merged and standalone
        # doctests); the classifier then keys a failure by cargo's `--doc`.
        lanes.append(
            {
                "id": "doctests",
                "kind": "test",
                "argv": [*LEAN_TEST_ENV, "cargo", "test", "-j", str(jobs), "-p", "asupersync", *feature_args, "--doc"],
                "expected_targets": ["doc"],
            }
        )
    weekly = {row.id: row for row in PERIODIC_LANES}
    for name in guide_lanes(paths, lambda path: git("show", f"{head}:{path}", check=False)):
        # The same id and command as in the calendar, so that both runs share their known reds.
        row = weekly[name]
        lanes.append({"id": name, "kind": row.kind, "argv": list(row.argv), "expected_targets": list(row.expected_targets)})
    for crate in mapped["crates"]:
        lanes.append(
            {
                "id": f"targeted-crate[{crate}]",
                "kind": "test",
                "argv": [*LEAN_TEST_ENV, "cargo", "test", "-j", str(jobs), "-p", crate, "--no-fail-fast"],
                "expected_targets": [],
            }
        )
    if any(path.startswith(NODE_TRIGGER_PREFIXES) for path in paths):
        # The browser SDK changes often, and no lane ran its Node suites (bi2462.135).
        suites = sorted(p for p in git("ls-tree", "--name-only", head, "scripts/").split() if NODE_SUITE_RE.match(p))
        if suites:
            lanes.append(
                {
                    "id": "node-browser-suites",
                    "kind": "node",
                    "argv": ["node", "--unhandled-rejections=strict", "--experimental-vm-modules", "--test", *suites],
                    "suites": suites,
                }
            )
    for lane in lanes:
        lane["display_command"] = " ".join(lane["argv"])
    return lanes, unmapped


def select_batch(shas: list[str], max_batch: int, state: dict[str, Any]) -> list[str]:
    """The next batch of uncovered commits, oldest first.

    RCH refuses a head whose own tree fails its dependency preflight (RCH-E413)
    before running anything, on every attempt, so that head can never be covered
    and `last_covered` would stay put forever. After such a refusal the head moves a
    full batch further, and a later tree carries the refused commits.
    """
    refused = state.get("preflight_refused_head")
    end = shas.index(refused) + 1 + max_batch if refused in shas else max_batch
    return shas[:end]


class Periodic(NamedTuple):
    """A lane that runs by the calendar, whatever a batch touches. Its last run is in
    `state["periodic"][id]`. New scheduled work adds a row here and no second mechanism."""

    id: str
    argv: tuple[str, ...]  # a cargo command for RCH, or scripts/run_all_e2e.sh --suite NAME
    every: dt.timedelta
    kind: str = "suite"  # as in classify_lane_output
    worker_env: str = ""  # the variable that names the workers it may use; empty or unset: any
    expected_targets: tuple[str, ...] = ()
    min_passed: int = 0  # fewer passed tests are no evidence
    target_dir: str = ""  # rows of one name share a target directory

    @property
    def limit(self) -> dt.timedelta:
        """A lane is due after its interval, so it is late only a day after that."""
        return self.every + dt.timedelta(days=1)


ATP_PROOF_SUITES = (
    "atp_checkpoint_recovery", "atp_receiver_journal", "atp_sender_final_proof", "atpd_live_cli", "atpd_receiver_journal",
    "atpd_sender_checkpoint", "atpd_sender_journal", "audit106_atp_relay_mailbox_swarm", "quic_frame_decode_robustness",
)

PROCESS_TREE_SUITES = ("bi2462_251_owned_process_tree_cleanup", "tokio_process_lifecycle_parity")

TELEMETRY_SUITES = (
    "agent_swarm_control_plane_integration", "bi2462_226_otlp_resource_and_gauge_race", "otlp_metrics_request_golden",
    "pressure_policy_process_e2e",
)

NATIVE_SUITES = (
    "e2e_h1_graceful_drain", "e2e_h2_graceful_drain", "http2_listener_connect", "http_native_e2e", "native_runtime_e2e",
    "quic_h3_wire_e2e", "websocket_heartbeat_native",
)

NATS_SUITES = ("jetstream_real_server", "nats_real_server")

CLI_JOURNEY_SUITES = ("atp_cli_journey", "cli_journeys_e2e")

ATP_NETWORK_SUITES = ("atp_network_e2e", "audit107_atp_cli_durable_state", "audit109_atp_peer_discovery_share_pair_seed")

LAB_GOLDEN_SUITES = (
    "lab_explorer_golden", "lab_scenario_runner_dump_snapshot", "lab_scenario_runner_golden", "lab_scenario_runner_report_golden",
)

MEMBER_SUITES = (
    "abi_exports", "adoption_funnel", "artifact_layout", "bi2462_223_compat_safety", "cli_contrast", "compile_fail_tests",
    "comprehensive", "dictionary_interop", "entry", "golden_vectors", "h1_request_building_conformance_exit_codes",
    "join_concurrency_lab_proof", "lab_test", "libzstd_differential", "lifecycle_faults_cli", "macro_spawn_closure",
    "proto_message", "raptorq_rfc6330_cli_contract", "scenario_includes_cli", "trace_recover_cli",
)

PERIODIC_LANES = (
    Periodic("suite[gate-controls]", ("scripts/run_all_e2e.sh", "--suite", "gate-controls"), dt.timedelta(days=1)),
    # Whether the benchmarks became slower than the recorded commit, on a host that recorded them (bi2462.243).
    # Without such a host the lane is partial: it compared nothing.
    Periodic("suite[sched-perf]", ("scripts/run_all_e2e.sh", "--suite", "sched-perf"), dt.timedelta(days=7)),
    # Each command of the four programs and each guardrail script answers a healthy and a broken subject differently,
    # and a new command without such a pair is red (bi2462.262).
    Periodic("suite[cli-contrast]", ("scripts/run_all_e2e.sh", "--suite", "cli-contrast"), dt.timedelta(days=7)),
    # The suites of scripts/ci/lanes/run_lane.sh that test ATP itself: real processes with kills, resumes and
    # refused peers, and the frame decoder. Its other suites test models of their own (bi2462.234).
    Periodic(
        "atp-proof",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--no-fail-fast",
            "--features", "atp-cli,cli,test-internals,tls", *(part for suite in ATP_PROOF_SUITES for part in ("--test", suite)),
            "--", "--test-threads=2",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=ATP_PROOF_SUITES,
        min_passed=150,
    ),
    # What a project outside this checkout gets: it builds the unpacked packages with several feature sets.
    # Their size and their files are checked every day, in suite[gate-controls] (bi2462.170, b1dgjj).
    # It also checks a program without default features for macOS, FreeBSD and Windows (bi2462.295). The worker
    # adds the standard libraries that it lacks; without them the lane is red and not silently shorter.
    # Projects with `mysql` and with `http3` but no `tls` build and run: both were broken on main (bi2462.197, .275).
    Periodic(
        "build-matrix",
        (
            *LEAN_TEST_ENV, "E2E_ADD_TARGETS=1",
            "cargo", "test", "-j", "4", "-p", "asupersync", "--test", "build_matrix_e2e",
            "--", "--test-threads=1", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("build_matrix_e2e",),
        min_passed=6,
    ),
    # A process tree ends with its region: stubborn and escaping descendants, 200 cancellations, exact exit reports
    # (bi2462.251). No other lane runs these two suites, and two tests of the second stayed red.
    Periodic(
        "process-trees",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--no-fail-fast",
            *(part for suite in PROCESS_TREE_SUITES for part in ("--test", suite)), "--", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=PROCESS_TREE_SUITES,
        min_passed=60,
    ),
    # Files on a full disk: a plain run ignores the test that mounts a small one in namespaces of its own. A worker that
    # forbids them turns this lane red (bi2462.258).
    Periodic(
        "full-disk",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--test", "fs_verification",
            "--", "--include-ignored", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("fs_verification",),
        min_passed=39,
    ),
    # What a collector gets from the exporters, the official one among them; the worker downloads it once and checks its
    # digest. And the counts of a million tasks while they are exported (bi2462.226), and what pressure policies do to a
    # runtime, one of them under a memory limit (bi2462.227).
    Periodic(
        "telemetry",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--no-fail-fast", "--features",
            "metrics,test-internals", *(part for suite in TELEMETRY_SUITES for part in ("--test", suite)),
            "--", "--include-ignored", "--nocapture", "--test-threads=1",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=TELEMETRY_SUITES,
        min_passed=35,
    ),
    # The native runtime and its HTTP/1, HTTP/2, WebSocket and HTTP/3 servers against slow, silent and refused peers
    # on real sockets. No other lane runs these suites. Some rows measure time, so the tests run one by one, and one
    # reads the trace of the server (bi2462.181, bi2462.202, bi2462.204.2, bi2462.294).
    Periodic(
        "native-suites",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--no-fail-fast", "--features",
            "http2-streaming,http3,test-internals,tls,tracing-integration",
            *(part for suite in NATIVE_SUITES for part in ("--test", suite)),
            "--", "--nocapture", "--test-threads=1",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=NATIVE_SUITES,
        min_passed=79,
    ),
    # A Kafka configuration that would send credentials or records in plaintext is refused before any connection, for
    # every client type (bi2462.211). It needs no broker.
    Periodic(
        "kafka-refusals",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--features", "kafka",
            "--test", "bi2462_211_kafka_security_bypass", "--", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("bi2462_211_kafka_security_bypass",),
        min_passed=6,
    ),
    # The NATS and JetStream clients against a real nats-server; the worker downloads the pinned release once and checks
    # its digest. A plain run ignores all of them; without REAL_NATS_TESTS each fails and names it (bi2462.258).
    Periodic(
        "nats-server",
        (
            *LEAN_TEST_ENV, "REAL_NATS_TESTS=true", "NATS_SERVER_BIN=pinned", "cargo", "test", "-j", "4", "-p",
            "asupersync", "--no-fail-fast", *(part for suite in NATS_SUITES for part in ("--test", suite)),
            "--", "--include-ignored", "--nocapture", "--test-threads=1",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=NATS_SUITES,
        min_passed=12,
    ),
    # The same server in the conformance suite: fan-out, queue groups, and a durable JetStream consumer with every kind of
    # acknowledgement. A plain run of that suite ignores this test (i74f9h.4).
    Periodic(
        "nats-parity",
        (
            *LEAN_TEST_ENV, "NATS_SERVER_BIN=pinned", "cargo", "test", "-j", "4", "-p", "asupersync", "--test",
            "conformance", "messaging_broker_parity::nats_mod::", "--", "--include-ignored", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("conformance",),
        min_passed=2,
    ),
    # The Rust samples of this repository's own testing guides, which use `test-internals` (bi2462.256).
    Periodic(
        "guide-doctests",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--features", "test-internals", "--doc",
            "--", "Doctests", "_doctests::",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("doc",),
        min_passed=50,
    ),
    # The Rust samples of the guides for users, and the test attributes, in a program outside this workspace that takes
    # the crate with its default features. In this package a feature that a user has to add would not be missed: its own
    # dev-dependencies turn `test-internals` on (bi2462.256, bi2462.324).
    Periodic(
        "user-guides",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--locked", "--no-fail-fast", "--manifest-path",
            f"{GUIDE_CONSUMER}/Cargo.toml",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("lib", "doc"),
        min_passed=110,
    ),
    # The same for the guides that need a feature, each group with the features that its guides name and no others.
    *(
        Periodic(
            f"guides[{group}]",
            (
                *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--locked", "--manifest-path", f"{GUIDE_CONSUMER}/Cargo.toml",
                "--features", group, "--doc", "--", f"{group}::",
            ),
            dt.timedelta(days=7),
            "test",
            expected_targets=("doc",),
            min_passed=floor,
        )
        for group, floor in GUIDE_GROUPS.items()
    ),
    # The bridge to hyper, tower and Tokio's I/O traits with all its features, among others against hyper on both ends
    # of a socket (bi2462.223), and the samples of the migration cookbooks. No other lane runs its tests with a feature on.
    Periodic(
        "tokio-bridge",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync-tokio-compat", "--features", "full",
            "--", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("bi2462_223_compat_safety", "doc"),
        min_passed=90,
    ),
    # The runtime without `full-runtime`: locks, queues and an epoch collector of its own, which no other test reaches,
    # because the package's dev-dependencies turn `full-runtime` on (bi2462.323).
    Periodic(
        "slim-profile",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--locked", "--manifest-path",
            "tests/fixtures/process-gate-consumer/Cargo.toml", "--lib", "--no-default-features", "--features", "slim",
            "--", "--nocapture", "--test-threads=1",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("lib",),
        min_passed=100,
    ),
    # The loom models of the scheduler's parker, queues and fences. They need a feature that nothing else uses, and an
    # abort had left seven of them without a result (bi2462.335).
    Periodic(
        "loom-models",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--release", "--no-fail-fast", "--features",
            "loom-tests", "--test", "scheduler_loom",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("scheduler_loom",),
        min_passed=27,
    ),
    # The unit tests inside the programs, which no `--lib` and no `--test` lane builds (bi2462.147.212). The parser
    # counts all programs as one target, so only the floor notices when one of the larger ones ran none.
    Periodic(
        "program-units",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--locked", "-p", "asupersync", "--no-fail-fast", "--features",
            "cli,atp-cli,atpd-daemon,dependency-ledger,test-internals", "--bins", "--", "--test-threads=2",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("lib",),
        min_passed=500,
    ),
    # What the lab writes about an exploration and a scenario. Three of these four golden suites stayed stale for months
    # after deliberate changes: a change in `src/lab/` does not select them, and the rotation needs weeks to come to them
    # (bi2462.302).
    Periodic(
        "lab-goldens",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--locked", "-p", "asupersync", "--no-fail-fast", "--features",
            "test-internals", *(part for suite in LAB_GOLDEN_SUITES for part in ("--test", suite)),
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=LAB_GOLDEN_SUITES,
        min_passed=5,
    ),
    # The tests of the other workspace members. A batch runs those of a member that it touches, but most of them test the
    # runtime through its public API, and a change there broke one in frankenlab that nobody saw (bi2462.302).
    Periodic(
        "member-tests",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--locked", "--workspace", "--exclude", "asupersync", "--no-fail-fast",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=MEMBER_SUITES,
        min_passed=200,
    ),
    # This tree's entry macros on the published runtime 0.4.3, which accepts them (bi2462.190). The library's test
    # program runs them; the examples show that an explicit drain does not compile there.
    Periodic(
        "entry-macro-v043",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--manifest-path",
            "tests/fixtures/entry-macro-compat-v043/Cargo.toml", "--", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("lib", "doc"),
        min_passed=6,
    ),
    # What a user of the `asupersync` program meets: a daemon and its clients, local trees, stored traces, and the
    # programs behind the README's links and in the map of the API (bi2462.233, .282, .283). No other lane runs these
    # suites, and they build the crate once for each feature set that an entry point needs. `atp-local` adds the
    # journeys through the `local-*` commands of the standalone `atp`.
    Periodic(
        "cli-journeys",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--no-fail-fast", "--features", "cli,atp-local",
            *(part for suite in CLI_JOURNEY_SUITES for part in ("--test", suite)), "--", "--nocapture",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=CLI_JOURNEY_SUITES,
        min_passed=54,
    ),
    # The ATP services between processes, against somebody who sees and alters every byte, callers who want more than
    # they may have, and connections that only take up room (bi2462.231). The relay's own suite runs in atp-proof.
    Periodic(
        "atp-network",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "-p", "asupersync", "--no-fail-fast", "--features", "cli",
            *(part for suite in ATP_NETWORK_SUITES for part in ("--test", suite)),
            "--", "--nocapture", "--test-threads=1",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=ATP_NETWORK_SUITES,
        min_passed=11,
    ),
)

BROWSER_PROFILES = ("wasm-browser-dev", "wasm-browser-prod", "wasm-browser-deterministic", "wasm-browser-minimal")
# Features that `cargo check --lib` cannot take alone. A red feature that is not here is a defect.
FEATURE_MATRIX_EXCEPTIONS = {
    "default": "in every row that keeps the defaults",
    "loom-tests": "only tests/scheduler_loom.rs uses it, which has the row `loom-models`",
    **{profile: "wasm32 only, and never with the defaults: `native-runtime` is a compile error there" for profile in BROWSER_PROFILES},
    **{
        part: "wasm32 only, and there only inside one of the browser profiles, which have their own rows"
        for part in ("wasm-browser-preview", "wasm-runtime", "browser-io", "browser-trace")
    },
}
# Features that `lib-features` leaves out.
LIB_FEATURE_EXCEPTIONS = {
    **FEATURE_MATRIX_EXCEPTIONS,
    "legacy-internal-test-harnesses": "modules kept as history, whose golden files were never committed (bi2462.24)",
    "serialization-golden-harnesses": "part of the same modules",
    "ci-cross-platform": "turns both of them on",
}


def lib_features(features: list[str]) -> Periodic:
    """Every unit test of the library with every optional feature on, weekly. `lib-all` runs them with the
    default features, and a batch asks only for the modules that it touches. The first run of this kind
    found four red tests, one of them red for a month (bi2462.336). It had its features from a list, and
    about 1,300 unit tests stood behind features that nobody had added to it (e1res7)."""
    return Periodic(
        "lib-features",
        (
            *LEAN_TEST_ENV, "cargo", "test", "-j", "4", "--locked", "-p", "asupersync", "--no-fail-fast", "--features",
            ",".join(sorted(set(features) - LIB_FEATURE_EXCEPTIONS.keys())), "--lib",
        ),
        dt.timedelta(days=7),
        "test",
        expected_targets=("lib",),
        min_passed=32000,
    )


def feature_matrix(features: list[str], jobs: int) -> list[Periodic]:
    """Each feature of Cargo.toml on top of the defaults and without them, weekly. The batch lanes
    build the features of touched modules, all at once: they miss a gated module that a change
    elsewhere breaks (`mysql` stayed broken for 25 days), and a feature that compiles only
    together with another."""
    check = ("cargo", "check", "-j", str(jobs), "-p", "asupersync", "--lib", "--message-format=short")
    week = dt.timedelta(days=7)
    rows = []
    for feature in sorted(features):
        if feature in BROWSER_PROFILES:
            argv = (*check, "--target", "wasm32-unknown-unknown", "--no-default-features", "--features", feature)
            rows.append(Periodic(f"feature-matrix[wasm32 {feature}]", argv, week, "build", "WATCHDOG_MATRIX_WORKERS", target_dir="feature-matrix"))
        elif feature not in FEATURE_MATRIX_EXCEPTIONS:
            for name, extra in ((f"default+{feature}", ()), (feature, ("--no-default-features",))):
                argv = (*check, *extra, "--features", feature)
                rows.append(Periodic(f"feature-matrix[{name}]", argv, week, "build", "WATCHDOG_MATRIX_WORKERS", target_dir="feature-matrix"))
    return rows


def bridge_matrix(features: list[str], jobs: int) -> list[Periodic]:
    """Each feature of the bridge to Tokio alone, weekly. It has no defaults that could hide a gap, and still
    `hyper-bridge` compiled only together with `tokio-io` for nine months (bi2462.307)."""
    check = ("cargo", "check", "-j", str(jobs), "-p", "asupersync-tokio-compat", "--lib", "--message-format=short")
    return [
        Periodic(
            f"feature-matrix[tokio-compat {feature}]", (*check, "--features", feature), dt.timedelta(days=7), "build",
            "WATCHDOG_MATRIX_WORKERS", target_dir="feature-matrix",
        )
        for feature in sorted(features)
        if feature != "default"
    ]


def periodic_rows(head: str, jobs: int) -> list[Periodic]:
    features = list(manifest_at(head).get("features", {}))
    return [
        *PERIODIC_LANES,
        lib_features(features),
        *feature_matrix(features, jobs),
        *bridge_matrix(list(manifest_at(head, "asupersync-tokio-compat/").get("features", {})), jobs),
    ]


def periodic_schedule(rows: list[Periodic], runs: dict[str, Any], now: dt.datetime) -> tuple[list[Periodic], list[dict[str, Any]]]:
    """The rows that are due, and those that are late. A short interval goes first, then the row
    that has waited longest."""

    def age(row: Periodic) -> dt.timedelta | None:
        return now - dt.datetime.fromisoformat(runs[row.id]["last_run"]) if row.id in runs else None

    due = [row for row in rows if (waited := age(row)) is None or waited >= row.every]
    due.sort(key=lambda row: (row.every, runs.get(row.id, {}).get("last_run", "")))
    overdue = [
        {"lane": row.id, "last_run": runs.get(row.id, {}).get("last_run"), "limit_h": row.limit.total_seconds() / 3600}
        for row in rows
        if (waited := age(row)) is None or waited > row.limit
    ]
    return due, overdue


def periodic_payload(reds: list[tuple[str, Red]], receipts: dict[str, dict[str, Any]], runs: dict[str, Any], head: str) -> dict[str, Any]:
    """One bead for the new reds of one row, or of the whole feature matrix: one broken line of the
    library turns all of its rows red."""
    lane, red = reds[0]
    more = f" +{len(reds) - 1}" if len(reds) > 1 else ""
    lines = []
    for name, found in reds:
        green = runs.get(name, {}).get("last_green")
        since = f"green at `{green[:9]}`" if green else "never green before"
        forms = [found.form] if found.form else receipts[name]["failures"].get(found.key, [])
        lines.append(f"- `{name}` ({since}): `{found.key}`" + "".join(f"\n  - `{form}`" for form in forms[:5]) + f"\n  - `{receipts[name]['command']}`")
    form = red.form or next(iter(receipts[lane]["failures"].get(red.key, [])), "")
    return {
        "title": f"[main-watchdog] PERIODIC RED at {head[:9]}: {lane}: {red.key}{more} - {form[:110]}",
        "type": "bug",
        "priority": 1,
        "labels": ["watchdog", "periodic", "execution-debt"],
        "parent": WATCHDOG_BEAD,
        "description": "\n".join(
            [
                "## What the main watchdog saw",
                f"Lanes that run by the calendar were red at `{head}`. They are not bisected: the cause lies between the",
                "last green commit of the lane and this one.",
                *lines[:40],
                *([f"- and {len(lines) - 40} more"] if len(lines) > 40 else []),
                "",
                "## Rules",
                f"Filed automatically by `scripts/main_watchdog.py` ({WATCHDOG_BEAD}). Reproduce a cargo command with",
                "`rch exec --base <sha> --clean-overlay --no-overlay`, a suite with `E2E_BASE=<sha>`. A feature that cannot",
                "be checked alone goes into FEATURE_MATRIX_EXCEPTIONS with its reason; every other red is a defect.",
            ]
        ),
        "entries": [[name, found.name] for name, found in reds],
        "new_targets": sorted({found.name for _, found in reds}),
        "signature": red_signature("periodic", {f"{name} {found.name}" for name, found in reds}),
    }


def run_periodic(
    rows: list[Periodic],
    runner: Runner,
    state: dict[str, Any],
    head: str,
    now: str,
    limit: int | None,
    parallel: int = 1,
    open_issues: list[dict[str, Any]] | None = None,
    every_row: bool = False,
) -> dict[str, Any]:
    """Run the rows that are due, at most `limit`; the next run takes the others. `every_row` runs
    all of them, due or not."""
    runs = state.setdefault("periodic", {})
    known = state.setdefault("known_reds", {})
    moment = dt.datetime.fromisoformat(now)
    due = rows if every_row else periodic_schedule(rows, runs, moment)[0]
    picked = due if every_row else due[:limit]
    lanes = [
        {
            "id": row.id, "kind": row.kind, "argv": list(row.argv), "display_command": " ".join(row.argv), "commit": head,
            "expected_targets": list(row.expected_targets), "worker_env": row.worker_env, "target_dir": row.target_dir or row.id,
        }
        for row in picked
    ]
    # Lanes with one target directory take turns: together they would wait for one cargo build lock.
    turns: dict[str, list[dict[str, Any]]] = {}
    for lane in lanes:
        turns.setdefault(lane["target_dir"], []).append(lane)
    with ThreadPoolExecutor(max_workers=max(1, parallel)) as pool:
        done = pool.map(lambda turn: [(lane["id"], runner(lane, head)) for lane in turn], turns.values())
        logs = {lane: log for turn in done for lane, log in turn}
    receipts: dict[str, dict[str, Any]] = {}
    notes: list[str] = []
    heals: list[dict[str, Any]] = []
    families: dict[str, list[tuple[str, Red]]] = {}
    for row, lane in zip(picked, lanes):
        outcome = classify_lane_output(*logs[row.id], lane)
        if outcome["verdict"] == VERDICT_GREEN and outcome["counts"]["passed"] < row.min_passed:
            outcome.update(
                verdict=VERDICT_NO_EVIDENCE, reason=f"only {outcome['counts']['passed']} tests passed, expected at least {row.min_passed}"
            )
        receipt = {**lane_receipt(lane, outcome, [head], now), "periodic": True, "expected_red": outcome.get("expected_red", [])}
        receipts[row.id] = receipt
        lane_known = known.setdefault(row.id, {})
        if outcome["verdict"] == VERDICT_RED:
            for red in sorted(settle_known_reds(lane, lane_known, outcome, receipt, notes, heals, open_issues or [])):
                lane_known[red.name] = known_red(
                    red, outcome, culprit=None, first_seen=now, bead=None, signature=red_signature(row.id, {red.name})
                )
                receipt.setdefault("new_red", []).append(red.name)
                families.setdefault(row.target_dir or row.id, []).append((row.id, red))
        elif ran_to_the_end(outcome) and lane_known:
            record_heals(lane, lane_known, heal_candidates(lane, lane_known, set(), outcome), head, outcome, receipt, notes, heals)
        if not lane_known:
            known.pop(row.id, None)
        if ran_to_the_end(outcome):
            # A lane that did not run stays due.
            green = head if outcome["verdict"] == VERDICT_GREEN else runs.get(row.id, {}).get("last_green")
            runs[row.id] = {"last_run": now, "sha": head, "verdict": outcome["verdict"], "last_green": green}
    payloads = [periodic_payload(reds, receipts, runs, head) for reds in families.values()]
    still_tracked = {entry.get("bead") for reds in known.values() for entry in reds.values()}
    for heal in heals:
        heal["close"] = heal["bead"] is not None and heal["bead"] not in still_tracked
    _, overdue = periodic_schedule(rows, runs, moment)
    return {
        "receipts": list(receipts.values()),
        "waiting": [row.id for row in due[len(picked) :]],
        "overdue": overdue,
        "bead_payloads": payloads,
        "bead_heals": heals,
        "notes": notes,
    }


def make_plan(since: str | None, until: str, max_batch: int, jobs: int, with_all_features: bool, state: dict[str, Any]) -> dict[str, Any]:
    start = since or state.get("last_covered")
    if not start:
        raise SystemExit("no --since and no last_covered in state: pass --since <sha> for the first run")
    shas = git("rev-list", "--reverse", "--first-parent", f"{start}..{until}").split()
    if not shas:
        return {"schema": SCHEMA_VERSION, "commits": [], "lanes": [], "since": start, "until": until}
    batch = select_batch(shas, max_batch, state)
    commits = [commit_record(s) for s in batch]
    # A commit whose bead stays open because a green run lacked its targets gets them in this run.
    owed = [s for s in state.get("receipt_gaps", {}) if git("cat-file", "-t", s, check=False).strip() == "commit"]
    paths = sorted({p for c in [*commits, *(commit_record(s, scan_unsafe=False) for s in owed)] for p in c["paths"]})
    lanes, unmapped = build_lanes(batch[-1], paths, jobs, with_all_features)
    flags = []
    for c in commits:
        code_paths = [p for p in c["paths"] if is_code_path(p)]
        flags.append(
            {
                "sha": c["sha"],
                "web_api_identity": is_web_api_identity(c["author_email"]),
                "declares_not_compiled": declares_not_compiled(c["message"]),
                "beadless_code_commit": bool(code_paths) and not c["beads"] and not c["is_merge"],
                "phase6": phase6_report(c),
            }
        )
    return {
        "schema": SCHEMA_VERSION,
        "since": start,
        "until": until,
        "remaining_after_batch": len(shas) - len(batch),
        "commits": commits,
        "flags": flags,
        "lanes": lanes,
        "unmapped_paths": unmapped,
        "owed_commits": owed,
    }


# ---------------------------------------------------------------------------
# RCH runner, state, receipts, beads
# ---------------------------------------------------------------------------


def node_suites_run(lane: dict[str, Any], sha: str) -> tuple[str, int]:
    """Run a node lane's suites on an exported snapshot of `sha` (Node, not Cargo: no RCH).

    Each suite's output is followed by `=== node-suite <path> exit=<code|absent|timeout>`;
    a suite that does not exist at `sha` is `absent`. The suites need Node 24
    (WATCHDOG_NODE, default `node` on PATH); Node 26 has no longer the type transform that
    they load the TypeScript sources with. The artifact-transaction suite needs its
    pinned fake-indexeddb reference: WATCHDOG_FAKE_INDEXEDDB_SOURCE names its src/index.ts.
    """
    node = os.environ.get("WATCHDOG_NODE", "node")
    parts: list[str] = []
    with tempfile.TemporaryDirectory(prefix="asupersync_watchdog_node_") as root:
        archive = subprocess.run(["git", "archive", sha, "scripts", "packages"], capture_output=True, check=False)
        if archive.returncode != 0:
            return f"git archive {sha} failed: {archive.stderr.decode(errors='replace')}\n", archive.returncode
        subprocess.run(["tar", "-x", "-C", root], input=archive.stdout, check=True)
        env = dict(os.environ)
        if os.environ.get("WATCHDOG_FAKE_INDEXEDDB_SOURCE"):
            env["ASUPERSYNC_FAKE_INDEXEDDB_SOURCE"] = os.environ["WATCHDOG_FAKE_INDEXEDDB_SOURCE"]
        for suite in lane["suites"]:
            if not (Path(root) / suite).exists():
                parts.append(f"=== node-suite {suite} exit=absent")
                continue
            try:
                proc = subprocess.run(
                    [node, "--unhandled-rejections=strict", "--experimental-vm-modules", "--test", suite],
                    cwd=root, capture_output=True, text=True, env=env, timeout=900, check=False,
                )
                parts += [proc.stdout + proc.stderr, f"=== node-suite {suite} exit={proc.returncode}"]
            except subprocess.TimeoutExpired:
                parts.append(f"=== node-suite {suite} exit=timeout")
            except FileNotFoundError:
                parts.append(f"=== node-suite {suite} exit=no-node")
    return "\n".join(parts) + "\n", 0


def suite_run(lane: dict[str, Any], sha: str) -> tuple[str, int]:
    """Run one suite through scripts/run_all_e2e.sh, which sets its time limit and refuses a summary
    of an earlier run. A suite calls RCH itself, so the commit goes to it as E2E_BASE; without
    that it would test the shared working tree. The last line, `=== suite-result <json>`, holds
    the runner's entry for the suite, its summary, and the errors of the rows that failed.
    """
    env = {key: value for key, value in os.environ.items() if key not in ("E2E_OVERLAY_PATHS", "E2E_TIMEOUT")}
    proc = subprocess.run(["bash", *lane["argv"]], capture_output=True, text=True, env={**env, "E2E_BASE": sha}, check=False)
    text = proc.stdout + proc.stderr
    manifest = re.search(r"^  Manifest: (.+)$", text, re.MULTILINE)
    entries = json.loads(Path(manifest.group(1)).read_text()) if manifest else []
    entry = next((entry for entry in entries if entry["suite"] == lane["argv"][-1]), None)
    if entry:
        found: dict[str, Any] = {"result": entry["result"], "reason": entry["summary_schema_reason"]}
        if entry["summary_schema_ok"]:
            found["summary"] = json.loads(Path(entry["summary_file"]).read_text())
            rows = Path(entry["summary_file"]).with_name("scenarios.ndjson")
            errors: dict[str, list[str]] = {}
            for row in map(json.loads, rows.read_text().splitlines() if rows.exists() else []):
                if row.get("observed_outcome") == "failed":
                    errors.setdefault(row["scenario_id"], []).append(str(row.get("error", "")))
            found["errors"] = errors
        text += f"\n=== suite-result {json.dumps(found, sort_keys=True)}\n"
    return text, proc.returncode


def rch_runner(target_dir: str, admission_attempts: int, admission_sleep: int, log_dir: Path) -> Runner:
    def run(lane: dict[str, Any], sha: str) -> tuple[str, int]:
        started = time.monotonic()
        if lane["kind"] == "node":
            text, code = node_suites_run(lane, sha)
        elif lane["kind"] == "suite":
            text, code = suite_run(lane, sha)
        else:
            text, code = rch_run(lane, sha)
        text = f"[main-watchdog] lane took {time.monotonic() - started:.0f} s\n{text}"
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_dir / f"{sha[:12]}_{re.sub(r'[^A-Za-z0-9_.+-]', '_', lane['id'])}.log", "a", encoding="utf-8") as log:
            log.write(text)
        return text, code

    def rch_run(lane: dict[str, Any], sha: str) -> tuple[str, int]:
        env = dict(os.environ)
        env.update(
            RCH_REQUIRE_REMOTE="1",
            # A loaded all-targets check at -j 2..4 exceeded 5400 s (RCH-E104) on 2026-09-24.
            RCH_BUILD_TIMEOUT_SEC=env.get("RCH_BUILD_TIMEOUT_SEC", "21600"),
            # `cargo test` lanes obey this one, not RCH_BUILD_TIMEOUT_SEC: the 10-11 full-lib
            # head lane died at exactly 10800 s on a small worker, leaving no evidence.
            RCH_TEST_TIMEOUT_SEC=env.get("RCH_TEST_TIMEOUT_SEC", "21600"),
            RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS=env.get("RCH_DAEMON_WAIT_RESPONSE_TIMEOUT_SECS", "3000"),
            # One target directory per lane: parallel lanes must not share a cargo build lock.
            CARGO_TARGET_DIR=f"{target_dir}_{re.sub(r'[^A-Za-z0-9_.+-]', '_', lane.get('target_dir', lane['id']))}",
        )
        worker_rule = lane.get("worker_env") or ("WATCHDOG_CLIPPY_WORKERS" if lane.get("needs_clippy_component") else "")
        if os.environ.get(worker_rule):
            env["RCH_WORKER"] = os.environ[worker_rule]
        argv = ["rch", "exec", "--base", sha, "--clean-overlay", "--no-overlay", "--", *lane["argv"]]
        text, code = "", 103
        transport_retries = 0
        undecided_retried = False
        retried: list[str] = []
        for _ in range(admission_attempts):
            started = time.monotonic()
            proc = subprocess.run(argv, capture_output=True, text=True, env=env, check=False)
            text, code = proc.stdout + proc.stderr, proc.returncode
            admission = code == 103 and not REMOTE_EXIT_RE.search(text) and not DEPENDENCY_PREFLIGHT_RE.search(text)
            clean = ANSI_RE.sub("", text)
            # A worker fault (only third-party crates failed, e.g. an unexecutable rustc
            # on hz2, 2026-10-12) is no evidence either: another try may land elsewhere.
            fault = code != 0 and is_worker_fault(clean)
            transport = (
                not admission
                and transport_retries < TRANSPORT_RETRIES
                and (rch_transport_retryable(clean, code, time.monotonic() - started) or fault)
            )
            outcome = classify_lane_output(text, code, lane)
            undecided = (
                not (admission or transport or undecided_retried)
                and time.monotonic() - started < NO_EVIDENCE_RETRY_MAX_SECONDS
                and worker_side_no_evidence(outcome)
            )
            if not (admission or transport or undecided):
                break
            if transport:
                transport_retries += 1
                kind = "worker fault" if fault else "rch transport failure before any remote result"
                retried.append(f"[main-watchdog] {kind} (exit {code}); retried\n")
            if undecided:
                undecided_retried = True
                workers = os.environ.get("WATCHDOG_RETRY_WORKERS") or os.environ.get("WATCHDOG_CLIPPY_WORKERS")
                if workers:
                    env["RCH_WORKER"] = workers
                retried.append(
                    f"[main-watchdog] no evidence on {outcome['worker']} ({outcome['reason']}); "
                    f"retried once on {workers or 'any worker'}\n"
                )
            subprocess.run(["sleep", str(admission_sleep)], check=False)
        text = "".join(retried) + text
        return text, code

    return run


def lane_line(receipt: dict[str, Any]) -> str:
    """One line of JSON for people and log readers. A check has no test counts."""
    fields = {key: receipt[key] for key in ("sha", "lane", "worker", "queued_s", "ran_s", "selected", "verdict")}
    counts = {key: receipt["counts"][key] if receipt["selected"] is not None else None for key in ("passed", "failed", "ignored")}
    return json.dumps({**fields, **counts}, sort_keys=True)


def load_state(path: Path) -> dict[str, Any]:
    try:
        return json.loads(path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        return {"schema": SCHEMA_VERSION, "known_reds": {}}


def receipt_beads(commits: list[dict[str, Any]], posted_through: str | None) -> list[str]:
    """The beads a run's receipt goes on: those cited by commits no earlier run receipted.

    A batch stays open until a run decides every lane, so each run used to post again on
    every bead the whole open batch cited. With 8f72be32a..b96c71e7b open that was 77 beads
    per run; by 10-13 there were 1395 receipt comments on 396 beads, 28 on one. A commit's
    later coverage is still recorded in receipts.jsonl (`summary`, the 6 h escalation).
    """
    shas = [c["sha"] for c in commits]
    fresh = commits[shas.index(posted_through) + 1 :] if posted_through in shas else commits
    return sorted({b for c in fresh for b in c["beads"]})


def post_receipts(plan: dict[str, Any], receipts: list[dict[str, Any]], posted_through: str | None) -> None:
    """Comment the batch receipt on every bead cited by a commit no earlier run receipted.

    Commits that cite no bead are counted in `summary` instead.
    """
    lines = [f"main-watchdog receipt ({WATCHDOG_BEAD}), batch {receipts[0]['batch'][0][:9]}..{receipts[0]['sha'][:9]}:"]
    for r in receipts:
        c = r["counts"]
        lines.append(
            f"- {r['lane']}: {r['verdict']} ({r['reason']}); remote exit {r['remote_exit']}; worker {r.get('worker')}; "
            f"passed {c['passed']} failed {c['failed']} ignored {c['ignored']} filtered {c['filtered']}"
            + (f"; failing: {', '.join(r['failing_targets'])}" if r["failing_targets"] else "")
        )
    text = "\n".join(lines) + "\n"
    cited = receipt_beads(plan["commits"], posted_through)
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as handle:
        handle.write(text)
        path = handle.name
    for bead in cited:
        target = bead if bead.startswith("asupersync-") else bead.removeprefix("br-")
        subprocess.run([*BR, "comments", "add", target, "-f", path, "--author", "main-watchdog"], capture_output=True, check=False)


def existing_bead_for(new_targets: list[str], open_issues: list[dict[str, Any]]) -> str | None:
    """An open bead whose title or description already names every newly red test.

    Test names are matched without their `target::` prefix, as bead text names them.
    A red keyed only by an error message never matches, so it is always filed. A known test
    that fails in a new way (`Red.name`) is tracked only by a bead with that very text.
    """

    def names(text: str, target: str) -> bool:
        if " [" in target:
            return target in text
        return "::" in target and re.search(rf"\b{re.escape(target.split('::', 1)[1])}\b", text) is not None

    for issue in open_issues:
        text = f"{issue.get('title', '')}\n{issue.get('description', '')}"
        if new_targets and all(names(text, target) for target in new_targets):
            return issue.get("id")
    return None


def tracker_issues_with_origin() -> list[dict[str, Any]]:
    """Open beads as origin/main records them, plus working-tree rows origin lacks.

    A bead committed by plumbing reaches origin before any shared checkout pulls it, so
    the working tree alone can miss the bead that already tracks a red. Origin's row
    wins for each id, so a bead closed on origin no longer tracks anything.
    """
    rows: dict[str, dict[str, Any]] = {}
    for line in git("show", "origin/main:.beads/issues.jsonl", check=False).splitlines():
        try:
            issue = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(issue, dict) and issue.get("id"):
            rows[issue["id"]] = issue
    for issue in open_tracker_issues():
        rows.setdefault(issue.get("id"), issue)
    return [issue for issue in rows.values() if issue.get("status") not in ("closed", "tombstone")]


def open_tracker_issues(issues_path: Path = Path(".beads/issues.jsonl")) -> list[dict[str, Any]]:
    try:
        lines = issues_path.read_text().splitlines()
    except FileNotFoundError:
        return []
    issues = []
    for line in lines:
        try:
            issue = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(issue, dict) and issue.get("status") not in ("closed", "tombstone"):
            issues.append(issue)
    return issues


def file_bead(payload: dict[str, Any]) -> str | None:
    with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as handle:
        handle.write(payload["description"])
        desc_path = handle.name
    proc = subprocess.run(
        [
            *BR, "create", "--title", payload["title"], "-t", payload["type"], "-p", str(payload["priority"]),
            "-l", ",".join(payload["labels"]), "--parent", payload["parent"], "--description-file", desc_path,
            "--actor", "main-watchdog", "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        data = json.loads(proc.stdout)
        return data.get("id") if isinstance(data, dict) else None
    except json.JSONDecodeError:
        sys.stderr.write(f"br create failed: {proc.stderr.strip()}\n")
        return None


def file_or_queue(
    payloads: list[dict[str, Any]],
    state: dict[str, Any],
    open_issues: list[dict[str, Any]],
    filer: Callable[[dict[str, Any]], str | None],
) -> None:
    """File each red payload once. A failed filing is queued, never lost.

    A red target enters `known_reds` in the run that sees it, so no later run
    produces its payload again. A `br create` that fails (for example while the
    tracker refuses writes) therefore used to drop the P0 for good. Failed
    payloads now wait in `state["pending_beads"]`, and every run retries them
    first. A payload that meanwhile gained an open bead is recorded, not filed.
    """
    pending = state.get("pending_beads", [])
    titles = {p["title"] for p in pending}
    still_pending = []
    for payload in pending + [p for p in payloads if p["title"] not in titles]:
        existing = existing_bead_for(payload["new_targets"], open_issues)
        bead = existing or filer(payload)
        if not bead:
            still_pending.append(payload)
            continue
        payload["existing_bead" if existing else "filed_bead"] = bead
        for lane, target in payload_entries(payload):
            entry = state["known_reds"].get(lane, {}).get(target)
            if entry is not None:
                entry["bead"] = bead
    state["pending_beads"] = still_pending


def receipt_closure_probe(case: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate helper: `close_covered_escalations` with its `br` commands recorded."""
    commands: list[list[str]] = []
    filed, gaps = dict(case.get("filed", {})), dict(case.get("gaps", {}))
    reported = close_covered_escalations(
        filed, rows, case.get("open_issues", []), gaps, run=lambda command, **_: commands.append(command)
    )
    return {"reported": reported, "commands": commands, "filed": filed, "gaps": gaps}


def receipt_ledger_probe(case: dict[str, Any]) -> dict[str, Any]:
    """Evaluate helper: the ledger of planted commits, each with its own `owed`, and the beads it files."""
    ledger = receipt_ledger(
        case["commits"], case["receipts"], dt.datetime.fromisoformat(case["now"]), lambda commit, _head: commit.get("owed", {})
    )
    return {
        "ledger": ledger,
        "payloads": escalate_rows(ledger["rows"], dict(case.get("escalated", {})), case.get("open_issues", []), None),
        "closures": receipt_closure_probe(case, ledger["rows"]),
    }


def file_or_queue_rounds(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Evaluate helper: successive `file_or_queue` runs sharing one state.

    Each round lists the payload titles whose `br create` fails. Any other
    title is filed as `filed:<title>`.
    """
    state = case["state"]
    rounds = []
    for round_ in case["rounds"]:
        fail = set(round_.get("fail_titles", []))
        file_or_queue(
            round_.get("payloads", []),
            state,
            round_.get("open_issues", []),
            lambda payload, fail=fail: None if payload["title"] in fail else f"filed:{payload['title']}",
        )
        rounds.append(
            {
                "pending": [p["title"] for p in state["pending_beads"]],
                "beads": {
                    lane: {target: entry.get("bead") for target, entry in targets.items()}
                    for lane, targets in state["known_reds"].items()
                },
            }
        )
    return rounds


# ---------------------------------------------------------------------------
# Rotation: every default integration target runs in turn (execution debt)
# ---------------------------------------------------------------------------

ROTATION_LANE = "rotation[default]"


def default_test_targets(root_paths: list[str], registry: dict[str, dict[str, Any]]) -> list[str]:
    """Integration targets that build with default features, sorted.

    Registered targets without required-features count by their `name`; any other
    top-level `tests/*.rs` is auto-discovered under its file stem. Targets with
    required-features are gated and left to the feature lanes.
    """
    names = {entry["name"] for entry in registry.values() if not entry["features"]}
    for path in root_paths:
        if re.fullmatch(r"tests/[^/]+\.rs", path) and path not in registry:
            names.add(path[len("tests/") : -len(".rs")])
    return sorted(names)


def rotation_pick(names: list[str], cursor: int, count: int) -> tuple[list[str], int]:
    """The next `count` names round-robin from `cursor`, and the cursor after them."""
    if not names or count <= 0:
        return [], 0
    start = cursor % len(names)
    picked = [names[(start + i) % len(names)] for i in range(min(count, len(names)))]
    return picked, (start + len(picked)) % len(names)


# Feature-gated rotation (asupersync-kh02d2.1): the default rotation above never runs a
# target that needs a feature the test build lacks, and the feature lanes only check them.

FEATURE_ROTATION_LANE = "rotation[features]"
CFG_OPEN_RE = re.compile(r"\bcfg(?:_attr)?!?\s*\(")
FEATURE_NAME_RE = re.compile(r'\bfeature\s*=\s*"([^"]+)"')
# Features whose targets have a row of their own.
FEATURE_ROTATION_EXEMPT = {"loom-tests": "the row `loom-models` runs it, with the release profile"}


def code_and_mask(source: str) -> tuple[str, str]:
    """`source` without `//` and `/* */` comments, and a same-length copy of that with
    every string literal's contents blanked, so a match in the mask is in code."""
    out: list[str] = []
    mask: list[str] = []
    i, n, in_string = 0, len(source), False
    while i < n:
        c = source[i]
        if in_string:
            if c == "\\" and i + 1 < n:
                out.append(source[i : i + 2])
                mask.append("  ")
                i += 2
                continue
            in_string = c != '"'
            out.append(c)
            mask.append(c if c == '"' else " ")
        elif source.startswith("//", i):
            i = source.find("\n", i)
            if i < 0:
                break
            continue
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        elif literal := next((q for q in ("'\"'", "'\\\"'") if source.startswith(q, i)), None):
            out.append(literal)  # a quote char literal must not open a string
            mask.append(" " * len(literal))
            i += len(literal)
            continue
        else:
            in_string = c == '"'
            out.append(c)
            mask.append(c)
        i += 1
    return "".join(out), "".join(mask)


def cfg_feature_mentions(source: str) -> set[str]:
    """Features named inside any `cfg(..)`, `cfg_attr(..)` or `cfg!(..)` in a source
    file's code (a `cfg(` inside a comment or a string literal does not count)."""
    found: set[str] = set()
    code, mask = code_and_mask(source)
    for match in CFG_OPEN_RE.finditer(mask):
        end = _balanced_end(code, match.end() - 1)
        if end > 0:
            found.update(FEATURE_NAME_RE.findall(code[match.end() : end - 1]))
    return found


def feature_closure(features: dict[str, list[str]], wanted: set[str]) -> frozenset[str]:
    """`wanted` plus every feature they turn on (`dep:` and `crate/feature` entries aside)."""
    out: set[str] = set()
    stack = list(wanted)
    while stack:
        name = stack.pop()
        if name in out:
            continue
        out.add(name)
        stack.extend(d for d in features.get(name, []) if "/" not in d and not d.startswith("dep:"))
    return frozenset(out)


def test_build_features(manifest: dict[str, Any], member_manifest: Callable[[str], dict[str, Any]]) -> frozenset[str]:
    """Features every integration-test build of the root package already has.

    Cargo unifies the features that path dev-dependencies ask of this package, so a test
    build carries the defaults plus those: the conformance dev-dependency adds
    test-internals, metrics, tracing-integration and fuzz (asupersync-z2kt29).
    """
    package = manifest.get("package", {}).get("name", "asupersync")
    wanted = set(manifest.get("features", {}).get("default", []))
    for spec in manifest.get("dev-dependencies", {}).values():
        if not (isinstance(spec, dict) and "path" in spec):
            continue
        for name, dep in member_manifest(spec["path"]).get("dependencies", {}).items():
            if isinstance(dep, dict) and dep.get("package", name) == package:
                wanted.update(dep.get("features", []))
    return feature_closure(manifest.get("features", {}), wanted)


def feature_rotation_rows(
    registry: dict[str, dict[str, Any]], sources: dict[str, str], test_build: frozenset[str], known: frozenset[str]
) -> list[tuple[str, str, str]]:
    """(feature set, target, required-features) for every integration target (registered,
    or a top-level `tests/*.rs`) with code the test build compiles out, sorted so each
    feature set's targets are adjacent.

    The set is what the target needs beyond the test build: its required-features plus
    every feature of the manifest (`known`) its code names in a cfg, in its own file or in
    one that a `mod` or an `include!` brings in; `--features` with an undefined name would
    fail the whole run. Targets whose sets match build the same library. A target whose set
    holds an exempt feature is left out.
    """
    named = functools.cache(lambda path: cfg_feature_mentions(sources[path]) & known)
    rows = set()
    for path in set(registry) | {p for p in sources if re.fullmatch(r"tests/[^/]+\.rs", p)}:
        entry = registry.get(path, {"name": path[len("tests/") : -len(".rs")], "features": []})
        required = set(entry["features"])
        extra = required.union(*map(named, module_tree(sources, {path: TRUE}))) - test_build
        if not extra or extra & FEATURE_ROTATION_EXEMPT.keys():
            continue
        rows.add((",".join(sorted(extra)), entry["name"], ",".join(sorted(required))))
    return sorted(rows)


def feature_rotation_pick(rows: list[tuple[str, str, str]], cursor: int, count: int) -> tuple[str, list[str], int]:
    """The `--features` value, up to `count` targets of the feature set at `cursor`, and the
    cursor after them. A run never mixes sets, so it builds the library once; the value
    also names every picked target's required-features, which cargo checks as written."""
    if not rows or count <= 0:
        return "", [], 0
    start = cursor % len(rows)
    end = start
    while end < len(rows) and end - start < count and rows[end][0] == rows[start][0]:
        end += 1
    features = {f for row in rows[start:end] for csv in (row[0], row[2]) for f in csv.split(",") if f}
    return ",".join(sorted(features)), [row[1] for row in rows[start:end]], end % len(rows)


def rotation_fold(
    results: dict[str, Any], picked: list[str], outcome: dict[str, Any], head: str, now: str
) -> dict[str, list[str]]:
    """Fold one rotation run into the per-target results.

    A target is red when a failing key names it and green when it ran a test with no
    failing key. A target the run proved nothing about (the build stopped first,
    or the lane was not decisive) keeps its previous result. So does one that ran no
    test, and since nothing would ever replace that result, `not_run_sha` marks it.
    Returns the targets that are newly red, those that healed and those not run.
    """
    red_keys: dict[str, list[str]] = {}
    unattributed = False
    for key in outcome.get("failing_targets") or []:
        target = target_of(key)
        if target in picked:
            red_keys.setdefault(target, []).append(key)
        else:
            unattributed = True
    decisive = ran_to_the_end(outcome)
    # A failure no picked target owns could be any of them: nothing is green this run.
    ran = set() if unattributed else set(outcome.get("targets_executed") or [])
    new_red: list[str] = []
    healed: list[str] = []
    not_run: list[str] = []
    for name in picked:
        previous = results.get(name, {})
        if name in red_keys:
            verdict = "red"
        elif set(previous.get("failing", [])) & set(outcome.get("ignored_tests", [])):
            continue  # its red test was switched off, not repaired
        elif decisive and name in ran:
            verdict = "green"
        elif name in outcome.get("not_run", []):
            not_run.append(name)
            results[name] = {**previous, "not_run_sha": head, "not_run_at": now}
            continue
        else:
            continue
        entry: dict[str, Any] = {"verdict": verdict, "sha": head, "at": now}
        if verdict == "red":
            entry["failing"] = sorted(red_keys[name])
            if previous.get("verdict") == "red":
                entry["bead"] = previous.get("bead")
            else:
                new_red.append(name)
        elif previous.get("verdict") == "red":
            healed.append(name)
            entry["healed_bead"] = previous.get("bead")
        results[name] = entry
    return {"new_red": new_red, "healed": healed, "not_run": not_run}


def rotation_payload(lane: dict[str, Any], head: str, outcome: dict[str, Any], new_red: list[str], results: dict[str, Any]) -> dict[str, Any]:
    shown = ", ".join(new_red[:3]) + (f" +{len(new_red) - 3}" if len(new_red) > 3 else "")
    failing = sorted(key for name in new_red for key in results[name]["failing"])
    description = "\n".join(
        [
            "## What the rotation saw",
            "The watchdog's rotation runs integration targets in turn, whatever a batch touched, so a target",
            "no batch lane selects still runs (execution debt, asupersync-kh02d2). `rotation[default]` walks the",
            "default-feature targets; `rotation[features]` walks those with code the test build compiles out,",
            "under the features that code needs (asupersync-kh02d2.1). It does not bisect: a rotation red is",
            "not attributed to a commit.",
            f"- Head: `{head}`",
            f"- Lane: `{lane['id']}`: `{lane['display_command']}`",
            f"- Worker: {outcome.get('worker') or 'unknown'}",
            f"- Newly red targets: {', '.join(new_red)}",
            f"- Failing tests: {', '.join(failing)}",
            f"- First error: `{outcome.get('first_error', '')}`",
            "",
            "## Triage",
            "A real defect gets its own bead. A test that fell behind an intentional, correct change is healed to",
            "the current contract without weakening it. A stale whole-file hash pin goes to asupersync-8xb1id.",
            "Reproduce with the lane command via `rch exec --base <sha> --clean-overlay --no-overlay`.",
        ]
    )
    return {
        "title": f"[main-watchdog] ROTATION RED at {head[:9]}: {shown}",
        "type": "bug",
        "priority": 1,
        "labels": ["watchdog", "rotation", "execution-debt"],
        "parent": WATCHDOG_BEAD,
        "description": description,
        "lane": lane["id"],
        "new_targets": failing,
        "signature": red_signature(lane["id"], set(failing)),
    }


def rotation_file(
    payload: dict[str, Any] | None,
    new_red: list[str],
    rotation: dict[str, Any],
    open_issues: list[dict[str, Any]],
    filer: Callable[[dict[str, Any]], str | None],
) -> list[str]:
    """File (or find) the beads for queued and new rotation reds; record them per target.

    A failed filing stays in `rotation["pending"]` and every later run retries it,
    so a red is never dropped. Returns the beads filed or found this time.
    """
    queue = rotation.get("pending", []) + ([{"payload": payload, "targets": new_red}] if payload else [])
    still_pending = []
    beads = []
    for item in queue:
        found = existing_bead_for(item["payload"]["new_targets"], open_issues) or filer(item["payload"])
        if not found:
            still_pending.append(item)
            continue
        beads.append(found)
        for name in item["targets"]:
            entry = rotation["results"].get(name)
            if entry is not None and entry.get("verdict") == "red":
                entry["bead"] = found
    rotation["pending"] = still_pending
    return beads


def feature_rotation_probe(case: dict[str, Any]) -> dict[str, Any]:
    """Evaluate helper: the test-build feature set, the feature-gated rows, and successive picks."""
    build = test_build_features(case["manifest"], lambda path: case.get("members", {}).get(path, {}))
    known = frozenset(case["manifest"].get("features", {}))
    rows = feature_rotation_rows(case.get("registry", {}), case.get("sources", {}), build, known)
    picks, cursor = [], case.get("cursor", 0)
    for _ in range(case.get("picks", 1)):
        feature_set, picked, cursor = feature_rotation_pick(rows, cursor, case["count"])
        picks.append({"features": feature_set, "picked": picked, "cursor": cursor})
    return {"test_build": sorted(build), "rows": [list(row[:2]) for row in rows], "picks": picks}


def rotation_probe(case: dict[str, Any]) -> dict[str, Any]:
    """Evaluate helper: rotation selection and folding over scripted runs."""
    names = default_test_targets(case.get("root_paths", []), case.get("registry", {}))
    rotation: dict[str, Any] = {"cursor": case.get("cursor", 0), "results": {}}
    rounds = []
    filings: list[dict[str, Any]] = []
    for step in case.get("runs", []):
        picked, cursor = rotation_pick(names, rotation["cursor"], case["count"])
        lane = {"id": ROTATION_LANE, "kind": "test", "expected_targets": picked, "display_command": "rotation"}
        outcome = classify_lane_output(step["log"], step.get("client_exit", 0), lane)
        fold = {"new_red": [], "healed": [], "not_run": []}
        if ran_to_the_end(outcome):
            fold = rotation_fold(rotation["results"], picked, outcome, step["sha"], "2026-01-01T00:00:00+00:00")
            rotation["cursor"] = cursor

        def filer(payload: dict[str, Any], bead: str | None = step.get("file_as")) -> str | None:
            filings.append({k: payload[k] for k in ("title", "priority", "labels", "new_targets")} | {"bead": bead})
            return bead

        filed: list[str] = []
        if fold["new_red"] or rotation.get("pending"):
            payload = rotation_payload(lane, step["sha"], outcome, fold["new_red"], rotation["results"]) if fold["new_red"] else None
            filed = rotation_file(payload, fold["new_red"], rotation, case.get("open_issues", []), filer)
        rounds.append(
            {
                "picked": picked,
                "verdict": outcome["verdict"],
                "cursor": rotation["cursor"],
                **fold,
                "filed": filed,
                "pending": len(rotation.get("pending", [])),
                "results": {name: [r.get("verdict"), r.get("bead")] for name, r in sorted(rotation["results"].items())},
            }
        )
    return {"names": names, "rounds": rounds, "filings": filings}


# ---------------------------------------------------------------------------
# Summary / exit metrics
# ---------------------------------------------------------------------------


def orphan_count(sha: str) -> int:
    """Top-level src/*.rs files no `mod`, #[path] or include! reaches (mirrors tests/dormant_e2e_inventory_contract.rs)."""
    lib = git("show", f"{sha}:src/lib.rs")
    declared = set()
    for line in lib.splitlines():
        rest = line.strip()
        if rest.startswith("//"):
            continue
        while rest.startswith("#["):
            end = rest.find("]")
            if end < 0:
                break
            rest = rest[end + 1 :].strip()
        rest = re.sub(r"^pub(\([^)]*\))?\s+", "", rest)
        match = re.match(r"mod\s+([A-Za-z0-9_]+)\s*;", rest)
        if match:
            declared.add(match.group(1))
    tops = [p for p in git("ls-tree", "--name-only", sha, "src/").split() if p.endswith(".rs")]
    referenced = set()
    grep = git("grep", "-hoE", r'(#\[path = "|include!\(")[^"]+\.rs"', sha, "--", "src", "tests", "benches", "examples", check=False)
    for hit in grep.splitlines():
        referenced.add(Path(hit.split('"')[1]).name)
    return sum(1 for p in tops if Path(p).stem not in declared | {"lib", "main"} and Path(p).name not in referenced)


def tracker_counts(issues_path: Path, now: dt.datetime) -> dict[str, int]:
    counts = {"open_p0": 0, "open_p1": 0, "stale_in_progress_7d": 0}
    if not issues_path.exists():
        return counts
    for line in issues_path.read_text().splitlines():
        try:
            issue = json.loads(line)
        except json.JSONDecodeError:
            continue
        status, priority = issue.get("status"), issue.get("priority")
        if status == "open" and priority == 0:
            counts["open_p0"] += 1
        if status == "open" and priority == 1:
            counts["open_p1"] += 1
        if status == "in_progress":
            try:
                updated = dt.datetime.fromisoformat(str(issue.get("updated_at")).replace("Z", "+00:00"))
            except ValueError:
                continue
            if (now - updated).days >= 7:
                counts["stale_in_progress_7d"] += 1
    return counts


# ---------------------------------------------------------------------------
# Ledgers (asupersync-bi2462.147.1): receipt latency, first runs, stranded work,
# duplicate fixes. Pure functions; `evaluate` drives them from scenarios.
# ---------------------------------------------------------------------------

RECEIPT_DUE = dt.timedelta(hours=2)
RECEIPT_ESCALATE = dt.timedelta(hours=6)
STRANDED_AFTER = dt.timedelta(hours=2)
MAX_BEHIND = 5
# Beads that commits cite for process rather than for the change itself.
PROCESS_BEADS = {WATCHDOG_BEAD, "asupersync-bi2462.162"}
HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@")


def _hours(delta: dt.timedelta) -> float:
    return round(delta.total_seconds() / 3600, 1)


def owes_receipt(commit: dict[str, Any]) -> bool:
    """Validation Path rule 3: a commit landed without a compile path that touches code."""
    no_compile_path = is_web_api_identity(commit["author_email"]) or declares_not_compiled(commit["message"])
    return no_compile_path and not commit.get("is_merge") and any(is_code_path(p) for p in commit["paths"])


def receipt_covers(receipt: dict[str, Any]) -> bool:
    """A lane that proves its head: green, or red only through known reds.

    Known reds (`still_red`) already have their own beads. Without this, one chronic
    red keeps every later commit from ever getting a receipt. A new red, a red already
    present at the batch base and a lane without evidence prove nothing. A partial lane
    counts, but for no module that it skipped (`missing_evidence`). Nor does a lane that cannot
    tell whether a known red fails as before (`unidentified_red`).
    """
    if receipt["verdict"] in (VERDICT_GREEN, VERDICT_PARTIAL):
        return True
    return (
        receipt["verdict"] == VERDICT_RED
        and not receipt.get("new_red")
        and not receipt.get("unidentified_red")
        and bool(receipt.get("still_red"))
    )


def watchdog_runs(receipts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Lane receipts grouped into runs (one head checked at one time), oldest first.

    A run is `green` when every lane covers its head (see `receipt_covers`).
    """
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for receipt in receipts:
        if not receipt.get("periodic"):  # it says nothing about what a commit touched, and has its own beads
            grouped.setdefault((receipt["recorded_at"], receipt["sha"]), []).append(receipt)
    return [
        {
            "head": head,
            "recorded_at": recorded,
            "lanes": rs,
            "green": all(receipt_covers(r) for r in rs),
            "red": any(r["verdict"] == VERDICT_RED for r in rs),
            "culprits": sorted(
                {r["culprit"] for r in rs if r.get("culprit")}
                | {g["culprit"] for r in rs for g in r.get("red_groups", []) if g.get("culprit")}
            ),
        }
        for (recorded, head), rs in sorted(grouped.items())
    ]


def missing_evidence(owed: dict[str, Any], lanes: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """What the lanes of a green run did not show for a commit, and its modules without a unit test.

    `owed` is the commit's part of the plan (`targeted_tests` at the run's head). The run answers
    the commit when nothing is missing: the default check, a check with the features of every
    touched gated module, and a passed test in every touched target, module and member crate
    (AGENTS.md, "Validation Path" rule 3). A module without a unit test is answered by the checks.
    """
    lanes = [{"scope": {}, **lane} for lane in lanes if receipt_covers(lane)]

    def has(lane: dict[str, Any], features: list[str]) -> bool:
        available = lane["scope"].get("features", [])
        return "*" in available or set(features) <= set(available)

    def passed(lane: dict[str, Any], target: str) -> bool:
        if targets := lane.get("targets"):
            return targets.get(target, {}).get("passed", 0) > 0
        # A log whose blocks do not pair up is green only if every block passed a test.
        return lane["verdict"] == VERDICT_GREEN and target in lane.get("targets_executed", [])

    missing = [f"a lane for {path}" for path in owed.get("unmapped", [])]
    if not any(owed.get(part) for part in ("groups", "lib_filters", "src_features", "crates", "unmapped")):
        missing.append("a lane for the paths of this commit")
    if not any(lane["lane"] == "check-default" for lane in lanes):
        missing.append("check-default")

    gates = owed.get("src_features", [])
    checks = [lane for lane in lanes if lane["lane"] in ("check-features", "check-all-features")]
    missing += [f"a check with feature {gate}" for gate in gates if not any(has(lane, [gate]) for lane in checks)]

    for features, targets in owed.get("groups", {}).items():
        able = [lane for lane in lanes if has(lane, [name for name in features.split(",") if name])]
        for target in targets:
            switches = owed.get("env_gated", {}).get(target, [])
            if not any(passed(lane, target) and set(switches) <= set(lane["scope"].get("services", [])) for lane in able):
                missing.append(f"test target {target}" + (f" with {', '.join(switches)}" if switches else ""))

    untested = [module for module in owed.get("lib_filters", []) if module in owed.get("lib_untested", [])]
    unit_lanes = [lane for lane in lanes if "lib_filters" in lane["scope"] and has(lane, gates)]
    for module in owed.get("lib_filters", []):
        if module in untested:
            continue
        # libtest selects and skips by substring of the test's path.
        asked = [lane for lane in unit_lanes if not lane["scope"]["lib_filters"] or any(f in module for f in lane["scope"]["lib_filters"])]
        whole = [lane for lane in asked if not any(skip in module or is_under(skip, module) for skip in lane["scope"]["lib_skips"])]
        if not any(counts["passed"] and is_under(name, module) for lane in whole for name, counts in lane["lib_modules"].items()):
            missing.append(f"unit tests of {module}" + (" (skipped)" if asked and not whole else ""))

    ran = {lane["lane"] for lane in lanes}
    missing += [f"tests of crate {crate}" for crate in owed.get("crates", []) if f"targeted-crate[{crate}]" not in ran]
    return missing, untested


OwedAt = Callable[[dict[str, Any], str], dict[str, Any]]  # (commit, head) -> `owed` of missing_evidence


def owed_from_git(commit: dict[str, Any], head: str) -> dict[str, Any]:
    return targeted_tests(head, commit["paths"])


def receipt_ledger(commits: list[dict[str, Any]], receipts: list[dict[str, Any]], now: dt.datetime, owed_at: OwedAt) -> dict[str, Any]:
    """Heal latency for every commit that owes a rule-3 receipt; `commits` oldest first.

    A run covers a commit when its head is that commit or a later one. A commit is green
    at the first green covering run (red lanes only through known reds count) that also ran
    what the commit touched (`missing_evidence`); otherwise `missing` names what the newest
    green covering run did not show. It is red when a run names it as the culprit. It
    is blocked while its latest covering run is red for another commit, because that red
    has its own P0. Otherwise it is pending until 2 h, overdue until 6 h, and escalated
    after that.
    """
    order = {c["sha"]: i for i, c in enumerate(commits)}
    runs = [run for run in watchdog_runs(receipts) if run["head"] in order]
    rows = []
    for index, commit in enumerate(commits):
        if not owes_receipt(commit):
            continue
        landed = dt.datetime.fromisoformat(commit["committed_at"])
        covering = [run for run in runs if order[run["head"]] >= index]
        green, missing, untested = None, [], []
        for run in covering:
            if run["green"]:
                missing, untested = missing_evidence(owed_at(commit, run["head"]), run["lanes"])
                if not missing:
                    green = run
                    break
        row: dict[str, Any] = {
            "sha": commit["sha"],
            "subject": commit["subject"],
            "author_email": commit["author_email"],
            "beads": commit["beads"],
            "landed_at": commit["committed_at"],
            "age_h": _hours(now - landed),
        }
        if missing:
            row["missing"] = missing
        if green:
            row.update(status="green", receipt_at=green["recorded_at"], receipt_head=green["head"], untested=untested,
                       latency_h=_hours(dt.datetime.fromisoformat(green["recorded_at"]) - landed))
        elif any(commit["sha"] in run["culprits"] for run in covering):
            row["status"] = "red"
        elif covering and covering[-1]["red"]:
            row.update(status="blocked", blocked_by=covering[-1]["culprits"])
        else:
            age = now - landed
            row["status"] = "pending" if age < RECEIPT_DUE else "overdue" if age < RECEIPT_ESCALATE else "escalate"
        rows.append(row)
    return {
        "owed": len(rows),
        "green_within_2h": sum(1 for r in rows if r["status"] == "green" and r["latency_h"] <= _hours(RECEIPT_DUE)),
        "overdue": [r["sha"] for r in rows if r["status"] == "overdue"],
        "escalate": [r["sha"] for r in rows if r["status"] == "escalate"],
        "rows": rows,
    }


MAX_SINGLE_ESCALATIONS = 10


def receipt_batch_payload(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """One bead for many unanswered commits. It names each by its full hash, with the start of
    what is missing; `summary` has the whole list."""

    def line(row: dict[str, Any]) -> str:
        missing = row.get("missing", [])
        rest = f" and {len(missing) - 3} more" if len(missing) > 3 else ""
        return f"- `{row['sha']}` {row['subject'][:80]}" + (f". Missing: {'; '.join(missing[:3])}{rest}" if missing else "")

    lines = [line(row) for row in rows]
    return {
        "title": f"[main-watchdog] NO GREEN RECEIPT after 6 h: {len(rows)} commits, {rows[0]['sha'][:9]} to {rows[-1]['sha'][:9]}",
        "type": "bug",
        "priority": 0,
        "labels": ["main-watchdog", "rule-3"],
        "parent": WATCHDOG_BEAD,
        "description": (
            f"**Validation Path rule 3 (AGENTS.md):** {len(rows)} commits landed without a compile path and have no green "
            "main-watchdog receipt after 6 h.\n\n" + "\n".join(lines) + "\n\n"
            "Heal owner of each: the cited bead's assignee, else the watchdog operator. Repair forward and cite the new receipt. "
            "The watchdog reports each commit here when a run answers it, and closes the bead with the last one. It does not "
            "revert or edit anyone's code; reverting someone else's commit needs the owner.\n"
        ),
        "shas": [row["sha"] for row in rows],
    }


def receipt_escalation_payload(row: dict[str, Any]) -> dict[str, Any]:
    sha9 = row["sha"][:9]
    cited = ", ".join(row["beads"]) or "none"
    description = (
        f"**Validation Path rule 3 (AGENTS.md):** `{row['sha']}` landed at {row['landed_at']} without a compile path "
        f"and has no green main-watchdog receipt after {row['age_h']} h.\n\n"
        f"- Subject: {row['subject']}\n"
        f"- Author identity: {row['author_email']}\n"
        f"- Cited beads: {cited}\n"
        + (f"- The newest green run did not show: {'; '.join(row['missing'])}\n" if row.get("missing") else "")
        + "\nHeal owner: the cited bead's assignee, else the watchdog operator. Repair forward and cite the new receipt. "
        "The watchdog does not revert or edit anyone's code; reverting someone else's commit needs the owner.\n"
    )
    return {
        "title": f"[main-watchdog] NO GREEN RECEIPT after 6 h: {sha9} ({row['author_email']}) {row['subject'][:80]}"[:240],
        "type": "bug",
        "priority": 0,
        "labels": ["main-watchdog", "rule-3"],
        "parent": WATCHDOG_BEAD,
        "description": description,
        "sha": row["sha"],
    }


def first_run_ledger(added_targets: list[str], receipts: list[dict[str, Any]]) -> dict[str, Any]:
    """Test targets added since a baseline that no watchdog lane has executed (>0 tests)."""
    executed = {t for r in receipts for t in r.get("targets_executed", [])}
    never = sorted(t for t in set(added_targets) if t not in executed)
    return {"added": len(set(added_targets)), "never_run": never}


def stranded_alerts(tree: dict[str, Any], now: dt.datetime) -> list[str]:
    """Alerts for work stuck in the shared tree: unpushed past 2 h, or far behind origin."""
    alerts = []
    oldest = tree.get("oldest_unpushed_at")
    if tree.get("ahead") and oldest and now - dt.datetime.fromisoformat(oldest) > STRANDED_AFTER:
        beads = ", ".join(tree.get("oldest_unpushed_beads") or []) or "none cited"
        alerts.append(
            f"stranded: main is {tree['ahead']} commit(s) ahead of origin/main; the oldest unpushed commit is "
            f"{_hours(now - dt.datetime.fromisoformat(oldest))} h old (beads: {beads})"
        )
    if tree.get("landed_elsewhere"):
        alerts.append(
            f"stale: {tree['landed_elsewhere']} commit(s) on the shared main are already on origin under other SHAs; "
            "the shared checkout is not tracking origin"
        )
    if tree.get("behind", 0) > MAX_BEHIND:
        alerts.append(f"behind: main is {tree['behind']} commits behind origin/main")
    return alerts


def diff_hunks(diff_text: str) -> dict[str, list[tuple[int, int]]]:
    """Old-side line ranges per file from a `git diff -U0` / `git show -U0` text."""
    hunks: dict[str, list[tuple[int, int]]] = {}
    path = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            path = line.rsplit(" b/", 1)[-1]
        elif path and (match := HUNK_RE.match(line)):
            start, count = int(match.group(1)), int(match.group(2) or 1)
            hunks.setdefault(path, []).append((start, start + max(count, 1) - 1))
    return hunks


def duplicate_fixes(origin_items: list[dict[str, Any]], local_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Pairs of (origin commit, local commit or uncommitted diff) citing the same change bead or
    changing overlapping old-side lines of one file. Line numbers come from different bases,
    so an overlap is a lead to check, not proof."""
    flags = []
    for origin in origin_items:
        for local in local_items:
            beads = sorted((set(origin["beads"]) & set(local["beads"])) - PROCESS_BEADS)
            overlapping = sorted(
                path
                for path, ranges in local["hunks"].items()
                if any(a0 <= b1 and b0 <= a1 for a0, a1 in ranges for b0, b1 in origin["hunks"].get(path, []))
            )
            if beads or overlapping:
                flags.append({"origin": origin["id"], "local": local["id"], "beads": beads, "overlapping_files": overlapping})
    return flags


def shared_tree_state() -> dict[str, Any]:
    """The shared checkout's `main` against origin, and its dirty paths by last-modified time.

    A local commit whose patch (`git cherry`) or subject is already on origin under another
    SHA is counted as landed elsewhere, not as stranded work.
    """
    ahead = git("log", "--reverse", "--format=%H%x09%cI%x09%s", "origin/main..main", check=False).splitlines()
    upstream_subjects = set(git("log", "--format=%s", "main..origin/main", check=False).splitlines())
    equivalent = {line[2:] for line in git("cherry", "origin/main", "main", check=False).splitlines() if line.startswith("- ")}
    unpushed = []
    landed_elsewhere = 0
    for line in ahead:
        sha, committed, subject = (line.split("\t", 2) + ["", ""])[:3]
        if sha in equivalent or subject in upstream_subjects:
            landed_elsewhere += 1
        else:
            unpushed.append((sha, committed))
    oldest = unpushed[0] if unpushed else None
    dirty = []
    for line in git("status", "--porcelain", check=False).splitlines():
        path = line[3:].split(" -> ")[-1]
        try:
            modified = dt.datetime.fromtimestamp(os.path.getmtime(path), dt.timezone.utc).isoformat(timespec="seconds")
        except OSError:
            modified = None
        dirty.append({"path": path, "modified_at": modified})
    return {
        "ahead": len(unpushed),
        "landed_elsewhere": landed_elsewhere,
        "behind": int(git("rev-list", "--count", "main..origin/main", check=False).strip() or 0),
        "oldest_unpushed_at": oldest[1] if oldest else None,
        "oldest_unpushed_beads": bead_ids(git("log", "-1", "--format=%B", oldest[0], check=False)) if oldest else [],
        "dirty": sorted(dirty, key=lambda d: d["modified_at"] or ""),
    }


def _rust_hunks(diff_text: str) -> dict[str, list[tuple[int, int]]]:
    return {path: ranges for path, ranges in diff_hunks(diff_text).items() if path.endswith(".rs")}


def duplicate_fix_items(window: str = "72.hours") -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Origin commits of the last `window` that the shared tree lacks, and the shared tree's
    unpushed commits plus its diff. An origin commit the tree already contains cannot be
    duplicated by work built on top of it."""
    def item(label: str, sha: str) -> dict[str, Any]:
        return {
            "id": label,
            "beads": bead_ids(git("log", "-1", "--format=%B", sha, check=False)),
            "hunks": _rust_hunks(git("show", "-U0", "--format=", sha, check=False)),
        }

    origin = [item(sha[:9], sha) for sha in git("rev-list", "--first-parent", f"--since={window}", "main..origin/main", check=False).split()]
    local = [item(f"local {sha[:9]}", sha) for sha in git("rev-list", "origin/main..main", check=False).split()]
    working = _rust_hunks(git("diff", "-U0", "HEAD", check=False))
    for path in list(working):
        # A dirty file already byte-identical to origin is landed work in a stale checkout,
        # not a second fix.
        blob = git("rev-parse", "-q", "--verify", f"origin/main:{path}", check=False).strip()
        if blob and git("hash-object", "--", path, check=False).strip() == blob:
            del working[path]
    if working:
        local.append({"id": "working tree", "beads": [], "hunks": working})
    return origin, local


DECISION_RE = re.compile(r"\bOWNER DECISION\b|\brecorded verbatim\b|^Release owner decision:", re.MULTILINE)
DECISION_DUE = dt.timedelta(hours=48)


def decision_ledger(issues: list[dict[str, Any]], commits: list[dict[str, Any]], now: dt.datetime) -> list[dict[str, Any]]:
    """Owner decisions recorded in bead comments, and the first commit citing that bead after them.

    A decision is a comment carrying an explicit marker ("OWNER DECISION", "recorded
    verbatim", "Release owner decision:"); a passing mention of the phrase is not one.
    Status: implemented (a later commit cites the bead), closed (settled in the tracker
    without one), pending (under 48 h), or stale.
    """
    rows = []
    for issue in issues:
        for comment in issue.get("comments") or []:
            text = comment.get("text") or comment.get("body") or ""
            if not DECISION_RE.search(text):
                continue
            decided = dt.datetime.fromisoformat(str(comment.get("created_at")).replace("Z", "+00:00"))
            later = sorted(
                (dt.datetime.fromisoformat(c["committed_at"]), c["sha"])
                for c in commits
                if issue["id"] in c["beads"] and dt.datetime.fromisoformat(c["committed_at"]) > decided
            )
            row = {"bead": issue["id"], "decided_at": decided.isoformat(), "age_h": _hours(now - decided)}
            if later:
                row.update(status="implemented", implemented_by=later[0][1])
            elif issue.get("status") in ("closed", "tombstone"):
                row["status"] = "closed"  # settled in the tracker; no citing commit required
            else:
                row["status"] = "pending" if now - decided < DECISION_DUE else "stale"
            rows.append(row)
    return sorted(rows, key=lambda r: r["decided_at"])


def recent_commits(days: int = 30) -> list[dict[str, Any]]:
    """Origin commits of the last `days`, with committer time and cited beads."""
    out = git("log", "--first-parent", f"--since={days}.days", "--format=%H%x1f%cI%x1f%B%x1e", "origin/main", check=False)
    commits = []
    for record in out.split("\x1e"):
        parts = record.strip("\n").split("\x1f")
        if len(parts) == 3:
            commits.append({"sha": parts[0], "committed_at": parts[1], "beads": bead_ids(parts[2])})
    return commits


def recent_issues(issues_path: Path, days: int = 30, now: dt.datetime | None = None) -> list[dict[str, Any]]:
    """Tracker rows (open or closed) updated within `days`."""
    now = now or dt.datetime.now(dt.timezone.utc)
    rows = []
    try:
        lines = issues_path.read_text().splitlines()
    except FileNotFoundError:
        return rows
    for line in lines:
        try:
            issue = json.loads(line)
            updated = dt.datetime.fromisoformat(str(issue.get("updated_at")).replace("Z", "+00:00"))
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(issue, dict) and now - updated <= dt.timedelta(days=days):
            rows.append(issue)
    return rows


def added_test_targets(since: str, until: str) -> list[str]:
    """Integration test targets whose root file was added in since..until."""
    registry = cargo_test_registry(until)
    added = git("diff", "--diff-filter=A", "--name-only", f"{since}..{until}", "--", "tests", check=False).split()
    names = []
    for path in added:
        if path in registry:
            names.append(registry[path]["name"])
        elif path.count("/") == 1 and path.endswith(".rs"):
            names.append(Path(path).stem)
    return sorted(set(names))


def ledger_commits(since: str, until: str) -> list[dict[str, Any]]:
    return [commit_record(s, scan_unsafe=False) for s in git("rev-list", "--reverse", "--first-parent", f"{since}..{until}").split()]


def escalate_rows(
    rows: list[dict[str, Any]],
    filed: dict[str, str],
    open_issues: list[dict[str, Any]],
    filer: Callable[[dict[str, Any]], str | None] | None,
) -> list[dict[str, Any]]:
    """One bead per commit to escalate, or one bead for all of them when they are more than
    `MAX_SINGLE_ESCALATIONS`. A commit that `filed` or an open bead already names gets none."""
    beads = [issue for issue in open_issues if "NO GREEN RECEIPT" in issue.get("title", "")]
    payloads, unnamed = [], []
    for row in rows:
        if row["status"] != "escalate" or row["sha"] in filed:
            continue
        existing = next(
            (i.get("id") for i in beads if row["sha"][:9] in i["title"] or f"`{row['sha']}`" in i.get("description", "")), None
        )
        if existing:
            filed[row["sha"]] = existing
            payloads.append({**receipt_escalation_payload(row), "existing_bead": existing})
        else:
            unnamed.append(row)
    groups = [unnamed] if len(unnamed) > MAX_SINGLE_ESCALATIONS else [[row] for row in unnamed]
    for group in groups:
        payload = receipt_batch_payload(group) if len(group) > 1 else receipt_escalation_payload(group[0])
        if filer and (bead := filer(payload)):
            payload["filed_bead"] = bead
            filed.update({row["sha"]: bead for row in group})
        payloads.append(payload)
    return payloads


def escalate_overdue_receipts(state: dict[str, Any], receipts_path: Path, now: dt.datetime, file_beads: bool) -> list[dict[str, Any]]:
    """File P0 beads for the commits with no green receipt 6 h after landing (rule 3).

    Only commits after `state["ledger_since"]` count, so work that landed before the
    watchdog covered main is not flooded with beads; with no `ledger_since`, nothing
    escalates. A commit is escalated once (`state["receipt_escalations"]`) and never when
    an open bead already names it (`escalate_rows`).
    """
    since = state.get("ledger_since")
    if not since:
        return []
    receipts = [json.loads(line) for line in receipts_path.read_text().splitlines() if line.strip()] if receipts_path.exists() else []
    ledger = receipt_ledger(ledger_commits(since, "origin/main"), receipts, now, owed_from_git)
    filed = state.setdefault("receipt_escalations", {})
    open_issues = open_tracker_issues()
    if file_beads:
        close_covered_escalations(filed, ledger["rows"], open_issues, state.setdefault("receipt_gaps", {}))
    return escalate_rows(ledger["rows"], filed, open_issues, file_bead if file_beads else None)


def close_covered_escalations(
    filed: dict[str, str],
    rows: list[dict[str, Any]],
    open_issues: list[dict[str, Any]],
    gaps: dict[str, list[str]],
    run: Callable[..., Any] = subprocess.run,
) -> list[dict[str, Any]]:
    """Report on each escalated commit's bead that a run answers it, or what a green run lacked.

    As with heals, only an open, unassigned bead is closed; an owner keeps that
    decision and just gets the receipt. A bead for several commits closes with the last
    one. Each commit is reported once: it leaves `filed`, and an answered commit never
    escalates again. `gaps` remembers what was reported as missing, so a run that shows
    nothing new adds no comment.
    """
    by_id = {issue.get("id"): issue for issue in open_issues}
    by_bead: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if bead := filed.get(row["sha"]):
            by_bead.setdefault(bead, []).append(row)
    reported = []
    for bead, group in by_bead.items():
        answered = [row for row in group if row["status"] == "green"]
        for row in answered:
            del filed[row["sha"]]
            gaps.pop(row["sha"], None)
        issue = by_id.get(bead)
        if issue is None:
            continue
        lines = [
            f"`{row['sha'][:9]}` is answered by the run at `{row['receipt_head'][:9]}` recorded {row['receipt_at']}: it ran what the "
            "commit touched, and every lane was green or red only through known reds that have their own beads."
            + (f" Without a unit test, so answered by the checks alone: {', '.join(row['untested'])}." if row["untested"] else "")
            for row in answered
        ]
        for row in group:
            if row.get("missing") and gaps.get(row["sha"]) != row["missing"]:
                gaps[row["sha"]] = row["missing"]
                lines.append(f"`{row['sha'][:9]}` stays open: the newest green run did not show {'; '.join(row['missing'])}.")
        if not lines:
            continue
        note = "main-watchdog:\n" + "\n".join(f"- {line}" for line in lines)
        run([*BR, "comments", "add", bead, "-m", note, "--author", "main-watchdog"], capture_output=True, check=False)
        closed = bead not in filed.values() and issue.get("status") == "open" and not issue.get("assignee")
        if closed:
            heads = sorted({row["receipt_head"][:9] for row in answered})
            run(
                [*BR, "close", bead, "--reason", f"covered at {', '.join(heads)} (main watchdog)", "--actor", "main-watchdog"],
                capture_output=True,
                check=False,
            )
        reported += [{"bead": bead, "sha": row["sha"], "closed": closed} for row in answered]
    return reported


def lane_ages(
    receipts: list[dict[str, Any]], limits: dict[str, dt.timedelta], now: dt.datetime, start: dt.datetime | None = None
) -> dict[str, Any]:
    """The newest receipt of each lane and its age. `too_old` names the lanes past their limit or
    without a receipt. With `start`, `gaps` names each stretch from then to now in which a lane
    had no receipt for longer than its limit: one fresh receipt must not hide six empty days.

    Only a lane that ran counts. A refused or cut off one leaves a receipt as well.
    """
    ran: dict[str, list[tuple[dt.datetime, dict[str, Any]]]] = {}
    for receipt in receipts:
        if ran_to_the_end(receipt):
            ran.setdefault(receipt["lane"], []).append((dt.datetime.fromisoformat(receipt["recorded_at"]), receipt))
    lanes: dict[str, Any] = {}
    too_old, gaps = [], []
    for lane in sorted({*ran, *limits}):
        runs = sorted(ran.get(lane, []), key=lambda run: run[0])
        limit = limits.get(lane)
        row = {"newest": None, "age_h": None, "limit_h": hours(limit) if limit else None}
        if runs:
            at, receipt = runs[-1]
            row.update(newest=receipt["recorded_at"], age_h=hours(now - at), sha=receipt["sha"], verdict=receipt["verdict"])
        lanes[lane] = row
        if limit and (not runs or now - runs[-1][0] > limit):
            too_old.append(lane)
        if limit and start:
            times = [at for at, _ in runs]
            # The receipt before the start counts too: it was the newest one on that day.
            earlier = [at for at in times if at <= start][-1:] or [start]
            neighbours = [*earlier, *(at for at in times if at > start), now]
            for before, after in zip(neighbours, neighbours[1:]):
                if after - before > limit:
                    gaps.append({"lane": lane, "from": before.isoformat(), "to": after.isoformat(), "hours": hours(after - before)})
    return {"lanes": lanes, "too_old": too_old, "gaps": gaps}


def hours(span: dt.timedelta) -> float:
    return round(span.total_seconds() / 3600, 1)


def lane_limits(rows: list[Periodic]) -> dict[str, dt.timedelta]:
    """Every batch runs its fixed lanes, so each owes a receipt a day. Lanes that exist only when a
    batch touches their files (`targeted-*`, `doctests`, zstd, Node) have no limit."""
    return {**{lane["id"]: dt.timedelta(days=1) for lane in every_batch_lanes(1)}, **{row.id: row.limit for row in rows}}


def summary(receipts_path: Path, since: str, until: str, issues_path: Path, now: dt.datetime, start: dt.datetime | None) -> dict[str, Any]:
    shas = git("rev-list", "--reverse", "--first-parent", f"{since}..{until}").split()
    receipts = []
    if receipts_path.exists():
        receipts = [json.loads(line) for line in receipts_path.read_text().splitlines() if line.strip()]
    order = {s: i for i, s in enumerate(shas)}
    covered_green_by: dict[str, str] = {}
    by_head: dict[str, list[dict[str, Any]]] = {}
    for r in receipts:
        if not r.get("periodic"):
            by_head.setdefault(r["sha"], []).append(r)
    for head, rs in by_head.items():
        if head in order and rs and all(r["verdict"] == VERDICT_GREEN for r in rs):
            recorded = min(r["recorded_at"] for r in rs)
            for sha in shas[: order[head] + 1]:
                covered_green_by.setdefault(sha, recorded)
    green_2h = beadless = not_compiled = web_api = 0
    beadless_list, not_compiled_list = [], []
    for sha in shas:
        c = commit_record(sha, scan_unsafe=False)
        committed = dt.datetime.fromisoformat(c["committed_at"])
        if sha in covered_green_by and dt.datetime.fromisoformat(covered_green_by[sha]) - committed <= dt.timedelta(hours=2):
            green_2h += 1
        if any(is_code_path(p) for p in c["paths"]) and not c["beads"] and not c["is_merge"]:
            beadless += 1
            beadless_list.append(f"{sha[:9]} {c['subject'][:70]}")
        if declares_not_compiled(c["message"]):
            not_compiled += 1
            not_compiled_list.append(f"{sha[:9]} {c['author_email']} {c['subject'][:60]}")
        web_api += is_web_api_identity(c["author_email"])
    total = len(shas)
    return {
        "schema": SCHEMA_VERSION,
        "window": [since, until],
        "generated_at": now.isoformat(),
        "commits": total,
        "web_api_identity_commits": web_api,
        "percent_green_within_2h": round(100.0 * green_2h / total, 1) if total else None,
        "beadless_code_commits": beadless,
        "beadless_code_commit_list": beadless_list,
        "declares_not_compiled": not_compiled,
        "declares_not_compiled_list": not_compiled_list,
        "orphan_top_level_sources": orphan_count(until),
        **tracker_counts(issues_path, now),
        "reds_in_window": sorted({f"{r['lane']}@{r.get('culprit', r['sha'])[:9]}" for r in receipts if r["verdict"] == VERDICT_RED and r["sha"] in order}),
        "receipt_ledger": receipt_ledger(ledger_commits(since, until), receipts, now, owed_from_git),
        "lane_ages": lane_ages(receipts, lane_limits(periodic_rows(until, 1)), now, start),
        "first_run_ledger": first_run_ledger(added_test_targets(since, until), receipts),
        "stranded_alerts": stranded_alerts(shared_tree_state(), now),
        "duplicate_fixes": duplicate_fixes(*duplicate_fix_items()),
        "owner_decisions": [
            row
            for row in decision_ledger(recent_issues(issues_path, now=now), recent_commits(), now)
            if row["status"] in ("pending", "stale")
        ],
    }


def rotate(args: argparse.Namespace, now: dt.datetime) -> int:
    """Run the next `--count` default-feature integration targets at the head.

    Each run advances a cursor over every default target, so the whole suite runs
    in turn whatever the batches touch. Per-target results live in
    `state["rotation"]`, receipts in `rotation.jsonl`. A failing test is keyed by
    the target whose `Running` header pairs with its libtest block
    (classify_lane_output); a failure no picked target owns marks nothing green.

    `--feature-gated` walks instead the targets with code the test build compiles
    out (feature_rotation_rows), one feature set per run, in `state["rotation_features"]`.
    """
    state_path = args.state_dir / "state.json"
    state = load_state(state_path)
    if not args.no_fetch:
        git("fetch", "-q", "origin", check=False)
    head = git("rev-parse", args.until).strip()
    registry = cargo_test_registry(head)
    features: list[str] = []
    if args.feature_gated:
        lane_id = FEATURE_ROTATION_LANE
        rotation = state.setdefault("rotation_features", {"cursor": 0, "results": {}})
        manifest = manifest_at(head)
        build = test_build_features(
            manifest, lambda path: tomllib.loads(git("show", f"{head}:{path}/Cargo.toml", check=False) or "")
        )
        known = frozenset(manifest.get("features", {}))
        rows = feature_rotation_rows(registry, tree_sources(head, "tests/"), build, known)
        feature_set, picked, cursor = feature_rotation_pick(rows, rotation.get("cursor", 0), args.count)
        features, total = ["--features", feature_set], len(rows)
    else:
        lane_id = ROTATION_LANE
        rotation = state.setdefault("rotation", {"cursor": 0, "results": {}})
        names = default_test_targets(git("ls-tree", "--name-only", head, "tests/").split(), registry)
        picked, cursor = rotation_pick(names, rotation.get("cursor", 0), args.count)
        total = len(names)
    if not picked:
        # Nothing to run; a `cargo test` without `--test` would run the whole suite.
        json.dump({"lane": lane_id, "sha": head, "picked": [], "of": total}, sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    lane: dict[str, Any] = {
        "id": lane_id,
        "kind": "test",
        "argv": [*LEAN_TEST_ENV, "cargo", "test", "-j", str(args.jobs), "-p", "asupersync", "--no-fail-fast", *features]
        + [arg for name in picked for arg in ("--test", name)],
        "expected_targets": picked,
    }
    lane["display_command"] = " ".join(lane["argv"])
    args.state_dir.mkdir(parents=True, exist_ok=True)
    runner = rch_runner(str(args.state_dir / "target"), args.admission_attempts, args.admission_sleep, args.state_dir / "logs")
    text, code = runner(lane, head)
    outcome = classify_lane_output(text, code, lane)
    fold: dict[str, list[str]] = {"new_red": [], "healed": [], "not_run": []}
    if ran_to_the_end(outcome):
        fold = rotation_fold(rotation["results"], picked, outcome, head, now.isoformat())
        rotation["cursor"] = cursor
    filed: list[str] = []
    if args.file_beads and (fold["new_red"] or rotation.get("pending")):
        payload = rotation_payload(lane, head, outcome, fold["new_red"], rotation["results"]) if fold["new_red"] else None
        filed = rotation_file(payload, fold["new_red"], rotation, open_tracker_issues(), file_bead)
    receipt = {
        "schema": SCHEMA_VERSION,
        "recorded_at": now.isoformat(),
        "lane": lane_id,
        "sha": head,
        "picked": picked,
        "of": total,
        "filed_beads": filed,
        **fold,
        **{k: outcome[k] for k in ("verdict", "reason", "worker", "failing_targets", "first_error", "counts", "targets_seen", "targets")},
    }
    with open(args.state_dir / "rotation.jsonl", "a", encoding="utf-8") as handle:
        handle.write(json.dumps(receipt, sort_keys=True) + "\n")
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True))
    json.dump(receipt, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 1 if fold["new_red"] else 0


def tests_ran(text: str, client_exit: int, targets: list[str], filters: list[str], ignored: dict[str, int]) -> dict[str, Any]:
    """Did the one cargo command behind this log run what the calling gate names?

    Stricter than a watchdog lane: a target passes only with every selected test passed,
    exactly the declared number of tests ignored, and none filtered out unless the caller
    declares the name filters it passed to libtest. `lib` names unit tests, `doc` doctests.
    """
    lane = {"kind": "test", "expected_targets": targets, "lib_filters": filters if "lib" in targets else []}
    outcome = classify_lane_output(text, client_exit, lane)
    green = outcome["verdict"] == VERDICT_GREEN
    reason = outcome["reason"] + (f": {outcome['first_error']}" if outcome["first_error"] else "")
    if green and client_exit != 0:
        green, reason = False, f"the remote command passed but the caller saw exit {client_exit}"
    rows = []
    for name in targets:
        counts = outcome["targets"].get(name)
        row = {"target": name, **{key: (counts or {}).get(key, 0) for key in ("selected", "passed", "failed", "ignored", "filtered")}}
        # Beside a target that failed or ran nothing, one that did its part is not blamed.
        if not green and not (counts and counts["finished"] and row["passed"] and not row["failed"]):
            row["reason"] = reason
        elif counts is None:
            row["reason"] = "the log does not say which result block belongs to this target"
        elif row["ignored"] != (declared := ignored.get(name, sum(ignored.get(chosen, 0) for chosen in filters))):
            row["reason"] = f"{row['ignored']} tests ignored, {declared} declared"
        elif row["filtered"] and not filters:
            row["reason"] = f"{row['filtered']} tests filtered out, no filter declared"
        # One filter selected every test that ran; of several, one may have matched nothing.
        elif len(filters) > 1 and (empty := outcome["unexercised_filters"]):
            row["reason"] = "no test matches the filter " + ", ".join(empty)
        row["verdict"] = "fail" if "reason" in row else "pass"
        rows.append(row)
    passed = green and all(row["verdict"] == "pass" for row in rows)
    report = {
        "verdict": "pass" if passed else "fail",
        "reason": reason if not green else "; ".join(f"{row['target']}: {row['reason']}" for row in rows if "reason" in row),
        "worker": outcome["worker"],
        "remote_exit": outcome["remote_exit"],
        "targets": rows,
    }
    if filters and targets == ["lib"]:
        report["filters"] = filter_rows(text, client_exit, outcome, filters, ignored, reason)
        if passed and (blamed := [f"{row['filter']}: {row['reason']}" for row in report["filters"] if "reason" in row]):
            report.update(verdict="fail", reason="; ".join(blamed))
    return report


def filter_rows(
    text: str, client_exit: int, outcome: dict[str, Any], filters: list[str], ignored: dict[str, int], reason: str
) -> list[dict[str, Any]]:
    """What each name filter of one run of unit tests selected, for gates that share the run.

    Beside a filter that failed or matched nothing, one that did its part is not blamed. All
    are, when the run did not end or its log does not name every failed and every ignored
    test. Output of a test can cut the line of a passed one apart, which only lowers a count.
    The number of ignored tests counts for a filter that `ignored` names.
    """
    results: dict[str, str] = {}
    for line in ANSI_RE.sub("", text).splitlines():
        if (found := EXECUTED_TEST_RE.match(line.strip())) and results.get(found.group(1)) != "FAILED":
            results[found.group(1)] = found.group(2)
        elif found := IGNORED_TEST_RE.match(line.strip()):
            results[found.group(1)] = "ignored"
    total, lib = Counter(results.values()), outcome["targets"].get("lib")
    if not lib or not lib["finished"] or not (lib["failed"] or outcome["remote_exit"] == client_exit == 0):
        trouble = reason
    elif (total["FAILED"], total["ignored"]) != (lib["failed"], lib["ignored"]):
        trouble = "the log does not name every failed and every ignored test"
    else:
        trouble = ""
    rows = []
    for name in filters:
        chosen = {test: result for test, result in results.items() if name in test}
        count = Counter(chosen.values())
        row = {"filter": name, "passed": count["ok"], "failed": count["FAILED"], "ignored": count["ignored"]}
        if trouble:
            row["reason"] = trouble
        elif row["failed"]:
            row["reason"] = f"{row['failed']} failed: " + ", ".join(sorted(test for test, result in chosen.items() if result == "FAILED")[:3])
        elif not row["passed"]:
            row["reason"] = "no test passed" if row["ignored"] else "no test matches"
        elif row["ignored"] != ignored.get(name, row["ignored"]):
            row["reason"] = f"{row['ignored']} tests ignored, {ignored[name]} declared"
        row["verdict"] = "fail" if "reason" in row else "pass"
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="mode", required=True)
    for name in ("plan", "run"):
        p = sub.add_parser(name)
        p.add_argument("--since", help="exclusive start SHA; defaults to state.last_covered")
        p.add_argument("--until", default="origin/main")
        p.add_argument("--max-batch", type=int, default=25)
        p.add_argument("--jobs", type=int, default=4)
        p.add_argument("--with-all-features", action="store_true")
        p.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
        p.add_argument("--no-fetch", action="store_true", help="skip `git fetch origin` before planning")
        if name == "run":
            p.add_argument("--file-beads", action="store_true", help="file a P0 bead per newly red target set")
            p.add_argument("--post-receipts", action="store_true", help="comment the batch receipt on cited beads")
            p.add_argument("--admission-attempts", type=int, default=40)
            p.add_argument("--admission-sleep", type=int, default=90)
            p.add_argument("--parallel", type=int, default=2, help="head lanes run concurrently (RCH admits ~2-3 per project)")
            p.add_argument(
                "--ledger-since",
                help="record in state: rule-3 receipt escalation counts commits after this SHA (unset: no escalation)",
            )
            p.add_argument("--max-periodic", type=int, default=30, help="run at most N due periodic lanes; the next run takes the others")
            p.add_argument("--all-periodic", action="store_true", help="run every periodic lane, due or not, as before a release")
    e = sub.add_parser("evaluate")
    e.add_argument("--scenario", type=Path, required=True)
    s = sub.add_parser("summary")
    s.add_argument("--since", required=True)
    s.add_argument("--until", default="origin/main")
    s.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
    s.add_argument("--issues", type=Path, default=Path(".beads/issues.jsonl"))
    s.add_argument("--limits", action="store_true", help="exit 1 and name every lane whose newest receipt is missing or too old")
    s.add_argument("--limits-from", metavar="TIME", help="with --limits: also name every gap between two receipts since this ISO time")
    r = sub.add_parser("registration", help="feature-gated tests without matching required-features, and new public modules that nothing uses")
    r.add_argument("--root", type=Path, default=Path("."))
    o = sub.add_parser("rotate", help="run the next default-feature integration targets in turn (execution debt)")
    o.add_argument("--until", default="origin/main")
    o.add_argument("--count", type=int, default=25)
    o.add_argument("--jobs", type=int, default=2)
    o.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR)
    o.add_argument("--no-fetch", action="store_true", help="skip `git fetch origin` before selecting")
    o.add_argument("--file-beads", action="store_true", help="file a P1 bead per rotation run with new reds")
    o.add_argument(
        "--feature-gated",
        action="store_true",
        help="walk the targets with code the test build compiles out, one feature set per run",
    )
    o.add_argument("--admission-attempts", type=int, default=40)
    o.add_argument("--admission-sleep", type=int, default=90)
    t = sub.add_parser("tests-ran", help="for gate scripts: exit 0 only if the log of one remote cargo command shows every named target passing tests")
    t.add_argument("--log", type=Path, required=True)
    t.add_argument("--exit-code", type=int, required=True, help="exit code of the command that wrote the log")
    t.add_argument("--target", action="append", required=True, help="test target that must run; `lib` for unit tests, `doc` for doctests")
    t.add_argument("--filter", action="append", default=[], help="a name filter the command passed to libtest")
    t.add_argument("--ignored", action="append", default=[], metavar="NAME=N", help="declare that N tests of the target, or of the filter for `lib`, are ignored")
    args = parser.parse_args(argv)
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)

    if args.mode == "evaluate":
        scenario = json.loads(args.scenario.read_text())
        logs = scenario["lane_logs"]

        absent = {sha: set(names) for sha, names in scenario.get("absent_targets", {}).items()}
        runs: dict[tuple[str, str], int] = {}

        def fake_runner(lane: dict[str, Any], sha: str) -> tuple[str, int]:
            # Like cargo: asking for a target that does not exist at `sha` fails the invocation.
            argv = lane.get("argv", [])
            for index, arg in enumerate(argv[:-1]):
                if arg == "--test" and argv[index + 1] in absent.get(sha, set()):
                    name = argv[index + 1]
                    return f"error: no test target named `{name}` in `asupersync` package\n  Remote command finished: exit=101 in 1ms\n", 101
            entry = logs.get(lane["id"], {}).get(sha)
            if isinstance(entry, list):
                # Successive runs at one commit (a flaky target): one entry per run, the last repeats.
                count = runs.get((lane["id"], sha), 0)
                runs[(lane["id"], sha)] = count + 1
                entry = entry[min(count, len(entry) - 1)]
            if entry is None:
                return "", 103
            return entry["log"], entry.get("client_exit", 0)

        def fake_target_exists(sha: str, name: str) -> bool:
            return name not in absent.get(sha, set())

        for lane in scenario["plan"]["lanes"]:
            lane.setdefault("display_command", " ".join(lane.get("argv", [lane["id"]])))
        result = run_engine(
            scenario["plan"],
            fake_runner,
            scenario.get("state", {"known_reds": {}}),
            scenario.get("now", "2026-01-01T00:00:00+00:00"),
            None if scenario.get("disable_target_filter") else fake_target_exists,
            scenario.get("parallel", 1),
            scenario.get("open_issues", []),
        )
        if "periodic" in scenario:
            rows = [Periodic(**{**row, "argv": tuple(row["argv"]), "every": dt.timedelta(hours=row["every"])}) for row in scenario["periodic"]["rows"]]
            head, moment = scenario["plan"]["commits"][-1]["sha"], scenario["now"]
            limit = scenario["periodic"].get("limit")
            result["periodic"] = run_periodic(rows, fake_runner, result["state"], head, moment, limit, 1, scenario.get("open_issues", []))
            result["bead_heals"] += result["periodic"]["bead_heals"]
        # As in run mode: drop healed queued filings, then report heals (the br
        # calls are recorded, not executed).
        forget_healed_pending(result["state"], result["bead_heals"])
        heal_calls: list[list[str]] = []
        report_heals(result["bead_heals"], scenario.get("open_issues", []), lambda argv, **_: heal_calls.append(argv))
        result["heal_calls"] = heal_calls
        result["lane_lines"] = [lane_line(receipt) for receipt in result["receipts"]]
        probes = scenario.get("probes", {})
        result["probe_results"] = {
            "declares_not_compiled": [declares_not_compiled(m) for m in probes.get("declares_not_compiled", [])],
            "bead_ids": [bead_ids(m, set(probes["known_ids"]) if "known_ids" in probes else None) for m in probes.get("bead_ids", [])],
            "file_cfg_features": [list(file_cfg_features(s)) for s in probes.get("file_cfg_features", [])],
            "cfg_requirement": [requirement_json(cfg_requirement(e, frozenset(probes.get("defaults", [])))) for e in probes.get("cfg_requirement", [])],
            "module_tree": {
                path: [modpath, requirement_json(req)]
                for path, (modpath, req) in module_tree(
                    probes.get("module_tree", {}).get("sources", {}),
                    {root: TRUE for root in probes.get("module_tree", {}).get("roots", [])},
                    frozenset(probes.get("defaults", [])),
                ).items()
            },
            "lib_filter_for": [lib_filter_for(p) for p in probes.get("lib_filter_for", [])],
            "nothing_to_run": [nothing_to_run(source) for source in probes.get("nothing_to_run", [])],
            "touches_test_registration": [
                touches_test_registration(paths) for paths in probes.get("touches_test_registration", [])
            ],
            "touches_rustdoc": [touches_rustdoc(paths) for paths in probes.get("touches_rustdoc", [])],
            "guide_lanes": [
                guide_lanes(case["paths"], lambda path, sources=case["sources"]: sources.get(path, ""))
                for case in probes.get("guide_lanes", [])
            ],
            "rch_transport_retryable": [
                rch_transport_retryable(case["text"], case["code"], case["elapsed"])
                for case in probes.get("rch_transport_retryable", [])
            ],
            "is_worker_fault": [is_worker_fault(text) for text in probes.get("is_worker_fault", [])],
            "worker_side_no_evidence": [
                worker_side_no_evidence(classify_lane_output(case["text"], case["code"], case["lane"]))
                for case in probes.get("worker_side_no_evidence", [])
            ],
            "receipt_beads": [
                receipt_beads(case["commits"], case.get("posted_through"))
                for case in probes.get("receipt_beads", [])
            ],
            "feature_lanes": [
                feature_lanes(case["src_features"], case["test_features"], case["jobs"])
                for case in probes.get("feature_lanes", [])
            ],
            "zstd_fuzz_lanes": [
                zstd_fuzz_lanes(case["paths"], case["jobs"]) for case in probes.get("zstd_fuzz_lanes", [])
            ],
            "lib_all_lane": [lib_all_lane(case["jobs"], case["skips"]) for case in probes.get("lib_all_lane", [])],
            "feature_matrix": [
                {
                    "features": sorted(features := tomllib.loads(Path(root, "Cargo.toml").read_text())["features"]),
                    "rows": [[row.id, " ".join(row.argv)] for row in feature_matrix(list(features), 4)],
                    "exceptions": FEATURE_MATRIX_EXCEPTIONS,
                }
                for root in probes.get("feature_matrix", [])
            ],
            "bridge_matrix": [
                [[row.id, " ".join(row.argv)] for row in bridge_matrix(list(features), 4)] for features in probes.get("bridge_matrix", [])
            ],
            "lane_limits": {lane: hours(limit) for lane, limit in lane_limits(list(PERIODIC_LANES)).items()} if "lane_limits" in probes else {},
            "lane_ages": [
                lane_ages(
                    case["receipts"],
                    {lane: dt.timedelta(hours=limit) for lane, limit in case["limits"].items()},
                    dt.datetime.fromisoformat(case["now"]),
                    dt.datetime.fromisoformat(case["start"]) if case.get("start") else None,
                )
                for case in probes.get("lane_ages", [])
            ],
            "zstd_wasm_lanes": [
                zstd_wasm_lanes(case["paths"], case["jobs"]) for case in probes.get("zstd_wasm_lanes", [])
            ],
            "receipt_ledger": [receipt_ledger_probe(case) for case in probes.get("receipt_ledger", [])],
            "first_run_ledger": [first_run_ledger(case["added"], case["receipts"]) for case in probes.get("first_run_ledger", [])],
            "stranded_alerts": [stranded_alerts(case["tree"], dt.datetime.fromisoformat(case["now"])) for case in probes.get("stranded", [])],
            "duplicate_fixes": [duplicate_fixes(case["origin"], case["local"]) for case in probes.get("duplicate_fixes", [])],
            "diff_hunks": [diff_hunks(text) for text in probes.get("diff_hunks", [])],
            "target_root_paths": [
                target_root_paths(case["name"], case.get("registry", {})) for case in probes.get("target_root_paths", [])
            ],
            "decision_ledger": [
                decision_ledger(case["issues"], case["commits"], dt.datetime.fromisoformat(case["now"]))
                for case in probes.get("decision_ledger", [])
            ],
            "existing_bead_for": [
                existing_bead_for(case["new_targets"], case["open_issues"]) for case in probes.get("existing_bead_for", [])
            ],
            "file_or_queue": [file_or_queue_rounds(case) for case in probes.get("file_or_queue", [])],
            "select_batch": [
                select_batch(case["shas"], case["max_batch"], case["state"]) for case in probes.get("select_batch", [])
            ],
            "rotation": [rotation_probe(case) for case in probes.get("rotation", [])],
            "feature_rotation": [feature_rotation_probe(case) for case in probes.get("feature_rotation", [])],
        }
        json.dump(result, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0

    if args.mode == "summary":
        start = dt.datetime.fromisoformat(args.limits_from) if args.limits_from else None
        if start and not start.tzinfo:
            start = start.replace(tzinfo=dt.timezone.utc)
        report = summary(args.state_dir / "receipts.jsonl", args.since, args.until, args.issues, now, start)
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        ages = report["lane_ages"]
        for lane in ages["too_old"] if args.limits else []:
            print(f"{lane}: newest receipt {ages['lanes'][lane]['newest'] or 'missing'}, limit {ages['lanes'][lane]['limit_h']} h", file=sys.stderr)
        for gap in ages["gaps"] if args.limits else []:
            print(f"{gap['lane']}: no receipt for {gap['hours']} h, from {gap['from']} to {gap['to']}", file=sys.stderr)
        return 1 if args.limits and (ages["too_old"] or ages["gaps"]) else 0

    if args.mode == "registration":
        report = {
            **test_registration_census(args.root),
            "unused_modules": unused_module_census(args.root),
            "undocumented_modules": undocumented_module_census(args.root),
        }
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0

    if args.mode == "tests-ran":
        try:
            declared = {name: int(count) for name, _, count in (entry.partition("=") for entry in args.ignored)}
            text = args.log.read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError) as error:
            parser.error(str(error))
        if len(args.filter) > 1 and "lib" not in args.target:
            parser.error("several filters can be checked for `lib` only")
        report = tests_ran(text, args.exit_code, args.target, args.filter, declared)
        json.dump(report, sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        return 0 if report["verdict"] == "pass" else 1

    if args.mode == "rotate":
        return rotate(args, now)

    state_path = args.state_dir / "state.json"
    state = load_state(state_path)
    if not args.no_fetch:
        git("fetch", "-q", "origin", check=False)
    plan = make_plan(args.since, args.until, args.max_batch, args.jobs, args.with_all_features, state)
    head = git("rev-parse", args.until).strip()
    rows = periodic_rows(head, args.jobs)
    if args.mode == "plan":
        plan["periodic_due"] = [row.id for row in periodic_schedule(rows, state.get("periodic", {}), now)[0]]
        json.dump(plan, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    args.state_dir.mkdir(parents=True, exist_ok=True)
    if args.ledger_since:
        state["ledger_since"] = args.ledger_since
    runner = rch_runner(str(args.state_dir / "target"), args.admission_attempts, args.admission_sleep, args.state_dir / "logs")

    def record(result: dict[str, Any]) -> None:
        """Receipts, beads and state of one part of the run."""
        forget_healed_pending(state, result["bead_heals"])
        if args.file_beads:
            file_or_queue(result["bead_payloads"], state, open_tracker_issues(), file_bead)
            report_heals(result["bead_heals"], open_tracker_issues())
        with open(args.state_dir / "receipts.jsonl", "a", encoding="utf-8") as handle:
            for receipt in result["receipts"]:
                handle.write(json.dumps(receipt, sort_keys=True) + "\n")
                print(lane_line(receipt), file=sys.stderr)  # stdout is one JSON document
        state_path.write_text(json.dumps(state, indent=2, sort_keys=True))

    if plan["commits"]:
        result = run_engine(plan, runner, state, now.isoformat(), git_target_exists, args.parallel, tracker_issues_with_origin())
        if args.post_receipts:
            post_receipts(plan, result["receipts"], state.get("receipts_posted_through"))
            state["receipts_posted_through"] = plan["commits"][-1]["sha"]
        report = {"plan_flags": plan["flags"], "unmapped_paths": plan["unmapped_paths"], "owed_commits": plan["owed_commits"], **result}
    else:
        result = {"receipts": [], "bead_payloads": [], "bead_heals": []}
        report = {"schema": SCHEMA_VERSION, "status": "no new commits", "since": plan["since"]}
    record(result)
    report["receipt_escalations"] = escalate_overdue_receipts(state, args.state_dir / "receipts.jsonl", now, args.file_beads)
    state_path.write_text(json.dumps(state, indent=2, sort_keys=True))
    # After the batch, so that a long list of these never delays an answer to a commit.
    issues = tracker_issues_with_origin()
    periodic = run_periodic(rows, runner, state, head, now.isoformat(), args.max_periodic, args.parallel, issues, args.all_periodic)
    record(periodic)
    report["periodic"] = periodic
    json.dump(report, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 1 if any(r["verdict"] == VERDICT_RED for r in [*result["receipts"], *periodic["receipts"]]) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
