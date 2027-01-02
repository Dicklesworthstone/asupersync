# Integration Documentation: Architecture, API, Tutorials

This document consolidates the integration-facing documentation for Asupersync:
architecture overview, API reference orientation, and practical tutorials. It is
written for developers integrating the runtime or the RaptorQ stack into other
systems (including fastapi_rust).

Every Rust sample below is compiled as written, in the doctests of
`asupersync-tokio-compat` with its feature `full`. Unless the text beside a
sample says otherwise, it needs only the default features of `asupersync`. A
sample that would open a socket or read a file is compiled and not run.

## Quick Start (minimal)

```rust
use asupersync::Cx;
use asupersync::proc_macros::scope;
use asupersync::runtime::RuntimeBuilder;

fn main() -> Result<(), asupersync::Error> {
    let rt = RuntimeBuilder::current_thread().build()?;

    let answer = rt.block_on(async {
        // `block_on` installs the context of the root region.
        let cx = Cx::current().expect("block_on installs a context");

        // A task that is started in a scope belongs to that region, which
        // does not close before the task has ended.
        scope!(cx, {
            let mut task = cx
                .spawn_in(&scope, |task_cx| async move {
                    task_cx.trace("worker running");
                    42
                })
                .expect("start the worker");
            task.join(&cx).await.expect("the worker ends well")
        })
    });

    assert_eq!(answer, 42);
    Ok(())
}
```

Notes:
- The `scope!` macro is available in default builds; if you disable default
  features, re-enable `proc-macros`.
- `#[asupersync::main]` and `#[asupersync::test]` build the runtime for you and
  hand the root `&Cx` to an `async fn`.
- Take `Cx` as a parameter and pass it on. `Cx::for_request()` and
  `Cx::for_testing()` exist only with the feature `test-internals`.
- Use `Cx` and `Scope` for all effects: no ambient authority.
- A region closes to quiescence: all children complete and all finalizers run.
- Cancellation is a protocol (request -> drain -> finalize), not a silent drop.

---

## Tokio Migration Playbook

Use the native Asupersync modules first when your stack fits the built-in
runtime, HTTP, web, gRPC, or database surfaces. Reach for
`asupersync-tokio-compat` only at the boundary where a dependency is hard-wired
to Tokio or hyper runtime traits.

### Migration Readiness Planner

Before changing a brownfield project, run the read-only planner so the migration
starts from an inventory, proof-pack, semantic map, and operator phase plan
rather than from hand-maintained notes.

```bash
python3 scripts/migration_readiness_planner.py --list
python3 scripts/migration_readiness_planner.py --dry-run --scenario tokio-http-service
python3 scripts/migration_readiness_planner.py --execute --output-root "${TMPDIR:-/tmp}/asupersync_migration_planner_e2e"
python3 scripts/migration_readiness_planner.py --project-root /path/to/rust/project --output-root target/migration-readiness
```

The planner never mutates the scanned project. For a real project, read these
report fields first:

- `summary.final_verdict`: `ready`, `needs_quarantine`, or `blocked`
- `proof_pack.proof_commands`: remote-required cargo-tree checks such as
  `default-production-tokio-tree`, `metrics-production-tokio-tree`, and
  `fuzz-tokio-quarantine-tree`
- `semantic_map.recommendations`: Cx threading, region ownership,
  cancellation checkpoints, and capability narrowing work
- `operator_report.phase_plan`: six ordered phases that map inventory rows back
  to the migration playbook
- `operator_report.residual_risks`: rows that still need manual design review

<!-- MIGRATION-RECIPE-COMPILER:INTEGRATION-LINK -->

### Migration Recipe Compiler

Use `docs/migration_recipe_compiler.md` when planner findings need to become an
agent-readable implementation checklist. The checked contract at
`artifacts/migration_recipe_compiler_v1.json` maps Tokio, hyper, tonic, axum,
tower, and reqwest concepts to native Asupersync modules, proof lanes, compat
boundary policy, and no-destructive-edit rules. It is not an auto-porting
codemod; unresolved findings stay as owner beads or residual-risk rows.

Fixture recipes:

| Project shape | Planner scenario | Expected report path |
|---|---|---|
| Already native Asupersync crate | `native-clean` | `summary.final_verdict=ready`, native proof commands, no residual risk rows |
| Tokio HTTP service using axum/hyper/tower markers | `tokio-http-service` | `needs_quarantine`, semantic recommendations for region ownership, cancellation, and capability narrowing |
| Mixed native code with an explicit compat boundary | `mixed-compat-boundary` | `needs_quarantine`, compat rows mapped to `compat_boundary_ok` guidance |
| Malformed Cargo manifest | `malformed-workspace` | `blocked`, fail-closed manifest parse and inventory report reasons |
| Optional Tokio edge or transitive lockfile path | `feature-gated-tokio-edge` | quarantine rows plus proof commands that separate default, metrics, and fuzz graphs |
| Ambient env/fs authority plus alternate runtime | `blocked-ambient-authority-service` | `blocked`, hard-blocker classification and manual design risk rows |
| Parseable project with no runtime evidence | `zero-evidence-empty` | `blocked`, zero-runtime-surface and zero-semantic-recommendation reasons |

Use these fixtures as deterministic examples only. Real migration signoff still
comes from running `--project-root` against the target project and keeping the
no-Tokio production graph checks green for the core crate.

Compat crate feature gates and the entrypoints they expose:

| Feature | Use when | Entry points |
|---|---|---|
| `hyper-bridge` | Audited lower-level code needs hyper executor/timer/body traits; this is not a reqwest or tonic runtime | `hyper_bridge::AsupersyncExecutor`, `hyper_bridge::AsupersyncTimer`, `body_bridge` |
| `tokio-io` | A crate needs Tokio `AsyncRead` / `AsyncWrite` or hyper runtime I/O traits | `io::TokioIo<T>`, `io::AsupersyncIo<T>` |
| `tower-bridge` | You need to run tower middleware inside Asupersync or expose an Asupersync service to tower | `tower_bridge::FromTower<S>`, `tower_bridge::IntoTower<S>` |
| `full` | You need all three bridge families together | all of the above |

Rules of thumb:

- Prefer native `src/web/` and `src/grpc/` when you control the application
  surface. The compat crate is for interoperability, not for replacing
  Asupersync's `Cx`-first model.
- Keep `Cx` explicit across every boundary. The compat layer is designed so the
  call site still owns region lifetime, cancellation, and capability narrowing.
- Treat adapters as edge infrastructure. Do not add Tokio dependencies to the
  core `asupersync` crate or to examples that are meant to show the native
  runtime surface.
- The compat crate does not construct or enter a Tokio runtime. A dependency
  that calls `tokio::runtime::Handle::current()` or requires Tokio's reactor,
  timers, or task scheduler must stay in an independently owned Tokio island.

### Hyper runtime-trait components

When a client or server stack expects hyper runtime traits, wire three pieces:
an executor, a timer, and a compatible I/O wrapper.

```rust,no_run
use asupersync::Cx;
use asupersync::net::TcpStream;
use asupersync_tokio_compat::hyper_bridge::{AsupersyncExecutor, AsupersyncTimer};
use asupersync_tokio_compat::io::TokioIo;
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper::{Request, Response};
use std::convert::Infallible;

async fn answer(request: Request<Incoming>) -> Result<Response<String>, Infallible> {
    let path = request.uri().path();
    Ok(Response::new(format!("you asked for {path}")))
}

async fn serve_connection(cx: &Cx, stream: TcpStream) -> hyper::Result<()> {
    // Hyper starts tasks of its own. Started through `cx` they belong to the
    // caller's region, which waits for them and cancels them.
    let owner = cx.clone();
    let executor = AsupersyncExecutor::with_spawn_fn(move |task| {
        // A region that is closing refuses the task, and hyper sees it dropped.
        drop(owner.spawn(move |_cx| task));
    });

    http2::Builder::new(executor)
        .timer(AsupersyncTimer::new())
        .serve_connection(TokioIo::new(stream), service_fn(answer))
        .await
}
```

This needs the feature `hyper-bridge`, and `hyper` with its features `http2` and
`server`.

This is component wiring, not a complete client or server. It can support
audited lower-level hyper code whose needs are limited to these traits. It does
not make reqwest or tonic run without their required Tokio runtime context.

### tower and axum-style middleware stacks

Use `FromTower<S>` when you want to keep a tower middleware/service stack but
call it from Asupersync code with an explicit `&Cx`. Use `IntoTower<S>` when an
Asupersync service must be presented as a `tower::Service`.

```rust
use asupersync_tokio_compat::tower_bridge::FromTower;
use std::convert::Infallible;
use std::future::{Ready, ready};
use std::task::{Context, Poll};

/// Stands for your own stack: whatever `tower::ServiceBuilder` returns.
struct Length;

impl tower::Service<String> for Length {
    type Response = usize;
    type Error = Infallible;
    type Future = Ready<Result<usize, Infallible>>;

    fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: String) -> Self::Future {
        ready(Ok(request.len()))
    }
}

#[asupersync::main]
async fn main(cx: &asupersync::Cx) {
    let bridge = FromTower::new(Length);
    let length = bridge
        .call(cx, "hello".to_owned())
        .await
        .expect("the service answers");
    assert_eq!(length, 5);
}
```

This needs the feature `tower-bridge`.

This is the right bridge for a Tower service whose future is independently
runnable on the Asupersync executor. Audit middleware individually: the bridge
does not supply a Tokio runtime to `tower-http`, axum, or any other layer that
needs one. When migrating axum, keep the still-Tokio-dependent portion in an
owned Tokio island or move handlers and request state to Asupersync's native web
surface.

### Asupersync Cx polling-context and I/O shims

Some compatibility futures need Asupersync's current `Cx` while they are polled,
and some libraries need only Tokio I/O traits. Those are separate needs.

```rust
use asupersync_tokio_compat::runtime::with_tokio_context;
use tokio::sync::oneshot;

#[asupersync::main]
async fn main(cx: &asupersync::Cx) {
    // Tokio's channels need no Tokio runtime.
    let (sender, receiver) = oneshot::channel();
    sender.send(7).expect("the receiver is still there");

    // `None` means that `cx` was cancelled before the value came.
    let received = with_tokio_context(cx, move || async move { receiver.await.ok() }).await;
    assert_eq!(received.flatten(), Some(7));
}
```

`with_tokio_context` and `AsupersyncRuntime::new(&cx).enter(...)` keep `Cx`
installed while the wrapped code runs. They do not install a Tokio runtime and
do not make `tokio::runtime::Handle::current()` available. The I/O adapters let
you translate compatible stream traits in either direction:

- `TokioIo<T>`: Asupersync stream -> Tokio/hyper traits
- `AsupersyncIo<T>`: Tokio stream -> Asupersync traits

Use the narrowest bridge that satisfies the dependency. If a library only needs
I/O trait compatibility, do not also bring in the hyper or tower bridges.

### Suggested migration order

1. Replace top-level `tokio::spawn`, timers, and channels with native
   Asupersync equivalents in your application code.
2. Keep third-party Tokio-runtime-dependent crates and their independently
   owned Tokio runtime behind one explicit island boundary.
3. Migrate HTTP/web/gRPC surfaces to native Asupersync modules when practical,
   leaving only truly external crates on the compat path.
4. Re-run the no-Tokio production graph checks on the core crate once the
   boundary is in place:

```bash
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo tree -e normal -p asupersync -i tokio
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo tree -e normal -p asupersync --features metrics -i tokio
```

These commands should still print `warning: nothing to print.` The compat crate
is an opt-in satellite, not part of the default production graph.

---

## Wave2 Capability Smoke Recipes

These recipes are the public entry points for the promoted Wave2 capability
evidence lanes. They are intentionally small: each row names the capability, the
host context, the proof command, and the evidence artifact to inspect after the
command. Cargo-backed checks must run through `rch exec`; broker or browser
lanes must emit deterministic skip rows when their host prerequisites are not
available.

| Capability | Host context | Smoke command | Evidence |
|---|---|---|---|
| Remote transport lifecycle | remote worker | `bash scripts/run_remote_transport_lifecycle_evidence.sh --output-root ${TMPDIR:-/tmp}/wave2_remote_transport_examples` | `artifacts/wave2/remote_transport_lifecycle_evidence.json` |
| gRPC deadline + health conformance | native deterministic conformance | `bash scripts/run_grpc_deadline_health_conformance_evidence.sh --output-root ${TMPDIR:-/tmp}/wave2_grpc_examples` | `artifacts/wave2/conformance_grpc_deadline_health_evidence.json` |
| Actor mailbox + trace-event conformance | native deterministic conformance | `bash scripts/run_actor_trace_conformance_evidence.sh --output-root ${TMPDIR:-/tmp}/wave2_actor_trace_examples` | `artifacts/wave2/conformance_actor_mailbox_trace_event_evidence.json` |
| Massive-swarm capacity envelope | operator profile / large-host planning | `bash scripts/run_massive_swarm_capacity_envelope.sh --output-root ${TMPDIR:-/tmp}/wave2_capacity_examples` | `artifacts/wave2/massive_swarm_capacity_envelope_evidence.json` |
| Operator swarm profile diagnostics | operator diagnostics | `bash scripts/run_operator_swarm_profile_diagnostics.sh --output-root ${TMPDIR:-/tmp}/wave2_operator_examples` | `artifacts/wave2/operator_swarm_profile_diagnostics_evidence.json` |

Recipe rules:

- Keep `Cx` flow, region ownership, cancellation/drain/finalize, and no-ambient-runtime boundaries visible in any Rust example promoted from these recipes.
- Do not convert evidence artifacts into decorative demos; a row is public only when the command and artifact form a reproducible adoption path.
- Do not add Tokio, hyper, axum, reqwest, async-std, or smol dependencies to core runtime examples.
- If a capability is platform, broker, or formal-tooling gated, keep a stable `unsupported_reason`, fallback target, owner bead, and deterministic log row instead of silently skipping it.

The inventory and fail-closed contract for these recipes live in
`artifacts/wave2/capability_examples_smoke_recipes_evidence.json` and
`tests/wave2_capability_examples_contract.rs`.

## Wave2 Support-Matrix Reconciliation

The Wave2 docs support matrix is downstream of machine-checkable source
evidence, not tracker status. The canonical registry is
`artifacts/wave2_capability_evidence_registry_v1.json`; public docs reconcile
against that registry plus the lane-specific artifacts before a support class is
promoted.

Public support-class vocabulary used by the docs matrix:

| Support class | Meaning |
|---|---|
| `shipped` | Source, artifact, and command proof support the public claim without a feature-gate caveat |
| `feature-gated` | Shipped only when the named Cargo feature or host gate is enabled |
| `preview` | Public but explicitly not a stable blanket support promise |
| `lab/virtual-backed` | Proven through deterministic lab or virtual runtime evidence |
| `substrate-only` | Internal or lower-level substrate exists, but no public runtime lane is promoted |
| `broker/coordinator-only` | Host can coordinate bounded work but must not own a direct Browser Edition runtime |
| `deferred` | Tracked and intentionally not promoted yet |
| `unsupported` | The platform or runtime contract rules out the claim |
| `platform-scoped` | Support depends on an explicit OS, browser, or host prerequisite |

Reconciliation proof lives in
`artifacts/wave2/docs_support_matrix_reconciliation_evidence.json`,
`scripts/run_wave2_docs_support_matrix_reconciliation.sh`, and
`tests/wave2_docs_support_matrix_reconciliation_contract.rs`. The proof checks
README, Browser Edition docs, integration docs, formal proof posture, QPACK
support posture, conformance evidence, capability examples, and the Wave2
registry together so promoted rows have public markers and non-promoted rows
keep an explicit fallback, owner, residual risk, or unsupported reason.
The Wave2 signoff proof pack is represented by
`artifacts/wave2/wave2_signoff_proof_pack_evidence.json` and closes the
capability-completion proof-pack marker for promoted registry rows.

---

## Effect-Safe Context Wrappers

Framework integrations should wrap `Cx` to provide least-privilege access.

### HTTP (RequestRegion)

```rust
use asupersync::cx::cap::CapSet;
use asupersync::web::request_region::RequestContext;
use asupersync::web::{Response, StatusCode};

// In this order: spawn, time, randomness, I/O, remote work.
type RequestCaps = CapSet<true, true, false, false, false>;

fn handler(ctx: &RequestContext<'_>) -> Response {
    let cx = ctx.cx_narrow::<RequestCaps>();
    if cx.checkpoint().is_err() {
        return Response::empty(StatusCode::SERVICE_UNAVAILABLE);
    }
    // Tasks and timers are allowed; I/O and remote work are not exposed.
    cx.trace("request handled");
    Response::empty(StatusCode::OK)
}
```

`RequestRegion::run(handler)` calls it and catches a panic of the handler. It
opens no region: a task that the handler spawns can outlive the request. See
[Who owns a task that a handler starts](#who-owns-a-task-that-a-handler-starts).

For fully read-only handlers, use `ctx.cx_readonly()` to remove all gated APIs.

### gRPC (CallContextWithCx)

```rust
use asupersync::cx::cap::CapSet;
use asupersync::grpc::CallContext;

type GrpcCaps = CapSet<true, true, false, false, false>;

fn handle(call: &CallContext, cx: &asupersync::Cx) {
    let ctx = call.with_cx(cx);
    let cx = ctx.cx_narrow::<GrpcCaps>();
    cx.trace("handling request");
}
```

Use `CallContext::with_cx(&cx)` to construct the wrapper.

These wrappers are zero-cost type-level restrictions; they do not alter runtime
behavior, but they remove access to gated APIs at compile time.

---

## Architecture Overview

### Conceptual flow

```text
User Future
    -> Scope / Region
        -> Scheduler
            -> Cancellation + Obligations
                -> Trace / Lab Runtime
```

### Core invariants (recap)

- Structured concurrency: every task is owned by exactly one region.
- Region close implies quiescence: no live children, all finalizers done.
- Cancellation is a protocol: request -> drain -> finalize (idempotent).
- Losers are drained after races.
- No obligation leaks: permits/acks/leases must resolve.
- No ambient authority: effects flow through `Cx` and explicit capabilities.

### Obligation leak escalation policy

Obligation leaks are **always** marked as leaked, traced, and counted in metrics.
The escalation policy controls what happens after detection:

- **Lab runtime (default):** `LabConfig::panic_on_leak(true)` maps to
  `ObligationLeakResponse::Panic` — fail fast so tests surface leaks deterministically.
- **Production runtime (default):** `RuntimeConfig.obligation_leak_response = Log` —
  log the leak, emit trace + metrics, and continue (recovery by resolving the leak
  record so regions can quiesce).
- **Recovery-only mode:** `ObligationLeakResponse::Silent` — keep trace + metrics,
  suppress error logs for noisy environments.

Override via `RuntimeBuilder::obligation_leak_response(...)` or
`LabConfig::panic_on_leak(false)` when you need to adjust strictness.

### Module map (Phase 0/1)

- `cx/`: capability context and `Scope` API (entry point for effects)
- `runtime/`: scheduler and runtime state (`RuntimeBuilder`, `Runtime`)
- `cancel/`: cancellation protocol and propagation
- `obligation/`: linear obligations (permits/acks/leases)
- `combinator/`: join/race/timeout combinators
- `lab/`: deterministic runtime, oracles, trace capture
- `trace/` + `record/`: trace events and runtime records
- `types/`: identifiers, outcomes, budgets, policies, time
- `channel/`, `stream/`, `sync/`: cancel-correct primitives
- `transport/`: symbol transport traits and helpers
- `encoding/`, `decoding/`, `raptorq/`: RaptorQ pipelines
- `security/`, `observability/`: auth and structured tracing

### Protocol stack overview

- HTTP/1.1: `src/http/h1/` (codec + client/server helpers)
  - Tests: `tests/http_verification.rs`, fuzz targets `fuzz_http1_request` / `fuzz_http1_response`
- HTTP/2: `src/http/h2/` (frames, HPACK, streams, connection)
  - Tests: `tests/http_verification.rs`, fuzz targets `fuzz_http2_frame` / `fuzz_hpack_decode`
- gRPC: `src/grpc/` (framing, client/server, interceptors)
  - Tests: `tests/grpc_verification.rs`
- WebSocket: `src/net/websocket/` (handshake, frames, client/server)
  - Conformance tests: `tests/conformance/mod.rs` wires
    `websocket_extension_negotiation_rfc6455` and the directory-backed
    `websocket_rfc6455` suite for framing, masking, control-frame, close,
    error-handling, extension, and fragmentation coverage.
  - Runtime/e2e tests: `tests/e2e_websocket.rs` and `tests/e2e/websocket/`
  - Production HTTP/1 router/listener bridge:

    ```rust,no_run
    use asupersync::http::h1::Http1Listener;
    use asupersync::runtime::Runtime;
    use asupersync::web::websocket::WebSocketUpgrade;
    use asupersync::web::{FnHandler1, Router, get};

    #[asupersync::main]
    async fn main() -> std::io::Result<()> {
        let router = Router::new().route(
            "/ws",
            get(FnHandler1::<_, WebSocketUpgrade>::new(
                |upgrade: WebSocketUpgrade| {
                    upgrade
                        .allow_origins(["https://app.example.com"])
                        .on_upgrade(|cx, mut websocket| async move {
                            while let Ok(Some(message)) = websocket.recv(&cx).await {
                                if websocket.send(&cx, message).await.is_err() {
                                    break;
                                }
                            }
                        })
                },
            )),
        );
        let listener =
            Http1Listener::bind_upgradeable("127.0.0.1:8080", router.into_http1_handler()).await?;
        let runtime = Runtime::current_handle().expect("the entry macro built a runtime");
        let _stats = listener.run(&runtime).await?;
        Ok(())
    }
    ```

    `on_upgrade` is a request-scoped, one-shot ownership transfer. The listener
    validates and completely flushes the final `101`, then seeds any HTTP-codec
    read-ahead into the WebSocket decoder and runs the callback inline under the
    connection guard. Graceful drain cancels the callback `Cx`; force-close
    drops the callback and socket. Bare `101` responses close after flush but
    never transfer ownership, and a registered callback whose response is
    later mutated fails closed with `500`. The bridge is native HTTP/1 only;
    selected extensions currently return `501` rather than falsely negotiating
    `permessage-deflate`, and this path makes no HTTP/2 extended-CONNECT or
    automatic keepalive claim.
- HTTP/3: `src/http/h3_native.rs` (native frame/settings/control-stream and
  QPACK field-section primitives)
  - Default support is default static-only QPACK.
  - The opt-in dynamic QPACK field-section/table support is exposed through
    `H3QpackMode::DynamicTableAllowed` and `QpackContext`.
  - The opt-in dynamic QPACK instruction-stream state machine is exposed
    through `QpackInstructionStreamState`: callers register remote QPACK
    encoder/decoder unidirectional streams explicitly, feed instruction bytes
    outside HTTP/3 frame parsing, and use the bounded blocked-stream scheduler
    tied to `SETTINGS_QPACK_BLOCKED_STREAMS`.
  - QPACK string literals support Huffman encode/decode through the shared
    HPACK Huffman implementation.
  - QPACK encoder/decoder unidirectional stream types still reject HTTP/3 frame
    mapping; instruction processing is available only through the explicit
    QPACK instruction-stream API. This is not a claim of h3/quinn drop-in parity,
    default dynamic QPACK, or full QUIC deployment parity.
  - Support matrix: `artifacts/http3_qpack_support_matrix_v1.json`
- Web framework: `src/web/` (router, extractors, middleware, request-region
  wrappers, static files, sessions/cookies, security helpers, and SSE response
  formatting)
  - The current wave2 proof lane is `tests/e2e_web.rs`, including route/path
    extraction, middleware short-circuiting, panic recovery plus security
    headers, bounded SSE batch response formatting, and request-region panic
    isolation.
  - `Sse` serializes a finite list of events into one bounded
    `text/event-stream` body. Use it for small finite event responses.
  - `StreamingSse` is the long-lived form. It takes one event at a time from a
    `StreamingSseSource` and checks the request's `Cx` between events. A route
    returns it through `Http1StreamResponder::sse` (HTTP/2 and HTTP/3 have
    responders of their own); a server without a router uses
    `Http1StreamingServer::serve_sse`. The server owns the producer: it bounds
    the queued events, and a client that goes away cancels the source.
  - Docs and support matrices must keep finite bounded SSE batch responses apart
    from request-region-owned streaming SSE.

### Who owns a task that a handler starts

A handler can start a task with `Cx::current()` and `Cx::spawn`. When that task
ends depends on the method that runs the server.

| Server | Each request has its own region | The task goes into a region that outlives the request |
|---|---|---|
| HTTP/1 (`Http1Listener`) | the methods with `owned` in their name: `run_owned_in`, `run_tls_owned_in`, `run_produced_owned_in`, `run_streaming_owned_in`, `run_sse_owned_in` | `run`, `run_tls`, `run_produced`, `run_streaming`, `run_sse` (root region of the runtime), `run_in` (region of `cx`) |
| HTTP/1 and HTTP/2 on one port (`HttpAutoListener`) | `run_owned_in`, and HTTP/2 connections with every method | HTTP/1 connections with `run` and `run_in` |
| The same with streaming bodies (`HttpAutoStreamingListener`) | always | |
| HTTP/2 (`Http2Listener`) | every method except the one on the right | `run_produced` (region of the connection) |
| HTTP/3 (`NativeH3Listener`) | always | |
| gRPC (`Server`) | every `serve_` method except the one on the right | `serve_streaming_http2` (region of the connection) |

With a region of its own, the server sends the end of the response only after
the request's tasks have been cancelled and have ended, and after the
finalizers of the region have run. A task that ignores its cancellation holds
that request open. In the other column a task keeps running after the response,
and only the end of the outer region cancels it.

A handler that has to clean up without such a server can open a region itself
with `Cx::open_child_region`, spawn into it, and await `ChildRegion::close`.

### Testing reference

See `TESTING.md` for test categories, logging conventions, conformance suite usage,
and fuzzing instructions.

### wasm32 Guardrails

Browser-targeted compilation is explicitly gated to prevent accidental partial
builds with semantic holes:

- `target_arch = "wasm32"` requires exactly one canonical browser profile:
  - `wasm-browser-minimal`
  - `wasm-browser-dev`
  - `wasm-browser-prod`
  - `wasm-browser-deterministic`
- The following features are compile-time rejected on wasm32:
  - `cli`
  - `io-uring`
  - `tls`
  - `tls-native-roots`
  - `tls-webpki-roots`
  - `sqlite`
  - `postgres`
  - `mysql`
  - `kafka`

Profile composition rules:

- `wasm-browser-minimal` = `wasm-runtime` only (ABI/contract validation lane)
- `wasm-browser-dev` = `wasm-runtime + browser-io`
- `wasm-browser-prod` = `wasm-runtime + browser-io`
- `wasm-browser-deterministic` = `wasm-runtime + deterministic-mode + browser-trace`
- `native-runtime` is forbidden on wasm32 browser builds

Policy and deterministic dependency-audit profiles are documented in
`docs/wasm_dependency_audit_policy.md`.

Optimization-variant policy (`dev`/`canary`/`release`) is defined in
`.github/wasm_optimization_policy.json` and validated by
`scripts/check_wasm_optimization_policy.py`, which emits
`artifacts/wasm_optimization_pipeline_summary.json` for downstream perf/reliability
gates.

### WASM Workspace Slicing Matrix (WASM-02 / `asupersync-umelq.3.4`)

This matrix is the canonical slicing contract for browser compilation closure.
It defines what stays in the wasm browser core path vs what remains optional or
native-only.

| Slice | Browser status | Surface |
|---|---|---|
| Semantic core (required) | always-on in browser profiles | `types`, `record`, `cx`, `cancel`, `obligation`, `combinator`, `runtime` scheduler/cancellation core, `trace` core schema |
| Browser capability/runtime adapters | on for browser profiles that include I/O | `runtime::reactor::browser`, browser-facing I/O/time seams, wasm ABI boundary types |
| Deterministic diagnostics overlay | only in deterministic profile | `browser-trace`, deterministic replay-oriented trace hooks and artifact surfaces |
| Feature-gated optional adapters | off by default in browser profiles | `proc-macros`, `metrics`, `tracing-integration`, `tower`, `trace-compression`, `config-file`, `lock-metrics` |
| Native-only deferred slice | excluded from wasm32 builds | `fs`, `grpc`, `messaging`, `process`, `server`, `signal`, plus `tls`/`database`/`kafka` feature families |

Extraction and optionalization rules:

1. If a module requires native OS primitives (`libc`, `nix`, sockets, process/signal),
   it must stay behind `cfg(not(target_arch = "wasm32"))`.
2. Browser profiles must compile without enabling any deferred native surface.
3. New browser-path code must route effects through explicit capability seams; no
   ambient host access.
4. Changes to this matrix must be reflected in `Cargo.toml` feature closure and
   in `src/lib.rs` compile-time guardrails.

Deterministic validation bundle for this matrix:

```bash
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_wasm_docs cargo check --target wasm32-unknown-unknown \
  --no-default-features --features wasm-browser-minimal

rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_wasm_docs cargo check --target wasm32-unknown-unknown \
  --no-default-features --features wasm-browser-dev

rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_wasm_docs cargo check --target wasm32-unknown-unknown \
  --no-default-features --features wasm-browser-deterministic
```

Expected outcomes:

- each profile compiles in isolation,
- selecting multiple canonical profiles fails at compile time,
- native-only modules remain excluded from wasm32 closure.

### Browser Edition Documentation IA (WASM-15 / `asupersync-umelq.16.1`)

This section is the canonical information architecture and navigation contract
for Browser Edition docs. Downstream docs beads (`16.2`, `16.3`, `16.4`, `16.5`)
should extend this structure instead of inventing parallel navigation trees.

Primary user journeys:

1. First-use onboarding: install -> run a minimal browser workflow -> verify deterministic behavior.
2. Framework adoption: integrate into React/Next flows without breaking ownership/cancellation semantics.
3. Incident response: capture trace -> replay deterministically -> map findings to mitigation.
4. Security/perf hardening: verify authority boundaries, redaction posture, and budget thresholds.

Navigation top-level (required):

| Lane | Reader intent | Required doc surfaces | Exit criteria |
|---|---|---|---|
| `Concepts` | Understand guarantees and constraints before coding | Browser semantic contract, invariants, capability model, deferred-surface register | Reader can explain what is in-scope vs deferred and why |
| `Quickstart` | Get working minimal app fast | Install/profile selection, minimal code path, deterministic smoke validation | Reader can run one successful browser flow and verify expected output |
| `API + Profiles` | Choose correct runtime/profile/capability envelope | Feature profile matrix, capability wrappers, ABI/ownership boundaries | Reader can select a profile and avoid forbidden surfaces |
| `Framework Guides` | Implement in React/Next/vanilla | Framework-specific bootstrap + lifecycle + cancellation guidance | Reader can integrate without semantic violations |
| `Replay + Diagnostics` | Debug failures with deterministic evidence | Trace schema, replay workflow, artifact commands, failure taxonomy | Reader can reproduce a failure from provided artifacts |
| `Security + Performance` | Validate production-readiness gates | Threat model, policy checks, budgets, CI gates, waiver/escalation rules | Reader can execute gate checks and interpret failures |
| `Troubleshooting` | Recover from known failure patterns | Symptom -> cause -> command -> expected evidence mapping | Reader can resolve common failures without ad-hoc guesswork |

### Browser Runtime Support Boundary (DX Contract)

Browser Edition is **direct-runtime** only where the shipped package guards and
validation evidence explicitly say it is supported. All other environments are
**bridge-only** or out of scope; there is no automatic fallback from an
unsupported runtime into a partially functional direct-execution mode.

Support posture:

- direct runtime today: browser main thread with a real `window` +
  `document` environment and `WebAssembly` support, plus dedicated workers
  with `DedicatedWorkerGlobalScope` and `WebAssembly`
- bridge-only: Next.js server components, route handlers, edge runtimes, and
  other server-side render environments
- currently unsupported for direct runtime: Node.js-only contexts,
  service-worker browser contexts classified as broker/coordinator-only, and
  shared-worker browser contexts classified as broker/coordinator-only
- non-goals for browser runtime closure: native-only modules (`fs`, `process`,
  `signal`, `server`), native DB clients, and native transport surfaces

Documentation updates for Browser Edition should keep this boundary explicit and
must not imply automatic fallback from unsupported runtimes into partially
functional direct execution.

### Browser Support-Class Quick Reference

Use this table before debugging a Browser Edition report. The first question is
not "which package failed?" but "what support class does this runtime or
capability belong to right now?"

| Support class | What it means | Typical examples in the live tree | First operator action | Canonical reference |
|---|---|---|---|---|
| Direct-runtime supported | Shipped, package-guarded, and covered by Browser Edition evidence lanes | browser main thread, dedicated worker, React client tree, Next client component | keep runtime creation inside that browser boundary and debug the specific failing capability | `docs/WASM.md`, matrix below |
| Guarded direct-runtime support | Shipped only when explicit host or deployment prerequisites hold | `WebTransport` datagrams, browser-main-thread-only download helpers, `localStorage` substrate | check the prerequisite/denial reason first, then fall back to the documented safe lane instead of widening the support claim | `docs/WASM.md`, `docs/wasm_troubleshooting_compendium.md` |
| Guarded public browser boundary | Shipped public `@asupersync/browser` helpers over same-browser host APIs; not a new direct-runtime host lane | browser-native `MessageChannel` / `MessagePort` / `BroadcastChannel` helpers; WHATWG `ReadableStream` / `WritableStream` byte helpers | require the explicit browser-native capability token, inspect stable reason/error codes, and fall back to serialized app-boundary handoff when denied | `docs/WASM.md`, `artifacts/wave2/browser_native_message_and_stream_apis_evidence.json` |
| Broker/coordinator-only | The host may coordinate bounded work and durable handoff, but must not own a direct Browser Edition runtime | service-worker bounded broker registration and durable handoff; shared-worker bounded coordinator attach/detach/fallback | keep runtime creation out of service/shared-worker hosts; use the broker/coordinator helpers only for scoped registration, restartable work descriptors, per-client attach, detach cleanup, and handoff evidence | `docs/WASM.md`, `docs/wasm_service_worker_broker_contract.md`, `docs/wasm_shared_worker_tenancy_lifecycle_contract.md` |
| Direct-runtime feasible but not yet shipped | Real substrate exists, but there is no promoted public Browser Edition API/contract yet | Rust `AsyncRead` / `AsyncWrite` browser-core stream ABI | do not present it as public JS/TS SDK support; keep it on repo-internal validation lanes until promotion closes | `docs/WASM.md` |
| Bridge-only | Direct Browser Edition runtime execution is not allowed at that boundary; use serialization or an adapter seam instead | React SSR, Next server components, Next route handlers, Next edge runtime | move runtime creation back into a browser-owned boundary and cross the server/edge hop with serializable data only | matrix below, `docs/wasm_troubleshooting_compendium.md` |
| Impossible / unsupported | The browser security model or shipped package contract rules out direct Browser Edition runtime support | Node-only direct runtime, raw TCP/UDP, filesystem, process/signal, native DB clients | switch to native `asupersync` or an explicit bridge; do not add fake parity shims | `docs/WASM.md` |

The checked Browser Edition readiness matrix is
`artifacts/browser_edition_readiness_matrix_v1.json`, with the human review
table in `docs/browser_edition_readiness_matrix.md`. It extends the quick
reference above with Package ABI boundary, vanilla/Vite, Webpack, fixture,
rollback, freshness, and no-claim rows for release review.

### Browser-Native Messaging And Stream Helper Contract

The promoted browser-native support class is
`guarded-public-browser-boundary`. The public `@asupersync/browser` package
exports `detectBrowserNativeMessagingSupport()`,
`assertBrowserNativeMessagingSupport()`, `createBrowserMessageChannel()`,
`createBrowserMessagePort()`, `createBrowserBroadcastChannel()`,
`detectBrowserNativeStreamSupport()`, `assertBrowserNativeStreamSupport()`,
`createBrowserReadableStream()`, and `createBrowserWritableStream()`.

Messaging construction requires an explicit
`BrowserNativeMessagingCapability`; stream construction requires an explicit
`BrowserNativeStreamCapability`. Denials are intentionally stable:
`capability_not_granted`, `degraded_mode_denied`,
`ASUPERSYNC_BROWSER_NATIVE_MESSAGING_UNSUPPORTED`,
`ASUPERSYNC_BROWSER_NATIVE_MESSAGING_OPERATION_FAILED`,
`ASUPERSYNC_BROWSER_NATIVE_STREAM_UNSUPPORTED`, and
`ASUPERSYNC_BROWSER_NATIVE_STREAM_OPERATION_FAILED` are the operator-facing
markers. The proof artifact is
`artifacts/wave2/browser_native_message_and_stream_apis_evidence.json`, and the
maintained runner is `scripts/run_browser_native_message_stream_evidence.sh`.

These helpers are same-browser application-boundary wrappers. They do not imply
raw TCP/UDP/filesystem/process support, cross-origin federation,
service-worker or shared-worker direct-runtime support, or a public Rust
`AsyncRead` / `AsyncWrite` browser-core wasm ABI.

#### Bounded asynchronous message reception

`BrowserMessagePort.receiveStream()` and
`BrowserBroadcastChannel.receiveStream()` transfer reception to one exclusive
async iterator. This is useful for consumers that process messages at their own
pace and need a fixed bound on the SDK's retained message count:

```typescript
const messages = channel.port2.receiveStream({
  maxQueuedMessages: 64,
  signal: abortController.signal,
});

try {
  for await (const message of messages) {
    await processMessage(message);
  }
} finally {
  await messages.return();
}
```

The default queue limit is 64 messages; accepted limits are integers from 1 to
65,536. Messages delivered directly to a pending `next()` do not occupy the
queue. Overflow closes the endpoint and rejects the receiver with reason
`message_limit_exceeded`. The bound applies to messages retained by the SDK,
not payload bytes or the browser's internal event queue, and does not provide
producer backpressure.

An endpoint must have no registered message/error callbacks or undrained legacy
messages before reception is transferred. While the receiver owns it, legacy
callback registration, `takeMessages()`, a second receiver, and MessagePort
detach are rejected. Only one `next()` may be pending. Legacy callback and
polling behavior remains available on endpoints that have not opted in.
The SDK also refuses reception while another live helper wraps the same native
endpoint, and refuses creating another helper while a stream owns it. Callers
must manage any listeners installed directly on the raw endpoint. Custom
host-like endpoints must support `close()` and listener removal before they can
transfer ownership to a stream.

Iterator return (including `break` from `for await`) and endpoint close settle
pending reception and release listeners. AbortSignal cancellation and
`cancel()` reject pending reception and the receiver's `closed` promise;
`messageerror`, overflow, and failed host cleanup also reject with a typed
`BrowserMessageStreamError`. Its stable code is
`ASUPERSYNC_BROWSER_MESSAGE_STREAM_FAILED`, with a specific `reason` for each
failure. `cancel()` waits for cleanup, while `closed` records the terminal
receive outcome. The maintained native-host regressions are
`scripts/test_browser_message_streams.mjs`; real Chromium scenarios are in
`scripts/test_browser_message_streams_chromium.mjs`.

#### Region-owned message reception

`RegionHandle.receiveMessages(source, options)` admits the same bounded receiver
as an owned task in the region. It returns a `BrowserOutcome<BrowserMessageStream>`
and requires a `BrowserMessagePort` or `BrowserBroadcastChannel` that is ready
for exclusive reception:

```typescript
const scope = unwrapOutcome(runtime.enterScope("notifications"));
const messages = unwrapOutcome(scope.receiveMessages(channel.port2, {
  maxQueuedMessages: 64,
  signal: abortController.signal,
}));

try {
  for await (const notification of messages) {
    await processNotification(notification);
  }
} finally {
  unwrapOutcome(await scope.closeAsync());
}
```

Scope `closeAsync()` cancels and drains its own receivers and those in descendant
scopes. Runtime `closeAsync()` drains receivers throughout the runtime. Closing
an owner fences new receive admission, settles pending `next()` calls, clears
queued payloads, and releases endpoint listeners before accepting task
retirement. Stream `return()` and `closed` also wait for terminal publication.
Synchronous `close()` retains the existing ABI close rules and cleans owned
receivers after a successful close.

An unsuccessful host cleanup or task-terminal publication retains the owned
task for a subsequent `closeAsync()` retry. A publication refusal is reported
as `terminal_publication_failed`, and retry preserves the original terminal
outcome. These operations use the existing packaged task ABI; they do not claim
to dispatch a Rust future through the browser executor. Native-host tests
against the checked-in generated JS/WASM live in
`scripts/test_browser_message_regions_wasm.mjs`.

### Browser Environment Support Matrix

This matrix is the current shipped support posture for the JS/TS packages, not
an aspirational roadmap.

| Environment | Current posture | Direct runtime allowed | Canonical package surface | Shipped diagnostic contract | Required action |
|---|---|---|---|---|---|
| Browser main thread (`window` + `document` + `WebAssembly`) | supported | yes | `@asupersync/browser`, `@asupersync/react`, `@asupersync/next` client target | `reason = "supported"` | create runtime/scope handles here |
| Browser dedicated worker (`DedicatedWorkerGlobalScope` + `WebAssembly`) | supported | yes | `@asupersync/browser` | `reason = "supported"` | create runtime/scope handles inside a dedicated-worker bootstrap module |
| Browser service worker | broker/coordinator-only; direct runtime unsupported, bounded broker/handoff supported | no | `@asupersync/browser` service-worker broker helpers | `@asupersync/browser` reports `reason = "service_worker_not_yet_shipped"` and the Rust-side ladder maps the host to `service_worker_direct_runtime_not_shipped`; the package-level broker helpers expose `detectBrowserServiceWorkerBrokerSupport()` and `BrowserServiceWorkerBrokerStore` without widening that claim | keep runtime creation out of the service worker; use `registerBroker()`, `persistBrokerWork()`, and `persistDurableHandoff()` only for bounded broker registration/handoff per `docs/wasm_service_worker_broker_contract.md`, and validate the maintained browser-run fixture with `scripts/validate_service_worker_broker_consumer.sh` |
| Browser shared worker | broker/coordinator-only; direct runtime unsupported, bounded coordinator attach/detach/fallback supported | no | `@asupersync/browser` shared-worker coordinator helpers | Rust-side execution-ladder diagnostics pin `shared_worker_direct_runtime_not_shipped`; the JS/TS package still rejects the host for direct runtime, while the package-level helpers expose `detectBrowserSharedWorkerCoordinatorSupport()` and `createBrowserSharedWorkerCoordinatorSelection()` without widening that claim | keep runtime creation out of the shared-worker host itself; use the bounded coordinator attach/handshake/fallback helper from browser main-thread or dedicated-worker callers per `docs/wasm_shared_worker_tenancy_lifecycle_contract.md`, and validate the maintained browser-run fixture with `scripts/validate_shared_worker_consumer.sh` |
| React client-rendered tree in a browser | supported | yes | `@asupersync/react` | `assertReactRuntimeSupport()` returns success only when browser prerequisites are present | import and create runtime from client-rendered components only |
| React SSR / Node render path | bridge-only | no | `@asupersync/react` bridge-only usage only | `REACT_UNSUPPORTED_RUNTIME_CODE` with browser-derived reason/guidance | move runtime creation to the client tree and keep SSR on serialized data/bridge boundaries |
| Next.js client component | supported | yes | `@asupersync/next` with `target = "client"` | `assertNextRuntimeSupport("client")` succeeds only when browser prerequisites are present | import from client components only |
| Next.js server component / route handler | bridge-only | no | `@asupersync/next` bridge-only adapters | `NEXT_UNSUPPORTED_RUNTIME_CODE` with message `Direct Browser Edition runtime execution is unsupported in Next server runtimes.` | move runtime creation into a client component or browser-only module |
| Next.js edge runtime | bridge-only | no | `@asupersync/next` bridge-only adapters | `NEXT_UNSUPPORTED_RUNTIME_CODE` with `target = "edge"` | keep edge code on bridge-only adapters and do not call direct runtime APIs |
| Node.js CLI / tests / serverless code without DOM globals | unsupported for Browser Edition direct runtime | no | use native `asupersync` or explicit bridge code instead | browser/react guards surface `missing_global_this` or `unsupported_runtime_context` | switch to the native runtime lane or move Browser Edition code behind a browser-only entrypoint |

### Rust-Authored Browser Consumer Lane

The JS/TS packages are the shipped Browser Edition product. The Rust-authored
lane is narrower and should be treated as three separate workflows:

| Goal | Supported today | Canonical command / artifact | Evidence |
|---|---|---|---|
| Verify browser-safe semantic-core closure | Yes | `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_wasm_docs cargo check --target wasm32-unknown-unknown --no-default-features --features wasm-browser-<profile>` | root `Cargo.toml`, `src/lib.rs`, `tests/wasm_browser_feasibility_matrix.rs` |
| Maintain the Rust-side ABI/package boundary that feeds the JS/TS packages | Yes, for workspace contributors | `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_wasm_docs cargo check -p asupersync-browser-core --target wasm32-unknown-unknown --no-default-features --features dev`; touch `asupersync-wasm` only when you need to keep the retained scaffold honest | `asupersync-browser-core/` (canonical owner), `asupersync-wasm/` (retained non-canonical scaffold) |
| Use the maintained browser-facing Rust example the repository proves end-to-end | Yes, as an in-repo fixture workflow | `PATH=/usr/bin:$PATH bash scripts/validate_rust_browser_consumer.sh` | `tests/fixtures/rust-browser-consumer/`, `tests/wasm_rust_browser_example_contract.rs` |
| Construct Browser Edition runtimes directly from external Rust consumer code | Preview public lane | `RuntimeBuilder::browser()` for truthful lane negotiation and structured fail-closed diagnostics | `src/runtime/builder.rs`, `tests/fixtures/rust-browser-consumer/`, `tests/wasm_browser_feasibility_matrix.rs` |

Rules:

- Do not present `asupersync-browser-core` or `asupersync-wasm` as the public
  end-user Browser Edition SDK for Rust consumers.
- Treat `asupersync-browser-core` as the canonical owner of the shipped
  JS/WASM boundary and `asupersync-wasm` as retained non-canonical scaffold
  rather than a second live boundary.
- Do not imply external Rust `RuntimeBuilder` parity on `wasm32`; the public Rust browser lane is still a preview dispatcher-backed surface.
- `asupersync-j1xbon.4` refreshes that decision explicitly: the lane remains
  artifact-contract-backed preview, not stable external Rust Browser Edition
  API parity.
- If you need a shipped application-facing browser product surface today, start
  from `@asupersync/browser`, `@asupersync/react`, or `@asupersync/next`.
- If you need the truthful current Rust-authored workflow, use the maintained
  fixture and validation script rather than inventing a broader support claim.
- If you are debugging the preview Rust builder lane, inspect
  `selected_lane`, `host_role`, `reason_code`, `preferred_lane`, and
  `downgrade_order` before widening any support claim.

### Runtime Capability Requirements and Compatibility Guidance

Hard prerequisites enforced today by `detectBrowserRuntimeSupport(...)`:

- browser-like `globalThis`
- either `window` + `document` or a `DedicatedWorkerGlobalScope`
- `WebAssembly`

Capability snapshot fields emitted alongside unsupported-runtime diagnostics:

- `hasAbortController`
- `hasDocument`
- `hasFetch`
- `hasWebAssembly`
- `hasWebSocket`
- `hasWindow`

`AbortController`, `fetch`, and `WebSocket` are not currently hard gates for
basic runtime creation, but they are surfaced intentionally so feature-specific
failures can be explained without guesswork.

Shipped unsupported-runtime error contract:

| Package | Error code | Typical unsupported trigger | Correct fallback |
|---|---|---|---|
| `@asupersync/browser` | `ASUPERSYNC_BROWSER_UNSUPPORTED_RUNTIME` | missing `globalThis`, a supported browser host (`window`/`document` or dedicated worker), or `WebAssembly` | load the package from a browser main-thread entrypoint, a dedicated worker bootstrap module, or use a server/client bridge |
| `@asupersync/react` | `ASUPERSYNC_REACT_UNSUPPORTED_RUNTIME` | SSR or React usage outside a client-rendered browser tree | keep direct runtime creation inside the client tree |
| `@asupersync/next` | `ASUPERSYNC_NEXT_UNSUPPORTED_RUNTIME` | `target = "server"` / `target = "edge"` or missing browser prerequisites in client code | move runtime creation into a client component and keep server/edge code bridge-only |

Package-selection guidance:

- Use `@asupersync/browser` for browser-only modules that directly manage
  runtime, region, task, fetch, or websocket handles.
- Use `@asupersync/react` only inside client-rendered React trees; do not
  initialize Browser Edition during SSR.
- Use `@asupersync/next` only from client components for direct runtime
  behavior; server and edge code should exchange serializable data with a
  browser-owned runtime rather than carrying live handles across the boundary.

Non-goals and fail-closed guardrails:

- no automatic downgrade from unsupported server/edge/node contexts into hidden
  partial direct execution
- no transfer of live browser runtime handles (`BrowserRuntime`, region/task
  handles, cancellation tokens) across client/server boundaries
- no claim that service/shared-worker direct runtime or guarded parallel
  worker lanes are supported before their host contracts, package diagnostics,
  and validation lanes are promoted together
- no support promise for native-only modules or native database/transport
  surfaces in Browser Edition
- no documentation that suggests `@asupersync/next` server or edge code can
  safely call direct Browser Edition runtime constructors

### Troubleshooting Handoff By Support Class

Once you classify the failing surface, keep the recovery path aligned with that
class:

| If the surface is... | Do this next | Do not do this |
|---|---|---|
| Direct-runtime supported | stay in the current browser boundary, capture the emitted diagnostics, and follow the matching recipe in `docs/wasm_troubleshooting_compendium.md` | do not move runtime creation across boundaries just because one capability failed |
| Guarded direct-runtime support | verify the missing prerequisite or denial reason, then use the documented fallback (`WebSocket`, `fetch`, export handoff, etc.) | do not rewrite docs or package claims to make the guarded lane sound ambient |
| Guarded public browser boundary | require the matching `BrowserNativeMessagingCapability` or `BrowserNativeStreamCapability`, check `capability_not_granted` / `degraded_mode_denied` / `ASUPERSYNC_BROWSER_NATIVE_*` diagnostics, and fall back to serialized app-boundary handoff | do not treat same-browser helper wrappers as raw transports, cross-origin federation, process/filesystem access, service/shared-worker direct runtime, or Rust `AsyncRead` / `AsyncWrite` wasm ABI support |
| Direct-runtime feasible but not yet shipped | keep the behavior on a repo-internal fixture, app-boundary adapter, or explicit experimental lane until the public contract is promoted | do not present substrate existence as shipped SDK support |
| Bridge-only | move direct runtime creation into a browser main-thread or dedicated-worker entrypoint and keep the server/edge hop serialized | do not tunnel live Browser Edition handles across client/server boundaries |
| Impossible / unsupported | change runtime lane entirely: native `asupersync`, server-side bridge, or another explicit non-browser path | do not add hidden partial-runtime fallbacks or pretend the browser package can emulate native surfaces |

Browser Edition doc map (current canonical locations):

1. Concepts and architecture:
   - `PLAN_TO_BUILD_ASUPERSYNC_IN_WASM_FOR_USE_IN_BROWSERS.md`
   - `docs/wasm_api_surface_census.md`
2. Dependency/profile policy:
   - `docs/wasm_dependency_audit.md`
   - `docs/wasm_dependency_audit_policy.md`
3. Scheduler/time/cancellation semantics:
   - `docs/wasm_browser_scheduler_semantics.md`
   - `docs/wasm_cancellation_state_machine.md`
4. Security and hardening:
   - `docs/security_threat_model.md`
5. This integration guide:
   - `docs/integration.md` (entrypoint index + integration orientation)
6. Canonical framework examples:
   - `docs/wasm_canonical_examples.md`
7. Troubleshooting and diagnostics cookbook:
   - `docs/wasm_troubleshooting_compendium.md`
   - `docs/wasm_dx_error_taxonomy.md`
8. Rationale index and decision ledger:
   - `docs/wasm_rationale_index.md`
9. Pilot triage and roadmap assimilation:
   - `docs/wasm_pilot_feedback_triage_loop.md`
10. Browser quality evidence matrix contract:
   - `docs/wasm_evidence_matrix_contract.md`

Doc-drift verification hooks (required for Browser Edition doc changes):

1. Link integrity check:
   - ensure every Browser Edition section references at least one concrete artifact/test command.
2. Invariant coverage check:
   - docs must explicitly mention ownership/cancellation/obligation/quiescence impacts where relevant.
3. Profile closure check:
   - docs must not advertise forbidden wasm32 surfaces as supported.
4. Repro command check:
   - each troubleshooting or diagnostics flow must include a deterministic command path.
5. Diagnostic parity check:
   - unsupported-runtime guidance must reference shipped package error codes or support reasons, not invented terminology.

Recommended command bundle for doc validation workflows:

```bash
# Validate rust docs/test snippets and compile surfaces
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo check --all-targets

# Enforce lint quality on touched code/doc-adjacent surfaces
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo clippy --all-targets -- -D warnings

# Validate formatting contract
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo fmt --check

# Verify shipped browser package diagnostics and guidance strings
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo test --test wasm_js_exports_coverage_contract -- --nocapture
```

### Examples

Examples live in `examples/` and cover:

- Structured concurrency macros: `examples/macros_*.rs`
- Cancellation injection: `examples/cancellation_injection.rs`
- Chaos testing: `examples/chaos_testing.rs`
- Metrics dashboards: `examples/prometheus_metrics.rs`, `examples/grafana_dashboard.json`
- Browser canonical examples + replay commands: `docs/wasm_canonical_examples.md`

### Module dependency sketch (high level)

```text
Cx/Scope
  -> runtime (scheduler, tasks)
  -> cancel + obligation (protocol + linear tokens)
  -> combinator (join/race/timeout)

lab
  -> runtime
  -> trace

raptorq
  -> encoding/decoding
  -> transport
  -> security
  -> observability
```

### Runtime data flow (high level)

```text
Cx::scope or scope! macro
    -> Cx::spawn / Cx::spawn_in (runtime-wired) or Scope::spawn_registered (boot path)
        -> Runtime scheduler
            -> Task polls
                -> cx.checkpoint() (cancellation observation)
                -> Effects via capabilities (channels, io, time)
            -> Outcome aggregation
            -> Region close = quiescence
```

### Cancellation state machine

```text
Running
  -> CancelRequested
     -> Cancelling (drain)
        -> Finalizing (finalizers)
           -> Completed(Cancelled)
```

### Region lifecycle (conceptual)

```text
Open
  -> Closing (cancel requested or scope exit)
     -> Draining (children finish)
        -> Finalizing (finalizers run)
           -> Quiescent
```

### RaptorQ pipeline data flow

```text
RaptorQSender / RaptorQReceiver
    -> EncodingPipeline / DecodingPipeline
        -> SecurityContext (sign/verify)
            -> SymbolSink / SymbolStream (transport)
```

### RaptorQ configuration surface

`RaptorQConfig` is the top-level configuration for the RaptorQ pipeline. It
groups all tuning knobs and is validated via `RaptorQConfig::validate()` before
construction.

Key knobs by component:

- `EncodingConfig` (`RaptorQConfig::encoding`)
  - `repair_overhead`: repair factor (e.g., `1.05` = 5% extra symbols)
  - `max_block_size`: max bytes per source block
  - `symbol_size`: symbol size in bytes (typically 64–1024)
  - `encoding_parallelism` / `decoding_parallelism`
- `TransportConfig` (`RaptorQConfig::transport`)
  - `max_paths`, `health_check_interval`, `max_symbols_in_flight`
  - `path_strategy`: `RoundRobin | LatencyWeighted | Adaptive | Random`
- `ResourceConfig` (`RaptorQConfig::resources`)
  - `max_symbol_buffer_memory`, `symbol_pool_size`
  - `max_encoding_ops`, `max_decoding_ops`
- `TimeoutConfig` (`RaptorQConfig::timeouts`)
  - `default_timeout`, `encoding_timeout`, `decoding_timeout`
  - `path_timeout`, `quorum_timeout`
- `SecurityConfig` (`RaptorQConfig::security`)
  - `auth_mode`, `auth_key_seed`, `reject_unauthenticated`
  - `auth_key_seed` is deterministic test/replay configuration, not production
    key provisioning: its input contains at most 64 bits of entropy. Production
    integrations should inject a `SecurityContext` backed by 32 CSPRNG- or
    secret-manager-generated bytes rather than relying on the seed knob.

`RuntimeProfile::to_config()` provides baseline presets (`Development`,
`Testing`, `Staging`, `Production`, `HighThroughput`, `LowLatency`).

Note: `RaptorQReceiver` derives a `DecodingConfig` from `RaptorQConfig::encoding`
and uses defaults for the remaining decode knobs (`min_overhead`,
`max_buffered_symbols`, `block_timeout`). For fine-grained decode tuning, use
`DecodingPipeline` directly.

### RaptorQ builder example

```rust
use asupersync::Error;
use asupersync::config::RuntimeProfile;
use asupersync::raptorq::{
    RaptorQReceiver, RaptorQReceiverBuilder, RaptorQSender, RaptorQSenderBuilder,
};
use asupersync::transport::{SymbolSink, SymbolStream};

fn both_ends<W, R>(sink: W, stream: R) -> Result<(RaptorQSender<W>, RaptorQReceiver<R>), Error>
where
    W: SymbolSink + Unpin,
    R: SymbolStream + Unpin,
{
    let mut config = RuntimeProfile::Testing.to_config();
    config.encoding.symbol_size = 512;
    config.encoding.repair_overhead = 1.10;

    let sender = RaptorQSenderBuilder::new()
        .config(config.clone())
        .transport(sink)
        .build()?;
    let receiver = RaptorQReceiverBuilder::new()
        .config(config)
        .source(stream)
        .build()?;
    Ok((sender, receiver))
}
```

### RaptorQ RFC-6330-grade scope + determinism contract (spec)

This section is the internal spec for the RaptorQ pipeline. It replaces the
current Phase 0 LT/XOR shortcut and defines what "RFC-6330-grade" means for
Asupersync. Implementations should not require constant re-reading of external
standards; where we diverge, we must document it explicitly.

Scope (non-negotiable in full mode):
- Systematic transmission (source symbols first).
- Robust soliton LT layer for repair symbols.
- Deterministic precode (LDPC/HDPC-style constraints or equivalent).
- Deterministic inactivation decoding (peeling + sparse elimination).
- Proof-carrying decode trace artifact (bounded, deterministic).

Divergence ledger (explicit design decisions):
- Determinism is stricter than RFC 6330: all randomness is derived from explicit
  seeds and stable hashing; no ambient RNG or wall-clock.
- Proof artifact emission is required (additional constraint, not in RFC 6330).
- Phase 0 may allow XOR-only test mode, but full mode must use GF(256).

#### Determinism contract

Given:
- input bytes
- `ObjectId`
- `EncodingConfig` / `DecodingConfig`
- explicit seed(s) and policy knobs

Then the following are deterministic and reproducible:
- emitted `SymbolId` and symbol bytes
- degree selection and neighbor sets for repair symbols
- decoding decisions (pivot selection, inactivation set, row-op order)
- proof artifact bytes and final outcome

No ambient randomness and no time-based choices.

#### Seed derivation (canonical)

All pseudo-random decisions are derived from a stable hash of:

```text
seed = H(config_hash || object_id || sbn || esi || purpose_tag)
```

Where:
- `config_hash` is a stable hash of the encoding/decoding config
- `object_id`, `sbn`, `esi` are from `SymbolId`
- `purpose_tag` distinguishes degree selection vs neighbor selection vs pivoting

`H` is a fixed, documented hash function; changing it is a protocol-breaking change.

#### Encoder contract (per source block)

1. Segmentation + padding
   - Split bytes into `symbol_size` chunks.
   - Pad deterministically (zero pad + pad length recorded in `ObjectParams`).
   - Partition into source blocks with deterministic `K` per block.

2. Precode / intermediate symbols
   - Map `K` source symbols to `N >= K` intermediate symbols.
   - Precode structure is sparse, stable, and deterministic.
   - Precode parameters are explicit in config and recorded in proof metadata.

3. Systematic emission
   - Emit source symbols first (`ESI < K`), in deterministic order.

4. Repair symbol generation
   - Choose degree `d` via robust soliton distribution (configurable `c`, `delta`).
   - Select `d` neighbors deterministically using the derived seed.
   - Compute repair symbol as a linear combination over GF(256) (full mode).

Neighbor selection and equation construction must be reproducible given
`(object_id, sbn, esi, config_hash, seed)`.

#### Decoder contract (per source block)

1. Ingest
   - Track received symbols and IDs.
   - Reject duplicates deterministically with a precise `RejectReason`.

2. Peeling / belief propagation
   - Repeatedly solve degree-1 equations and substitute into others.
   - Deterministic processing order for the degree-1 queue.

3. Inactivation decoding
   - When peeling stalls, pick an inactivation set deterministically.
   - Perform deterministic elimination (stable row order + stable pivot choice).

4. Completion
   - Recover intermediate symbols, then source symbols.
   - Reassemble bytes and validate padding rule.

#### Proof-carrying decode trace artifact

For each decoded block, emit a compact artifact that allows offline verification:
- config hash + seeds + block sizing metadata
- equation inventory: symbol IDs + neighbor sets used
- elimination trace: pivots, inactivation choices, row ops (bounded)
- final outcome: success or `RejectReason`

The artifact must be:
- deterministic
- bounded in size (explicit caps)
- sufficient to reproduce decoder state transitions and explain failures

#### Proof Artifact Schema + Versioning + Bounds

Schema versioning:
- `PROOF_SCHEMA_VERSION` is a u8 on the artifact. A breaking schema change must bump it.
- Readers version-gate: unknown versions are rejected with a clear error.
- Forward-compat is allowed only for additive fields when the encoding supports it; unknown fields are ignored in that case.

Canonical serialization (for hashing):
- `DecodeProof::content_hash()` must use a deterministic hasher (`util::DetHasher`) and a fixed field order.

#### Proof artifact API surface

- `InactivationDecoder::decode_with_proof(...) -> Result<DecodeResultWithProof, (DecodeError, DecodeProof)>`
  returns a decode result plus a proof artifact (or a failure + proof).
- `DecodeProof::replay_and_verify(symbols)` replays and validates the artifact.
- `DecodeProof::content_hash()` provides a stable fingerprint for deduplication.

Example usage:

```rust
use asupersync::raptorq::decoder::{InactivationDecoder, ReceivedSymbol};
use asupersync::raptorq::systematic::SystematicEncoder;
use asupersync::types::ObjectId;

fn main() {
    let (k, symbol_size, seed) = (8, 32, 7);
    let source: Vec<Vec<u8>> = (1..=8).map(|byte| vec![byte; symbol_size]).collect();
    let encoder = SystematicEncoder::new(&source, symbol_size, seed).expect("valid parameters");
    let decoder = InactivationDecoder::new(k, symbol_size, seed);

    // The equations of the code itself, then what arrived: source symbol 0 is
    // lost, and repair symbols take its place.
    let mut received = decoder.constraint_symbols();
    for (esi, data) in (0..).zip(&source).skip(1) {
        let (columns, coefficients) = decoder.source_equation(esi);
        received.push(ReceivedSymbol {
            esi,
            is_source: true,
            columns,
            coefficients,
            data: data.clone(),
        });
    }
    let first_repair = u32::try_from(k).expect("a small block");
    let repairs = u32::try_from(decoder.params().l).expect("a small block");
    for esi in first_repair..first_repair + repairs {
        let (columns, coefficients) = decoder.repair_equation(esi).expect("a repair symbol");
        let data = encoder.repair_symbol(esi);
        received.push(ReceivedSymbol::repair(esi, columns, coefficients, data));
    }

    let object_id = ObjectId::new(0, 42);
    let source_block = 0;
    let proof = match decoder.decode_with_proof(&received, object_id, source_block) {
        Ok(decoded) => {
            assert_eq!(decoded.result.source, source);
            decoded.proof
        }
        // A failed decode has a proof as well.
        Err((error, _proof)) => panic!("the block has enough symbols: {error:?}"),
    };
    let _fingerprint = proof.content_hash();
    proof
        .replay_and_verify(&received)
        .expect("the proof holds for these symbols");
}
```
- Integer fields are serialized in little-endian fixed-width form.
- Vectors are serialized in recorded order with a length prefix.

Deterministic ordering requirements:
- `received.esis`, `peeling.solved_indices`, `elimination.inactive_cols`, and `elimination.pivot_events` must be recorded in deterministic order.
- Recommended: sort `esis` by ESI; record peel/inactivation/pivot events in stable row/col order used by the decoder.

Size bounds + truncation:
- `MAX_RECEIVED_SYMBOLS` and `MAX_PIVOT_EVENTS` are hard caps.
- When limits are exceeded, the artifact keeps the first N entries in the deterministic order and sets `truncated = true`.
- Counts (`total`, `solved`, `pivots`, `row_ops`) always reflect the full execution, not just the recorded prefix.

Schema fields (v1):
- `version`: u8 (`PROOF_SCHEMA_VERSION`)
- `config`: { `object_id`, `sbn`, `k`, `s`, `h`, `l`, `symbol_size`, `seed` }
- `received`: { `total`, `source_count`, `repair_count`, `esis[]`, `truncated` }
- `peeling`: { `solved`, `solved_indices[]`, `truncated` }
- `elimination`: { `inactivated`, `inactive_cols[]`, `pivots`, `pivot_events[]`, `row_ops`, `truncated` }
- `outcome`: `Success { symbols_recovered }` | `Failure { reason }`
- `reason`: `InsufficientSymbols { received, required }` | `SingularMatrix { row, attempted_cols[] }` | `SymbolSizeMismatch { expected, actual }`

### Formal Semantics (v4.0.0)

The canonical small-step semantics live in `asupersync_v4_formal_semantics.md` (project root; the in-`docs/` copy is now a redirect stub — see br-asupersync-4nw2lb)
and are tagged **v4.0.0**. This is the ground-truth model for regions, tasks,
obligations, cancellation, scheduler lanes, and trace equivalence. It is intended
to be mechanically translatable to TLA+/Lean/Coq without a rewrite.

### Proof-Impact Classification and Routing (Track-6 T6.3b)

Use this deterministic classification for runtime-facing changes:

| Class | Deterministic criteria | Required routing |
|------|-------------------------|------------------|
| `none` | Changes only in `docs/**`, `examples/**`, non-conformance test text artifacts, or comments/formatting with no behavior change | 1 maintainer review |
| `local` | Behavioral/code changes confined to one subsystem path (single `src/<subsystem>/**`) and no formal schema/refinement/conformance contract edits | Subsystem owner + 1 reviewer from same domain |
| `cross-cutting` | Any of: touches multiple subsystems, touches `src/cx/**`/`src/runtime/**`/`src/cancel/**`/`src/obligation/**`/`src/lab/**`/`src/trace/**`, touches `formal/lean/**` coverage artifacts, touches conformance/refinement contracts, or changes public API/trace schema | Runtime core owner + formal/refinement owner + conformance owner (all required) |

Module ownership routing map:

| Path prefix | Owner group |
|------------|-------------|
| `src/runtime/**`, `src/cx/**`, `src/cancel/**`, `src/obligation/**` | Runtime Core |
| `src/lab/**`, `src/trace/**`, `formal/lean/**`, `formal/lean/coverage/**` | Formal + Determinism |
| `conformance/**`, `tests/*conformance*`, `tests/*refinement*` | Conformance |
| `src/raptorq/**`, `src/encoding/**`, `src/decoding/**` | RaptorQ |
| `src/security/**`, `src/observability/**` | Security/Observability |

If multiple prefixes match, union all owner groups and treat as `cross-cutting`.

PR/review artifact requirement for critical modules:

```yaml
proof_impact:
  class: none|local|cross-cutting
  touched_paths:
    - <path>
  theorem_touchpoints:
    - <theorem/helper/witness id>
  refinement_mapping_touchpoints:
    - <runtime_state_refinement_map row id or constraint id>
  matched_routing_rules:
    - <rule id or sentence>
  owner_groups_required:
    - <group>
  reviewers_requested:
    - <reviewer/owner>
  conformance_touchpoints:
    - <test or suite name>
  refinement_or_schema_impact: none|yes
  evidence_commands:
    - rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo check --all-targets
    - rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo clippy --all-targets -- -D warnings
  review_artifact_location: <PR body section or attached artifact path>
```

Reviewers should reject PRs touching critical modules when this block is missing
or when `class` does not match touched paths.

Additional hard requirements for `local` and `cross-cutting` changes:
1. At least one `theorem_touchpoints` entry.
2. At least one `refinement_mapping_touchpoints` entry.
3. At least one executable entry under `conformance_touchpoints`.
4. `review_artifact_location` must point to where the completed declaration lives.

### Theorem-Assumption Guardrail Checklist (Track-6 T6.2a)

Use this checklist for reliability reviews and incident retrospectives when a
change touches runtime-critical behavior.

Assumption-class mapping:

| Assumption class | Guardrail checks (deterministic) | Primary evidence anchors |
|------------------|----------------------------------|---------------------------|
| Budget constraints | Deadline/poll/cost bounds remain monotone; no path relaxes child budget beyond parent meet | `Budget` semantics, region/scope budget propagation, timeout tests |
| Cancellation protocol | Request -> drain -> finalize ordering preserved; loser-drain behavior present for race paths; masked sections remain bounded | cancellation state machine, combinator race/join tests, cancel oracles |
| Region lifecycle | Region-close still implies quiescence; no child/task/finalizer leaks at close | region lifecycle invariants, quiescence oracles, close-regression tests |
| Obligation resolution | Every permit/ack/lease path resolves commit/abort; no unresolved obligation exits | obligation leak checks, obligation table metrics, leak/futurelock tests |

Deterministic review checklist (mark each as `pass`/`fail`/`n/a`):

1. `budget_monotonicity`: parent/child budget composition still uses tightening semantics.
2. `cancel_protocol_order`: cancellation order is request -> drain -> finalize in changed paths.
3. `race_loser_drain`: race/hedge paths still cancel and drain losers.
4. `region_quiescence`: changed region lifecycle paths preserve close => quiescence.
5. `obligation_totality`: changed reserve/commit/abort paths remain total (no silent drop).
6. `determinism_surface`: no ambient randomness/time introduced in changed paths.
7. `evidence_commands`: commands and artifacts recorded for reproduction.

Reliability workflow tie-in:

1. During review: attach the checklist in the PR under `proof_guardrails`.
2. During incident triage: map symptom to one assumption class first, then verify corresponding guardrails/evidence.
3. During postmortem: record failed checklist items and link the exact code/test artifacts.

Guardrail-gap escalation rule:
- Any `fail` item without an immediate fix must create a blocker bead (prefix: `[GUARDRAIL-GAP]`) before merge/sign-off.
- Blocker bead must include: impacted assumption class, violated checklist item, reproducible command/artifact, and owner.

Reliability triage classification contract (Track-6 T6):

- Canonical machine-readable source: `formal/lean/coverage/invariant_theorem_test_link_map.json` under `reliability_hardening_contract`.
- Required assumption classes: `budget_constraints`, `cancellation_protocol`, `region_lifecycle`, `obligation_resolution`.
- Each class maps to:
  - linked invariants (`inv.*` IDs),
  - deterministic checklist IDs from this section,
  - conformance artifacts/tests,
  - governance cadence IDs (`weekly`, `phase-exit`),
  - explicit `failure_policy` (`fail-fast` or `fail-safe`) with rationale.

Canonical incident triage flow (must be followed in order):
1. `classify_assumption`: select one assumption class + severity (`sev1|sev2|sev3`).
2. `verify_guardrails`: run class-specific checklist + conformance artifacts.
3. `route_disposition`: apply class policy (`fail-fast` or `fail-safe`) and assign mitigation owner.
4. `governance_escalation`: open/update blocker bead and record governance thread/sign-off status.

Incident forensics playbook (asupersync-umelq.12.5):
- Canonical operator guidance: `docs/replay-debugging.md` ->
  `WASM Incident Forensics Playbook (asupersync-umelq.12.5)`.
- Deterministic drill command:
  `bash ./scripts/run_all_e2e.sh --suite wasm-incident-forensics`
- Contract drift gate:
  `python3 ./scripts/check_incident_forensics_playbook.py`

Governance integration requirement:
- Every unresolved reliability guardrail failure must be reviewed on the same cadence IDs used by the refinement reporting contract in `formal/lean/coverage/runtime_state_refinement_map.json` (`reporting_and_signoff_contract.report_cadence`).

### Proof-Safe Hot-Path Refactor Checklist (Track-6 T6.1b)

Use this checklist for performance-oriented refactors that touch hot paths in:
- `src/runtime/scheduler/**`
- `src/cancel/**`
- `src/obligation/**`
- `src/runtime/task_table.rs` and `src/runtime/sharded_state.rs`

Deterministic checklist (mark each item `pass`/`fail`/`n/a`):

1. `scheduler_lane_contract`: cancel > timed > ready dispatch ordering preserved, including fairness bounds for cancel streaks.
2. `lock_order_contract`: lock acquisition still follows `E(Config) -> D(Instrumentation) -> B(Regions) -> A(Tasks) -> C(Obligations)`.
3. `cancel_protocol_contract`: request -> drain -> finalize ordering remains intact in modified paths.
4. `obligation_contract`: reserve/commit/abort pathways remain total, and no new leak/futurelock surface is introduced.
5. `determinism_contract`: no ambient time/randomness or non-deterministic iteration is introduced on hot paths.
6. `theorem_anchor_contract`: touched behavior is mapped to `formal/lean/coverage/runtime_state_refinement_map.json` and invariant witnesses in `formal/lean/coverage/invariant_theorem_test_link_map.json`.
7. `conformance_contract`: executable checks tied to touched constraints are run and recorded.

Required evidence commands for checklist completion:

```bash
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo check --all-targets
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo clippy --all-targets -- -D warnings
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo test --test refinement_conformance -- --nocapture
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo test --test lean_invariant_theorem_test_link_map -- --nocapture
```

Performance-change review evidence example (bd-2pja4):

```yaml
proof_safe_hot_path_review:
  bead: bd-2pja4
  review_scope:
    - scheduler dispatch fast-path
    - cancellation drain behavior
    - obligation discharge paths
  checklist:
    scheduler_lane_contract: pass
    lock_order_contract: pass
    cancel_protocol_contract: pass
    obligation_contract: pass
    determinism_contract: pass
    theorem_anchor_contract: pass
    conformance_contract: pass
  theorem_artifacts:
    - formal/lean/coverage/runtime_state_refinement_map.json
    - formal/lean/coverage/invariant_theorem_test_link_map.json
  conformance_evidence:
    - tests/refinement_conformance.rs
    - tests/lean_invariant_theorem_test_link_map.rs
```

### Optimization Constraint Sheet (Track-6 T6.1a / bd-3fooi)

Use these constraint IDs in optimization-task design notes and reviews.
Each constraint is proof-linked and has an explicit detection path.

| Constraint ID | Derived from (proof/invariant anchor) | Actionable engineering rule | Detection path |
|---------------|----------------------------------------|-----------------------------|----------------|
| `OPT-LOCK-001` | `inv.structured_concurrency.single_owner`, lock-order assumptions in `formal/lean/coverage/runtime_state_refinement_map.json` | Do not introduce new lock acquisition orderings; all multi-lock paths must preserve `E -> D -> B -> A -> C`. | Debug lock-order assertions + scheduler/runtime contention tests |
| `OPT-CANCEL-001` | `inv.cancel.protocol`, cancel-phase witnesses in `src/types/cancel.rs` | Optimizations may not collapse or reorder `request -> drain -> finalize`; cancellation-phase transitions must stay monotone. | `tests/refinement_conformance.rs` cancellation cases |
| `OPT-CANCEL-002` | `inv.race.losers_drained` | Any race/hedge fast path must still cancel and fully drain losers before completion is reported. | race/refinement conformance checks + trace replay assertions |
| `OPT-OBL-001` | `inv.obligation.no_leaks`, obligation theorem map in `formal/lean/coverage/invariant_theorem_test_link_map.json` | Never optimize by bypassing reserve/commit/abort boundaries; obligation resolution must remain total. | obligation leak/futurelock tests + invariant link-map tests |
| `OPT-DET-001` | deterministic replay assumptions in `formal/lean/coverage/runtime_state_refinement_map.json` | No ambient wall-clock or entropy on hot paths; use capability-provided time/randomness only. | replay/refinement tests + deterministic trace fingerprint checks |
| `OPT-HOT-001` | refinement obligations for scheduler/task hot paths | Micro-optimizations (allocation removal, queue reshaping, lock sharding) are allowed only when they preserve all above constraints. | checklist completion + required evidence command bundle |

Constraint usage rule for performance work:

1. Every performance bead touching the listed hot paths must include cited constraint IDs (`OPT-*`) in its notes/review payload.
2. A missing constraint citation is treated as an incomplete proof-impact review.
3. Any violated constraint requires a blocker bead before merge/sign-off.

### Proof-Guided Performance Opportunity Map (Track-6 support / bd-3cp69)

Use this map to choose optimization work that stays inside theorem-backed safety
envelopes.

Prioritization rubric:

| Priority band | Expected impact | Proof coverage confidence | Risk class |
|---------------|-----------------|---------------------------|------------|
| `P0` | High (hot path, multi-workload benefit) | High | Medium |
| `P1` | Medium/high | High or medium | Medium |
| `P2` | Medium | Medium | Medium/high |
| `P3` | Low/uncertain | Low | High |

Opportunity map:

| Opportunity ID | Target surface | Expected impact | Allowed transformations | Prohibited transformations | Required conformance checks | Theorem / invariant anchors | Risk class |
|----------------|----------------|-----------------|-------------------------|----------------------------|-----------------------------|-----------------------------|------------|
| `PG-OPT-001` | `src/runtime/scheduler/**` dispatch fast path | Lower scheduler overhead and better tail latency under mixed ready/cancel load | queue layout tuning, branch elimination, cache-local metadata packing, lock-contention reduction that preserves lock order | changing cancel > timed > ready lane semantics, reordering multi-lock acquisition (`E -> D -> B -> A -> C`) | `tests/refinement_conformance.rs` scheduler/cancel cases; deterministic replay checks | `OPT-LOCK-001`, `OPT-CANCEL-001`, `OPT-DET-001`; `formal/lean/coverage/runtime_state_refinement_map.json` | Medium |
| `PG-OPT-002` | `src/cancel/**` + race/hedge combinator hot paths | Reduced cancellation-path latency and loser-drain overhead | reduce allocations on cancel/drain path, streamline witness construction, deduplicate wake/drain bookkeeping | collapsing request -> drain -> finalize phases, reporting completion before loser drain | race/hedge conformance cases; cancel protocol assertions in refinement suite | `OPT-CANCEL-001`, `OPT-CANCEL-002`; `formal/lean/coverage/invariant_theorem_test_link_map.json` | Medium |
| `PG-OPT-003` | `src/obligation/**`, `src/runtime/obligation_table.rs` | Lower obligation bookkeeping overhead in high-concurrency workflows | data-structure reshaping, indexed lookup improvements, lock-scoping reductions that preserve lifecycle semantics | bypassing reserve/commit/abort boundaries, deferred or best-effort obligation resolution | obligation leak/futurelock tests; invariant link-map checks | `OPT-OBL-001`, `OPT-DET-001`; `formal/lean/coverage/invariant_theorem_test_link_map.json` | Medium/high |
| `PG-OPT-004` | `src/runtime/task_table.rs`, `src/runtime/sharded_state.rs` | Better throughput via cache-local table operations and reduced contention | table compaction/locality improvements, sharding refinements with unchanged ownership semantics | introducing cross-shard ownership ambiguity, non-deterministic iteration order in state transitions | task/region lifecycle conformance checks; deterministic trace fingerprint checks | `OPT-HOT-001`, `OPT-LOCK-001`, `OPT-DET-001`; `formal/lean/coverage/runtime_state_refinement_map.json` | Medium |

Optimization-envelope template (required in performance beads):

```yaml
proof_guided_optimization:
  opportunity_id: PG-OPT-###
  expected_impact: high|medium|low
  risk_class: low|medium|high
  allowed_transformations:
    - <change type>
  prohibited_transformations:
    - <must not change>
  theorem_links:
    - <OPT-* constraint id>
    - <coverage artifact path>
  required_checks:
    - rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo check --all-targets
    - rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo clippy --all-targets -- -D warnings
    - rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo test --test refinement_conformance -- --nocapture
  evidence:
    metrics_before: <artifact/link>
    metrics_after: <artifact/link>
    determinism_proof: <artifact/link>
```

Use this map as the default intake filter for Track-6 performance candidates:
- If a candidate cannot be mapped to one `PG-OPT-*` envelope with explicit
  theorem linkage, do not start implementation.
- If a candidate violates any prohibited transformation, create a blocker bead
  first and route through proof-impact review.

---

## API Reference Orientation

Asupersync exposes a small, capability-focused public API. The canonical list of
public items lives in `src/lib.rs` re-exports. Use `cargo doc --no-deps` for full
rustdoc output.

### Core types

- `Cx`, `Scope`: capability context and region-scoped API
- `Outcome`, `OutcomeError`, `CancelKind`, `CancelReason`, `Severity`
- `Budget`, `Time`, `Policy`
- `RegionId`, `TaskId`, `ObligationId`

### Runtime

- `runtime::RuntimeBuilder`: build and configure runtimes
- `runtime::Runtime`: runtime handle (`block_on`)

### Cancellation + obligations

- `cancel/`: cancellation protocol and propagation
- `obligation/`: linear obligations (permits/acks/leases)

### Combinators

- `combinator/`: join, race, timeout, hedge, quorum, pipeline patterns

### Lab runtime + oracles

- `LabRuntime`, `LabConfig`: deterministic testing
- `lab` oracles: quiescence, obligation leak, trace checks

### RaptorQ integration

- `RaptorQConfig` + `EncodingConfig` + `DecodingConfig`
- `RaptorQSenderBuilder`, `RaptorQReceiverBuilder`
- `RaptorQSender`, `RaptorQReceiver`, `SendOutcome`, `ReceiveOutcome`

### Transport + security + observability

- `transport::SymbolSink` / `transport::SymbolStream`
- `security::SecurityContext` for signing/verifying symbols
- `Cx::trace` + `observability::Metrics` for structured telemetry

### Spork (OTP Mental Model on Asupersync)

Spork is the OTP-style library layer on top of Asupersync's core invariants:
structured concurrency, explicit cancellation, obligation linearity, and
deterministic lab execution.

Think of Spork as:
- OTP ergonomics (supervision, naming, call/cast, link/monitor)
- mapped onto region ownership and outcome semantics
- with deterministic replay/debugging as a first-class feature

#### OTP -> Asupersync Mapping

| OTP concept | Spork / Asupersync mapping |
|------------|-----------------------------|
| Process | Region-owned task/actor (never detached) |
| Supervisor | Compiled restart topology over regions |
| Link | When either linked task ends abnormally, the other one is cancelled |
| Monitor + DOWN | Observation channel with deterministic ordering |
| Registry | Name leases that are committed or aborted. `TrackedNameRegistry` leases are runtime obligations; a raw `NameRegistry` lease panics when dropped unresolved |
| call/cast | Request-response vs fire-and-forget mailbox flows |

#### Capability Wiring Patterns (No Globals)

Spork is capability-driven: if you cannot reach it from `Cx` (or a handle derived
from `Cx`), you do not have authority to use it. This keeps the runtime free of
ambient singletons and makes lab execution deterministic and replayable.

Patterns:

- **Registry injection (capability-scoped naming)**:
  - Construct a shared registry, pass its handle into your app spec, and give the
    registry itself to the children that register names.
  - All child contexts spawned by the app inherit the same registry handle. The
    handle only marks that a registry is present (`Cx::registry_handle()`); it
    has no lookup or registration methods.

  ```rust
  use asupersync::cx::{RegistryCap, RegistryHandle};
  use asupersync::spork::prelude::{AppSpec, ChildSpec};
  use std::sync::Arc;

  /// `registry` is an `Arc<parking_lot::Mutex<NameRegistry>>`; `child` owns a
  /// clone of it and registers its name there.
  fn app(registry: Arc<dyn RegistryCap>, child: ChildSpec) -> AppSpec {
      AppSpec::new("my_app")
          .with_registry(RegistryHandle::new(registry))
          .child(child)
  }
  ```

  `examples/spork_minimal_supervised_app.rs` is a complete program.

- **Remote spawning (explicit distributed authority)**:
  - Attach a `RemoteCap` to the root `Cx` (tests) or configure it via your runtime
    boundary.
  - Child scopes inherit the capability, so code does not reach for globals.

  ```rust
  use asupersync::Cx;
  use asupersync::remote::{NodeId, RemoteCap};

  fn with_remote_authority(cx: &Cx) -> Cx {
      cx.clone()
          .with_remote_cap(RemoteCap::new().with_local_node(NodeId::new("origin-a")))
  }
  ```

- **Trace / evidence plumbing (observability as a capability)**:
  - Use `Cx::trace` (structured) rather than stdout/stderr.
  - In the lab runtime, traces are collected into replayable buffers and child
    tasks inherit the trace context automatically.

- **Lab vs prod driver selection (determinism boundary)**:
  - Use `lab::LabRuntime` for deterministic schedule exploration and oracle checks.
  - Use `runtime::RuntimeBuilder` for production configuration (drivers, pools,
    observability exporters).

#### Failure and Outcome Semantics

Spork uses Asupersync's four-valued outcome lattice:

```text
Ok < Err < Cancelled < Panicked
```

Key rule: failed executions are immutable facts in traces. Recovery is modeled
by starting new executions, not rewriting old outcomes.

Practical implications:
- `Err` may restart (policy + budget dependent)
- `Cancelled` typically maps to stop (external directive); only a managed
  supervisor with `ManagedRestartMode::Permanent` starts a new instance
- `Panicked` depends on the supervisor. The decision function
  `Supervisor::on_failure` stops the child. A managed supervisor starts a new
  instance under `Permanent` and `Transient`, and a supervised actor follows its
  `SupervisionStrategy`. Choose `Temporary` or `Stop` when a panic must be final.

See:
- `docs/spork_glossary_invariants.md` (INV-6 has the table per supervisor, INV-6A)
- `src/supervision.rs` (`Supervisor::on_failure`, `ManagedRestartMode`)

#### Deterministic Incident Workflow (Spork-oriented)

1. Reproduce with lab runtime using fixed seed/config.
2. Capture trace/crash artifacts (canonical fingerprints + replay inputs).
3. Inspect supervision decisions and ordering-sensitive events.
4. Replay the same seed and verify identical decisions.
5. Adjust policy/budget/topology and re-run until invariant holds.

This turns "flaky OTP behavior" into deterministic, auditable steps.

See:
- `docs/spork_deterministic_ordering.md`
- `docs/spork_glossary_invariants.md`
- `src/trace/crashpack.rs`
- `src/lab/runtime.rs`

#### Current Surface Status

GenServers, supervision trees, links, monitors, names, process groups and the
event manager are implemented. For the API shape and the module map:
- `docs/spork_glossary_invariants.md` (Section 1 glossary, Section 6 API map)
- `docs/otp_comparison.md` (what maps to which OTP concept, and what does not)
- `docs/spork_deterministic_ordering.md` (mailbox/down/registry ordering contracts)

Children that are added and removed at run time, and names:
- `docs/dynamic_supervision.md` (one owner starts and stops named workers)
- `docs/dynamic_supervisor_service.md` (many tasks submit workers)
- `docs/named_supervision.md` (names for the children of a managed supervisor)
- `docs/tracked_names.md` (names that region accounting knows about)

`docs/initialized_supervisor_topologies.md` and
`docs/initialized_supervisor_startup.md` describe supervisors that wait for their
children to be ready. They need the `test-internals` feature and are experimental.

---

## Tutorials

### 1) Getting Started: Structured Concurrency

```rust
use asupersync::proc_macros::scope;
use asupersync::{Cx, Outcome};

async fn worker(cx: &Cx) -> Outcome<u32, asupersync::Error> {
    let mut sum = 0;
    for number in 1..=4 {
        // Ends the loop when the task has been cancelled.
        cx.checkpoint()?;
        sum += number;
    }
    Outcome::ok(sum)
}

#[asupersync::main]
async fn main(cx: &Cx) {
    let outcome = scope!(cx, {
        let mut task = cx
            .spawn_in(&scope, |task_cx| async move { worker(&task_cx).await })
            .expect("start the worker");
        task.join(cx).await.expect("the worker ends well")
    });
    assert!(matches!(outcome, Outcome::Ok(10)));
}
```

Key points:
- Always observe cancellation via `cx.checkpoint()` in loops.
- Leaving a region means all children are complete and drained.

### 2) Reliable Transfer: RaptorQ Sender/Receiver

```rust
use asupersync::config::RaptorQConfig;
use asupersync::raptorq::{RaptorQReceiverBuilder, RaptorQSenderBuilder};
use asupersync::types::{ObjectId, ObjectParams};
use asupersync::{Error, transport};

#[asupersync::main]
async fn main(cx: &asupersync::Cx) -> Result<(), Error> {
    let mut config = RaptorQConfig::default();
    config.encoding.symbol_size = 256;

    // Two ends of one channel in memory, with room for 64 symbols.
    let (sink, stream) = transport::channel(64);
    let mut sender = RaptorQSenderBuilder::new()
        .config(config.clone())
        .transport(sink)
        .build()?;
    let mut receiver = RaptorQReceiverBuilder::new()
        .config(config.clone())
        .source(stream)
        .build()?;

    let object_id = ObjectId::new(0, 1);
    let data: Vec<u8> = (0..=255).cycle().take(2_048).collect();
    let sent = sender.send_object(cx, object_id, &data)?;

    // A real system sends these five numbers along with the symbols.
    let params = ObjectParams::new(
        object_id,
        data.len() as u64,
        config.encoding.symbol_size,
        1,
        sent.source_symbols as u16,
    );
    let received = receiver.receive_object(cx, &params)?;
    assert_eq!(received.data, data);
    Ok(())
}
```

Notes:
- `send_object` and `receive_object` check `cx` before every symbol. They do not
  wait for the transport: a sink without room and a stream without a symbol end
  the call with an error. The sessions of `start_send_object` and
  `start_receive_object` wait, and refuse to start without a `SecurityContext`.
- For production, replace `transport::channel` with your own
  `SymbolSink`/`SymbolStream`, and sign the symbols: without a
  `SecurityContext` in both builders nothing authenticates the data.

### 3) Custom Transport: Implement SymbolSink / SymbolStream

Implement the transport traits to plug in a custom network backend.

```rust
use asupersync::security::AuthenticatedSymbol;
use asupersync::transport::{SinkError, StreamError, SymbolSink, SymbolStream};
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

type Queue = Arc<Mutex<VecDeque<AuthenticatedSymbol>>>;

struct MySink(Queue);
struct MyStream(Queue);

impl SymbolSink for MySink {
    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        // A socket without room stores the waker and returns `Pending`.
        Poll::Ready(Ok(()))
    }

    fn poll_send(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        symbol: AuthenticatedSymbol,
    ) -> Poll<Result<(), SinkError>> {
        self.0.lock().expect("queue").push_back(symbol);
        Poll::Ready(Ok(()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), SinkError>> {
        Poll::Ready(Ok(()))
    }
}

impl SymbolStream for MyStream {
    fn poll_next(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<AuthenticatedSymbol, StreamError>>> {
        // `None` ends the stream. A socket that has nothing yet stores the
        // waker and returns `Pending`.
        Poll::Ready(self.0.lock().expect("queue").pop_front().map(Ok))
    }
}
```

Guidelines:
- Make cancellation checks explicit via `Cx` at symbol boundaries.
- Ensure `poll_close` drains buffers and releases resources.

### 4) Observability: Structured Tracing

```rust
use asupersync::Cx;

async fn handle_request(cx: &Cx) {
    cx.trace("request_start");
    // ... work ...
    cx.trace("request_done");
}
```

Use `Cx::trace` for deterministic lab traces and runtime logs. Avoid direct
stdout/stderr printing in core logic.

### Tutorial: Build a Supervised Named Service (Spork, planned surface)

This walkthrough shows the intended flow for a small OTP-style service:

1. define a GenServer-like process for stateful request handling
2. register a stable name via registry lease semantics
3. run under supervisor policy with restart budget
4. use monitor/link-style failure observation/propagation
5. validate behavior in lab runtime with deterministic replay

Status note:
- End-to-end Spork app wiring is still being finalized, but the core pieces
  below are real APIs you can use today.

Compile a deterministic supervisor topology:

```rust
use asupersync::runtime::RuntimeState;
use asupersync::supervision::{
    ChildSpec, RestartConfig, SupervisionStrategy, SupervisorBuilder, SupervisorCompileError,
};
use asupersync::types::policy::FailFast;
use asupersync::{Budget, Cx, Scope};

fn main() -> Result<(), SupervisorCompileError> {
    let compiled = SupervisorBuilder::new("counter_root")
        .child(
            ChildSpec::new(
                "counter_service",
                |scope: &Scope<'static, FailFast>, state: &mut RuntimeState, cx: &Cx| {
                    let task = scope.spawn_registered(state, cx, |cx| async move {
                        cx.trace("counter service running");
                    })?;
                    Ok(task.task_id())
                },
            )
            .with_restart(SupervisionStrategy::Restart(RestartConfig::default()))
            .with_shutdown_budget(Budget::INFINITE.with_poll_quota(1_000)),
        )
        .compile()?;

    assert_eq!(compiled.start_order.len(), 1);
    Ok(())
}
```

Give a service a name (no ambient globals, no stale-name ambiguity):

```rust
use asupersync::cx::{ChildRegionSpec, TrackedNameError, TrackedNameRegistry};

async fn serve(cx: &asupersync::Cx, names: &TrackedNameRegistry) -> Result<(), TrackedNameError> {
    let lease = names.register(cx, "counter")?;
    assert_eq!(names.whereis("counter"), Some(cx.task_id()));

    // Serve requests here. Releasing the lease takes the name back. So does dropping it.
    lease.release()
}

#[asupersync::main]
async fn main(cx: &asupersync::Cx) -> Result<(), Box<dyn std::error::Error>> {
    let names = TrackedNameRegistry::new();

    // Only a task in a child region can hold a name. `main` and the tasks that it spawns
    // directly are in the root region, which refuses names.
    let services = cx.open_child_region(ChildRegionSpec::inherit()).await?;
    let shared = names.clone();
    let mut service = services
        .cx()
        .spawn(move |cx| async move { serve(&cx, &shared).await })?;
    service.join(cx).await??;
    services.close().await?;

    assert_eq!(names.whereis("counter"), None);
    Ok(())
}
```

[tracked_names.md](tracked_names.md) has the rest: names that are reserved before
they are visible, waiting for a name, and handing it to another task.

Runnable minimal end-to-end example:

```bash
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_spork_integration_docs cargo run --example spork_minimal_supervised_app
```

This example lives at `examples/spork_minimal_supervised_app.rs` and demonstrates:
- app start under a supervisor-owned region
- supervised named GenServer start
- client `cast` + `call`
- cancel-correct shutdown (`request -> drain -> finalize`)
- deterministic lease/name cleanup (`whereis("counter") == None` after stop)

What to verify in lab tests:
- region close implies quiescence (no live descendants)
- no obligation leaks (reply/name leases resolve)
- restart policy behavior is deterministic for same seed
- monitor/down ordering is replay-stable

### Session-Typed Obligations

The opt-in session-typed obligation surface lives in
`src/obligation/session_types.rs`. The code now publishes a rollout contract via
`session_protocol_adoption_specs()` so the typed API and the legacy
runtime-checked API stay unambiguous during adoption.
The currently supported runtime bridge is intentionally narrow: in-process
bounded `mpsc` transport via `new_transport_pair()` and the async session
transition methods. Cross-process/network bindings are still deferred.

First-wave protocol families:

- `send_permit`: adopt first on explicit reserve/send-or-abort paths that
  already resolve a `SendPermit` through the obligation ledger.
- `lease`: adopt first on lease-backed naming/resource lifecycles with a single
  obvious holder and an explicit release path.
- `two_phase`: adopt first on reserve/commit-or-abort effect APIs where the
  fallback remains `ObligationLedger::{commit, abort}`.

Each adoption spec documents:

1. Canonical states and transitions for migration review.
2. Compile-time guarantees from typestate linearity.
3. Runtime oracle complements that remain authoritative during rollout.
4. Existing migration/compile-fail validation surfaces.
5. Stable diagnostics fields required to debug typed-protocol adoption.

Current AA-05.3 validation surfaces:

- compile-fail doctests in `src/obligation/session_types.rs`
- typed/dynamic migration parity in `tests/session_type_obligations.rs`
- rollout contract/unit invariants in `src/obligation/session_types.rs`

Direct `rch` rerun commands:

- `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo test --doc -- --nocapture`
- `rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_integration_docs cargo test --test session_type_obligations -- --nocapture`

Troubleshooting rules:

- If a compile-fail example starts compiling, treat it as a typestate regression and keep the typed surface experimental.
- If typed and dynamic paths disagree on the valid resolution shape, treat `src/obligation/ledger.rs` as authoritative and debug the typed wrapper before expanding rollout scope.
- When diagnosing rollout issues, log and inspect the stable fields `channel_id`, `from_state`, `to_state`, `trace_id`, `obligation_kind`, `protocol`, and `transition`.

Current runtime-oracle complements:

- `src/obligation/ledger.rs`
- `src/obligation/marking.rs`
- `src/obligation/no_leak_proof.rs`
- `src/obligation/no_aliasing_proof.rs`
- `src/obligation/dialectica.rs`
- `src/obligation/separation_logic.rs`
- `src/cx/registry.rs`

Adoption rule:

- Use the typed surface where the protocol boundary is already explicit.
- Keep the legacy dynamic surface as the fallback and audit/reference oracle.
- Do not start with open-ended adapter layers or flows that rely on implicit
  cleanup by `Drop`.

### Restricted Static Leak Checker Pilot

The restricted AA-05.2 static-analysis pilot lives in
`src/obligation/leak_check.rs`. It does not attempt whole-Rust analysis.
Instead, it makes the structured-IR boundary explicit with
`static_leak_check_contract()` and returns a conservative graded-budget summary
through `CheckResult::graded_budget`.

What the pilot now guarantees on its covered surface:

- deterministic machine-readable diagnostic codes for CI/logging
- stable structured-IR locations for instruction and scope-exit findings
- remediation hints paired with each diagnostic class
- conservative peak outstanding-obligation counts on the same `Body` IR

What remains intentionally out of scope:

- loops/recursion without explicit IR unrolling
- interprocedural aliasing or ownership transfer not represented in `Body`
- ambient `Drop` cleanup or runtime side effects outside the IR
- Rust-source parsing, macro expansion, and dynamic dispatch analysis

Interpretation rule:

- A clean result means the supplied structured IR is balanced.
- It does not replace runtime enforcement for uncovered patterns.
- `src/obligation/ledger.rs`, `src/obligation/marking.rs`,
  `src/obligation/no_leak_proof.rs`, and `src/obligation/graded.rs`
  remain the authoritative runtime/oracle surfaces.

Primary references:
- `docs/spork_glossary_invariants.md`
- `docs/spork_deterministic_ordering.md`
- `src/supervision.rs`
- `src/cx/registry.rs`

### Evidence Ledger (Galaxy-Brain Mode)

For explainability, the runtime can emit an **evidence ledger**: a compact,
deterministic record of *why* a cancellation/race/scheduler decision occurred.
This is trace-backed and safe for audit/debugging.

Conceptual schema (stable, deterministic):

```text
EvidenceEntry = {
  decision_id: u64,
  kind: "cancel" | "race" | "scheduler",
  context: {
    task_id: TaskId,
    region_id: RegionId,
    lane: DispatchLane
  },
  candidates: [Candidate],
  constraints: [Constraint],
  chosen: CandidateId,
  rationale: [Reason],
  witnesses: [TraceEventId]
}

Candidate = {
  id: CandidateId,
  score: i64,
  delta_v: i64,
  invariants: [InvariantCheck]
}
```

Renderer guidelines:
- One-line summary (decision + top reason).
- Optional expanded view: candidate table + constraint violations.
- Deterministic ordering of fields and candidates.

Runtime hooks (non-exhaustive):
- Cancellation: record why a task was cancelled vs drained.
- Race: record winner selection and loser-drain reasoning.
- Scheduler: record why task X was chosen over task Y (lane + score).

This ledger should be bounded in size and emitted via tracing/trace events,
never stdout/stderr.

### 5) Distributed Regions (conceptual)

The distributed API provides region-scoped fault-tolerance primitives with
explicit leases and idempotency. There are two entrypoints: `distributed` for
region snapshot/replication/recovery, and `remote` for named computations with
leases and idempotency. The `remote` surface defines message schemas,
origin/remote state machines, idempotency, lease handling, capability gating,
a native TCP+mTLS V3 client/service, and `NativeRemoteRuntime`. Callers can
attach their own `RemoteRuntime` / `RemoteTransport`, use the native V3 route,
or exercise the deterministic no-runtime fallback. All remote operations
require `RemoteCap` from `Cx`; the protocol never ships closures.

For a fixed deployment topology,
`RemoteComputationClient::from_bootstrap_endpoints` accepts an ordered, unique,
nonempty static endpoint set. The existing `new` constructor remains the
single-endpoint shorthand and `endpoint()` continues to return the primary.
The client rotates endpoints only after transient TCP or TLS establishment
failures that precede request publication, within the existing finite
attempt/backoff policy. Cancellation, attempt timeout, server-name or
certificate-pin rejection, authenticated framing/session errors, EOF, and
delivery-ambiguous outcomes never advance to another endpoint. A
`NativeRemoteRuntime` route uses the same policy because it owns the configured
client. This is pre-delivery static bootstrap failover; it does not provide
active refresh by itself, health-based balancing, durable route storage, or WAN
policy.

An outer control plane can bridge an existing
`Discover<Key = SocketAddr>` source into this route model without rebuilding
authentication policy. After a successful caller-owned `poll_discover`, use
`RemoteComputationClient::with_discovered_endpoints` or
`NativeRemoteRoute::with_discovered_endpoints` to validate the current endpoint
snapshot, then publish the complete route set with
`NativeRemoteRuntime::replace_routes`. The rebound client retains server name,
trust roots, client certificate/key identity, enforcing pins, frame and timeout
bounds, retry policy, destination, and V3 hello. Empty or duplicate endpoint
snapshots are rejected before route publication. These conversion methods do
not poll, spawn, persist, or select endpoints.

For active refresh without an ambient task, build a
`NativeRemoteDiscoveryDriver` around an `Arc<NativeRemoteRuntime>`, exactly one
logical destination, and an `Arc` discovery source, then await `run(&cx)` in a
caller-owned region task:

```rust,no_run
use asupersync::Cx;
use asupersync::remote::{
    NativeRemoteDiscoveryConfig, NativeRemoteDiscoveryDriver, NativeRemoteRuntime, NodeId,
};
use asupersync::service::Discover;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

async fn refresh_routes<D>(
    cx: &Cx,
    runtime: Arc<NativeRemoteRuntime>,
    destination: NodeId,
    discovery: Arc<D>,
) -> Result<(), Box<dyn std::error::Error>>
where
    D: Discover<Key = SocketAddr> + Send + Sync + 'static,
{
    let config = NativeRemoteDiscoveryConfig::new()
        .with_poll_interval(Duration::from_secs(30))
        .with_retry_backoff(Duration::from_secs(5))
        .with_max_consecutive_failures(8);
    let driver = NativeRemoteDiscoveryDriver::new(runtime, destination, discovery, config)?;
    let report = driver.run(cx).await?;
    assert!(report.polls() >= 1);
    Ok(())
}
```

This needs the feature `tls`.

The first poll is immediate. Each synchronous discovery poll runs on the
supplied context's blocking pool and is awaited to completion; a context without
blocking-pool authority returns `BlockingPoolUnavailable` before polling.
Configure the owning `RuntimeBuilder` with nonzero `blocking_threads` before
constructing the supplied context. Cancellation prevents future polls but can wait for the current source
operation, so production sources must bound their own poll. Source errors and
empty, duplicate, or invalid snapshots retain the last-known-good route and
retry only after the configured nonzero backoff. A changed valid snapshot replaces only the selected
destination under one route-snapshot write lock; unrelated destinations survive
concurrent drivers, unchanged snapshots do not advance generation, and a
removed destination terminates the driver instead of being resurrected. Callers
may compose `ActiveHealthDiscovery` explicitly, but the driver does not choose a
health algorithm, persist routes, reload configuration/certificates, or claim
general WAN reliability.

Unix builds also expose a supported static process boundary behind the
additive `remote-service` feature:

```bash
asupersync --format stream-json --config /etc/asupersync/remote.toml remote serve
```

Operators can exercise that exact process boundary from a second packaged
process with `remote probe`. The client file is also strict and versioned:

```toml
schema_version = 1
protocol = "3.0"
bootstrap_endpoints = ["10.0.0.11:7443", "10.0.0.12:7443"]
server_name = "remote.internal.example"
server_ca_bundle = "/run/secrets/remote-server-ca.crt"
client_certificate_chain = "/run/secrets/origin-a.crt"
client_private_key = "/run/secrets/origin-a.key"
server_spki_sha256 = ["BASE64_ENCODED_32_BYTE_SPKI_SHA256"]
origin_node = "origin-a"
max_frame_bytes = 1048576
connect_timeout_ms = 5000
tls_handshake_timeout_ms = 5000
attempt_timeout_ms = 30000
completion_timeout_ms = 30000
max_attempts = 2
initial_backoff_ms = 50
max_backoff_ms = 1000
lease_ms = 30000
full_jitter = true
tcp_nodelay = true
```

```bash
asupersync --format stream-json --config /etc/asupersync/remote-probe.toml \
  remote probe --payload deployment-ready
```

Relative certificate paths resolve from the probe file's directory. The
client requires an enforcing server SPKI pin set in addition to certificate
trust, applies finite connect, TLS, pre-accept attempt, post-accept completion,
retry, and lease bounds, and emits a `remote_probe_completed` record only after
the V3 task-correlated response is an exact echo. The receipt contains the
payload length and digest, not the payload or private-key material. Refused TCP
establishment can advance through the ordered static bootstrap set; server-name
or pin rejection and every delivery-ambiguous failure stop on the current
endpoint.

The service command requires a strict `schema_version = 2`,
`protocol = "3.0"` TOML file. It loads a server certificate/key and client CA
bundle, requires mutual TLS, and binds each configured logical `node_id` to an
enforcing set of SPKI SHA-256 pins plus an exact computation allowlist. Service
and probe schema versions are independent; the probe file above remains schema
v1. The packaged command's registry contains only
`asupersync.remote.echo.v1` (`Vec<u8> -> Vec<u8>`):

```toml
schema_version = 2
protocol = "3.0"
listen = "127.0.0.1:7443"
listen_scope = "loopback_only"
server_certificate_chain = "/run/secrets/remote-server.crt"
server_private_key = "/run/secrets/remote-server.key"
client_ca_bundle = "/run/secrets/client-ca.crt"
max_frame_bytes = 1048576
max_connections = 256
write_progress_timeout_ms = 10000
tls_handshake_timeout_ms = 5000
initial_frame_timeout_ms = 5000
drain_timeout_ms = 30000
idempotency_retention_ms = 300000
max_idempotency_records_per_peer = 1024

[[peers]]
node_id = "origin-a"
spki_sha256 = ["BASE64_ENCODED_32_BYTE_SPKI_SHA256"]
computations = ["asupersync.remote.echo.v1"]
```

`write_progress_timeout_ms` optionally bounds a continuous transport write
stall, including encrypted TLS handshake, control, and response bytes. Successful
nonempty socket writes renew the budget; incoming traffic and buffering
plaintext do not. Omitting it preserves the unbounded write policy; `0` permits
immediate writes but rejects the first stalled write. A timed-out connection
drains through the normal cleanup path, and an already committed result remains
available to an authenticated idempotent retry. Refusals before the client
certificate matches its logical peer grant use one generic wire diagnostic;
local policy errors retain their detailed certificate and pin diagnostics.

Application binaries built with `remote-service` can apply that exact strict
boundary to a caller-provided, statically linked registry:

```rust,no_run
use asupersync::Cx;
use asupersync::remote::{
    RemoteComputationInvocation, RemoteComputationRegistry, RemoteComputationServiceBootstrap,
    RemoteError, RemoteOutcome,
};

/// The bytes of `input` and of the answer are in a form that you choose.
async fn reconcile(
    _cx: Cx,
    invocation: RemoteComputationInvocation,
) -> Result<RemoteOutcome, RemoteError> {
    let mut answer = b"reconciled ".to_vec();
    answer.extend_from_slice(invocation.request().input.data());
    Ok(RemoteOutcome::Success(answer))
}

async fn serve(cx: &Cx) -> Result<(), Box<dyn std::error::Error>> {
    let mut computations = RemoteComputationRegistry::new();
    computations.register::<String, String, _, _>("orders.reconcile.v1", reconcile)?;
    let bootstrap = RemoteComputationServiceBootstrap::from_toml_file(
        "/etc/asupersync/remote.toml",
        computations,
    )?;
    let (service, identity) = bootstrap.bind().await?;
    assert_eq!(identity.computations(), ["orders.reconcile.v1"]);

    // `begin_drain` lets running connections end; `force_close` ends them. Give
    // the handle to the task that hears the operator's signal.
    let _operator = service.handle();
    let _report = service.run(cx).await?;
    Ok(())
}
```

`from_toml_file` is synchronous by design: it consumes the executable registry
and validates the strict schema, exposure decision, relative TLS paths, trust
anchors, enforcing pins, duplicate grants, and every configured computation
before a socket can be opened. `bind` is the only network-opening phase.
`identity.computations()` lists the complete registry in deterministic sorted
order and its fingerprint is the exact admission fingerprint. A missing
configured handler returns typed `UnknownComputation`; a registered but
ungranted handler remains visible in identity and is refused before dispatch.
The embedder owns readiness publication and the service handle used for drain.

Unknown fields and versions, zero bounds, duplicate/empty peer grants,
unregistered computations, invalid pins, and unusable TLS files are rejected
before bind. `listen` must be a literal socket address. `listen_scope =
"loopback_only"` rejects non-loopback and wildcard addresses; `listen_scope =
"network"` rejects loopback addresses and is the required explicit opt-in for
cross-host exposure. The network setting does not configure or prove host
firewalls, routing, DNS, load balancing, certificate deployment, or production
WAN reliability. The TLS-handshake and initial-frame deadlines release capacity
held by unauthenticated or silent authenticated peers. Relative TLS paths
resolve against the config directory. A flushed `remote_service_ready` record
is the readiness boundary. The first SIGINT or
SIGTERM begins graceful drain; a second signal force-closes outstanding work.
The terminal record is emitted only after connection-region and runtime
quiescence. Never place private-key bytes in configuration diagnostics or logs.
The packaged probe remains limited to the built-in diagnostic computation. It
does not become a generic application client and does not add discovery,
health-based balancing, dynamic plugins/code shipping, or durable idempotency;
configured application hosting through the library bootstrap is a separate
statically linked composition surface.

#### Operator rollback

The supported deployment class is the opt-in Unix `remote-service` static
process boundary. It does not promise hot reload, live state migration,
restart-durable idempotency, or automatic route/certificate rollback. Preserve
the last-known-good binary, strict service and probe files, certificate set, and
deployment-owned route/firewall state as one versioned rollback unit.

Use this rollback sequence:

1. Remove the instance from upstream traffic so no new caller can begin work.
2. Send one SIGTERM and wait through the configured drain bound for a flushed
   `remote_service_stopped` record whose active-connection count is zero.
3. If the drain bound expires, send a second SIGTERM to force-close the remaining
   connections. Mark their operations delivery-ambiguous; never replay them
   automatically because the replacement process cannot inherit the old
   process-local idempotency table.
4. Restore the complete last-known-good unit. Do not mix binary, configuration,
   certificate, pin/grant, or routing generations.
5. Start the prior binary, wait for its flushed `remote_service_ready` record,
   then run the packaged `remote probe` with a fresh task identity through the
   intended route before restoring upstream traffic.

Process startup without readiness plus the authenticated probe is not a
successful rollback. Do not reuse an in-flight task ID or infer whether an
ambiguous operation committed. If terminal quiescence, prior configuration
validation, readiness, or the probe fails, keep the instance out of service and
escalate. Rolling back restores a known executable and policy boundary; it does
not recover in-flight computation state.

The schema-v2 acceptance run used two distinct RCH workers: `hz3` hosted the
packaged network-scope service and `hz4` ran the packaged probe. Mutual TLS and
both SPKI policies admitted exactly one 23-byte echo with SHA-256
`25250ce86841943e3b4f69558860a0919c455b4da4d8a6d2197d3f1b4396dc1c`.
The service then handled SIGTERM, exited its RCH job successfully, and reported
one accepted/completed connection with zero active, failed, interrupted, or
panicked connections. This proves that specific two-host fleet path; it does
not establish discovery, health balancing, firewall or route provisioning,
certificate rollout, load balancing, or general production-WAN reliability.

The shipped proof tier is protocol/state-machine plus three transport tiers.
Protocol V1, V2, and V3 service JSON is a strict compatibility boundary:
requests, nested peer/version/budget metadata, typed runtime IDs, depth-bounded
recursive cancellation reasons, outcomes, responses, and V3 commands/events reject
unknown fields. Exact serialization goldens cover every shipped request
generation and enum variant. Do not add, remove, rename,
retype, retag, or reorder a serialized field under an existing version; mint a
new `RemoteProtocolVersion` and add its negotiation and golden coverage. Even
an otherwise additive same-version field is incompatible because older peers
must refuse it rather than guess at semantics.
`remote_virtual_lifecycle_proof_exercises_runtime_transport_and_protocol` keeps
the deterministic lab baseline. `tests/remote_transport_lifecycle_contract.rs`
adds a production-transport-backed loopback proof through
`asupersync::net::TcpListener` / `TcpStream` and the injected `RemoteRuntime` /
`RemoteTransport` boundaries. It covers accepted spawn/result delivery,
cancellation before ack, cancellation while running, lease renewal, lease
expiry, idempotent duplicate handling, send-failure cleanup, receive EOF,
delayed ack, malformed envelope cleanup, deterministic fallback, capability
denial, required structured logs, and trace emission. The same contract now
also launches the CLI as a separate OS process, waits on causal readiness,
proves a certificate-authenticated but unauthorized NodeId is refused, proves
an authorized echo over real mTLS, verifies both admission deadlines release
the sole connection slot, sends two SIGTERMs around a live stalled session,
and verifies forced terminal quiescence. The same contract also consumes a
three-handler application registry through the configured bootstrap, executes
two non-echo handlers over real TCP+mTLS, proves an ungranted handler is never
dispatched, proves a missing handler fails before bind, and drains to zero live
connections. That committed evidence is localhost/in-process application-hosting
evidence; the separate terminal schema-v2 acceptance run above adds one
two-worker packaged mTLS path. The active-discovery lifecycle case additionally
keeps one real mTLS operation live on route A while source and snapshot refusals
retain A, publishes B exactly once for later work, preserves an unrelated
destination, and terminates without resurrecting a removed route. These are not
dynamic plugins/code shipping, route persistence, Windows service control,
restart-durable idempotency, or general production-WAN evidence. V3
retry/deduplication state is process-local;
ambiguous delivery must remain fail-closed across restart.
The compatibility goldens do not substitute for archived-binary interop,
multi-host/WAN evidence, or restart-durable idempotency proof.
Focused lifecycle cases additionally prove ordered static failover from a
refused primary to one authenticated secondary dispatch through both the
direct call path and `NativeRemoteRuntime` V3, plus exact exhaustion,
cancellation-before-next-dial, and enforced pin-mismatch non-fallthrough.

---

### 6) Remote Protocol Spec (Named Computations)

This section describes the transport-independent **remote structured concurrency
model** and the shipped service compatibility boundary. The abstract message
examples use the message types defined in `src/remote.rs`
(`RemoteMessage`, `SpawnRequest`, `SpawnAck`, `CancelRequest`, `ResultDelivery`,
`LeaseRenewal`); they are not byte-for-byte service requests. The shipped V1/V2/V3
service uses `RemotePeerHello`, versioned requests/responses, and V3 session
commands/events from that file. Its exact JSON goldens and the production
transport description above govern existing wire compatibility.

**Goals**
- Deterministic, replayable message encoding.
- No closure shipping: only named computations.
- Explicit capability checks and computation registry validation.
- Idempotent spawns with exactly-once semantics (from the originator's view).
- Lease-based liveness with explicit expiry behavior.

#### 6.1 Handshake (transport-level)

Before dispatch, the service validates peer metadata and an exact supported
`RemoteProtocolVersion`; network adapters must bind the asserted NodeId to an
authenticated transport identity. `RemotePeerHello` carries `peer_node`,
`protocol_version`, and `registry_fingerprint`. The following richer handshake
is a conceptual negotiation sketch, not the shipped hello JSON:

```text
Hello = {
  protocol_version: "1.0",
  node_id: "node-a",
  clock_kind: "lamport" | "vector" | "hybrid",
  registry_hash: "hex_sha256",
  capabilities: ["remote_spawn", "lease_renewal", "cancel", "result_delivery"]
}
```

Rules:
- **Version mismatch** -> rejected unless the selected service path explicitly
  supports that exact version; no implicit minor-version compatibility.
- `registry_hash` is the hash of the *named computation registry*; mismatch
  is allowed but MUST be logged and MAY trigger `UnknownComputation` rejections.
- Capability negotiation is **deny by default**: if the receiver does not list
  a capability, the sender MUST NOT depend on it.

`RemoteTransport::send()` implementations are responsible for enforcing
handshake completion and version checks.

#### 6.2 Serialization Format (deterministic)

Shipped V1/V2/V3 service frames use strict JSON with bounded big-endian
length-delimited framing. `encode_remote_service_frame` and
`read_remote_service_frame` in `src/remote.rs` implement that boundary.
Serialization goldens freeze the existing field order, tags, and byte encoding;
do not substitute a generic canonicalizer or a new encoding under those versions.
Canonical CBOR was an earlier design proposal and would need a new, explicitly
negotiated protocol version before adoption.

Abstract model type mappings (not service serialization instructions):
- `NodeId` -> UTF-8 string
- `RemoteTaskId` -> u64
- `IdempotencyKey` -> hex string `"IK-<32 hex>"` (lowercase)
- `Time` / `Duration` -> u64 nanoseconds
- `RegionId`, `TaskId` -> `{ "index": u32, "generation": u32 }`
- `RemoteInput` / `RemoteOutcome::Success` payload -> an opaque byte sequence;
  preserve the representation encoded by the existing service types and goldens.

#### 6.3 Envelope Schema

```text
RemoteEnvelope = {
  version: "1.0",
  sender: NodeId,
  sender_time: LogicalTime,
  payload: RemoteMessage
}

LogicalTime =
  | { kind: "lamport", value: u64 }
  | { kind: "vector", entries: [{ node: NodeId, counter: u64 }, ...] }
  | { kind: "hybrid", physical_ns: u64, logical: u64 }
```

`vector` entries MUST be sorted by `node` for determinism.

#### 6.4 Message Schemas

**SpawnRequest**
```text
{
  type: "SpawnRequest",
  remote_task_id: u64,
  computation: "encode_block",
  input: <bytes>,
  lease_ns: u64,
  idempotency_key: "IK-...",
  budget: { deadline_ns?: u64, poll_quota: u32, cost_quota?: u64, priority: u8 } | null,
  origin_node: NodeId,
  origin_region: { index: u32, generation: u32 },
  origin_task: { index: u32, generation: u32 }
}
```

**SpawnAck**
```text
{
  type: "SpawnAck",
  remote_task_id: u64,
  status: { kind: "accepted" } |
          { kind: "rejected", reason: "UnknownComputation" | "CapacityExceeded" |
                               "NodeShuttingDown" | "InvalidInput" | "IdempotencyConflict",
            detail?: "string" },
  assigned_node: NodeId
}
```

**CancelRequest**
```text
{
  type: "CancelRequest",
  remote_task_id: u64,
  reason: CancelReason,
  origin_node: NodeId
}
```

**ResultDelivery**
```text
{
  type: "ResultDelivery",
  remote_task_id: u64,
  outcome: RemoteOutcome,
  execution_time_ns: u64
}
```

**LeaseRenewal**
```text
{
  type: "LeaseRenewal",
  remote_task_id: u64,
  new_lease_ns: u64,
  current_state: "Pending" | "Running" | "Completed" | "Failed" | "Cancelled" | "LeaseExpired",
  node: NodeId
}
```

**CancelReason** (minimal, deterministic encoding)
```text
{
  kind: "User" | "Timeout" | "Deadline" | "PollQuota" | "CostBudget" |
        "FailFast" | "RaceLost" | "ParentCancelled" | "ResourceUnavailable" | "Shutdown",
  origin_region: { index: u32, generation: u32 },
  origin_task: { index: u32, generation: u32 } | null,
  timestamp_ns: u64,
  message: "static_string" | null,
  cause: CancelReason | null,
  truncated: bool,
  truncated_at_depth: u32 | null
}
```

**RemoteOutcome**
```text
{ kind: "Success", output: <bytes> } |
{ kind: "Failed", message: "string" } |
{ kind: "Cancelled", reason: CancelReason } |
{ kind: "Panicked", message: "string" }
```

Capability checks:
- Originator MUST hold `RemoteCap` in `Cx` to issue a `SpawnRequest`.
- Remote node MUST validate computation name against its registry and
  MUST reject unauthorized computations (`UnknownComputation` or
  `InvalidInput`).

#### 6.5 Idempotency Rules

- Each `SpawnRequest` MUST include an `IdempotencyKey`.
- Admission MUST atomically reserve a new key before canonical execution starts.
- While a record is retained, a duplicate request with the same key:
  - If computation + input match: return an accepted acknowledgement correlated
    to the current attempt and attach it to the original canonical execution
    without re-executing; return the cached outcome if already terminal.
  - If computation + input differ: respond with `SpawnAck` rejected
    `IdempotencyConflict`.
- In-flight records MUST remain resident for the operation lifetime and MUST NOT
  expire merely because execution exceeds the configured TTL.
- Completion starts the terminal-result retention TTL. Once that deadline
  elapses, or after the store is reset, the key may be admitted as a new request.
- A completion MUST identify the current canonical task for the key; delayed
  completions from an expired and replaced record generation are rejected.

#### 6.6 Lease Rules

- The originator sets `lease_ns` (default from `RemoteCap`).
- The remote node MUST send `LeaseRenewal` within the lease window while running.
- If the originator misses renewals and the lease expires, it transitions the
  handle to `RemoteTaskState::LeaseExpired`. Implementations MAY send a
  `CancelRequest` to request cleanup, but should not assume delivery.

#### 6.7 Compatibility & Versioning

- Shipped service messages reject unknown fields, including nested metadata;
  unknown variants are rejected as well.
- Missing required fields MUST reject the message.
- Admission requires an exact supported protocol version. Field additions,
  removals, renames, type/tag changes, and reordering require a new version with
  explicit negotiation and goldens; optional fields are not silently compatible.
- `sender_time` kinds may differ; if incompatible, receivers treat causal order
  as `Concurrent` and proceed without ordering assumptions.

#### 6.8 Abstract Model Examples (not service wire goldens)

These historical envelope examples use base64 strings for `input` / `output`.
They illustrate the abstract model; do not send them to the shipped service or
use them to rewrite its JSON byte representation. Executable service wire
goldens live in `tests/remote_transport_lifecycle_contract.rs`, alongside the
unknown-field rejection tests for the types in `src/remote.rs`.

**SpawnRequest**
```json
{
  "version": "1.0",
  "sender": "node-a",
  "sender_time": { "kind": "lamport", "value": 7 },
  "payload": {
    "type": "SpawnRequest",
    "remote_task_id": 42,
    "computation": "encode_block",
    "input": "AQID",
    "lease_ns": 30000000000,
    "idempotency_key": "IK-0000000000000000000000000000002a",
    "budget": { "deadline_ns": 60000000000, "poll_quota": 10000, "cost_quota": null, "priority": 128 },
    "origin_node": "node-a",
    "origin_region": { "index": 12, "generation": 1 },
    "origin_task": { "index": 98, "generation": 3 }
  }
}
```

**SpawnAck (accepted)**
```json
{
  "version": "1.0",
  "sender": "node-b",
  "sender_time": { "kind": "lamport", "value": 9 },
  "payload": {
    "type": "SpawnAck",
    "remote_task_id": 42,
    "status": { "kind": "accepted" },
    "assigned_node": "node-b"
  }
}
```

**ResultDelivery (success)**
```json
{
  "version": "1.0",
  "sender": "node-b",
  "sender_time": { "kind": "lamport", "value": 14 },
  "payload": {
    "type": "ResultDelivery",
    "remote_task_id": 42,
    "outcome": { "kind": "Success", "output": "BAUG" },
    "execution_time_ns": 1200000000
  }
}
```

#### 6.9 Current Integration Hooks

The runtime already includes hook points for integrating the protocol:

- `src/remote.rs`: `RemoteTransport` trait (`send`, `try_recv`)
- `src/remote.rs`: `MessageEnvelope` + `RemoteMessage` types
- `src/remote.rs`: `trace_events::*` constants for structured tracing
- `src/lab/network/harness.rs`: `encode_message` / `decode_message` deterministic
  lab-only envelope store used as the simulated-network codec (not the
  production wire format)

These locations are the intended integration points for the real transport
and wire codec.

---

## Configuration Reference (high level)

Asupersync centralizes configuration in `RaptorQConfig` and related structs.

- `RaptorQConfig`: primary configuration facade
- `EncodingConfig`: symbol size, block size, repair overhead
- `DecodingConfig`: buffer caps, timeouts, verification flags
- `TransportConfig`: buffer sizes, multipath policy, routing
- `SecurityConfig`: authentication mode and keying
- `TimeoutConfig`: deadlines and time budgets
- `ResourceConfig`: pool sizes and backpressure limits

Use `ConfigLoader` for file/env based loading. Validate configs before use.

---

## Troubleshooting

### Obligation leak
A task completed while holding a permit/ack/lease.

- Ensure permits are always committed or aborted.
- Use lab runtime oracles to detect leaks deterministically.

### Region close timeout
A region is waiting on children that never reach a checkpoint.

- Add `cx.checkpoint()` in loops.
- Avoid holding obligations across blocking waits.

### Non-deterministic failures
Intermittent failures usually indicate schedule sensitivity.

- Prefer `LabRuntime` with a fixed seed for reproducibility.
- Capture traces and replay to isolate schedule-dependent bugs.
- Use `lab::assert_deterministic` to validate stable outcomes.

### Slow shutdown or hanging tests
If shutdown never completes or tests hang:

- Ensure request/connection loops call `cx.checkpoint()`.
- Propagate budgets to child regions and timeouts to I/O.
- Confirm finalizers release obligations and permits.
