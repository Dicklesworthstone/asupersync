# Domain-Specific Migration Cookbooks

**Bead**: `asupersync-2oh2u.11.2` ([T9.2])
**Program**: `asupersync-2oh2u` ([TOKIO-REPLACE])
**Author**: SapphireHill (claude-code / opus-4.6)
**Date**: 2026-03-04
**Dependencies**: `asupersync-2oh2u.10.13`, `asupersync-2oh2u.2.10`, `asupersync-2oh2u.11.1`,
  `asupersync-2oh2u.7.11`, `asupersync-2oh2u.6.13`, `asupersync-2oh2u.5.12`,
  `asupersync-2oh2u.4.11`, `asupersync-2oh2u.3.10`, `asupersync-2oh2u.7.9`,
  `asupersync-2oh2u.6.11`, `asupersync-2oh2u.5.10`
**Purpose**: Provide end-to-end migration cookbooks for each capability domain,
with concrete before/after examples, anti-patterns, failure-mode guidance, and
structured-log expectations.

The Asupersync samples are compiled with the features `http3`, `tls` and
`postgres`, as doctests of `asupersync-tokio-compat`.

---

## 1. Scope

This document covers domain-specific cookbooks for all 6 replacement tracks:

| Track | Domain | Prerequisite Docs |
|-------|--------|-------------------|
| T2 | Async I/O + Codec | tokio_io_parity_audit, e2e logging |
| T3 | fs/process/signal | tokio_fs_process_signal_migration_playbook |
| T4 | QUIC/H3 + networking | quic_h3_forensic_log_schema |
| T5 | Web/gRPC/middleware | tokio_web_grpc_migration_runbook |
| T6 | Database/messaging | tokio_db_messaging_migration_packs |
| T7 | Interop adapters | tokio_interop_support_matrix |

Prerequisites:
- `asupersync-2oh2u.10.13` (golden log corpus)
- `asupersync-2oh2u.2.10` (I/O e2e logging)
- `asupersync-2oh2u.11.1` (migration strategy framework)

---

## 2. Cookbook Structure

Each domain cookbook follows a uniform structure:

1. **Domain Overview** - what is being migrated
2. **Migration Recipes** - step-by-step procedures
3. **Before/After Examples** - concrete code transformations
4. **Anti-Patterns** - what NOT to do
5. **Failure Modes** - known risks and mitigations
6. **Log Expectations** - structured logging requirements
7. **Evidence Links** - test files, docs, golden fixtures

---

## 3. Track T2: Async I/O + Codec Cookbook

### 3.1 Domain Overview

Replace tokio I/O primitives (AsyncRead, AsyncWrite, codecs) with asupersync
equivalents while preserving backpressure semantics and zero-copy patterns.

### 3.2 Key Recipes

| Recipe | From | To | Notes |
|--------|------|-----|-------|
| R2-01 | tokio::io::AsyncRead | asupersync::io::AsyncRead | Same shape, another trait: R7-04 wraps a type that implements only one |
| R2-02 | tokio::io::AsyncWrite | asupersync::io::AsyncWrite | As R2-01 |
| R2-03 | tokio_util::codec | asupersync::codec | Encoder/Decoder traits |
| R2-04 | tokio::io::copy | asupersync::io::copy | Copies through a buffer; `copy_buf` keeps what it has read when it is dropped |
| R2-05 | tokio::net::TcpStream | asupersync::net::TcpStream | Direct replacement |

### 3.3 Before/After

```text
// Before: tokio
use tokio::io::{AsyncReadExt, AsyncWriteExt};
let mut stream = tokio::net::TcpStream::connect("127.0.0.1:8080").await?;
stream.write_all(b"hello").await?;
```

```rust,no_run
// After: asupersync
use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::TcpStream;

async fn greet() -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect("127.0.0.1:8080").await?;
    stream.write_all(b"hello").await?;
    let mut answer = vec![0; 5];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}
```

### 3.4 Anti-Patterns

- AP-T2-01: Using std::io blocking calls inside async context
- AP-T2-02: Ignoring codec frame boundaries in streaming protocols
- AP-T2-03: Unbounded read buffers without backpressure

### 3.5 Failure Modes

| Failure | Symptom | Mitigation |
|---------|---------|------------|
| FM-T2-01 | Half-open TCP after migration | Enable keepalive; use read timeout |
| FM-T2-02 | Codec state corruption on cancel | Use cancel-safe codec wrapper |
| FM-T2-03 | Zero-copy path regresses to copy | Profile with tracing; check vectored I/O support |

### 3.6 Edge Cases

- Partial reads returning 0 bytes (EOF vs WouldBlock)
- Codec decode returning `None` on incomplete frame without error
- Write returning `Ok(0)` when kernel buffer is full
- Simultaneous read+write cancellation on duplex streams

### 3.7 Rollback Decision Points

| Checkpoint | Rollback Criterion | Action |
|-----------|-------------------|--------|
| After R2-01/02 migration | Latency p99 > 2x baseline | Revert to tokio traits |
| After R2-03 codec migration | Frame corruption rate > 0 | Revert codec, file bug |
| After R2-05 TcpStream swap | Connection failure rate > 1% | Revert to tokio::net |

### 3.8 Log Expectations

All I/O e2e tests must emit logs with: schema_version, scenario_id, correlation_id,
phase, outcome, detail, replay_pointer. See golden corpus `t2_io_e2e_success.json`.

---

## 4. Track T3: fs/process/signal Cookbook

### 4.1 Domain Overview

Replace tokio fs, process, and signal primitives with asupersync equivalents,
preserving POSIX signal safety and process lifecycle management.

### 4.2 Key Recipes

| Recipe | From | To | Notes |
|--------|------|-----|-------|
| R3-01 | tokio::fs::read | asupersync::fs::read | Async file I/O |
| R3-02 | tokio::fs::write | asupersync::fs::write | `write_atomic` replaces a file in one step |
| R3-03 | tokio::process::Command | asupersync::process::Command | Structured exit |
| R3-04 | tokio::signal::ctrl_c | asupersync::signal::ctrl_c | Signal handler |
| R3-05 | tokio::fs::metadata | asupersync::fs::metadata | TOCTOU-aware |

### 4.3 Before/After

```text
// Before: tokio
let contents = tokio::fs::read_to_string("config.toml").await?;
```

```rust,no_run
// After: asupersync
async fn read_config() -> std::io::Result<String> {
    asupersync::fs::read_to_string("config.toml").await
}
```

### 4.4 Anti-Patterns

- AP-T3-01: Holding file locks across await points
- AP-T3-02: Ignoring process exit codes in pipeline
- AP-T3-03: Signal handler that allocates (not async-signal-safe)

### 4.5 Failure Modes

| Failure | Symptom | Mitigation |
|---------|---------|------------|
| FM-T3-01 | File descriptor exhaustion | Use bounded concurrency for fs ops |
| FM-T3-02 | Zombie processes from missed wait() | Use structured process guard (auto-reap) |
| FM-T3-03 | Signal delivered before handler registered | Register handlers at process startup |

### 4.6 Edge Cases

- Symlink race conditions (TOCTOU between stat and open)
- Process spawn with inherited file descriptors leaking
- Signal coalescing (multiple SIGCHLD collapsed into one)
- Permission denied errors on temporary directory cleanup

### 4.7 Rollback Decision Points

| Checkpoint | Rollback Criterion | Action |
|-----------|-------------------|--------|
| After R3-01/02 fs migration | Data loss or corruption | Revert to tokio::fs immediately |
| After R3-03 process migration | Zombie process count > 0 | Revert to tokio::process |
| After R3-04 signal migration | Missed signals detected | Revert to tokio::signal |

### 4.8 Evidence

- Playbook: `docs/tokio_fs_process_signal_migration_playbook.md`
- E2E tests: `tests/tokio_fs_process_signal_e2e.rs`
- Unit tests: `tests/tokio_fs_process_signal_unit_test_matrix.rs`

---

## 5. Track T4: QUIC/H3 + Networking Cookbook

### 5.1 Domain Overview

Replace QUIC transport and HTTP/3 protocol handling with asupersync native
implementations, preserving RFC 9000/9114 compliance.

### 5.2 Key Recipes

| Recipe | From | To | Notes |
|--------|------|-----|-------|
| R4-01 | quinn::Endpoint | asupersync::net::quic_native::QuicUdpEndpoint | The UDP socket of one client; a server has `ManagedQuicEndpoint` |
| R4-02 | h3::client | asupersync::http::h3::NativeH3Client | One exchange on a connection of its own (Tokio-free) |
| R4-03 | h3::server | asupersync::web::NativeH3Listener | Serves a `Router` (Tokio-free) |
| R4-04 | quinn::Connection | asupersync::net::quic_native::NativeQuicUdpConnection | Its owner drives it; there is no task behind it |
| R4-05 | QPACK encoder | asupersync::http::h3_native::{qpack_encode_field_section, qpack_decode_field_section} | Header compression |

### 5.3 Before/After

```text
// Before: quinn + h3
let endpoint = quinn::Endpoint::client("0.0.0.0:0".parse()?)?;
let connection = endpoint.connect(addr, "example.com")?.await?;
let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection)).await?;
```

The connection is one owned value here, with no driver task beside it. The
trust roots, the connection IDs and the transport parameters go into the
handshake driver; `examples/http3_get.rs` is the whole program.

```rust,no_run
// After: asupersync with the features `http3` and `tls`
use asupersync::Cx;
use asupersync::bytes::Bytes;
use asupersync::http::h3::{
    H3RequestHead, NativeH3Client, NativeH3ClientConfig, NativeH3ClientResponse,
};
use asupersync::net::quic_core::ConnectionId;
use asupersync::net::quic_native::handshake_driver::QuicHandshakeDriver;
use asupersync::net::quic_native::{
    NativeQuicConnectionConfig, NativeQuicUdpConnection, QuicUdpEndpoint, QuicUdpEndpointConfig,
};

async fn get(
    cx: &Cx,
    server: std::net::SocketAddr,
    driver: QuicHandshakeDriver,
    first_server_id: ConnectionId,
    client_id: ConnectionId,
    request: H3RequestHead,
) -> Result<NativeH3ClientResponse, Box<dyn std::error::Error + Send + Sync>> {
    let endpoint =
        QuicUdpEndpoint::bind(cx, "0.0.0.0:0".parse()?, QuicUdpEndpointConfig::default()).await?;
    let connection = NativeQuicUdpConnection::connect(
        cx,
        endpoint,
        server,
        driver,
        first_server_id,
        client_id,
        NativeQuicConnectionConfig::default(),
        b"h3",
    )
    .await?;
    let client = NativeH3Client::new(connection, NativeH3ClientConfig::default())?;
    Ok(client.execute(cx, request, Bytes::new()).await?)
}
```

### 5.4 Anti-Patterns

- AP-T4-01: Ignoring QUIC connection migration events
- AP-T4-02: Not handling 0-RTT replay attacks
- AP-T4-03: Hardcoded congestion control parameters

### 5.5 Failure Modes

| Failure | Symptom | Mitigation |
|---------|---------|------------|
| FM-T4-01 | Handshake timeout on lossy networks | Tune initial RTT estimate; enable retry |
| FM-T4-02 | Stream reset storm under congestion | Implement per-stream backpressure |
| FM-T4-03 | QPACK decoder blocked on missing dynamic table entries | Bound dynamic table size; fall-back to static |

### 5.6 Edge Cases

- Connection migration during active streams (IP address change)
- 0-RTT data rejected by server (replay protection)
- MAX_STREAMS limit reached mid-request
- Stateless reset received after connection close

### 5.7 Rollback Decision Points

| Checkpoint | Rollback Criterion | Action |
|-----------|-------------------|--------|
| After R4-01 endpoint migration | Handshake failure > 5% | Revert to quinn |
| After R4-02/03 H3 migration | Request success rate < 99% | Revert to h3 crate |
| After R4-05 QPACK migration | Header decode errors > 0 | Revert QPACK, file bug |

### 5.8 Evidence

- E2E tests: `tests/tokio_quic_h3_e2e_scenario_manifest.rs`
- Forensic log schema: `artifacts/quic_h3_forensic_log_schema_v1.json`

---

## 6. Track T5: Web/gRPC/Middleware Cookbook

### 6.1 Domain Overview

Replace axum/tonic/tower stack with asupersync web, gRPC, and service
layer equivalents. See dedicated runbook at
`docs/tokio_web_grpc_migration_runbook.md`.

### 6.2 Key Recipes

| Recipe | From | To | Notes |
|--------|------|-----|-------|
| R5-01 | axum::Router | asupersync::web::Router | HTTP routing |
| R5-02 | axum::extract::Json | asupersync::web::JsonExtract | Request extraction; `web::Json` is the response |
| R5-03 | tonic::transport::Server | asupersync::grpc::Server | gRPC server |
| R5-04 | tower::Layer | asupersync::service::Layer | Middleware |
| R5-05 | tonic-web | asupersync::grpc::web | gRPC-web bridge |

### 6.3 Before/After

```text
// Before: axum + tokio
use axum::{Router, routing::get, Json};
let app = Router::new().route("/api", get(handler));
axum::serve(listener, app).await?;
```

```rust,no_run
// After: asupersync
use asupersync::http::h1::Http1Listener;
use asupersync::runtime::Runtime;
use asupersync::web::{FnHandler, Json, Router, get};

fn hello() -> Json<&'static str> {
    Json("hello")
}

#[asupersync::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/api", get(FnHandler::new(hello)));
    let listener =
        Http1Listener::bind_upgradeable("127.0.0.1:8080", app.into_http1_handler()).await?;
    let runtime = Runtime::current_handle().expect("the entry macro built a runtime");
    listener.run(&runtime).await?;
    Ok(())
}
```

A handler is wrapped by its kind: `FnHandler` for a plain function,
`AsyncCxFnHandler` for an async one that takes the request's `Cx`, and a number
at the end of the name for each extractor.

### 6.4 Anti-Patterns

- AP-T5-01: Direct tokio::spawn in request handlers (use regions)
- AP-T5-02: Missing correlation ID propagation through middleware chain
- AP-T5-03: Unbounded request body without max_body_size

### 6.5 Failure Modes

| Failure | Symptom | Mitigation |
|---------|---------|------------|
| FM-T5-01 | Middleware ordering change breaks auth | Document middleware stack order requirements |
| FM-T5-02 | gRPC deadline not propagated through layers | Use CancelAware wrapper for all service calls |
| FM-T5-03 | Extractor type mismatch at runtime | Use compile-time extractor validation |

### 6.6 Edge Cases

- Request body dropped before fully consumed (backpressure signal)
- WebSocket upgrade during middleware chain processing
- gRPC bidirectional streaming with client-side cancellation
- Middleware timeout firing during body streaming

### 6.7 Rollback Decision Points

| Checkpoint | Rollback Criterion | Action |
|-----------|-------------------|--------|
| After R5-01 router migration | Route matching regression | Revert to axum::Router |
| After R5-03 gRPC migration | Streaming error rate > 0.1% | Revert to tonic |
| After R5-04 middleware migration | Auth/CORS failures | Revert to tower::Layer |

### 6.8 Evidence

- Runbook: `docs/tokio_web_grpc_migration_runbook.md`
- Parity map: `docs/tokio_web_grpc_parity_map.md`
- E2E tests: `tests/web_grpc_e2e_service_scripts.rs`
- Unit tests: `tests/web_grpc_exhaustive_unit.rs`

---

## 7. Track T6: Database/Messaging Cookbook

### 7.1 Domain Overview

Replace database pooling (deadpool/bb8), PostgreSQL drivers, Redis clients,
and message broker adapters with asupersync equivalents.

### 7.2 Key Recipes

| Recipe | From | To | Notes |
|--------|------|-----|-------|
| R6-01 | deadpool::Pool | asupersync::database::AsyncDbPool | Connection pool |
| R6-02 | sqlx::PgPool | asupersync::database::postgres::PgConnectionManager | The manager that makes R6-01 a Postgres pool |
| R6-03 | redis::Client | asupersync::messaging::RedisClient | Each call takes the `Cx` |
| R6-04 | rdkafka::producer | asupersync::messaging::KafkaProducer | Needs the feature `kafka`; without it a send returns an error |
| R6-05 | nats::Client | asupersync::messaging::NatsClient | Each call takes the `Cx` |

### 7.3 Before/After

```text
// Before: sqlx + tokio
let pool = sqlx::PgPool::connect("postgres://...").await?;
let row = sqlx::query("SELECT 1").fetch_one(&pool).await?;
```

```rust,no_run
// After: asupersync with the feature `postgres`
use asupersync::Cx;
use asupersync::database::postgres::PgConnectionManager;
use asupersync::database::{AsyncDbPool, DbPoolConfig, PgRow};

async fn first_row(cx: &Cx) -> Result<Option<PgRow>, Box<dyn std::error::Error + Send + Sync>> {
    let manager = PgConnectionManager::from_url("postgres://app@localhost/app")?;
    let pool = AsyncDbPool::new(manager, DbPoolConfig::with_max_size(10));
    // The connection goes back to the pool when it is dropped.
    let mut connection = pool.get(cx).await?;
    Ok(connection.query_one(cx, "SELECT 1").await.into_result()?)
}
```

`query_one` answers `None` for an empty result, where sqlx's `fetch_one` returns
an error.

### 7.4 Anti-Patterns

- AP-T6-01: Leaking pooled connections (missing release on error paths)
- AP-T6-02: Unbounded message queue without backpressure
- AP-T6-03: Blocking database calls in async context

### 7.5 Failure Modes

| Failure | Symptom | Mitigation |
|---------|---------|------------|
| FM-T6-01 | Pool exhaustion under load | Configure max_connections; add wait timeout |
| FM-T6-02 | Transaction deadlock | Use consistent lock ordering; set statement_timeout |
| FM-T6-03 | Message broker reconnect loop | Exponential backoff with jitter; circuit breaker |

### 7.6 Edge Cases

- Connection reset during transaction (needs rollback detection)
- Kafka partition rebalance during consume
- Redis cluster failover mid-pipeline
- NATS message redelivery after ack timeout

### 7.7 Rollback Decision Points

| Checkpoint | Rollback Criterion | Action |
|-----------|-------------------|--------|
| After R6-01 pool migration | Connection leak detected | Revert to deadpool |
| After R6-02 Postgres migration | Query regression > 10% | Revert to sqlx |
| After R6-04 Kafka migration | Message loss > 0 | Revert to rdkafka immediately |

### 7.8 Evidence

- Migration packs: `docs/tokio_t6_migration_packs.md`
- Contract: `docs/tokio_db_messaging_migration_packs_contract.md`
- E2E tests: `tests/e2e_t6_data_path.rs`
- Unit tests: `tests/t6_database_messaging_unit_matrix.rs`

---

## 8. Track T7: Interop Adapters Cookbook

### 8.1 Domain Overview

Bridge selected Tokio, hyper, and Tower traits with
`asupersync-tokio-compat`. The compat crate does not construct or enter a Tokio
runtime. Components that require Tokio's reactor, task scheduler, timer driver,
or `tokio::runtime::Handle::current()` must remain behind an explicitly owned
Tokio island until they are replaced.

### 8.2 Key Recipes

| Recipe | From | To | Notes |
|--------|------|-----|-------|
| R7-01 | poll-time Asupersync context | `runtime::with_tokio_context` | Installs only `Cx`; not a Tokio runtime |
| R7-02 | hyper task publication | `hyper_bridge::AsupersyncExecutor::with_spawn_fn` | Caller supplies the region-owned callback |
| R7-03 | hyper timer traits | `hyper_bridge::AsupersyncTimer` | Implements hyper timer traits, not Tokio time |
| R7-04 | Tokio/hyper I/O traits | `io::{TokioIo, AsupersyncIo}` | Pure trait wrappers |
| R7-05 | HTTP body traits | `body_bridge` | Body conversion only; no client/server runtime |

### 8.3 Before/After

```toml
# Before: bare tokio crate dependency
[dependencies]
tokio = { version = "1", features = ["full"] }
```

```toml
# After: asupersync with compat bridge
[dependencies]
asupersync = "0.7.0"
asupersync-tokio-compat = { version = "0.7.0", features = ["full"] }
```

This dependency change alone does not let a Tokio-runtime-dependent library run
on Asupersync. Keep the dependency's Tokio runtime together with it unless a
source-level audit proves that only the shipped trait bridges are required.

### 8.4 Adapter Examples for Common Tokio-Dependent Crates

Use this track for incremental migration only. Prefer native Asupersync surfaces
when they already cover the workload; use `asupersync-tokio-compat` when a
third-party crate is still hard-wired to Tokio traits, hyper runtime traits, or
Tower service traits.

| Crate family | Preferred path | Adapter path | Required compat features |
|--------------|----------------|--------------|--------------------------|
| `reqwest` / hyper clients | `asupersync::http` client/pool surfaces | keep reqwest and its Tokio runtime in an owned island; lower-level custom hyper code may use explicit hyper/I/O components after source audit | depends on audited traits |
| `axum` / Tower middleware | native `asupersync::web` and `asupersync::service` | `FromTower` can preserve a compatible Tower service trait, but does not provide axum's Tokio runtime | `tower-bridge` |
| `tonic` clients/servers | native `asupersync::grpc` | keep tonic transport and its Tokio runtime together unless a bounded lower-level trait-only integration is proven | depends on audited traits |
| `sqlx` / Tokio database pools | native `asupersync::database::{postgres,mysql,sqlite}` | keep the pool and its Tokio runtime in one owned island; `with_tokio_context` alone is insufficient | none supplied for sqlx runtime |

#### R7-06: Retain a Tokio-locked HTTP client temporarily

Keep reqwest and an independently owned Tokio runtime behind one application
boundary. Send bounded requests into that island, propagate the caller's
deadline/cancellation explicitly, and make island shutdown part of the owning
region's close protocol. Do not wrap `client.execute(...)` in
`with_tokio_context`: that helper installs only Asupersync's `Cx`, so
`tokio::runtime::Handle::current()` remains unavailable.

#### R7-07: Wrap a Tower middleware stack during router migration

```rust
use asupersync::Cx;
use asupersync_tokio_compat::tower_bridge::{BridgeError, FromTower};
use http::Request;

async fn call_legacy_tower<S, B>(
    cx: &Cx,
    service: &FromTower<S, Request<B>>,
    request: Request<B>,
) -> Result<S::Response, BridgeError<S::Error>>
where
    S: tower::Service<Request<B>> + Send,
    S::Future: Send,
    S::Error: Send,
    B: Send,
{
    service.call(cx, request).await
}
```

Boundary rule: the `FromTower` bridge polls readiness under an Asupersync
`Mutex`, installs `Cx` while polling Tower futures, and maps cancellation to
`BridgeError::Cancelled`. Keep this wrapper at the service edge, not scattered
through handlers. Audit every middleware layer separately: `FromTower` does not
create the Tokio runtime that Tokio-bound middleware may require.

#### R7-08: Keep a tonic client while porting service internals

Keep the tonic channel and its Tokio runtime in the same explicit island. Copy
`grpc-timeout`, auth, and trace metadata into the island request; map completion,
status, timeout, and caller cancellation back into distinct Asupersync outcomes.
The hyper and I/O adapters are components for audited lower-level wiring, not a
drop-in tonic transport and not a replacement for Tokio runtime context.

#### R7-09: Keep an sqlx pool behind an owned runtime boundary

The sqlx pool, its driver tasks, and its Tokio runtime stay together. The
Asupersync side owns a bounded request channel and shutdown handshake. Pool
acquisition and transaction lifetimes remain obligations: a cancelled request
must release the checked-out connection or roll back the transaction before the
island acknowledges cancellation. There is no shipped `sqlx_runtime` feature.

### 8.5 Adapter Exit Criteria

The adapter bridge should shrink over time. A crate family is ready to leave
T7 when all of the following are true:

- A native Asupersync surface covers the production use case with equivalent
  structured logging and error taxonomy.
- The native path has an executable proof lane (`rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_tokio_migration_cookbooks_docs cargo test ...`)
  covering cancellation, timeout/deadline propagation, and resource cleanup.
- The adapter fallback is documented as rollback-only, with a concrete
  threshold such as latency p99, error rate, or connection/lease leak count.

### 8.6 Anti-Patterns

- AP-T7-01: Hiding a second runtime instead of making its lifecycle boundary explicit
- AP-T7-02: Mixing `tokio::spawn` and `Cx::spawn` without coordination
- AP-T7-03: Not propagating cancellation across runtime boundary

### 8.7 Failure Modes

| Failure | Symptom | Mitigation |
|---------|---------|------------|
| FM-T7-01 | Deadlock between runtimes | Never synchronously block across the island boundary; use bounded request/response handoff |
| FM-T7-02 | Timer drift in bridge layer | Use unified time source; test with deterministic clock |
| FM-T7-03 | Cancel not reaching tokio future | Wrap with CancelAware; verify propagation in tests |

### 8.8 Edge Cases

- Tokio crate spawns background task that outlives region
- Hyper connection pool reuse across cancel boundary
- Tower middleware state shared between bridge and native services
- Body stream backpressure across runtime boundary

### 8.9 Rollback Decision Points

| Checkpoint | Rollback Criterion | Action |
|-----------|-------------------|--------|
| After R7-01 Cx polling bridge | Latency overhead > 1ms per call | Profile bridge path |
| After R7-04 I/O bridge | Throughput < 80% of direct tokio | Optimize or revert |
| After R7-05 body bridge | Data corruption in body round-trip | Revert immediately |

### 8.10 Evidence

- Support matrix: `docs/tokio_interop_support_matrix.md`
- Adapter arch: `docs/tokio_adapter_boundary_architecture.md`
- E2E tests: `tests/tokio_interop_e2e_scenarios.rs`
- Compat crate: `asupersync-tokio-compat/`

---

## 9. Cross-Cutting Concerns

### 9.1 Structured Logging

All cookbook recipes MUST produce structured logs conforming to the golden
corpus schema. See `tests/fixtures/logging_golden_corpus/manifest.json`.

### 9.2 Correlation ID Propagation

Every migration recipe must propagate correlation IDs from edge to database:
`edge -> middleware -> handler -> service -> adapter -> database/message broker`

### 9.3 Rollback Decision Points

Each recipe includes explicit rollback criteria:
- Latency regression > 2x baseline
- Error rate > 1%
- Test failure in T8.12 e2e logging gates

### 9.4 Every Replacement by Name

The right-hand sides of all recipe tables. A name that goes away breaks the
build of this page.

```rust
use asupersync::codec::{Decoder, Encoder};
use asupersync::database::AsyncDbPool;
use asupersync::database::postgres::PgConnectionManager;
use asupersync::fs::{metadata, read, write, write_atomic};
use asupersync::grpc::{Server, web as grpc_web};
use asupersync::http::h3::NativeH3Client;
use asupersync::http::h3_native::{qpack_decode_field_section, qpack_encode_field_section};
use asupersync::io::{AsyncRead, AsyncWrite, copy, copy_buf};
use asupersync::messaging::{KafkaProducer, NatsClient, RedisClient};
use asupersync::net::TcpStream;
use asupersync::net::quic_native::{ManagedQuicEndpoint, NativeQuicUdpConnection, QuicUdpEndpoint};
use asupersync::process::Command;
use asupersync::service::Layer;
use asupersync::signal::ctrl_c;
use asupersync::web::{Json, JsonExtract, NativeH3Listener, Router};
use asupersync_tokio_compat::body_bridge::{IntoHttpBody, collect_body, collect_body_limited};
use asupersync_tokio_compat::hyper_bridge::{AsupersyncExecutor, AsupersyncTimer};
use asupersync_tokio_compat::io::{AsupersyncIo, TokioIo};
use asupersync_tokio_compat::runtime::with_tokio_context;
use asupersync_tokio_compat::tower_bridge::FromTower;
```

---

## 10. User-Friction Assumptions

| Assumption | Threshold | Validation Method |
|-----------|-----------|-------------------|
| Migration time per endpoint | < 30 min | T9.10 lab measurement |
| Zero downtime migration | Required | Canary deployment |
| Learning curve | < 2 hours for experienced Tokio dev | T9.10 user study |
| Compilation time regression | < 10% | CI benchmark |

---

## 11. CI Commands

```bash
rch exec -- env CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_tokio_migration_cookbooks_docs cargo test --test tokio_migration_cookbook_enforcement -- --nocapture
```

---

## 12. Downstream Binding

This document is a prerequisite for:
- `asupersync-2oh2u.11.10` (T9.10: user-journey migration labs)
- `asupersync-2oh2u.11.4` (T9.4: production-grade reference applications)

---

## 13. Revision History

| Date | Author | Change |
|------|--------|--------|
| 2026-05-07 | BlackHollow | Added common Tokio-dependent crate adapter examples and current compat feature/version guidance |
| 2026-03-04 | SapphireHill | Initial creation; 6 domain cookbooks, 30 recipes, failure modes, edge cases, rollback points |
