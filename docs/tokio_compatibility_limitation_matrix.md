# Compatibility and Limitation Matrix with Rationale

> **WITHDRAWN IN PART on 2026-12-22** (`asupersync-bi2462.221`).
>
> - The migration results in section 5 were never measured. No run of the migration lab is on record.
> - The classifications in section 3 are what the author judged in March 2026. They cited 43 test
>   paths, and none of them ever existed. The Evidence column now names the code that holds the
>   feature and its own tests. A path there does not mean that a test compares that code with
>   the crate in the same row, so "Full" is a judgement and not a parity result.
> - The rows were not reviewed again for this withdrawal. Where they disagree with the coverage map
>   in the README, the README is right.
>
> `tests/tokio_measured_claims_census.rs` checks that no measured value comes back without a result
> file.

**Bead**: `asupersync-2oh2u.11.3` ([T9.3])
**Program**: `asupersync-2oh2u` ([TOKIO-REPLACE])
**Author**: SapphireHill (claude-code / opus-4.6)
**Date**: 2026-03-04
**Dependencies**: `asupersync-2oh2u.11.10` (migration lab KPIs), `asupersync-2oh2u.11.2` (cookbooks)
**Policy Version**: 1.0.0
**Purpose**: Publish a compatibility and limitation matrix with a rationale for every
full/partial/unsupported classification.

---

## 1. Scope

This document provides:
- Per-capability compatibility classification (Full, Partial, Unsupported, Adapter)
- Rationale for each classification, and where the code and its tests are
- User-impact assessment for each limitation
- Mitigation guidance, escalation path, and ownership for every gap
- A JSON layout for downstream tooling (no such file is published)

---

## 2. Classification Definitions

| Status | Symbol | Definition | Intended gate (none runs) |
|--------|--------|-----------|----------------|
| Full | F | Judged to cover what the Tokio crate is used for; no parity test | Hard-fail gate |
| Partial | P | Core functionality exists; known feature gaps documented | Hard-fail gate for covered surface |
| Adapter | A | Functionality available via asupersync-tokio-compat bridge | Bridge compile + conformance tests |
| Unsupported | U | Not available; workaround or external crate required | Documented in gap register |
| Planned | Z | Scheduled for future release; not yet available | Tracked in roadmap |

---

## 3. Capability Compatibility Matrix

### 3.1 Core Runtime (F01–F02)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Task spawning | tokio::spawn | F | Region-owned spawn with structured concurrency | src/cx/scope.rs |
| Work-stealing scheduler | tokio::runtime::Runtime | F | Multi-threaded scheduler with LIFO owner, FIFO steal | src/runtime/scheduler/ |
| Blocking pool | tokio::task::spawn_blocking | F | Dedicated blocking thread pool with Cx propagation | src/runtime/blocking_pool.rs |
| Graceful shutdown | Runtime::shutdown_timeout | F | Region close = quiescence; deterministic drain | src/runtime/builder.rs |
| Current-thread runtime | tokio::runtime::current_thread | F | Single-threaded executor with cooperative yielding | src/runtime/builder.rs |
| Structured concurrency | (no equivalent) | F | Superior to tokio: region-scoped tasks, obligation tracking | src/record/region.rs |

### 3.2 Channels and Synchronization (F03–F04)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| mpsc channel | tokio::sync::mpsc | F | Cancel-aware, bounded/unbounded, waker dedup. `Receiver::close` also revokes the permits that are out; `Receiver::close_gracefully` lets them send, as Tokio's `close` does | src/channel/mpsc.rs |
| oneshot channel | tokio::sync::oneshot | F | Single-value channel with cancel detection | src/channel/oneshot.rs |
| broadcast channel | tokio::sync::broadcast | F | Multi-producer multi-consumer with dedup | src/channel/broadcast.rs |
| watch channel | tokio::sync::watch | F | Single-value observable with waker dedup | src/channel/watch.rs |
| Mutex | tokio::sync::Mutex | F | Async-aware with ShardedState | src/sync/mutex.rs |
| RwLock | tokio::sync::RwLock | F | Reader-writer lock with Arc<AtomicBool> wakers | src/sync/rwlock.rs |
| Semaphore | tokio::sync::Semaphore | F | Counting semaphore with cascading wakeup | src/sync/semaphore.rs |
| Notify | tokio::sync::Notify | F | WaiterSlab-based notification | src/sync/notify.rs |
| Barrier | tokio::sync::Barrier | F | Condvar-based barrier | src/sync/barrier.rs |
| OnceCell | tokio::sync::OnceCell | F | AtomicU8-based lazy init | src/sync/once_cell.rs |

### 3.3 Time (F05)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Sleep | tokio::time::sleep | F | Timer-wheel based with deterministic lab mode | src/time/sleep.rs |
| Interval | tokio::time::interval | F | Periodic timer with MissedTickBehavior | src/time/interval.rs |
| Timeout | tokio::time::timeout | F | CancelAware wrapper with configurable modes | src/time/timeout_future.rs |
| Instant | tokio::time::Instant | F | Pluggable time source for lab replay | src/time/driver.rs |

### 3.4 I/O and Codec (F06–F08)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| AsyncRead/AsyncWrite | tokio::io traits | F | Trait-compatible with cancel-safety | src/io/ |
| BufReader/BufWriter | tokio::io::Buf* | F | Buffered I/O adapters | src/io/ |
| copy/copy_bidirectional | tokio::io::copy | F | Zero-copy when possible | src/io/copy.rs |
| Codec framework | tokio_util::codec | F | Encoder/Decoder with frame boundaries | src/codec/ |
| Bytes | bytes::Bytes | F | Zero-copy byte buffer | src/bytes/ |
| Reactor | tokio::io (epoll/kqueue) | F | Event-driven with polling crate backend | src/runtime/reactor/ |

### 3.5 Networking (F10–F14)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| TcpStream/TcpListener | tokio::net::Tcp* | F | Full TCP with keepalive, nodelay | src/net/tcp/ |
| UdpSocket | tokio::net::UdpSocket | F | Datagram I/O with multicast | src/net/udp.rs |
| UnixStream/UnixListener | tokio::net::Unix* | F | Unix domain sockets | src/net/unix/ |
| DNS resolution | tokio::net::lookup_host | F | Async DNS with system resolver | src/net/dns/ |
| TLS | tokio-rustls/tokio-native-tls | F | Rustls-based TLS with cert management | src/tls/ |
| WebSocket | tokio-tungstenite | F | Client and server WebSocket | src/net/websocket/ |

### 3.6 QUIC and HTTP/3 (F16)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| QUIC transport | quinn | P | Core transport complete; connection migration partial | src/net/quic_native/ |
| QUIC stream multiplexing | quinn streams | F | Bidirectional and unidirectional streams | src/net/quic_native/ |
| HTTP/3 client | h3 client | P | Request/response works; push promise not implemented | src/http/h3_native.rs |
| HTTP/3 server | h3 server | P | Handler dispatch works; some edge cases pending | src/http/h3_native.rs |
| QPACK header compression | h3 QPACK | F | Static + dynamic table encoding/decoding | src/http/h3_native.rs |
| 0-RTT early data | quinn 0-RTT | P | Client sending works; server replay protection partial | src/net/quic_native/ |

### 3.7 HTTP/1.1 and HTTP/2 (F15)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| HTTP/1.1 client | reqwest/hyper | F | Full client with connection pooling, TLS | src/http/h1/ |
| HTTP/1.1 server | hyper/axum | F | Request routing, middleware, extractors | src/http/h1/ |
| HTTP/2 client | hyper h2 | F | Multiplexed streams, flow control | src/http/h2/ |
| HTTP/2 server | hyper h2 | F | Server push, HPACK compression | src/http/h2/ |
| Request builder | reqwest::RequestBuilder | F | Fluent API with typed headers | src/http/h1/http_client.rs |
| Cookie jar | reqwest::cookie | F | Host-keyed cookie store | src/http/h1/http_client.rs |
| Proxy support | reqwest::Proxy | F | HTTP, HTTPS, SOCKS5 proxy | src/http/h1/http_client.rs |
| Multipart form | reqwest::multipart | F | Multipart form-data encoding | src/http/h1/http_client.rs |
| Redirect following | reqwest redirects | F | Configurable redirect policy | src/http/h1/http_client.rs |

### 3.8 Web Framework and gRPC (F17–F18)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Router | axum::Router | F | Path-based routing with typed extractors | src/web/router.rs |
| Extractors (Json, Path, Query) | axum::extract | F | Type-safe request extraction | src/web/extract.rs |
| Middleware/Layers | tower::Layer | F | Composable service middleware | src/service/ |
| State management | axum::State | F | Shared application state | src/web/extract.rs |
| WebSocket upgrade | axum WebSocket | F | HTTP upgrade to WebSocket | src/web/websocket.rs |
| gRPC unary | tonic unary | F | Request/response gRPC | src/grpc/ |
| gRPC server streaming | tonic streaming | F | Server-to-client streams | src/grpc/ |
| gRPC client streaming | tonic streaming | F | Client-to-server streams | src/grpc/ |
| gRPC bidirectional | tonic streaming | F | Full duplex streaming | src/grpc/ |
| gRPC compression | tonic compression | F | gzip via flate2 | src/grpc/ |
| gRPC-web | tonic-web | F | Browser-compatible gRPC | src/grpc/web.rs |
| gRPC reflection | tonic-reflection | U | Development tooling only; not critical for production | — |

### 3.9 Database and Messaging (F19–F20)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Connection pooling | deadpool/bb8 | F | Generic async pool with lifecycle hooks | src/sync/pool.rs |
| PostgreSQL client | tokio-postgres/sqlx | P | Core query/transaction works; compile-time checking requires tokio | src/database/postgres.rs |
| PostgreSQL cancellation | sqlx cancel | F | Mid-flight cancellation with connection close | src/database/postgres.rs |
| Redis client | redis-rs | P | Core operations work; cluster failover partial | src/messaging/redis.rs |
| Kafka producer/consumer | rdkafka | P | BaseConsumer works; StreamConsumer requires tokio handle | src/messaging/kafka.rs |
| NATS client | async-nats | P | Core pub/sub works; JetStream partial | src/messaging/nats.rs |
| SQLx compile-time checks | sqlx::query! | U | Requires direct tokio dependency in build script | — |
| AMQP (RabbitMQ) | lapin | A | Via asupersync-tokio-compat blocking bridge | asupersync-tokio-compat/ |

### 3.10 Service Layer (F21)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Service trait | tower::Service | F | Equivalent trait with Cx parameter | src/service/ |
| ServiceBuilder | tower::ServiceBuilder | F | Composable service construction (layer order is reversed: last-added layer is outermost) | src/service/builder.rs |
| Load balancing | tower::balance | F | Round-robin, random, P2C | src/service/load_balance.rs |
| Rate limiting | tower::limit | F | Token bucket with sliding window | src/service/rate_limit.rs |
| Circuit breaker | tower hedge/circuit | F | Half-open/closed/open states | src/combinator/circuit_breaker.rs |
| Retry | tower::retry | F | Configurable retry with backoff | src/combinator/retry.rs |
| Timeout | tower::timeout | F | Per-request timeout with CancelAware | src/service/timeout.rs |

### 3.11 Filesystem, Process, Signal (F22–F24)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Async file I/O | tokio::fs | F | Read, write, metadata, rename, remove | src/fs/ |
| Directory operations | tokio::fs | F | Create, read_dir, remove_dir | src/fs/ |
| Process spawning | tokio::process::Command | F | Structured exit codes with Outcome | src/process.rs |
| Process I/O | tokio::process stdio | F | Piped stdin/stdout/stderr | src/process.rs |
| Signal handling (Unix) | tokio::signal | F | SIGINT, SIGTERM, SIGCHLD, SIGUSR1/2 | src/signal/ |
| Signal handling (Windows) | tokio::signal::windows | P | ctrl_c works; ctrl_break/ctrl_close partial | src/signal/ |
| Process PTY | (no direct equivalent) | U | Edge case; use external crate | — |

### 3.12 Streams and Observability (F25–F27)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Stream trait | tokio_stream::Stream | F | Async iterator with combinators | src/stream/ |
| StreamExt combinators | tokio_stream::StreamExt | F | map, filter, take, merge, chain | src/stream/ |
| Tracing integration | tracing subscriber | F | Structured logging with spans | src/tracing_compat.rs |
| Metrics | tokio::runtime::metrics | F | Runtime, scheduler, I/O metrics | src/observability/ |
| Lab/deterministic testing | (no equivalent) | F | Deterministic replay, controlled time | src/lab/ |

### 3.13 Tokio Interop (F28)

| Capability | Tokio Equivalent | Status | Rationale | Evidence |
|-----------|-----------------|--------|-----------|----------|
| Hyper v1 executor bridge | hyper::rt::Executor | A | AsupersyncExecutor routes spawn to region | asupersync-tokio-compat/ |
| Hyper v1 timer bridge | hyper::rt::Timer | A | AsupersyncTimer wraps time source | asupersync-tokio-compat/ |
| Tower service bridge | tower::Service | A | FromTower/IntoTower bidirectional | asupersync-tokio-compat/ |
| HTTP body bridge | http_body::Body | A | IntoHttpBody with frame/trailer support | asupersync-tokio-compat/ |
| I/O trait bridge | tokio::io traits | A | TokioIo/AsupersyncIo newtype wrappers | asupersync-tokio-compat/ |
| CancelAware wrapper | (no equivalent) | A | Cancel propagation across runtime boundary | asupersync-tokio-compat/ |
| Blocking bridge | tokio::task::spawn_blocking | A | block_on_sync with Cx propagation | asupersync-tokio-compat/ |

---

## 4. Limitation Register

### 4.1 Active Limitations

| Lim ID | Capability | Status | User Impact | Mitigation | Escalation | Owner |
|--------|-----------|--------|-------------|-----------|-----------|-------|
| L-01 | QUIC connection migration | P | Mobile clients may experience drops on network change | Enable retry; use connection ID persistence | File upstream if quinn API changes | T4 |
| L-02 | HTTP/3 push promise | P | Server push not available; use HTTP/2 or preload hints | Fallback to HTTP/2 push | Planned for post-1.0 | T4 |
| L-03 | 0-RTT replay protection | P | Server-side replay detection incomplete | Disable 0-RTT for sensitive endpoints | T4 track priority | T4 |
| L-04 | SQLx compile-time checks | U | Cannot use sqlx::query! macro | Use runtime query validation or manual SQL | Not planned (requires tokio build dep) | T6 |
| L-05 | rdkafka StreamConsumer | P | StreamConsumer requires tokio runtime handle | Use BaseConsumer or tokio-compat bridge | Evaluate with rdkafka maintainers | T6 |
| L-06 | Redis cluster failover | P | Cluster topology changes may cause brief unavailability | Implement retry with exponential backoff | T6 track improvement | T6 |
| L-07 | NATS JetStream | P | Consumer/producer API partial; basic pub/sub complete | Use basic NATS for now; JetStream tracked | T6 track improvement | T6 |
| L-08 | gRPC reflection | U | Cannot use grpc_cli or grpcurl for discovery | Use proto files directly; document endpoints | Low priority (dev tooling) | T5 |
| L-09 | Windows signal handling | P | ctrl_break and ctrl_close signals partial | Use ctrl_c (works); document Windows limitations | Platform completeness track | T3 |
| L-10 | Process PTY | U | No pseudoterminal support for interactive processes | Use external crate (portable-pty) | Out of scope for core | T3 |

### 4.2 Limitation Rationale

Each limitation is classified based on:

| Factor | Weight | Description |
|--------|--------|-------------|
| User workflow blockage | 0.30 | Does this prevent a common migration path? |
| Workaround availability | 0.25 | Can users achieve the same result another way? |
| Downstream dependency count | 0.20 | How many crates/services depend on this? |
| Implementation complexity | 0.15 | Engineering effort to resolve |
| Safety/correctness risk | 0.10 | Does the limitation affect invariant preservation? |

### 4.3 Limitation Severity Classification

| Severity | Criteria | Count |
|----------|----------|-------|
| Critical | Blocks common migration; no workaround | 0 |
| High | Blocks some migrations; workaround exists but costly | 2 (L-04, L-05) |
| Medium | Affects niche workflows; reasonable workaround | 5 (L-01, L-02, L-03, L-06, L-07) |
| Low | Affects rare workflows; trivial workaround or out of scope | 3 (L-08, L-09, L-10) |

---

## 5. Migration Lab Evidence Summary

The migration lab (T9.10) is a method, described in
`docs/tokio_migration_lab_kpi_contract.md`. No run of it is on record, so no
classification above rests on it:

| Archetype | Lab Result | Friction KPIs | Limitations that apply |
|-----------|-----------|---------------|------------------------|
| REST CRUD API | not measured | not measured | none listed |
| gRPC microservice | not measured | not measured | L-08 |
| Event pipeline (Kafka) | not measured | not measured | L-05 |
| Real-time WebSocket | not measured | not measured | none listed |
| CLI tool | not measured | not measured | none listed |
| Hybrid Tokio-compat | not measured | not measured | none listed |

---

## 6. Invariant Preservation Status

These are design rules for every row above. No test checks them per row:

| Invariant | Status | Enforcement |
|-----------|--------|-------------|
| INV-1: No ambient authority | Design rule | All adapters receive Cx explicitly |
| INV-2: Structured concurrency | Design rule | Region-owned tasks in all paths |
| INV-3: Cancellation is a protocol | Design rule | CancelAware on all adapter futures |
| INV-4: No obligation leaks | Design rule | Region close releases all obligations |
| INV-5: Outcome severity lattice | Design rule | Results mapped to Ok/Err/Cancelled/Panicked |

---

## 7. Machine-Readable Schema

Layout for a JSON form of this matrix. No such file is published:

```json
{
  "schema_version": "1.0.0",
  "bead_id": "asupersync-2oh2u.11.3",
  "policy_version": "1.0.0",
  "generated_at": "<ISO-8601>",
  "classification_definitions": {
    "F": "Full: judged to cover the Tokio crate, no parity test",
    "P": "Partial: core functionality with known gaps",
    "A": "Adapter: available via compat bridge",
    "U": "Unsupported: not available",
    "Z": "Planned: scheduled for future release"
  },
  "capabilities": [
    {
      "id": "F01",
      "name": "Core Runtime",
      "entries": [
        {
          "capability": "Task spawning",
          "tokio_equivalent": "tokio::spawn",
          "status": "F",
          "rationale": "Region-owned spawn with structured concurrency",
          "evidence_path": "src/cx/scope.rs"
        }
      ]
    }
  ],
  "limitations": [
    {
      "lim_id": "L-01",
      "capability": "QUIC connection migration",
      "status": "P",
      "severity": "Medium",
      "user_impact": "Mobile clients may experience drops on network change",
      "mitigation": "Enable retry; use connection ID persistence",
      "escalation_path": "File upstream if quinn API changes",
      "owner_track": "T4"
    }
  ],
  "lab_evidence": [
    {
      "archetype": "REST CRUD API",
      "result": "not measured",
      "kpis_passed": null,
      "kpis_total": null,
      "limitations_encountered": []
    }
  ],
  "summary": {
    "total_capabilities": 93,
    "full_count": 73,
    "partial_count": 9,
    "adapter_count": 8,
    "unsupported_count": 3,
    "planned_count": 0
  }
}
```

---

## 8. Release Governance

### 8.1 Version Policy

| Parameter | Value |
|-----------|-------|
| Matrix version | 1.0.0 |
| Applies to | asupersync 0.1.x + asupersync-tokio-compat 0.1.x |
| Review cadence | Monthly or on track closure |
| Staleness threshold | 30 days warning, 60 days hard-fail |

### 8.2 Classification Change Policy

- **Upgrade** (P→F): Requires all parity contract tests passing + migration lab validation
- **Downgrade** (F→P): Requires issue filed with severity, impact, and remediation timeline
- **New limitation**: Must include all fields (mitigation, escalation, owner) before merge

---

## 9. Downstream Binding

| Downstream Bead | Binding |
|-----------------|---------|
| `asupersync-2oh2u.11.5` | Release channels consume matrix for feature-gate decisions |
| `asupersync-2oh2u.11.9` | GA readiness checklist validates matrix completeness |
| `asupersync-2oh2u.10.9` | Readiness gate aggregator checks limitation severity |

---

## 10. Revision History

| Date | Author | Change |
|------|--------|--------|
| 2026-03-04 | SapphireHill | Initial creation; 10 limitations, 6 lab archetypes |
| 2026-12-22 | ChartreuseElk | Lab results withdrawn; dead test paths replaced; row counts corrected |
