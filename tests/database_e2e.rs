//! Real-DB end-to-end reconnection tests for [`AsyncDbPool`]
//! [br-asupersync-na35bj].
//!
//! Methodology: per `/testing-perfect-e2e-integration-tests-with-logging-and-no-mocks`,
//! these tests use REAL PostgreSQL (`postgres:16-alpine`) and REAL MariaDB
//! (`mariadb:11`) containers brought up via `docker run`, REAL TCP sockets
//! through asupersync's `PgConnection` / `MySqlConnection`, and REAL kernel-
//! level fault injection via `sudo iptables -j REJECT --reject-with tcp-reset`
//! on the assigned ephemeral port. There are no mocks, no in-process fakes,
//! and no stubbed `connect()` paths.

#![cfg(any(feature = "postgres", feature = "mysql"))]
#![allow(clippy::all)]
// An integration test is its own crate and does not inherit `src/lib.rs`'s
// `recursion_limit`. Proving `Send` for its async chains exceeds rustc's default
// depth, which the future-incompatible `recursion_depth_exceeding_limit` lint
// (rust-lang #159228) will turn into a hard error.
#![recursion_limit = "256"]
//!
//! Suites:
//!
//! * `pg_e2e_happy_pool_get_real_connection` — proves the pool can take a
//!   real connection out and return it on drop, with stats reflecting the
//!   round trip.
//! * `pg_e2e_backoff_under_iptables_block_then_recover` — under an active
//!   iptables REJECT rule the pool's `get_with_retry` must (a) fail with
//!   `Connect`/`Timeout` after exhausting attempts, (b) elapse no less than
//!   the cumulative inter-attempt backoff (jitter disabled for determinism),
//!   then (c) recover once the rule is removed.
//! * `pg_e2e_close_rejects_subsequent_gets` — `Pool::close()` causes every
//!   later `get` to return `DbPoolError::Closed`, exercising the close-drain
//!   contract.
//! * MySQL counterparts of the happy/backoff/recover tests.
//!
//! Out of scope (intentionally; would need additional primitives the pool
//! does not currently expose):
//!
//! * In-flight transaction rollback under fault (needs explicit transaction
//!   API on `AsyncPooledConnection`).
//! * Explicit circuit breaker threshold assertions (the pool exposes a retry
//!   policy with attempt cap + exponential backoff, not a discrete
//!   open/half-open breaker primitive). The retry-attempt cap is the
//!   functional analogue and is exercised by the backoff test.
//!
//! A plain `cargo test` ignores all of them. They run only when asked for:
//!
//! ```text
//! REAL_CONTAINER_TESTS=true REAL_FIREWALL_TESTS=true \
//!   scripts/ci/run_real_server_suite.sh database_e2e --features postgres,mysql
//! ```
//!
//! The first variable lets them start containers. The second one lets the two
//! backoff tests change this machine's firewall with `sudo -n iptables`. A test
//! that was asked for fails when it may not do that, or cannot.

use std::process::{Command, Output};
use std::time::{Duration, Instant};

use asupersync::combinator::RetryPolicy;
use asupersync::cx::Cx;
use asupersync::database::pool::{AsyncDbPool, DbPoolConfig, DbPoolError};
use futures_lite::future::block_on;

#[path = "support/containers.rs"]
mod containers;

use containers::Container;

// ─── Structured JSON-line logging (one event per println) ───────────────────────

fn jlog(suite: &str, phase: &str, event: &str, data: &str) {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default();
    println!(
        r#"{{"ts":{ts},"suite":"{suite}","phase":"{phase}","event":"{event}","data":{data}}}"#
    );
}

// ─── Real iptables fault injection (RAII) ──────────────────────────────────────

/// A rule of this machine's firewall that resets every connection to `port`. It goes away with this
/// value, also when the test fails.
struct ConnectionsReset {
    port: u16,
}

impl ConnectionsReset {
    /// Asked before anything is started, so that a refusal leaves nothing behind.
    fn require() {
        containers::require(
            "REAL_FIREWALL_TESTS",
            "changes the firewall with `sudo -n iptables`",
        );
    }

    fn change(action: &str, port: u16) -> std::io::Result<Output> {
        Command::new("sudo")
            .args([
                "-n",
                "iptables",
                action,
                "OUTPUT",
                "-p",
                "tcp",
                "--dport",
                &port.to_string(),
                "-d",
                "127.0.0.1",
                "-j",
                "REJECT",
                "--reject-with",
                "tcp-reset",
            ])
            .output()
    }

    fn arm(port: u16) -> Self {
        Self::require();
        let output = Self::change("-I", port).expect("run sudo");
        assert!(
            output.status.success(),
            "sudo -n iptables -I: {}",
            containers::text(&output)
        );
        Self { port }
    }
}

impl Drop for ConnectionsReset {
    fn drop(&mut self) {
        let removed = Self::change("-D", self.port);
        if !removed.is_ok_and(|output| output.status.success()) {
            eprintln!(
                "the firewall rule for port {} could not be removed",
                self.port
            );
        }
    }
}

// ─── PostgreSQL real-DB E2E ────────────────────────────────────────────────────

#[cfg(feature = "postgres")]
mod pg {
    use super::*;
    use asupersync::database::pool::AsyncConnectionManager;
    use asupersync::database::postgres::{PgConnection, PgError};
    use asupersync::types::Outcome;

    struct PgRealManager {
        url: String,
    }

    impl AsyncConnectionManager for PgRealManager {
        type Connection = PgConnection;
        type Error = PgError;

        async fn connect(&self, cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
            PgConnection::connect(cx, &self.url).await
        }

        fn is_valid(
            &self,
            _cx: &Cx,
            _conn: &mut Self::Connection,
        ) -> impl std::future::Future<Output = bool> {
            // Cheap optimistic validity: rely on protocol-level errors at the
            // next real query rather than spending a round-trip on Sync ping.
            // Connection validity under fault is exercised separately by the
            // backoff test which forces the connect path.
            std::future::ready(true)
        }
    }

    fn url(port: u16) -> String {
        format!("postgres://testuser:testpass@127.0.0.1:{port}/testdb")
    }

    fn start(suite: &str) -> (Container, u16) {
        let container = Container::run(
            "database-e2e-pg",
            &[
                "-e",
                "POSTGRES_PASSWORD=testpass",
                "-e",
                "POSTGRES_USER=testuser",
                "-e",
                "POSTGRES_DB=testdb",
                "-p",
                "127.0.0.1::5432",
            ],
            "postgres:16-alpine",
            &[],
        );
        // Probe over TCP: the image's init phase runs a temporary server on the
        // Unix socket only and then restarts, so a socket probe can report
        // ready before the server the test connects to is up.
        container.wait_until(
            &[
                "pg_isready",
                "-h",
                "127.0.0.1",
                "-U",
                "testuser",
                "-d",
                "testdb",
            ],
            Duration::from_secs(90),
        );
        let port = container.port(5432);
        jlog(
            suite,
            "setup",
            "container_ready",
            &format!(r#"{{"port":{port}}}"#),
        );
        (container, port)
    }

    #[test]
    #[ignore = "starts a container: REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
    fn pg_e2e_happy_pool_get_real_connection() {
        let suite = "pg_happy";
        let (_container, port) = start(suite);

        let manager = PgRealManager { url: url(port) };
        let pool = AsyncDbPool::new(
            manager,
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_secs(8)),
        );
        let cx = Cx::for_testing();

        let started = Instant::now();
        let result = block_on(pool.get(&cx));
        let elapsed = started.elapsed();
        jlog(
            suite,
            "act",
            "get_returned",
            &format!(
                r#"{{"ok":{},"elapsed_ms":{}}}"#,
                result.is_ok(),
                elapsed.as_millis()
            ),
        );

        let pooled = result.expect("real postgres connect should succeed");
        let stats = pool.stats();
        assert_eq!(stats.total, 1, "exactly one connection created");
        assert_eq!(stats.active, 1, "connection is checked out");
        drop(pooled);

        let stats = pool.stats();
        assert_eq!(stats.idle, 1, "connection returned to pool on drop");
        assert_eq!(stats.active, 0);
        jlog(suite, "assert", "pool_stats_ok", "{}");
    }

    #[test]
    #[ignore = "starts a container and changes the firewall: REAL_CONTAINER_TESTS=true REAL_FIREWALL_TESTS=true, and -- --include-ignored"]
    fn pg_e2e_backoff_under_iptables_block_then_recover() {
        let suite = "pg_backoff_recover";
        ConnectionsReset::require();
        let (_container, port) = start(suite);

        // Baseline: prove the path works before any fault injection.
        let pool = AsyncDbPool::new(
            PgRealManager { url: url(port) },
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_secs(8)),
        );
        let cx = Cx::for_testing();
        block_on(pool.get(&cx))
            .expect("baseline real-DB connect must succeed before any fault is injected");
        jlog(suite, "baseline", "connect_ok", "{}");

        // Arm the network fault.
        let block = ConnectionsReset::arm(port);
        jlog(
            suite,
            "fault",
            "iptables_armed",
            &format!(r#"{{"port":{port}}}"#),
        );

        // Fresh pool with tight timeout + deterministic backoff.
        let pool = AsyncDbPool::new(
            PgRealManager { url: url(port) },
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_millis(2_000)),
        );
        let policy = RetryPolicy::fixed_delay(Duration::from_millis(80), 4).no_jitter();

        let started = Instant::now();
        let result = block_on(pool.get_with_retry(&cx, &policy));
        let elapsed = started.elapsed();
        jlog(
            suite,
            "act",
            "blocked_retry_returned",
            &format!(
                r#"{{"is_err":{},"elapsed_ms":{}}}"#,
                result.is_err(),
                elapsed.as_millis()
            ),
        );

        // Backoff invariant: TCP REJECT --reject-with tcp-reset returns
        // ECONNREFUSED almost immediately, so the dominant time is spent
        // sleeping between retry attempts. With 4 attempts and 80ms fixed
        // delay we expect at least 3 inter-attempt sleeps; 160ms is a
        // conservative lower bound that proves backoff actually engaged
        // rather than spinning.
        match result {
            Err(DbPoolError::Connect(_) | DbPoolError::Timeout) => {
                assert!(
                    elapsed >= Duration::from_millis(160),
                    "expected ≥160ms cumulative backoff, observed {elapsed:?}"
                );
            }
            Err(other) => panic!("unexpected error from blocked get_with_retry: {other:?}"),
            Ok(_) => panic!("expected failure under iptables REJECT block"),
        }

        // Recovery: drop the rule, fresh get must succeed.
        drop(block);
        std::thread::sleep(Duration::from_millis(200));
        let pool = AsyncDbPool::new(
            PgRealManager { url: url(port) },
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_secs(5)),
        );
        block_on(pool.get(&cx)).expect("post-unblock connect must succeed");
        jlog(suite, "recovery", "connect_ok_after_unblock", "{}");
    }

    #[test]
    #[ignore = "starts a container: REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
    fn pg_e2e_close_rejects_subsequent_gets() {
        let suite = "pg_close_rejects";
        let (_container, port) = start(suite);

        let pool = AsyncDbPool::new(
            PgRealManager { url: url(port) },
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_secs(8)),
        );
        let cx = Cx::for_testing();
        let conn = block_on(pool.get(&cx)).expect("real-DB connect ok");
        drop(conn);

        pool.close();
        match block_on(pool.get(&cx)) {
            Err(DbPoolError::Closed) => {}
            other => panic!("post-close get must return Closed, got {other:?}"),
        }
        jlog(suite, "assert", "post_close_rejected", "{}");
    }
}

// ─── MySQL real-DB E2E ─────────────────────────────────────────────────────────

#[cfg(feature = "mysql")]
mod mysql {
    use super::*;
    use asupersync::database::mysql::{MySqlConnectOptions, MySqlConnectionManager};

    fn url(port: u16) -> String {
        format!("mysql://testuser:testpass@127.0.0.1:{port}/testdb")
    }

    fn manager(port: u16) -> MySqlConnectionManager {
        MySqlConnectionManager::new(
            MySqlConnectOptions::parse(&url(port)).expect("parse mysql pool url"),
        )
    }

    fn start(suite: &str) -> (Container, u16) {
        let container = Container::run(
            "database-e2e-mysql",
            &[
                "-e",
                "MYSQL_ROOT_PASSWORD=testpass",
                "-e",
                "MYSQL_DATABASE=testdb",
                "-e",
                "MYSQL_USER=testuser",
                "-e",
                "MYSQL_PASSWORD=testpass",
                "-p",
                "127.0.0.1::3306",
            ],
            "mariadb:11",
            &[],
        );
        // The image's own probe: from 11.0 on it has no `mysqladmin`. `--connect` waits for the
        // server that takes TCP connections, not for the one of the init phase.
        container.wait_until(
            &["healthcheck.sh", "--connect", "--innodb_initialized"],
            Duration::from_secs(90),
        );
        let port = container.port(3306);
        jlog(
            suite,
            "setup",
            "container_ready",
            &format!(r#"{{"port":{port}}}"#),
        );
        (container, port)
    }

    #[test]
    #[ignore = "starts a container: REAL_CONTAINER_TESTS=true, and -- --include-ignored"]
    fn mysql_e2e_happy_pool_get_real_connection() {
        let suite = "mysql_happy";
        let (_container, port) = start(suite);

        let pool = AsyncDbPool::new(
            manager(port),
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_secs(8)),
        );
        let cx = Cx::for_testing();
        let pooled = block_on(pool.get(&cx)).expect("real mysql connect should succeed");
        let stats = pool.stats();
        assert_eq!(stats.total, 1);
        drop(pooled);
        assert_eq!(pool.stats().idle, 1);
        jlog(suite, "assert", "pool_stats_ok", "{}");
    }

    #[test]
    #[ignore = "starts a container and changes the firewall: REAL_CONTAINER_TESTS=true REAL_FIREWALL_TESTS=true, and -- --include-ignored"]
    fn mysql_e2e_backoff_under_iptables_block_then_recover() {
        let suite = "mysql_backoff_recover";
        ConnectionsReset::require();
        let (_container, port) = start(suite);

        let pool = AsyncDbPool::new(
            manager(port),
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_secs(8)),
        );
        let cx = Cx::for_testing();
        block_on(pool.get(&cx)).expect("baseline mysql connect must succeed");
        jlog(suite, "baseline", "connect_ok", "{}");

        let block = ConnectionsReset::arm(port);

        let pool = AsyncDbPool::new(
            manager(port),
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_millis(2_000)),
        );
        let policy = RetryPolicy::fixed_delay(Duration::from_millis(80), 4).no_jitter();

        let started = Instant::now();
        let result = block_on(pool.get_with_retry(&cx, &policy));
        let elapsed = started.elapsed();
        jlog(
            suite,
            "act",
            "blocked_retry_returned",
            &format!(
                r#"{{"is_err":{},"elapsed_ms":{}}}"#,
                result.is_err(),
                elapsed.as_millis()
            ),
        );

        match result {
            Err(DbPoolError::Connect(_) | DbPoolError::Timeout) => {
                assert!(
                    elapsed >= Duration::from_millis(160),
                    "expected ≥160ms cumulative backoff, observed {elapsed:?}"
                );
            }
            Err(other) => panic!("unexpected error from blocked get_with_retry: {other:?}"),
            Ok(_) => panic!("expected failure under iptables REJECT block"),
        }

        drop(block);
        std::thread::sleep(Duration::from_millis(200));
        let pool = AsyncDbPool::new(
            manager(port),
            DbPoolConfig::with_max_size(2)
                .validate_on_checkout(false)
                .connection_timeout(Duration::from_secs(5)),
        );
        block_on(pool.get(&cx)).expect("post-unblock connect must succeed");
        jlog(suite, "recovery", "connect_ok_after_unblock", "{}");
    }
}
