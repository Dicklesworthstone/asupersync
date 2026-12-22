//! Real MySQL server integration tests — no synthetic packet server.
//!
//! Bead: br-asupersync-yyqs0n
//!
//! Run with:
//!     rch exec -- env REAL_MYSQL_TESTS=true MYSQL_URL=mysql://root:password@localhost:3306/mysql CARGO_TARGET_DIR=${TMPDIR:-/tmp}/rch_target_mysql_real_server cargo test --features mysql --test mysql_real_server -- --nocapture
//!
//! Production safety guards block:
//!  * `NODE_ENV=production`
//!  * URLs containing `prod` or `production`
//!  * non-localhost hosts unless `ALLOW_NON_LOCALHOST_MYSQL=true`

#![cfg(all(test, feature = "mysql"))]
#![allow(clippy::pedantic, clippy::nursery, clippy::print_stderr)]

use asupersync::database::mysql::{
    IsolationLevel, MySqlConnectOptions, MySqlConnection, MySqlConnectionManager, MySqlError,
    MySqlValue,
};
use asupersync::database::pool::{AsyncDbPool, DbPoolConfig};
use asupersync::test_utils::run_test_with_cx;
use asupersync::types::Outcome;

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct RealMySqlConfig {
    url: String,
    enabled: bool,
    reason: Option<String>,
}

impl RealMySqlConfig {
    fn from_env() -> Self {
        let url = std::env::var("MYSQL_URL")
            .unwrap_or_else(|_| "mysql://root:password@localhost:3306/mysql".to_string());
        let toggle = std::env::var("REAL_MYSQL_TESTS").unwrap_or_default() == "true";
        let allow_remote = std::env::var("ALLOW_NON_LOCALHOST_MYSQL").unwrap_or_default() == "true";
        let node_env = std::env::var("NODE_ENV").unwrap_or_default();

        let host_looks_local = mysql_url_host_is_local(&url);
        let url_lc = url.to_ascii_lowercase();
        let looks_prod = url_lc.contains("prod") || url_lc.contains("production");

        let reason = if !toggle {
            Some("REAL_MYSQL_TESTS not set to 'true' — running unit-only".to_string())
        } else if node_env == "production" {
            Some("BLOCKED: NODE_ENV=production".to_string())
        } else if looks_prod {
            Some(format!("BLOCKED: MYSQL_URL looks like production: {url}"))
        } else if !host_looks_local && !allow_remote {
            Some(format!(
                "BLOCKED: non-localhost MYSQL_URL without ALLOW_NON_LOCALHOST_MYSQL=true: {url}"
            ))
        } else {
            None
        };

        Self {
            url,
            enabled: toggle && reason.is_none(),
            reason,
        }
    }
}

fn mysql_url_host_is_local(url: &str) -> bool {
    match MySqlConnectOptions::parse(url) {
        Ok(opts) => {
            opts.host.eq_ignore_ascii_case("localhost")
                || matches!(opts.host.as_str(), "127.0.0.1" | "::1")
                // A Unix-domain socket path is local by construction.
                || opts.host.starts_with('/')
        }
        Err(_) => false,
    }
}

struct MySqlTestLogger {
    suite: &'static str,
    test: &'static str,
    start: Instant,
    phase_count: AtomicU32,
}

impl MySqlTestLogger {
    fn new(suite: &'static str, test: &'static str) -> Self {
        let me = Self {
            suite,
            test,
            start: Instant::now(),
            phase_count: AtomicU32::new(0),
        };
        me.line("test_start", &[]);
        me
    }

    fn line(&self, event: &str, fields: &[(&str, String)]) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let mut buf = format!(
            r#"{{"ts":{ts},"suite":"{}","test":"{}","event":"{event}""#,
            self.suite, self.test
        );
        for (key, value) in fields {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            buf.push_str(&format!(r#","{key}":"{escaped}""#));
        }
        buf.push('}');
        eprintln!("{buf}");
    }

    fn phase(&self, name: &str) {
        let phase_num = self.phase_count.fetch_add(1, Ordering::Relaxed);
        self.line(
            "phase",
            &[
                ("phase", name.to_string()),
                ("phase_num", phase_num.to_string()),
                ("elapsed_ms", self.start.elapsed().as_millis().to_string()),
            ],
        );
    }

    fn end(&self, result: &str) {
        self.line(
            "test_end",
            &[
                ("result", result.to_string()),
                ("duration_ms", self.start.elapsed().as_millis().to_string()),
            ],
        );
    }
}

fn skip_if_disabled(cfg: &RealMySqlConfig, test_name: &str) -> bool {
    if !cfg.enabled {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let reason = cfg.reason.as_deref().unwrap_or("disabled");
        eprintln!(
            r#"{{"ts":{ts},"event":"test_skipped","test":"{test_name}","reason":"{reason}"}}"#
        );
        return true;
    }
    false
}

#[test]
fn mysql_real_config_localhost_gate_rejects_prefix_spoofing() {
    assert!(mysql_url_host_is_local(
        "mysql://root:password@localhost:3306/mysql"
    ));
    assert!(mysql_url_host_is_local(
        "mysql://root:password@LOCALHOST:3306/mysql"
    ));
    assert!(mysql_url_host_is_local(
        "mysql://root:password@127.0.0.1:3306/mysql"
    ));
    assert!(mysql_url_host_is_local(
        "mysql://root:password@[::1]:3306/mysql"
    ));
    assert!(mysql_url_host_is_local("mysql://localhost/mysql"));
    assert!(!mysql_url_host_is_local(
        "mysql://root:password@localhost.evil.example:3306/mysql"
    ));
    assert!(!mysql_url_host_is_local(
        "mysql://root:password@127.0.0.1.evil.example:3306/mysql"
    ));
    assert!(!mysql_url_host_is_local(
        "mysql://root:password@10.0.0.5:3306/mysql"
    ));
    assert!(!mysql_url_host_is_local("not-a-mysql-url"));
}

/// Connect to the test server. `MYSQL_ALLOW_NATIVE_PASSWORD=true` opts into
/// the SHA-1 `mysql_native_password` plugin for servers without
/// `caching_sha2_password` (MariaDB, MySQL 5.7); the client refuses it by
/// default. Only enable it against a disposable local test server.
async fn connect_test_server(
    cx: &asupersync::Cx,
    url: &str,
) -> Outcome<MySqlConnection, MySqlError> {
    let mut options = match MySqlConnectOptions::parse(url) {
        Ok(options) => options,
        Err(error) => return Outcome::Err(error),
    };
    if std::env::var("MYSQL_ALLOW_NATIVE_PASSWORD").is_ok_and(|value| value == "true") {
        options.insecure_legacy_mysql_native_password = true;
    }
    MySqlConnection::connect_with_options(cx, options).await
}

fn unwrap_mysql<T>(outcome: Outcome<T, MySqlError>, op: &str, log: &MySqlTestLogger) -> T {
    match outcome {
        Outcome::Ok(value) => value,
        Outcome::Err(err) => {
            log.line(
                "mysql_error",
                &[("op", op.to_string()), ("error", err.to_string())],
            );
            log.end("fail");
            panic!("{op} returned error: {err}");
        }
        Outcome::Cancelled(reason) => {
            log.line(
                "mysql_cancelled",
                &[
                    ("op", op.to_string()),
                    ("kind", format!("{:?}", reason.kind)),
                ],
            );
            log.end("fail");
            panic!("{op} cancelled: {:?}", reason.kind);
        }
        Outcome::Panicked(payload) => {
            log.line("mysql_panicked", &[("op", op.to_string())]);
            log.end("fail");
            panic!("{op} panicked: {payload:?}");
        }
    }
}

#[test]
fn mysql_real_ping_query_and_prepared_roundtrip() {
    let cfg = RealMySqlConfig::from_env();
    if skip_if_disabled(&cfg, "mysql_real_ping_query_and_prepared_roundtrip") {
        return;
    }

    let log = MySqlTestLogger::new("mysql_real", "mysql_real_ping_query_and_prepared_roundtrip");

    run_test_with_cx(|cx| async move {
        log.phase("connect");
        let mut conn = unwrap_mysql(connect_test_server(&cx, &cfg.url).await, "connect", &log);
        log.line(
            "connection",
            &[
                ("server_version", conn.server_version().to_string()),
                ("connection_id", conn.connection_id().to_string()),
            ],
        );

        log.phase("ping");
        unwrap_mysql(conn.ping(&cx).await, "ping", &log);

        log.phase("select_one");
        let select_one_stmt = unwrap_mysql(
            conn.prepare(&cx, "SELECT 1 AS v, ? AS name").await,
            "prepare_select_one",
            &log,
        );
        let rows = unwrap_mysql(
            conn.query_prepared(&cx, &select_one_stmt, &[&"ok"]).await,
            "query",
            &log,
        );
        assert_eq!(rows.len(), 1, "expected one row");
        assert_eq!(rows[0].get_i32("v").expect("v"), 1);
        assert_eq!(rows[0].get_str("name").expect("name"), "ok");

        log.phase("temp_table");
        unwrap_mysql(
            conn.execute_static_sql(
                &cx,
                "CREATE TEMPORARY TABLE IF NOT EXISTS asupersync_real_stmt (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL)",
            )
            .await,
            "create_temp_table",
            &log,
        );

        log.phase("prepare_insert");
        let insert_stmt = unwrap_mysql(
            conn.prepare(
                &cx,
                "INSERT INTO asupersync_real_stmt (id, name) VALUES (?, ?)",
            )
            .await,
            "prepare_insert",
            &log,
        );
        assert_eq!(insert_stmt.param_count(), 2, "insert param_count");
        assert_eq!(insert_stmt.column_count(), 0, "insert column_count");
        unwrap_mysql(
            conn.execute_prepared(&cx, &insert_stmt, &[&1_i32, &"alpha"])
                .await,
            "execute_prepared",
            &log,
        );

        log.phase("prepare_select");
        let select_stmt = unwrap_mysql(
            conn.prepare(
                &cx,
                "SELECT id, name FROM asupersync_real_stmt WHERE id = ?",
            )
            .await,
            "prepare_select",
            &log,
        );
        assert_eq!(select_stmt.param_count(), 1, "select param_count");
        let rows = unwrap_mysql(
            conn.query_prepared(&cx, &select_stmt, &[&1_i32]).await,
            "query_prepared",
            &log,
        );
        assert_eq!(rows.len(), 1, "expected one prepared row");
        assert_eq!(rows[0].get_i32("id").expect("id"), 1);
        assert_eq!(rows[0].get_str("name").expect("name"), "alpha");

        log.phase("close");
        conn.close().await.expect("close");
        log.end("pass");
    });
}

/// asupersync-k3y26t H3: three borrowers share one authenticated connection.
/// Both deferred checkout reset and awaited return release real server state.
/// MYSQL_URL must select a writable database, as for the other temp-table tests.
#[test]
fn mysql_real_pool_reset_isolates_borrowers_and_releases_locks_before_awaited_return() {
    use std::time::Duration;

    let cfg = RealMySqlConfig::from_env();
    if skip_if_disabled(&cfg, "mysql_real_pool_reset_isolates_borrowers") {
        return;
    }
    let log = MySqlTestLogger::new("mysql_real", "mysql_real_pool_reset_isolates_borrowers");
    run_test_with_cx(|cx| async move {
        let mut options = MySqlConnectOptions::parse(&cfg.url).expect("test MySQL URL");
        assert!(
            options
                .database
                .as_ref()
                .is_some_and(|database| !database.is_empty()),
            "reset reuse requires MYSQL_URL to select a writable initial database"
        );
        if std::env::var("MYSQL_ALLOW_NATIVE_PASSWORD").is_ok_and(|value| value == "true") {
            options.insecure_legacy_mysql_native_password = true;
        }
        let pool = AsyncDbPool::new(
            MySqlConnectionManager::new(options).reset_session_on_return(true),
            DbPoolConfig::with_max_size(1).validate_on_checkout(false),
        );
        log.phase("initial_session_and_observer");
        let mut observer = unwrap_mysql(
            connect_test_server(&cx, &cfg.url).await,
            "observer connect",
            &log,
        );
        let global_defaults = unwrap_mysql(
            observer
                .query_trusted_sql(
                    &cx,
                    "SELECT @@global.sql_mode AS sql_mode, @@global.time_zone AS time_zone",
                )
                .await,
            "global session defaults",
            &log,
        );
        let observe_lock = unwrap_mysql(
            observer
                .prepare(&cx, "SELECT IS_USED_LOCK(?) AS owner")
                .await,
            "prepare lock observation",
            &log,
        );
        let mut first = pool.get(&cx).await.expect("first pooled borrower");
        let connection_id = first.connection_id();
        let default_row_limit = first.max_result_rows();
        let lock_name = format!("asupersync_k3y26t_{}_{}", std::process::id(), connection_id);
        const SNAPSHOT: &str = "SELECT DATABASE() AS db, \
            @@session.character_set_client AS charset_client, \
            @@session.character_set_connection AS charset_connection, \
            @@session.character_set_results AS charset_results, \
            @@session.collation_connection AS collation, @@session.autocommit AS autocommit, \
            @asupersync_reset_tenant AS tenant, @@session.sql_mode AS sql_mode, \
            @@session.time_zone AS time_zone";
        let initial = unwrap_mysql(
            first.query_trusted_sql(&cx, SNAPSHOT).await,
            "initial baseline",
            &log,
        );

        log.phase("first_borrower_session_state");
        for sql in [
            "CREATE TEMPORARY TABLE asupersync_k3y26t_reset_temp (id INT PRIMARY KEY) ENGINE=InnoDB",
            "INSERT INTO asupersync_k3y26t_reset_temp VALUES (41)",
            "SET @asupersync_reset_tenant = 41",
            "SET SESSION sql_mode = 'ANSI_QUOTES'",
            "SET SESSION time_zone = '+07:00'",
            "SET NAMES latin1 COLLATE latin1_swedish_ci",
            "USE information_schema",
        ] {
            unwrap_mysql(
                first.execute_trusted_sql(&cx, sql).await,
                "dirty session",
                &log,
            );
        }
        let acquire_lock = unwrap_mysql(
            first
                .prepare(&cx, "SELECT GET_LOCK(?, 0) AS acquired")
                .await,
            "prepare advisory lock",
            &log,
        );
        let acquired = unwrap_mysql(
            first
                .query_prepared(&cx, &acquire_lock, &[&lock_name])
                .await,
            "acquire advisory lock",
            &log,
        );
        assert_eq!(acquired[0].get_i64("acquired").unwrap(), 1);
        let retained_statement = unwrap_mysql(
            first.prepare(&cx, "SELECT ? AS payload").await,
            "prepare in old session",
            &log,
        );
        let old_cache_stats = first.prepared_cache_stats();
        first.set_statement_timeout_override(Some(Duration::from_millis(900)));
        first.set_max_result_rows(7);
        drop(first);
        assert_eq!(pool.stats().idle, 1);
        let held = unwrap_mysql(
            observer
                .query_prepared(&cx, &observe_lock, &[&lock_name])
                .await,
            "observe lock on idle connection",
            &log,
        );
        assert_eq!(held[0].get_i64("owner").unwrap(), i64::from(connection_id));

        log.phase("second_borrower_resets_before_first_request");
        let mut second = pool.get(&cx).await.expect("second pooled borrower");
        assert_eq!(
            second.connection_id(),
            connection_id,
            "reuse the authenticated socket"
        );
        assert_eq!(second.statement_timeout_override(), None);
        assert_eq!(second.max_result_rows(), default_row_limit);
        let restored = unwrap_mysql(
            second.query_trusted_sql(&cx, SNAPSHOT).await,
            "reset and session snapshot",
            &log,
        );
        for column in [
            "db",
            "charset_client",
            "charset_connection",
            "charset_results",
            "collation",
            "autocommit",
        ] {
            assert_eq!(
                restored[0].get(column).unwrap(),
                initial[0].get(column).unwrap(),
                "restore {column}"
            );
        }
        assert!(matches!(
            restored[0].get("tenant").unwrap(),
            MySqlValue::Null
        ));
        for column in ["sql_mode", "time_zone"] {
            assert_eq!(
                restored[0].get(column).unwrap(),
                global_defaults[0].get(column).unwrap(),
                "reset {column} to server default"
            );
        }
        let released = unwrap_mysql(
            observer
                .query_prepared(&cx, &observe_lock, &[&lock_name])
                .await,
            "observe lock released by deferred reset",
            &log,
        );
        assert!(matches!(
            released[0].get("owner").unwrap(),
            MySqlValue::Null
        ));
        assert!(
            matches!(
                second
                    .query_trusted_sql(&cx, "SELECT id FROM asupersync_k3y26t_reset_temp")
                    .await,
                Outcome::Err(MySqlError::Server { code: 1146, .. })
            ),
            "the previous borrower's temporary table must be gone"
        );
        assert!(matches!(
            second.query_prepared(&cx, &retained_statement, &[&"stale"]).await,
            Outcome::Err(MySqlError::InvalidParameter(message)) if message.contains("pooled checkout epoch")
        ));
        let fresh_statement = unwrap_mysql(
            second.prepare(&cx, "SELECT ? AS payload").await,
            "reprepare after reset",
            &log,
        );
        assert_eq!(
            second.prepared_cache_stats().misses,
            old_cache_stats.misses + 1
        );
        let echoed = unwrap_mysql(
            second
                .query_prepared(&cx, &fresh_statement, &[&"café"])
                .await,
            "prepared string after charset restoration",
            &log,
        );
        assert_eq!(echoed[0].get_str("payload").unwrap(), "café");

        log.phase("awaited_return_releases_lock_before_idle");
        let acquire_lock = unwrap_mysql(
            second
                .prepare(&cx, "SELECT GET_LOCK(?, 0) AS acquired")
                .await,
            "prepare lock after reset",
            &log,
        );
        let acquired = unwrap_mysql(
            second
                .query_prepared(&cx, &acquire_lock, &[&lock_name])
                .await,
            "reacquire lock",
            &log,
        );
        assert_eq!(acquired[0].get_i64("acquired").unwrap(), 1);
        unwrap_mysql(
            second
                .execute_trusted_sql(&cx, "SET @asupersync_reset_tenant = 99")
                .await,
            "second tenant state",
            &log,
        );
        second.reset_and_return(&cx).await;
        assert_eq!(
            pool.stats().idle,
            1,
            "successful awaited reset keeps the connection"
        );
        let released = unwrap_mysql(
            observer
                .query_prepared(&cx, &observe_lock, &[&lock_name])
                .await,
            "lock is released before return completes",
            &log,
        );
        assert!(matches!(
            released[0].get("owner").unwrap(),
            MySqlValue::Null
        ));

        log.phase("third_borrower_and_cleanup");
        let mut third = pool.get(&cx).await.expect("third pooled borrower");
        assert_eq!(third.connection_id(), connection_id);
        let restored_again = unwrap_mysql(
            third.query_trusted_sql(&cx, SNAPSHOT).await,
            "third borrower snapshot",
            &log,
        );
        assert!(matches!(
            restored_again[0].get("tenant").unwrap(),
            MySqlValue::Null
        ));
        assert_eq!(
            restored_again[0].get("db").unwrap(),
            initial[0].get("db").unwrap()
        );
        assert_eq!(
            restored_again[0].get("collation").unwrap(),
            initial[0].get("collation").unwrap()
        );
        drop(third);
        assert_eq!(pool.stats().total_creates, 1);
        pool.close();
        assert_eq!(pool.stats().total, 0);
        assert_eq!(pool.stats().active, 0);
        assert_eq!(pool.stats().pending_waiters, 0);
        observer.close().await.expect("close observer");
        log.end("pass");
    });
}

#[test]
fn mysql_real_transaction_isolation_and_rollback() {
    let cfg = RealMySqlConfig::from_env();
    if skip_if_disabled(&cfg, "mysql_real_transaction_isolation_and_rollback") {
        return;
    }

    let log = MySqlTestLogger::new(
        "mysql_real",
        "mysql_real_transaction_isolation_and_rollback",
    );

    run_test_with_cx(|cx| async move {
        log.phase("connect");
        let mut conn = unwrap_mysql(connect_test_server(&cx, &cfg.url).await, "connect", &log);

        log.phase("temp_table");
        unwrap_mysql(
            conn.execute_static_sql(
                &cx,
                "CREATE TEMPORARY TABLE IF NOT EXISTS asupersync_real_tx (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL)",
            )
            .await,
            "create_temp_table",
            &log,
        );

        log.phase("begin_with_isolation");
        let mut tx = unwrap_mysql(
            conn.begin_with_isolation(&cx, IsolationLevel::ReadCommitted, false)
                .await,
            "begin_with_isolation",
            &log,
        );
        assert_eq!(
            tx.isolation_level(),
            Some(IsolationLevel::ReadCommitted),
            "transaction should retain requested isolation"
        );
        assert!(!tx.is_read_only(), "transaction should be read-write");

        log.phase("insert_inside_tx");
        let insert_stmt = unwrap_mysql(
            tx.prepare(
                &cx,
                "INSERT INTO asupersync_real_tx (id, name) VALUES (?, ?)",
            )
            .await,
            "prepare_tx_insert",
            &log,
        );
        unwrap_mysql(
            tx.execute_prepared(&cx, &insert_stmt, &[&7_i32, &"rolled-back"])
                .await,
            "tx_insert",
            &log,
        );

        log.phase("rollback");
        unwrap_mysql(tx.rollback(&cx).await, "rollback", &log);

        log.phase("verify_rollback");
        let rows = unwrap_mysql(
            conn.query_static_sql(
                &cx,
                "SELECT COUNT(*) AS cnt FROM asupersync_real_tx WHERE id = 7",
            )
            .await,
            "verify_rollback",
            &log,
        );
        assert_eq!(rows.len(), 1, "expected count row");
        assert_eq!(rows[0].get_i64("cnt").expect("cnt"), 0);

        log.phase("close");
        conn.close().await.expect("close");
        log.end("pass");
    });
}

#[test]
fn mysql_real_read_only_transaction_rejects_mutation() {
    let cfg = RealMySqlConfig::from_env();
    if skip_if_disabled(&cfg, "mysql_real_read_only_transaction_rejects_mutation") {
        return;
    }

    let log = MySqlTestLogger::new(
        "mysql_real",
        "mysql_real_read_only_transaction_rejects_mutation",
    );

    run_test_with_cx(|cx| async move {
        log.phase("connect");
        let mut conn = unwrap_mysql(connect_test_server(&cx, &cfg.url).await, "connect", &log);

        let table_name = format!(
            "asupersync_real_tx_ro_{}_{}",
            conn.connection_id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        );
        let drop_sql = format!("DROP TABLE IF EXISTS {table_name}");
        let create_sql = format!(
            "CREATE TABLE {table_name} (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL) ENGINE=InnoDB"
        );
        let insert_sql = format!("INSERT INTO {table_name} (id, name) VALUES (?, ?)");
        let verify_sql = format!("SELECT COUNT(*) AS cnt FROM {table_name} WHERE id = 7");

        log.phase("drop_before");
        unwrap_mysql(
            conn.execute_static_sql(&cx, &drop_sql).await,
            "drop_before",
            &log,
        );

        log.phase("create_table");
        unwrap_mysql(
            conn.execute_static_sql(&cx, &create_sql).await,
            "create_table",
            &log,
        );

        log.phase("begin_read_only");
        let mut tx = unwrap_mysql(
            conn.begin_with_isolation(&cx, IsolationLevel::ReadCommitted, true)
                .await,
            "begin_read_only",
            &log,
        );
        assert!(tx.is_read_only(), "transaction should be read-only");

        log.phase("insert_rejected");
        // MySQL 8 rejects the mutation already at COM_STMT_PREPARE
        // (ER_CANT_EXECUTE_IN_READ_ONLY_TRANSACTION, SQLSTATE 25006); older
        // servers and MariaDB reject at execute. Either is the READ ONLY
        // rejection this test proves; anything else is a failure.
        let rejection = match tx.prepare(&cx, &insert_sql).await {
            Outcome::Err(err) => {
                log.line(
                    "assertion",
                    &[
                        ("field", "rejected_at".to_string()),
                        ("expected", "prepare|execute".to_string()),
                        ("actual", "prepare".to_string()),
                    ],
                );
                err
            }
            Outcome::Ok(insert_stmt) => match tx
                .execute_prepared(&cx, &insert_stmt, &[&7_i32, &"should-fail"])
                .await
            {
                Outcome::Err(err) => {
                    log.line(
                        "assertion",
                        &[
                            ("field", "rejected_at".to_string()),
                            ("expected", "prepare|execute".to_string()),
                            ("actual", "execute".to_string()),
                        ],
                    );
                    err
                }
                other => {
                    log.end("fail");
                    panic!("expected READ ONLY mutation rejection at execute, got {other:?}");
                }
            },
            Outcome::Cancelled(reason) => {
                log.end("fail");
                panic!("prepare was cancelled instead of rejected: {reason:?}");
            }
            Outcome::Panicked(payload) => {
                log.end("fail");
                panic!("prepare panicked instead of being rejected: {payload:?}");
            }
        };
        match rejection {
            MySqlError::Server {
                code,
                sql_state,
                message,
            } => {
                let mentions_read_only = message.to_ascii_uppercase().contains("READ ONLY");
                assert!(
                    sql_state == "25006" || mentions_read_only,
                    "expected READ ONLY rejection, got code={code} state={sql_state} message={message}"
                );
            }
            other => {
                log.end("fail");
                panic!("expected a server-side READ ONLY rejection, got {other:?}");
            }
        }

        log.phase("rollback");
        unwrap_mysql(tx.rollback(&cx).await, "rollback", &log);

        log.phase("verify_no_row");
        let rows = unwrap_mysql(
            conn.query_static_sql(&cx, &verify_sql).await,
            "verify_no_row",
            &log,
        );
        assert_eq!(rows.len(), 1, "expected count row");
        assert_eq!(rows[0].get_i64("cnt").expect("cnt"), 0);

        log.phase("drop_after");
        unwrap_mysql(
            conn.execute_static_sql(&cx, &drop_sql).await,
            "drop_after",
            &log,
        );

        log.phase("close");
        conn.close().await.expect("close");
        log.end("pass");
    });
}

/// Abandoned-transaction recovery: dropping a `MySqlTransaction` without
/// calling `commit` or `rollback` is the exact path a Rust panic unwind
/// follows through `with_mysql_transaction`'s body. The Drop impl
/// (src/database/mysql.rs:4839) calls `poison_for_rollback`, setting
/// `needs_rollback = true` on the underlying connection. The next async
/// operation must call `drain_abandoned_transaction` (line 3893), send
/// `COM_QUERY ROLLBACK`, parse OK, clear `needs_rollback`, and let the
/// caller's query proceed against a clean session.
///
/// asupersync-llwouh: today this drain path is verified only through
/// unit tests against synthetic packet state. There is no roundtrip
/// against a real MySQL server proving that:
///   * a real `BEGIN; INSERT; <drop tx>; SELECT` does NOT see the
///     inserted row (the implicit ROLLBACK runs against the live
///     server, not just our internal flag),
///   * the connection is genuinely reusable for further reads and
///     writes after the drain,
///   * MySQL itself agrees the transaction was aborted (a fresh
///     `information_schema.innodb_trx` probe for this connection returns
///     0 rows; `@@in_transaction` is MariaDB-only and does not exist on
///     MySQL 8).
///
/// This is the canonical safety net for panic-unwind correctness: if
/// the Drop poison logic regresses, partial writes from a panicked
/// transaction body would silently commit on the next query (because
/// `needs_rollback` would never get set, and the open server-side
/// transaction would auto-commit on connection close-with-implicit-
/// commit modes, or worse, leak into the next caller's query in pool
/// reuse). A real-server test is the only way to catch that.
#[test]
fn mysql_real_dropped_transaction_drains_rollback_on_next_op() {
    let cfg = RealMySqlConfig::from_env();
    if skip_if_disabled(
        &cfg,
        "mysql_real_dropped_transaction_drains_rollback_on_next_op",
    ) {
        return;
    }

    let log = MySqlTestLogger::new(
        "mysql_real",
        "mysql_real_dropped_transaction_drains_rollback_on_next_op",
    );

    run_test_with_cx(|cx| async move {
        log.phase("connect");
        let mut conn = unwrap_mysql(connect_test_server(&cx, &cfg.url).await, "connect", &log);

        // TEMPORARY tables are session-local and auto-drop on connection
        // close, so this test leaves no schema state behind even if it
        // panics or is killed mid-flight.
        log.phase("create_temp_table");
        unwrap_mysql(
            conn.execute_static_sql(
                &cx,
                "CREATE TEMPORARY TABLE asupersync_llwouh_drop_rollback \
                 (id INT PRIMARY KEY, payload VARCHAR(64) NOT NULL) ENGINE=InnoDB",
            )
            .await,
            "create_temp_table",
            &log,
        );

        log.phase("baseline_in_transaction_off");
        let baseline = unwrap_mysql(
            conn.query_static_sql(&cx, "SELECT COUNT(*) AS in_txn FROM information_schema.innodb_trx WHERE trx_mysql_thread_id = CONNECTION_ID()")
                .await,
            "baseline_in_transaction",
            &log,
        );
        let baseline_in_txn = baseline[0].get_i64("in_txn").expect("baseline in_txn");
        log.line(
            "assertion",
            &[
                ("field", "baseline_in_txn".to_string()),
                ("expected", "0".to_string()),
                ("actual", baseline_in_txn.to_string()),
            ],
        );
        assert_eq!(
            baseline_in_txn, 0,
            "fresh connection must not be inside a transaction"
        );

        // Open a transaction, insert a row, then deliberately drop the
        // MySqlTransaction without commit/rollback. This is the exact
        // shape of the unwind path: between the begin().await and the
        // commit/rollback call, a panic would drop `tx` mid-stack — and
        // the test simulates that by letting the inner block end while
        // tx is still in scope, then dropping it manually.
        log.phase("begin_insert_drop");
        let drop_returned_at_ms;
        {
            let mut tx = unwrap_mysql(conn.begin(&cx).await, "begin", &log);
            let insert_stmt = unwrap_mysql(
                tx.prepare(
                    &cx,
                    "INSERT INTO asupersync_llwouh_drop_rollback \
                     (id, payload) VALUES (?, ?)",
                )
                .await,
                "prepare_insert_inside_tx",
                &log,
            );
            unwrap_mysql(
                tx.execute_prepared(&cx, &insert_stmt, &[&1_i32, &"abandoned-via-drop"])
                    .await,
                "insert_inside_tx",
                &log,
            );
            // Drop without commit/rollback. The Drop impl on
            // MySqlTransaction calls poison_for_rollback() which sets
            // needs_rollback=true on the underlying connection.
            drop(tx);
            drop_returned_at_ms = log_elapsed_ms(&log);
        }
        log.line("tx_dropped", &[("at_ms", drop_returned_at_ms.to_string())]);

        // First op after the drop is the one that must drain. We use
        // the row count itself as the assertion: if the implicit
        // ROLLBACK fires, count is 0; if the drain regressed and the
        // connection silently committed (or leaked the open tx into
        // this query), count would be 1.
        log.phase("first_op_after_drop_drains_rollback");
        let drained = unwrap_mysql(
            conn.query_static_sql(
                &cx,
                "SELECT COUNT(*) AS cnt FROM asupersync_llwouh_drop_rollback",
            )
            .await,
            "post_drop_count",
            &log,
        );
        let count_after_drop = drained[0].get_i64("cnt").expect("post_drop_count");
        log.line(
            "assertion",
            &[
                ("field", "post_drop_count".to_string()),
                ("expected", "0".to_string()),
                ("actual", count_after_drop.to_string()),
            ],
        );
        assert_eq!(
            count_after_drop, 0,
            "implicit ROLLBACK must hide the INSERT performed inside the dropped \
             transaction; got {count_after_drop} (regression indicates the Drop \
             poison path is not draining)"
        );

        // Server-side proof: MySQL itself must agree the connection is
        // out of the transaction. The innodb_trx row for this connection
        // is server-side state, not anything our wire codec can
        // synthesize (`@@in_transaction` would be MariaDB-only).
        log.phase("server_side_in_transaction_off");
        let post_drain = unwrap_mysql(
            conn.query_static_sql(&cx, "SELECT COUNT(*) AS in_txn FROM information_schema.innodb_trx WHERE trx_mysql_thread_id = CONNECTION_ID()")
                .await,
            "post_drain_in_transaction",
            &log,
        );
        let post_drain_in_txn = post_drain[0].get_i64("in_txn").expect("post_drain in_txn");
        log.line(
            "assertion",
            &[
                ("field", "post_drain_in_txn".to_string()),
                ("expected", "0".to_string()),
                ("actual", post_drain_in_txn.to_string()),
            ],
        );
        assert_eq!(
            post_drain_in_txn, 0,
            "after drain, MySQL must report the connection is no longer \
             inside a transaction; got innodb_trx rows={post_drain_in_txn}"
        );

        // Connection must remain genuinely usable: write, then read.
        log.phase("write_after_drop");
        let post_drop_insert_stmt = unwrap_mysql(
            conn.prepare(
                &cx,
                "INSERT INTO asupersync_llwouh_drop_rollback \
                 (id, payload) VALUES (?, ?)",
            )
            .await,
            "prepare_post_drop_insert",
            &log,
        );
        let affected = unwrap_mysql(
            conn.execute_prepared(&cx, &post_drop_insert_stmt, &[&2_i32, &"after-drop"])
                .await,
            "post_drop_insert",
            &log,
        );
        log.line(
            "assertion",
            &[
                ("field", "post_drop_insert_affected".to_string()),
                ("expected", "1".to_string()),
                ("actual", affected.to_string()),
            ],
        );
        assert_eq!(affected, 1, "post-drain INSERT must succeed");

        log.phase("read_after_drop");
        let final_rows = unwrap_mysql(
            conn.query_static_sql(
                &cx,
                "SELECT id, payload FROM asupersync_llwouh_drop_rollback ORDER BY id",
            )
            .await,
            "post_drop_select",
            &log,
        );
        assert_eq!(
            final_rows.len(),
            1,
            "only the post-drop INSERT must be visible; got {} rows",
            final_rows.len()
        );
        let id = final_rows[0].get_i64("id").expect("id");
        log.line(
            "assertion",
            &[
                ("field", "final_id".to_string()),
                ("expected", "2".to_string()),
                ("actual", id.to_string()),
            ],
        );
        assert_eq!(
            id, 2,
            "visible row must be the post-drop INSERT, not the abandoned one"
        );

        log.phase("close");
        conn.close().await.expect("close");
        log.end("pass");
    });
}

fn log_elapsed_ms(log: &MySqlTestLogger) -> u128 {
    log.start.elapsed().as_millis()
}

/// The account has no entry in the server's authentication cache yet, so the
/// login takes the full exchange of `caching_sha2_password`.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[test]
#[ignore = "requires isolated MySQL 8 with verified TLS and CREATE USER privilege"]
fn mysql_real_first_login_caching_sha2_over_verified_tls() {
    first_login_over_verified_tls("caching_sha2_password", "first_login_caching_sha2_tls");
}

/// A MySQL 8 server announces `caching_sha2_password` by default, so this
/// account also takes the authentication switch to `sha256_password`.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[test]
#[ignore = "requires isolated MySQL 8 with verified TLS and CREATE USER privilege"]
fn mysql_real_first_login_sha256_password_over_verified_tls() {
    first_login_over_verified_tls("sha256_password", "first_login_sha256_password_tls");
}

/// Each invocation creates a new account for `auth_plugin` and makes its very
/// first login over verified TLS. There can be no warm server authentication
/// cache entry for that account. This lane requires an isolated MySQL 8 server,
/// CREATE USER privilege, and trusted roots via SSL_CERT_FILE or webpki roots.
/// Run explicitly with mysql,tls,test-internals and --ignored; missing setup is
/// a failure, never a silently successful skipped cold-auth receipt.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
fn first_login_over_verified_tls(auth_plugin: &'static str, test: &'static str) {
    use asupersync::database::mysql::SslMode;
    use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
    use asupersync::security::SecretString;
    use std::time::Duration;

    let cfg = RealMySqlConfig::from_env();
    assert!(cfg.enabled, "real MySQL lane unavailable: {:?}", cfg.reason);
    assert_eq!(
        std::env::var("MYSQL_TLS_CREATE_USER_TESTS").as_deref(),
        Ok("true"),
        "MYSQL_TLS_CREATE_USER_TESTS=true authorizes a temporary test account"
    );
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    let join = runtime.handle().spawn(async move {
        let cx = asupersync::Cx::current().unwrap();
        let log = MySqlTestLogger::new("mysql_real", test);
        let mut options = MySqlConnectOptions::parse(&cfg.url).unwrap();
        options.ssl_mode = SslMode::Required;
        options.connect_timeout = Some(Duration::from_secs(5));
        let mut admin = unwrap_mysql(
            MySqlConnection::connect_with_options(&cx, options.clone()).await,
            "admin_tls_connect",
            &log,
        );
        assert!(admin.is_tls());
        assert!(
            admin.server_version().starts_with("8."),
            "requires MySQL 8, got {}",
            admin.server_version()
        );
        let server_version = admin.server_version().to_string();
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let account = format!("asup_tls_{nonce:x}");
        let password = format!("Cold_{nonce:x}_112!");
        let create = format!(
            "CREATE USER '{account}'@'%' IDENTIFIED WITH {auth_plugin} BY '{password}' REQUIRE SSL"
        );
        // MySQL 8 permits CREATE/DROP USER in its prepared protocol. Use it
        // because the legacy static-SQL heuristic rejects quoted literals.
        let create_statement = unwrap_mysql(
            admin.prepare(&cx, &create).await,
            "prepare_create_account",
            &log,
        );
        let drop_account = format!("DROP USER '{account}'@'%'");
        let drop_statement = unwrap_mysql(
            admin.prepare(&cx, &drop_account).await,
            "prepare_drop_account",
            &log,
        );
        unwrap_mysql(
            admin.execute_prepared(&cx, &create_statement, &[]).await,
            "create_uncached_account",
            &log,
        );
        options.user = account.clone();
        options.password = Some(SecretString::from_string(password));
        options.database = None;
        log.phase("first_login_no_cache_warming");
        let login = MySqlConnection::connect_with_options(&cx, options).await;
        let mut connection = match login {
            Outcome::Ok(connection) => connection,
            failed => {
                unwrap_mysql(
                    admin.execute_prepared(&cx, &drop_statement, &[]).await,
                    "drop_account_after_failed_login",
                    &log,
                );
                panic!("first login failed: {failed:?}");
            }
        };
        let tls_status = connection
            .query_static_sql(&cx, "SHOW SESSION STATUS LIKE 'Ssl_cipher'")
            .await;
        let ping = connection.ping(&cx).await;
        let close = connection.close().await;
        // Revoke the temporary account before asserting command outcomes, so a
        // failed query does not strand credentials in the isolated server.
        unwrap_mysql(
            admin.execute_prepared(&cx, &drop_statement, &[]).await,
            "drop_uncached_account",
            &log,
        );
        let rows = unwrap_mysql(tls_status, "server_tls_cipher", &log);
        assert_eq!(rows.len(), 1);
        assert!(
            !rows[0].get_str("Value").unwrap().is_empty(),
            "server must observe TLS"
        );
        unwrap_mysql(ping, "cold_connection_ping", &log);
        close.unwrap();
        admin.close().await.unwrap();
        log.line(
            "cold_login",
            &[
                ("account", account),
                ("auth_plugin", auth_plugin.to_string()),
                ("server_version", server_version),
                ("cache_warming_connections", "0".to_string()),
                (
                    "server_tls_cipher",
                    rows[0].get_str("Value").unwrap().to_string(),
                ),
            ],
        );
        log.end("pass");
    });
    runtime.block_on(join);
    let report = runtime.shutdown_drained(Duration::from_secs(2));
    assert_eq!(report.outcome, RootDrainOutcome::Quiescent, "{report:?}");
}

/// Observe a real MySQL SLEEP in processlist before dropping its parked client
/// future, then require the server to retire it promptly. The packet-level
/// native audit separately requires the exact KILL QUERY target on the wire.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[test]
#[ignore = "requires isolated MySQL 8 with verified TLS and processlist visibility"]
fn mysql_real_drop_kills_query_observed_in_processlist() {
    use asupersync::database::mysql::SslMode;
    use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
    use std::future::{Future, poll_fn};
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::task::Poll;
    use std::time::Duration;

    let cfg = RealMySqlConfig::from_env();
    assert!(cfg.enabled, "real MySQL lane unavailable: {:?}", cfg.reason);
    let mut options = MySqlConnectOptions::parse(&cfg.url).unwrap();
    options.ssl_mode = SslMode::Required;
    options.connect_timeout = Some(Duration::from_secs(5));
    let query_options = options.clone();
    let drop_requested = Arc::new(AtomicBool::new(false));
    let query_drop = Arc::clone(&drop_requested);
    let (control_tx, control_rx) = std::sync::mpsc::channel();
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    let query_task = runtime.handle().spawn(async move {
        let cx = asupersync::Cx::current().unwrap();
        let mut connection = match MySqlConnection::connect_with_options(&cx, query_options).await {
            Outcome::Ok(connection) => connection,
            other => panic!("query connect: {other:?}"),
        };
        let thread_id = connection.connection_id();
        let result = {
            let mut query = std::pin::pin!(connection.query_static_sql(&cx, "SELECT SLEEP(30)"));
            let mut control_tx = Some(control_tx);
            asupersync::time::timeout(
                cx.now(),
                Duration::from_secs(8),
                poll_fn(|task_cx| {
                    if let Some(sender) = control_tx.take() {
                        sender.send((thread_id, task_cx.waker().clone())).unwrap();
                    }
                    if query_drop.load(Ordering::Acquire) {
                        return Poll::Ready(None);
                    }
                    query.as_mut().poll(task_cx).map(Some)
                }),
            )
            .await
        };
        assert!(
            matches!(result, Ok(None)),
            "query must remain parked until witnessed: {result:?}"
        );
        drop(connection);
    });
    let (thread_id, query_waker) = control_rx.recv_timeout(Duration::from_secs(6)).unwrap();
    let observer_task = runtime.handle().spawn(async move {
        let cx = asupersync::Cx::current().unwrap();
        let log = MySqlTestLogger::new("mysql_real", "drop_kills_processlist_query");
        let mut observer = unwrap_mysql(
            MySqlConnection::connect_with_options(&cx, options).await,
            "observer_connect",
            &log,
        );
        let statement = unwrap_mysql(
            observer
                .prepare(
                    &cx,
                    "SELECT COMMAND, STATE FROM information_schema.processlist WHERE ID = ?",
                )
                .await,
            "prepare_processlist",
            &log,
        );
        asupersync::time::timeout(cx.now(), Duration::from_secs(5), async {
            loop {
                let rows = unwrap_mysql(
                    observer
                        .query_prepared(&cx, &statement, &[&thread_id])
                        .await,
                    "observe_running_query",
                    &log,
                );
                if rows.first().is_some_and(|row| {
                    row.get_str("COMMAND").ok() == Some("Query")
                        && row.get_str("STATE").ok() == Some("User sleep")
                }) {
                    break;
                }
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("query never reached MySQL User sleep within the witness deadline");
        log.line(
            "server_query_witness",
            &[
                ("connection_id", thread_id.to_string()),
                ("state", "User sleep".to_string()),
            ],
        );
        let dropped = Instant::now();
        drop_requested.store(true, Ordering::Release);
        query_waker.wake_by_ref();
        asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
            loop {
                let rows = unwrap_mysql(
                    observer
                        .query_prepared(&cx, &statement, &[&thread_id])
                        .await,
                    "observe_query_retirement",
                    &log,
                );
                if rows.is_empty() {
                    break;
                }
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("abandoned query remains in processlist after KILL bound");
        log.line(
            "server_query_retired",
            &[
                ("connection_id", thread_id.to_string()),
                ("elapsed_ms", dropped.elapsed().as_millis().to_string()),
            ],
        );
        observer.close().await.unwrap();
        log.end("pass");
    });
    runtime.block_on(observer_task);
    runtime.block_on(query_task);
    assert_eq!(
        runtime.shutdown_drained(Duration::from_secs(2)).outcome,
        RootDrainOutcome::Quiescent
    );
}

/// Read one row of a result that is far larger than the socket buffers, drop
/// the stream, and require that the connection refuses every further command.
/// The server is still sending at that point, so it must retire the query once
/// the connection is gone.
#[cfg(all(feature = "tls", not(target_arch = "wasm32")))]
#[test]
#[ignore = "requires isolated MySQL 8 with verified TLS and processlist visibility"]
fn mysql_real_abandoned_stream_poisons_connection_and_retires_query() {
    use asupersync::database::mysql::SslMode;
    use asupersync::runtime::{RootDrainOutcome, RuntimeBuilder};
    use std::time::Duration;

    // At least 200 x 200 rows of 1 KiB: about 40 MB.
    const LARGE_RESULT: &str = "SELECT REPEAT('x', 1024) FROM \
        (SELECT 1 FROM information_schema.columns LIMIT 200) a CROSS JOIN \
        (SELECT 1 FROM information_schema.columns LIMIT 200) b";

    let cfg = RealMySqlConfig::from_env();
    assert!(cfg.enabled, "real MySQL lane unavailable: {:?}", cfg.reason);
    let mut options = MySqlConnectOptions::parse(&cfg.url).unwrap();
    options.ssl_mode = SslMode::Required;
    options.connect_timeout = Some(Duration::from_secs(5));
    let runtime = RuntimeBuilder::new().worker_threads(2).build().unwrap();
    let join = runtime.handle().spawn(async move {
        let cx = asupersync::Cx::current().unwrap();
        let log = MySqlTestLogger::new("mysql_real", "abandoned_stream");
        let mut observer = unwrap_mysql(
            MySqlConnection::connect_with_options(&cx, options.clone()).await,
            "observer_connect",
            &log,
        );
        let statement = unwrap_mysql(
            observer
                .prepare(
                    &cx,
                    "SELECT COMMAND FROM information_schema.processlist WHERE ID = ?",
                )
                .await,
            "prepare_processlist",
            &log,
        );
        let mut connection = unwrap_mysql(
            MySqlConnection::connect_with_options(&cx, options).await,
            "stream_connect",
            &log,
        );
        let thread_id = connection.connection_id();

        let mut stream = unwrap_mysql(
            connection.query_stream(&cx, LARGE_RESULT).await,
            "query_stream",
            &log,
        );
        let first = unwrap_mysql(stream.next(&cx).await, "first_row", &log);
        assert!(first.is_some(), "the large result must have a first row");
        let running = unwrap_mysql(
            observer
                .query_prepared(&cx, &statement, &[&thread_id])
                .await,
            "observe_running_query",
            &log,
        );
        assert_eq!(running.len(), 1, "the server must list the connection");
        assert_eq!(
            running[0].get_str("COMMAND").unwrap(),
            "Query",
            "the server must still be sending when the stream is dropped"
        );
        drop(stream);

        let reused = connection.ping(&cx).await;
        assert!(
            matches!(reused, Outcome::Err(MySqlError::ConnectionClosed)),
            "unread rows must never answer the next command: {reused:?}"
        );
        let dropped = Instant::now();
        drop(connection);
        asupersync::time::timeout(cx.now(), Duration::from_secs(3), async {
            loop {
                let rows = unwrap_mysql(
                    observer
                        .query_prepared(&cx, &statement, &[&thread_id])
                        .await,
                    "observe_query_retirement",
                    &log,
                );
                if rows.is_empty() {
                    break;
                }
                asupersync::time::sleep(cx.now(), Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("abandoned stream remains in processlist after KILL bound");
        log.line(
            "server_query_retired",
            &[
                ("connection_id", thread_id.to_string()),
                ("server_version", observer.server_version().to_string()),
                ("elapsed_ms", dropped.elapsed().as_millis().to_string()),
            ],
        );
        observer.close().await.unwrap();
        log.end("pass");
    });
    runtime.block_on(join);
    assert_eq!(
        runtime.shutdown_drained(Duration::from_secs(2)).outcome,
        RootDrainOutcome::Quiescent
    );
}

/// `execute_static_sql`'s substring heuristic refuses ordinary statements
/// (` into `, ` and `, quotes); `execute_trusted_sql` / `query_trusted_sql`
/// run them as given (br-asupersync-bi2462.112), on a connection and inside a
/// transaction, without changing what the static-SQL methods accept.
#[test]
fn mysql_real_trusted_sql_runs_statements_the_static_heuristic_refuses() {
    let cfg = RealMySqlConfig::from_env();
    let test_name = "mysql_real_trusted_sql_runs_statements_the_static_heuristic_refuses";
    if skip_if_disabled(&cfg, test_name) {
        return;
    }
    let log = MySqlTestLogger::new("mysql_real", test_name);

    run_test_with_cx(|cx| async move {
        let mut conn = unwrap_mysql(connect_test_server(&cx, &cfg.url).await, "connect", &log);
        unwrap_mysql(
            conn.execute_static_sql(
                &cx,
                "CREATE TEMPORARY TABLE asupersync_trusted (id INT PRIMARY KEY, name VARCHAR(64))",
            )
            .await,
            "create_temp_table",
            &log,
        );

        log.phase("static_heuristic_still_refuses");
        let insert = "INSERT INTO asupersync_trusted VALUES (1, 'it''s')";
        assert!(matches!(
            conn.execute_static_sql(&cx, insert).await,
            Outcome::Err(MySqlError::InvalidParameter(_))
        ));

        log.phase("trusted");
        let affected = unwrap_mysql(conn.execute_trusted_sql(&cx, insert).await, "insert", &log);
        assert_eq!(affected, 1);
        let rows = unwrap_mysql(
            conn.query_trusted_sql(
                &cx,
                "SELECT name FROM asupersync_trusted WHERE id = 1 AND name = 'it''s'",
            )
            .await,
            "select",
            &log,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get_str("name").expect("name"), "it's");

        log.phase("trusted_in_transaction");
        let mut tx = unwrap_mysql(conn.begin(&cx).await, "begin", &log);
        let affected = unwrap_mysql(
            tx.execute_trusted_sql(
                &cx,
                "UPDATE asupersync_trusted SET name = 'x' WHERE id = 1 AND id > 0",
            )
            .await,
            "tx_update",
            &log,
        );
        assert_eq!(affected, 1);
        let rows = unwrap_mysql(
            tx.query_trusted_sql(&cx, "SELECT name FROM asupersync_trusted WHERE name = 'x'")
                .await,
            "tx_select",
            &log,
        );
        assert_eq!(rows.len(), 1);
        unwrap_mysql(tx.rollback(&cx).await, "rollback", &log);
        let rows = unwrap_mysql(
            conn.query_trusted_sql(&cx, "SELECT name FROM asupersync_trusted WHERE id = 1")
                .await,
            "after_rollback",
            &log,
        );
        assert_eq!(rows[0].get_str("name").expect("name"), "it's");
        log.end("pass");
    });
}

/// `execute_prepared_result` and `execute_trusted_sql_result` report the
/// `AUTO_INCREMENT` value an INSERT generated (the OK packet's
/// last-insert-id, which `execute_prepared` discards), on a connection and in
/// a transaction; an explicit key reports that key, and a statement that
/// stores none reports 0.
#[test]
fn mysql_real_exec_results_carry_the_generated_auto_increment_id() {
    let cfg = RealMySqlConfig::from_env();
    let test_name = "mysql_real_exec_results_carry_the_generated_auto_increment_id";
    if skip_if_disabled(&cfg, test_name) {
        return;
    }
    let log = MySqlTestLogger::new("mysql_real", test_name);

    run_test_with_cx(|cx| async move {
        let mut conn = unwrap_mysql(connect_test_server(&cx, &cfg.url).await, "connect", &log);
        unwrap_mysql(
            conn.execute_trusted_sql(
                &cx,
                "CREATE TEMPORARY TABLE asupersync_ids \
                 (id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(32))",
            )
            .await,
            "create_temp_table",
            &log,
        );

        log.phase("prepared");
        let insert = unwrap_mysql(
            conn.prepare(&cx, "INSERT INTO asupersync_ids (name) VALUES (?)")
                .await,
            "prepare",
            &log,
        );
        let first = unwrap_mysql(
            conn.execute_prepared_result(&cx, &insert, &[&"alpha"])
                .await,
            "insert_alpha",
            &log,
        );
        assert_eq!((first.affected_rows, first.last_insert_id), (1, 1));
        let second = unwrap_mysql(
            conn.execute_prepared_result(&cx, &insert, &[&"beta"]).await,
            "insert_beta",
            &log,
        );
        assert_eq!(second.last_insert_id, 2);

        log.phase("trusted_multi_row");
        let multi = unwrap_mysql(
            conn.execute_trusted_sql_result(
                &cx,
                "INSERT INTO asupersync_ids (name) VALUES ('c'), ('d'), ('e')",
            )
            .await,
            "insert_multi",
            &log,
        );
        // The first generated value of a multi-row INSERT.
        assert_eq!((multi.affected_rows, multi.last_insert_id), (3, 3));
        let update = unwrap_mysql(
            conn.execute_trusted_sql_result(
                &cx,
                "UPDATE asupersync_ids SET name = 'z' WHERE id = 1",
            )
            .await,
            "update",
            &log,
        );
        assert_eq!((update.affected_rows, update.last_insert_id), (1, 0));

        log.phase("transaction");
        let mut tx = unwrap_mysql(conn.begin(&cx).await, "begin", &log);
        let in_tx = unwrap_mysql(
            tx.execute_prepared_result(&cx, &insert, &[&"in-tx"]).await,
            "tx_insert",
            &log,
        );
        assert_eq!(in_tx.last_insert_id, 6);
        let explicit = unwrap_mysql(
            tx.execute_trusted_sql_result(
                &cx,
                "INSERT INTO asupersync_ids (id, name) VALUES (100, 'explicit')",
            )
            .await,
            "tx_explicit_id",
            &log,
        );
        // As mysql_insert_id() reports, an explicit key is the stored value.
        assert_eq!(explicit.last_insert_id, 100);
        unwrap_mysql(tx.commit(&cx).await, "commit", &log);

        // The plain form still returns the affected rows.
        let affected = unwrap_mysql(
            conn.execute_prepared(&cx, &insert, &[&"plain"]).await,
            "plain_insert",
            &log,
        );
        assert_eq!(affected, 1);
        log.end("pass");
    });
}

/// A host that is an absolute path is the server's Unix-domain socket file.
/// Set `MYSQL_SOCKET` (for example `/var/run/mysqld/mysqld.sock`); the test
/// connects with the credentials of `MYSQL_URL` through it and checks that the
/// server sees a socket client (its processlist host has no port). Setting
/// `MYSQL_URL` itself to `mysql://user:password@/db?socket=<path>` runs every
/// test of this suite over the socket.
#[test]
fn mysql_real_unix_socket_host_connects_over_the_socket() {
    let cfg = RealMySqlConfig::from_env();
    let test_name = "mysql_real_unix_socket_host_connects_over_the_socket";
    if skip_if_disabled(&cfg, test_name) {
        return;
    }
    let Ok(socket) = std::env::var("MYSQL_SOCKET") else {
        eprintln!(
            r#"{{"suite":"mysql_real","test":"{test_name}","event":"skip","reason":"MYSQL_SOCKET not set"}}"#
        );
        return;
    };
    let log = MySqlTestLogger::new("mysql_real", test_name);

    // The URL spellings that name a socket.
    let encoded = socket.replace('/', "%2F");
    let by_host = MySqlConnectOptions::parse(&format!("mysql://u@{encoded}/db")).expect("encoded");
    assert_eq!(by_host.host, socket);
    let by_param =
        MySqlConnectOptions::parse(&format!("mysql://u@/db?socket={socket}")).expect("param");
    assert_eq!(by_param.host, socket);
    assert!(
        MySqlConnectOptions::parse("mysql://u@/db").is_err(),
        "still no host"
    );

    run_test_with_cx(|cx| async move {
        let mut options = MySqlConnectOptions::parse(&cfg.url).expect("parse MYSQL_URL");
        options.host = socket.clone();
        // TLS is not negotiated over a socket; a TLS ssl_mode is refused there.
        options.ssl_mode = asupersync::database::mysql::SslMode::Disabled;
        if std::env::var("MYSQL_ALLOW_NATIVE_PASSWORD").is_ok_and(|value| value == "true") {
            options.insecure_legacy_mysql_native_password = true;
        }
        let mut conn = unwrap_mysql(
            MySqlConnection::connect_with_options(&cx, options).await,
            "connect",
            &log,
        );
        assert!(!conn.is_tls(), "TLS is not used over a socket");
        let rows = unwrap_mysql(
            conn.query_static_sql(
                &cx,
                "SELECT HOST AS client FROM information_schema.PROCESSLIST WHERE ID = CONNECTION_ID()",
            )
            .await,
            "processlist",
            &log,
        );
        let client = rows[0].get_str("client").expect("client").to_string();
        log.line("socket_client", &[("host", client.clone())]);
        assert!(
            !client.contains(':'),
            "a socket client has no port: {client}"
        );
        conn.close().await.expect("close");
        log.end("pass");
    });
}
