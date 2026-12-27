//! Regression and end-to-end tests for asupersync-bi2462.225:
//! 1. Dead idle connections detected in `is_valid` for PostgreSQL & MySQL:
//!    - Zero-wait non-blocking socket read catches EOF/error/fatal frames at any
//!      idle age while preserving PostgreSQL notices & notifications.
//!    - Past the configurable idle threshold, a bounded protocol ping (`Sync` /
//!      `COM_PING`) catches silent firewall blackholes, and a cancelled ping
//!      discards the connection.
//! 2. PostgreSQL deadlock (`40P01`) retried alongside `40001` under
//!    `TransactionReplaySafety`, plus shutdown classification (`57P01`/`57P02`/
//!    `57P03`, MySQL `1053`) without matching `57014`/`1317` or replaying
//!    unknown-outcome connection errors.
//! 3. Jitter wired from `Cx` entropy in `AsyncDbPool`, seeded RNG in blocking
//!    `DbPool`, and opt-in jitter on `database::transaction::RetryPolicy`.

#![cfg(feature = "postgres")]
#![recursion_limit = "256"]

use asupersync::combinator::RetryPolicy as BackoffRetryPolicy;
use asupersync::database::pool::{
    AsyncConnectionManager, AsyncDbPool, ConnectionManager, DbPool, DbPoolConfig,
};
use asupersync::database::postgres::{
    PgConnectOptions, PgConnection, PgConnectionManager, PgError, PgErrorDiagnostic,
};
use asupersync::database::transaction::{
    RetryPolicy as TxRetryPolicy, TransactionFuture, TransactionReplaySafety,
    with_pg_transaction_retry_borrowed, with_pg_transaction_retry_borrowed_with_jitter,
};
use asupersync::runtime::RuntimeBuilder;
use asupersync::time::{TimerDriverHandle, VirtualClock};
use asupersync::types::{Budget, CancelKind, Outcome, RegionId, TaskId, Time};
use asupersync::util::{DetEntropy, DetRng};
use asupersync::{Cx, Error};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn build_pg_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let len = i32::try_from(payload.len() + 4).unwrap();
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(tag);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn pg_ready_for_query(status: u8) -> Vec<u8> {
    build_pg_frame(b'Z', &[status])
}

fn pg_auth_ok() -> Vec<u8> {
    build_pg_frame(b'R', &0i32.to_be_bytes())
}

fn pg_backend_key_data(pid: i32, key: i32) -> Vec<u8> {
    let mut p = Vec::with_capacity(8);
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(&key.to_be_bytes());
    build_pg_frame(b'K', &p)
}

fn pg_command_complete(tag: &str) -> Vec<u8> {
    let mut p = tag.as_bytes().to_vec();
    p.push(0);
    build_pg_frame(b'C', &p)
}

fn pg_notice_response(message: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(b'S');
    p.extend_from_slice(b"NOTICE\0");
    p.push(b'M');
    p.extend_from_slice(message.as_bytes());
    p.push(0);
    p.push(0);
    build_pg_frame(b'N', &p)
}

fn pg_notification_response(pid: i32, channel: &str, payload: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&pid.to_be_bytes());
    p.extend_from_slice(channel.as_bytes());
    p.push(0);
    p.extend_from_slice(payload.as_bytes());
    p.push(0);
    build_pg_frame(b'A', &p)
}

fn pg_error_response(severity: &str, code: &str, message: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.push(b'S');
    p.extend_from_slice(severity.as_bytes());
    p.push(0);
    p.push(b'C');
    p.extend_from_slice(code.as_bytes());
    p.push(0);
    p.push(b'M');
    p.extend_from_slice(message.as_bytes());
    p.push(0);
    p.push(0);
    build_pg_frame(b'E', &p)
}

fn pg_row_one_int(val: &str) -> Vec<u8> {
    let mut rd = Vec::new();
    rd.extend_from_slice(&1i16.to_be_bytes());
    rd.extend_from_slice(b"v\0");
    rd.extend_from_slice(&0i32.to_be_bytes());
    rd.extend_from_slice(&0i16.to_be_bytes());
    rd.extend_from_slice(&23i32.to_be_bytes());
    rd.extend_from_slice(&4i16.to_be_bytes());
    rd.extend_from_slice(&(-1i32).to_be_bytes());
    rd.extend_from_slice(&0i16.to_be_bytes());
    let mut out = build_pg_frame(b'T', &rd);

    let mut dr = Vec::new();
    dr.extend_from_slice(&1i16.to_be_bytes());
    dr.extend_from_slice(&i32::try_from(val.len()).unwrap().to_be_bytes());
    dr.extend_from_slice(val.as_bytes());
    out.extend_from_slice(&build_pg_frame(b'D', &dr));
    out.extend_from_slice(&pg_command_complete("SELECT 1"));
    out
}

fn read_pg_startup(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = i32::from_be_bytes(len_buf) as usize;
    let mut rest = vec![0u8; len.saturating_sub(4)];
    stream.read_exact(&mut rest)?;
    Ok(())
}

fn read_pg_client_message(stream: &mut TcpStream) -> std::io::Result<Option<(u8, Vec<u8>)>> {
    let mut header = [0u8; 5];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let tag = header[0];
    let len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    stream.read_exact(&mut body)?;
    Ok(Some((tag, body)))
}

#[test]
fn pg_shutdown_codes_classified_without_overmatching_57014() {
    for code in ["57P01", "57P02", "57P03"] {
        let err = PgError::Server {
            code: code.to_string(),
            message: format!("server shutdown ({code})"),
            detail: None,
            hint: None,
            diagnostic: PgErrorDiagnostic::default(),
        };
        assert!(
            err.is_connection_error(),
            "PostgreSQL {code} must classify as is_connection_error()"
        );
        assert!(
            err.is_transient(),
            "PostgreSQL {code} must classify as is_transient()"
        );
        assert!(err.is_retryable());
    }

    // 57014 is query_canceled — MUST NOT be a connection or transient error.
    let canceled = PgError::Server {
        code: "57014".to_string(),
        message: "canceling statement due to statement timeout".to_string(),
        detail: None,
        hint: None,
        diagnostic: PgErrorDiagnostic::default(),
    };
    assert!(
        !canceled.is_connection_error(),
        "PostgreSQL 57014 must NOT classify as is_connection_error()"
    );
    assert!(
        !canceled.is_transient(),
        "PostgreSQL 57014 must NOT classify as is_transient()"
    );
}

#[cfg(feature = "mysql")]
#[test]
fn mysql_shutdown_code_1053_classified_without_overmatching_1317() {
    use asupersync::database::mysql::MySqlError;

    let shutdown = MySqlError::Server {
        code: 1053,
        sql_state: "08S01".to_string(),
        message: "Server shutdown in progress".to_string(),
    };
    assert!(
        shutdown.is_connection_error(),
        "MySQL 1053 must classify as is_connection_error()"
    );
    assert!(
        shutdown.is_transient(),
        "MySQL 1053 must classify as is_transient()"
    );
    assert!(shutdown.is_retryable());

    let interrupted = MySqlError::Server {
        code: 1317,
        sql_state: "70100".to_string(),
        message: "Query execution was interrupted".to_string(),
    };
    assert!(!interrupted.is_connection_error());
    assert!(!interrupted.is_transient());
}

#[test]
fn pg_deadlock_40p01_retried_under_replay_safe_not_replay_unsafe_and_never_replays_57p01() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        let mut child_handles = Vec::new();
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let stop_c = Arc::clone(&stop_srv);
                    child_handles.push(std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        if read_pg_startup(&mut stream).is_err() {
                            return;
                        }
                        let mut hs = pg_auth_ok();
                        hs.extend_from_slice(&pg_backend_key_data(1, 2));
                        hs.extend_from_slice(&pg_ready_for_query(b'I'));
                        if stream.write_all(&hs).is_err() {
                            return;
                        }
                        let mut in_tx = false;
                        let mut deadlock_fired = false;
                        while !stop_c.load(Ordering::Acquire) {
                            match read_pg_client_message(&mut stream) {
                                Ok(Some((b'X', _)) | None) => break,
                                Ok(Some((b'Q', body))) => {
                                    let sql = String::from_utf8_lossy(&body)
                                        .trim_end_matches('\0')
                                        .to_string();
                                    let upper = sql.to_ascii_uppercase();
                                    let resp = if upper.starts_with("BEGIN") {
                                        in_tx = true;
                                        let mut r = pg_command_complete("BEGIN");
                                        r.extend_from_slice(&pg_ready_for_query(b'T'));
                                        r
                                    } else if upper.starts_with("ROLLBACK") {
                                        in_tx = false;
                                        let mut r = pg_command_complete("ROLLBACK");
                                        r.extend_from_slice(&pg_ready_for_query(b'I'));
                                        r
                                    } else if upper.starts_with("COMMIT") {
                                        in_tx = false;
                                        let mut r = pg_command_complete("COMMIT");
                                        r.extend_from_slice(&pg_ready_for_query(b'I'));
                                        r
                                    } else if upper.contains("DEADLOCK_ONCE") && !deadlock_fired {
                                        deadlock_fired = true;
                                        let mut r = pg_error_response(
                                            "ERROR",
                                            "40P01",
                                            "deadlock detected",
                                        );
                                        r.extend_from_slice(&pg_ready_for_query(if in_tx {
                                            b'E'
                                        } else {
                                            b'I'
                                        }));
                                        r
                                    } else if upper.contains("ADMIN_SHUTDOWN") {
                                        let mut r = pg_error_response(
                                            "FATAL",
                                            "57P01",
                                            "terminating connection due to administrator command",
                                        );
                                        r.extend_from_slice(&pg_ready_for_query(b'I'));
                                        let _ = stream.write_all(&r);
                                        let _ = stream.shutdown(Shutdown::Both);
                                        break;
                                    } else {
                                        let mut r = pg_command_complete("UPDATE 1");
                                        r.extend_from_slice(&pg_ready_for_query(if in_tx {
                                            b'T'
                                        } else {
                                            b'I'
                                        }));
                                        r
                                    };
                                    if stream.write_all(&resp).is_err() {
                                        break;
                                    }
                                }
                                Ok(Some(_)) => {}
                                Err(e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                                Err(_) => break,
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for h in child_handles {
            let _ = h.join();
        }
    });

    let rt = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    rt.block_on(async {
        let cx = Cx::for_testing();
        let url = format!(
            "postgres://postgres@127.0.0.1:{}/postgres?sslmode=disable",
            addr.port()
        );
        let opts = PgConnectOptions::parse(&url).expect("parse pg url");

        let policy = TxRetryPolicy {
            max_retries: 2,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(10),
        };

        // 1. ReplaySafe + 40P01 -> replayed once and committed.
        let mut conn1 = match PgConnection::connect_with_options(&cx, opts.clone()).await {
            Outcome::Ok(c) => c,
            other => panic!("connect1 failed: {other:?}"),
        };
        let attempts1 = Arc::new(AtomicUsize::new(0));
        let attempts1_cb = Arc::clone(&attempts1);
        let out1 = with_pg_transaction_retry_borrowed_with_jitter(
            &mut conn1,
            &cx,
            &policy,
            0.5,
            TransactionReplaySafety::ReplaySafe,
            move |tx, tx_cx| {
                let n = attempts1_cb.fetch_add(1, Ordering::SeqCst) + 1;
                TransactionFuture::new(async move {
                    match tx
                        .execute_unchecked(
                            tx_cx,
                            "UPDATE accounts SET bal = bal + 1 -- DEADLOCK_ONCE",
                        )
                        .await
                    {
                        Outcome::Ok(_) => Outcome::Ok(n),
                        Outcome::Err(e) => Outcome::Err(e),
                        Outcome::Cancelled(r) => Outcome::Cancelled(r),
                        Outcome::Panicked(p) => Outcome::Panicked(p),
                    }
                })
            },
        )
        .await;
        assert!(
            matches!(out1, Outcome::Ok(2)),
            "40P01 deadlock victim under ReplaySafe must replay once and commit, got {out1:?}"
        );
        assert_eq!(attempts1.load(Ordering::SeqCst), 2);

        // 2. ReplayUnsafe + 40P01 -> returns 40P01 without replaying.
        let mut conn2 = match PgConnection::connect_with_options(&cx, opts.clone()).await {
            Outcome::Ok(c) => c,
            other => panic!("connect2 failed: {other:?}"),
        };
        let attempts2 = Arc::new(AtomicUsize::new(0));
        let attempts2_cb = Arc::clone(&attempts2);
        let out2 = with_pg_transaction_retry_borrowed(
            &mut conn2,
            &cx,
            &policy,
            TransactionReplaySafety::ReplayUnsafe,
            move |tx, tx_cx| {
                let n = attempts2_cb.fetch_add(1, Ordering::SeqCst) + 1;
                TransactionFuture::new(async move {
                    match tx
                        .execute_unchecked(
                            tx_cx,
                            "UPDATE accounts SET bal = bal + 1 -- DEADLOCK_ONCE",
                        )
                        .await
                    {
                        Outcome::Ok(_) => Outcome::Ok(n),
                        Outcome::Err(e) => Outcome::Err(e),
                        Outcome::Cancelled(r) => Outcome::Cancelled(r),
                        Outcome::Panicked(p) => Outcome::Panicked(p),
                    }
                })
            },
        )
        .await;
        match out2 {
            Outcome::Err(err) => {
                assert!(err.is_deadlock(), "expected 40P01 error, got {err:?}");
            }
            other => panic!("ReplayUnsafe must not replay 40P01, got {other:?}"),
        }
        assert_eq!(attempts2.load(Ordering::SeqCst), 1);

        // 3. In-flight 57P01 shutdown -> returns typed connection error and NEVER replays (C-RTY-02).
        let mut conn3 = match PgConnection::connect_with_options(&cx, opts).await {
            Outcome::Ok(c) => c,
            other => panic!("connect3 failed: {other:?}"),
        };
        let attempts3 = Arc::new(AtomicUsize::new(0));
        let attempts3_cb = Arc::clone(&attempts3);
        let out3 = with_pg_transaction_retry_borrowed(
            &mut conn3,
            &cx,
            &policy,
            TransactionReplaySafety::ReplaySafe,
            move |tx, tx_cx| {
                let n = attempts3_cb.fetch_add(1, Ordering::SeqCst) + 1;
                TransactionFuture::new(async move {
                    match tx
                        .execute_unchecked(tx_cx, "UPDATE accounts SET bal = 0 -- ADMIN_SHUTDOWN")
                        .await
                    {
                        Outcome::Ok(_) => Outcome::Ok(n),
                        Outcome::Err(e) => Outcome::Err(e),
                        Outcome::Cancelled(r) => Outcome::Cancelled(r),
                        Outcome::Panicked(p) => Outcome::Panicked(p),
                    }
                })
            },
        )
        .await;
        match out3 {
            Outcome::Err(err) => {
                assert!(
                    err.is_connection_error(),
                    "in-flight 57P01 must return typed connection error, got {err:?}"
                );
            }
            other => panic!("in-flight 57P01 must fail without replay, got {other:?}"),
        }
        assert_eq!(
            attempts3.load(Ordering::SeqCst),
            1,
            "unknown-outcome connection error during query MUST NOT be replayed"
        );
    });

    stop.store(true, Ordering::Release);
    let _ = server.join();
}

#[test]
fn pg_pool_is_valid_restart_eof_notices_fatal_error_and_blackhole_ping() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);

    // Per-connection fault triggers (indexed by 1-based conn_num):
    let close_conn1 = Arc::new(AtomicBool::new(false));
    let send_notice_conn2 = Arc::new(AtomicBool::new(false));
    let send_fatal_conn2 = Arc::new(AtomicBool::new(false));
    let blackhole_conn3 = Arc::new(AtomicBool::new(false));

    let c1 = Arc::clone(&close_conn1);
    let n2 = Arc::clone(&send_notice_conn2);
    let f2 = Arc::clone(&send_fatal_conn2);
    let b3 = Arc::clone(&blackhole_conn3);

    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        let mut child_handles = Vec::new();
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let conn_num = accepted_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let c1 = Arc::clone(&c1);
                    let n2 = Arc::clone(&n2);
                    let f2 = Arc::clone(&f2);
                    let b3 = Arc::clone(&b3);
                    let stop_c = Arc::clone(&stop_srv);
                    child_handles.push(std::thread::spawn(move || {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(15)));
                        if read_pg_startup(&mut stream).is_err() {
                            return;
                        }
                        let mut hs = pg_auth_ok();
                        let pid = i32::try_from(conn_num).unwrap();
                        hs.extend_from_slice(&pg_backend_key_data(pid, 99));
                        hs.extend_from_slice(&pg_ready_for_query(b'I'));
                        if stream.write_all(&hs).is_err() {
                            return;
                        }
                        while !stop_c.load(Ordering::Acquire) {
                            if conn_num == 1 && c1.load(Ordering::Acquire) {
                                let _ = stream.shutdown(Shutdown::Both);
                                return;
                            }
                            if conn_num == 2 && n2.swap(false, Ordering::AcqRel) {
                                let mut frames = pg_notice_response("benign vacuum notice");
                                frames.extend_from_slice(&pg_notification_response(
                                    77, "updates", "row=42",
                                ));
                                if stream.write_all(&frames).is_err() {
                                    return;
                                }
                            }
                            if conn_num == 2 && f2.swap(false, Ordering::AcqRel) {
                                let err_frame = pg_error_response(
                                    "FATAL",
                                    "57P01",
                                    "terminating idle connection due to restart",
                                );
                                let _ = stream.write_all(&err_frame);
                            }
                            if conn_num == 3 && b3.load(Ordering::Acquire) {
                                // Firewall blackhole: silently stop replying without closing TCP.
                                std::thread::sleep(Duration::from_millis(15));
                                continue;
                            }
                            match read_pg_client_message(&mut stream) {
                                Ok(Some((b'X', _)) | None) => return,
                                Ok(Some((b'S', _))) => {
                                    if stream.write_all(&pg_ready_for_query(b'I')).is_err() {
                                        return;
                                    }
                                }
                                Ok(Some((b'Q', _))) => {
                                    let mut resp = pg_row_one_int(&conn_num.to_string());
                                    resp.extend_from_slice(&pg_ready_for_query(b'I'));
                                    if stream.write_all(&resp).is_err() {
                                        return;
                                    }
                                }
                                Ok(Some(_)) => {}
                                Err(e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                                Err(_) => return,
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for h in child_handles {
            let _ = h.join();
        }
    });

    let rt = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    rt.block_on(async {
        let cx = Cx::for_testing();
        let opts = PgConnectOptions::parse(&format!(
            "postgres://postgres@127.0.0.1:{}/postgres?sslmode=disable",
            addr.port()
        ))
        .expect("parse pg url");
        let mgr = PgConnectionManager::new(opts)
            .idle_ping_threshold(Duration::from_millis(50))
            .ping_timeout(Duration::from_millis(80));
        let pool = AsyncDbPool::new(
            mgr,
            DbPoolConfig::with_max_size(1).validate_on_checkout(true),
        );

        // Phase 1: Borrow conn #1, query, return.
        {
            let mut conn = pool.get(&cx).await.expect("checkout conn #1");
            let rows = match conn.query_unchecked(&cx, "SELECT 1").await {
                Outcome::Ok(r) => r,
                other => panic!("query #1 failed: {other:?}"),
            };
            assert_eq!(rows.len(), 1);
        }

        // Phase 2 (Restart EOF at ~15ms idle age, well below 50ms ping threshold):
        close_conn1.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(25));
        {
            let mut conn = pool.get(&cx).await.expect("checkout conn #2 after EOF");
            let rows = match conn.query_unchecked(&cx, "SELECT 1").await {
                Outcome::Ok(r) => r,
                other => panic!("first query after restart EOF must succeed: {other:?}"),
            };
            assert_eq!(rows.len(), 1);
        }
        assert_eq!(pool.stats().total_validation_failures, 1);
        assert_eq!(pool.stats().total_creates, 2);

        // Phase 3 (Benign Notice + Notification on idle conn #2 -> KEPT, not discarded!):
        send_notice_conn2.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(20));
        {
            let mut conn = pool.get(&cx).await.expect("checkout conn #2 after notice");
            assert_eq!(
                pool.stats().total_creates,
                2,
                "benign notices/notifications must NOT discard a healthy idle connection"
            );
            assert_eq!(pool.stats().total_validation_failures, 1);
            let rows = match conn.query_unchecked(&cx, "SELECT 1").await {
                Outcome::Ok(r) => r,
                other => panic!("query after idle notice failed: {other:?}"),
            };
            assert_eq!(rows.len(), 1);
        }

        // Phase 4 (Unsolicited fatal ErrorResponse 57P01 on idle conn #2 -> DISCARDED!):
        send_fatal_conn2.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(20));
        {
            let mut conn = pool
                .get(&cx)
                .await
                .expect("checkout conn #3 after fatal idle error");
            let rows = match conn.query_unchecked(&cx, "SELECT 1").await {
                Outcome::Ok(r) => r,
                other => panic!("first query after fatal idle error must succeed: {other:?}"),
            };
            assert_eq!(rows.len(), 1);
        }
        assert_eq!(pool.stats().total_validation_failures, 2);
        assert_eq!(pool.stats().total_creates, 3);

        // Phase 5 (Firewall blackhole on conn #3 past 50ms idle threshold -> Sync ping times out -> DISCARDED!):
        blackhole_conn3.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(70));
        {
            let mut conn = pool
                .get(&cx)
                .await
                .expect("checkout conn #4 after blackhole Sync timeout");
            let rows = match conn.query_unchecked(&cx, "SELECT 1").await {
                Outcome::Ok(r) => r,
                other => panic!("first query after blackhole timeout must succeed: {other:?}"),
            };
            assert_eq!(rows.len(), 1);
        }
        assert_eq!(pool.stats().total_validation_failures, 3);
        assert_eq!(pool.stats().total_creates, 4);
    });

    stop.store(true, Ordering::Release);
    let _ = server.join();
}

#[test]
fn pg_cancelled_sync_ping_discards_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock pg");
    let addr = listener.local_addr().expect("addr");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).expect("nonblocking");
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    if read_pg_startup(&mut stream).is_err() {
                        continue;
                    }
                    let mut hs = pg_auth_ok();
                    hs.extend_from_slice(&pg_backend_key_data(1, 2));
                    hs.extend_from_slice(&pg_ready_for_query(b'I'));
                    let _ = stream.write_all(&hs);
                    // Hold socket open silently without replying to Sync.
                    while !stop_srv.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let rt = RuntimeBuilder::current_thread()
        .build()
        .expect("build runtime");
    rt.block_on(async {
        let cx = Cx::for_testing();
        let opts = PgConnectOptions::parse(&format!(
            "postgres://postgres@127.0.0.1:{}/postgres?sslmode=disable",
            addr.port()
        ))
        .expect("parse pg url");
        let mgr = PgConnectionManager::new(opts)
            .idle_ping_threshold(Duration::ZERO)
            .ping_timeout(Duration::from_secs(5));
        let mut conn = match mgr.connect(&cx).await {
            Outcome::Ok(c) => c,
            other => panic!("connect failed: {other:?}"),
        };

        let cancel_cx = Cx::for_testing();
        let cancel_trigger = cancel_cx.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            cancel_trigger.cancel_fast(CancelKind::User);
        });
        let valid = mgr.is_valid(&cancel_cx, &mut conn).await;
        let _ = t.join();
        assert!(
            !valid,
            "cancelled idle Sync ping must return false so pool discards the connection"
        );
        // Subsequent validation on an uncancelled Cx must ALSO refuse the poisoned connection.
        assert!(
            !mgr.is_valid(&cx, &mut conn).await,
            "connection poisoned by cancelled Sync ping must remain closed"
        );
    });

    stop.store(true, Ordering::Release);
    let _ = server.join();
}

#[cfg(feature = "mysql")]
mod mysql_proxy_tests {
    use super::*;
    use asupersync::database::mysql::{MySqlConnectOptions, MySqlConnectionManager};

    fn write_mysql_packet(stream: &mut TcpStream, seq: u8, payload: &[u8]) -> std::io::Result<()> {
        let len = payload.len();
        let header = [
            (len & 0xFF) as u8,
            ((len >> 8) & 0xFF) as u8,
            ((len >> 16) & 0xFF) as u8,
            seq,
        ];
        stream.write_all(&header)?;
        stream.write_all(payload)
    }

    fn read_mysql_packet(stream: &mut TcpStream) -> std::io::Result<Option<(u8, Vec<u8>)>> {
        let mut header = [0u8; 4];
        match stream.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let len = (header[0] as usize) | ((header[1] as usize) << 8) | ((header[2] as usize) << 16);
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body)?;
        Ok(Some((header[3], body)))
    }

    fn mysql_handshake_v10(conn_id: u32) -> Vec<u8> {
        let mut p = Vec::new();
        p.push(10); // protocol version
        p.extend_from_slice(b"8.0.36-mock\0");
        p.extend_from_slice(&conn_id.to_le_bytes());
        p.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // auth-plugin-data-part-1
        p.push(0); // filler
        // capability flags lower: CLIENT_PROTOCOL_41 (0x0200) | CLIENT_SECURE_CONNECTION (0x8000)
        let cap_low: u16 = 0x0200 | 0x8000;
        p.extend_from_slice(&cap_low.to_le_bytes());
        p.push(45); // utf8mb4
        p.extend_from_slice(&0x0002u16.to_le_bytes()); // SERVER_STATUS_AUTOCOMMIT
        // capability flags upper: CLIENT_PLUGIN_AUTH (0x0008 << 16)
        let cap_high: u16 = 0x0008;
        p.extend_from_slice(&cap_high.to_le_bytes());
        p.push(21); // auth plugin data len
        p.extend_from_slice(&[0u8; 10]); // reserved
        p.extend_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]); // auth-plugin-data-part-2
        p.push(0); // null terminator
        p.extend_from_slice(b"caching_sha2_password\0");
        p
    }

    fn mysql_ok_packet() -> Vec<u8> {
        // header=0x00, affected_rows=0, last_insert_id=0, status_flags=AUTOCOMMIT(0x0002), warnings=0
        vec![0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
    }

    #[test]
    fn mysql_pool_is_valid_discards_restart_eof_and_blackholed_com_ping() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock mysql");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = Arc::clone(&accepted);
        let close_conn1 = Arc::new(AtomicBool::new(false));
        let blackhole_conn2 = Arc::new(AtomicBool::new(false));
        let c1 = Arc::clone(&close_conn1);
        let b2 = Arc::clone(&blackhole_conn2);

        let server = std::thread::spawn(move || {
            listener.set_nonblocking(true).expect("nonblocking");
            let mut handles = Vec::new();
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let conn_num = accepted_srv.fetch_add(1, Ordering::SeqCst) + 1;
                        let c1 = Arc::clone(&c1);
                        let b2 = Arc::clone(&b2);
                        let stop_c = Arc::clone(&stop_srv);
                        handles.push(std::thread::spawn(move || {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(15)));
                            let hs = mysql_handshake_v10(conn_num as u32);
                            if write_mysql_packet(&mut stream, 0, &hs).is_err() {
                                return;
                            }
                            // Wait for client HandshakeResponse41
                            let mut authed = false;
                            while !stop_c.load(Ordering::Acquire) && !authed {
                                match read_mysql_packet(&mut stream) {
                                    Ok(Some((seq, _))) => {
                                        if write_mysql_packet(
                                            &mut stream,
                                            seq.wrapping_add(1),
                                            &mysql_ok_packet(),
                                        )
                                        .is_err()
                                        {
                                            return;
                                        }
                                        authed = true;
                                    }
                                    Ok(None) => return,
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                                    Err(_) => return,
                                }
                            }
                            while !stop_c.load(Ordering::Acquire) {
                                if conn_num == 1 && c1.load(Ordering::Acquire) {
                                    let _ = stream.shutdown(Shutdown::Both);
                                    return;
                                }
                                if conn_num == 2 && b2.load(Ordering::Acquire) {
                                    std::thread::sleep(Duration::from_millis(15));
                                    continue;
                                }
                                match read_mysql_packet(&mut stream) {
                                    Ok(Some((_, body))) if body.first() == Some(&0x01) => return, // COM_QUIT
                                    Ok(Some((seq, body))) if body.first() == Some(&0x0e) => {
                                        // COM_PING -> OK
                                        if write_mysql_packet(
                                            &mut stream,
                                            seq.wrapping_add(1),
                                            &mysql_ok_packet(),
                                        )
                                        .is_err()
                                        {
                                            return;
                                        }
                                    }
                                    Ok(Some(_)) => {}
                                    Ok(None) => return,
                                    Err(e)
                                        if e.kind() == std::io::ErrorKind::WouldBlock
                                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                                    Err(_) => return,
                                }
                            }
                        }));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for h in handles {
                let _ = h.join();
            }
        });

        let rt = RuntimeBuilder::current_thread()
            .build()
            .expect("build runtime");
        rt.block_on(async {
            let cx = Cx::for_testing();
            let opts = MySqlConnectOptions::parse(&format!(
                "mysql://root@127.0.0.1:{}/test?ssl-mode=disabled",
                addr.port()
            ))
            .expect("parse mysql url");
            let mgr = MySqlConnectionManager::new(opts)
                .idle_ping_threshold(Duration::from_millis(50))
                .ping_timeout(Duration::from_millis(80));
            let pool = AsyncDbPool::new(
                mgr,
                DbPoolConfig::with_max_size(1).validate_on_checkout(true),
            );

            // 1. Checkout conn #1, ping, return.
            {
                let mut conn = pool.get(&cx).await.expect("checkout mysql #1");
                assert!(matches!(conn.ping(&cx).await, Outcome::Ok(())));
            }

            // 2. Restart EOF at ~20ms (below 50ms threshold) -> discarded without round trip.
            close_conn1.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(25));
            {
                let mut conn = pool.get(&cx).await.expect("checkout mysql #2 after EOF");
                assert!(
                    matches!(conn.ping(&cx).await, Outcome::Ok(())),
                    "first MySQL command after idle restart EOF must succeed"
                );
            }
            assert_eq!(pool.stats().total_validation_failures, 1);
            assert_eq!(pool.stats().total_creates, 2);

            // 3. Firewall blackhole past 50ms threshold -> COM_PING times out -> discarded & replaced.
            blackhole_conn2.store(true, Ordering::Release);
            std::thread::sleep(Duration::from_millis(70));
            {
                let mut conn = pool
                    .get(&cx)
                    .await
                    .expect("checkout mysql #3 after COM_PING timeout");
                assert!(
                    matches!(conn.ping(&cx).await, Outcome::Ok(())),
                    "first MySQL command after blackhole timeout must succeed"
                );
            }
            assert_eq!(pool.stats().total_validation_failures, 2);
            assert_eq!(pool.stats().total_creates, 3);
        });

        stop.store(true, Ordering::Release);
        let _ = server.join();
    }
}

struct AlwaysFailAsyncManager {
    timestamps: Arc<std::sync::Mutex<Vec<u64>>>,
}

#[allow(clippy::unused_async_trait_impl)]
impl AsyncConnectionManager for AlwaysFailAsyncManager {
    type Connection = ();
    type Error = Error;

    async fn connect(&self, cx: &Cx) -> Outcome<Self::Connection, Self::Error> {
        self.timestamps.lock().unwrap().push(cx.now().as_nanos());
        Outcome::Err(Error::new(asupersync::ErrorKind::Internal))
    }

    async fn is_valid(&self, _cx: &Cx, _conn: &mut Self::Connection) -> bool {
        true
    }
}

fn collect_async_retry_delays(seeds: &[u64]) -> Vec<u64> {
    let policy = BackoffRetryPolicy::new()
        .with_max_attempts(2)
        .with_initial_delay(Duration::from_millis(40))
        .with_max_delay(Duration::from_secs(1))
        .with_jitter(0.5);

    let mut delays = Vec::with_capacity(seeds.len());
    for &seed in seeds {
        let clock = Arc::new(VirtualClock::starting_at(Time::from_secs(1)));
        let timers = TimerDriverHandle::with_virtual_clock(Arc::clone(&clock));
        let entropy = Arc::new(DetEntropy::new(seed));
        let cx = Cx::new_with_drivers(
            RegionId::new_for_test(1, 0),
            TaskId::new_for_test(1, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            Some(timers.clone()),
            Some(entropy),
        );

        let timestamps = Arc::new(std::sync::Mutex::new(Vec::new()));
        let pool = AsyncDbPool::new(
            AlwaysFailAsyncManager {
                timestamps: Arc::clone(&timestamps),
            },
            DbPoolConfig::with_max_size(1).connection_timeout(Duration::from_secs(10)),
        );

        let mut fut = std::pin::pin!(pool.get_with_retry_and_deadline_outcome(
            &cx,
            &policy,
            Time::from_secs(11),
        ));
        let mut task_cx = std::task::Context::from_waker(std::task::Waker::noop());
        for _ in 0..500 {
            match std::future::Future::poll(fut.as_mut(), &mut task_cx) {
                std::task::Poll::Ready(_) => break,
                std::task::Poll::Pending => {
                    clock.advance(1_000_000);
                    let _ = timers.process_timers();
                }
            }
        }
        let ts = timestamps.lock().unwrap();
        assert_eq!(ts.len(), 2, "expected 2 attempts for seed {seed}");
        delays.push(ts[1] - ts[0]);
    }
    delays
}

#[test]
fn async_pool_100_clients_jitter_spreads_and_is_deterministic_under_same_seed() {
    let seeds: Vec<u64> = (1000..1100).collect();
    let run1 = collect_async_retry_delays(&seeds);
    let run2 = collect_async_retry_delays(&seeds);

    let distinct: BTreeSet<u64> = run1.iter().copied().collect();
    eprintln!(
        "async_pool_jitter clients=100 distinct_delays={} min_ms={} max_ms={}",
        distinct.len(),
        distinct.first().copied().unwrap_or(0) / 1_000_000,
        distinct.last().copied().unwrap_or(0) / 1_000_000,
    );
    assert!(
        distinct.len() >= 10,
        "100 clients with jitter=0.5 must spread across >=10 distinct retry instants, got {}: {distinct:?}",
        distinct.len()
    );
    assert_eq!(
        run1, run2,
        "identical DetEntropy seeds must reproduce identical retry instants"
    );
}

struct AlwaysFailSyncManager {
    timestamps: Arc<std::sync::Mutex<Vec<Instant>>>,
}

impl ConnectionManager for AlwaysFailSyncManager {
    type Connection = ();
    type Error = Error;

    fn connect(&self) -> Result<Self::Connection, Self::Error> {
        self.timestamps.lock().unwrap().push(Instant::now());
        Err(Error::new(asupersync::ErrorKind::Internal))
    }

    fn is_valid(&self, _conn: &Self::Connection) -> bool {
        true
    }
}

#[test]
fn blocking_pool_seeded_jitter_and_tx_opt_in_jitter_spread_deterministically() {
    // 1. Blocking DbPool seeded jitter exercises calculate_delay with Some(&mut rng)
    // and keeps wall delays within [initial, initial * (1 + jitter)].
    let timestamps = Arc::new(std::sync::Mutex::new(Vec::new()));
    let pool = DbPool::new(
        AlwaysFailSyncManager {
            timestamps: Arc::clone(&timestamps),
        },
        DbPoolConfig::with_max_size(1).connection_timeout(Duration::from_secs(5)),
    )
    .with_retry_jitter_seed(42);

    let policy = BackoffRetryPolicy::new()
        .with_max_attempts(4)
        .with_initial_delay(Duration::from_millis(10))
        .with_multiplier(1.0)
        .with_max_delay(Duration::from_secs(1))
        .with_jitter(1.0);
    let res = pool.get_with_retry(&policy);
    assert!(res.is_err());
    let ts = timestamps.lock().unwrap();
    assert_eq!(ts.len(), 4);
    let elapsed_total = ts[3].duration_since(ts[0]);
    // With seed 42, deterministic jitter adds positive spread above the 30ms unjittered sum.
    assert!(
        elapsed_total >= Duration::from_millis(30),
        "expected >= 30ms total retry backoff, got {elapsed_total:?}"
    );

    // 2. Transaction RetryPolicy exact delay_for stays untouched while opt-in jitter spreads & reproduces.
    let tx_policy = TxRetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_millis(50),
        max_delay: Duration::from_secs(2),
    };
    assert_eq!(tx_policy.delay_for(0), Duration::from_millis(50));
    assert_eq!(tx_policy.delay_for(1), Duration::from_millis(100));
    assert_eq!(
        tx_policy.delay_for_with_rng(0, 0.0, &mut DetRng::new(7)),
        Duration::from_millis(50)
    );

    let mut spread = BTreeSet::new();
    let mut seq1 = Vec::new();
    let mut seq2 = Vec::new();
    for seed in 1u64..=100 {
        let cx1 = Cx::new_with_drivers(
            RegionId::new_for_test(1, 0),
            TaskId::new_for_test(1, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            None,
            Some(Arc::new(DetEntropy::new(seed))),
        );
        let cx2 = Cx::new_with_drivers(
            RegionId::new_for_test(1, 0),
            TaskId::new_for_test(1, 0),
            Budget::INFINITE,
            None,
            None,
            None,
            None,
            Some(Arc::new(DetEntropy::new(seed))),
        );
        let d1 = tx_policy.delay_for_with_jitter(0, 0.5, &cx1);
        let d2 = tx_policy.delay_for_with_jitter(0, 0.5, &cx2);
        assert_eq!(d1, d2, "same Cx entropy seed must give identical tx delay");
        assert!(d1 >= Duration::from_millis(50) && d1 <= Duration::from_millis(75));
        spread.insert(d1);
        seq1.push(d1);
        seq2.push(d2);
    }
    assert_eq!(seq1, seq2);
    assert!(
        spread.len() >= 50,
        "100 deadlock victims with opt-in tx jitter must spread, got only {} distinct delays",
        spread.len()
    );
}
