# T6.11 — Migration Packs for Database and Messaging Ecosystems

**Bead**: `asupersync-2oh2u.6.11`
**Track**: T6 (Database and messaging ecosystem closure)
**Depends on**: T6.10 (integration and fault injection), T6.12 (unit-test matrix)
**Unblocks**: T9.2 (domain-specific migration cookbooks), T8.9 (replacement-readiness gate)
**Status**: In progress

## Purpose

Deliver self-contained migration guides that translate common usage patterns from
tokio-ecosystem database and messaging crates to equivalent Asupersync patterns.
Each migration pack includes before/after code, error-handling changes, and
operational caveats. In the tables, `cx` is the `&Cx` of the calling function.
Each pack ends with a program that uses every call of its right-hand column. The
documentation tests compile these programs with the features `postgres`, `mysql`
and `sqlite`; they do not run them, because they need a server.

## Scope

| Source Crate | Asupersync Target | Migration Pack ID |
|-------------|-------------------|-------------------|
| `sqlx` (PostgreSQL) | `database::postgres` | MIG-PG |
| `tokio-postgres` | `database::postgres` | MIG-PG-TOKIO |
| `sqlx` (MySQL) | `database::mysql` | MIG-MY |
| `mysql_async` | `database::mysql` | MIG-MY-TOKIO |
| `sqlx` (SQLite) | `database::sqlite` | MIG-SQ |
| `bb8` / `deadpool` | `database::pool` | MIG-POOL |
| `redis` (crate) | `messaging::redis` | MIG-RD |
| `async-nats` | `messaging::nats` + `messaging::jetstream` | MIG-NT |
| `rdkafka` | `messaging::kafka` + `messaging::kafka_consumer` | MIG-KF |

## 1. PostgreSQL Migration (MIG-PG)

### MIG-PG-01: Connection Setup

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `PgPoolOptions::new().connect(url).await?` | `PgConnection::connect(cx, url).await.into_result()?` |
| `PgConnectOptions::from_str(url)?` | `PgConnectOptions::parse(url)?`, then `PgConnection::connect_with_options(cx, options)` |

Key differences:
- Asupersync requires a `Cx` capability for all I/O operations.
- `Outcome<T, E>` replaces `Result<T, E>` for cancel-aware error handling.
- In a function that returns a `Result`, `.await.into_result()?` turns the `Outcome` into one. The
  error of that `Result` is `OutcomeError`, which keeps a cancellation and a panic apart from the
  error of the database. In a function that returns an `Outcome` with the same error type, `?` is
  enough.

### MIG-PG-02: Query Execution

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `sqlx::query("SELECT ...").fetch_all(&pool).await?` | `conn.query(cx, "SELECT ...").await.into_result()?` |
| `sqlx::query("SELECT ...").fetch_one(&pool).await?` | `conn.query_one(cx, "SELECT ...").await.into_result()?` returns `Option<PgRow>` |
| `sqlx::query("INSERT ...").execute(&pool).await?` | `conn.execute(cx, "INSERT ...").await.into_result()?` returns the number of rows |

### MIG-PG-03: Parameterized Queries

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `sqlx::query("... $1").bind(val).fetch_all(&pool).await?` | `conn.query_params(cx, "... $1", &[&val]).await.into_result()?` |

### MIG-PG-04: Transactions

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `let tx = pool.begin().await?; ... tx.commit().await?` | `with_pg_transaction_borrowed(&mut conn, cx, \|tx, cx\| TransactionFuture::new(async move { ... })).await.into_result()?` |
| Manual retry loop | `with_pg_transaction_retry_borrowed(&mut conn, cx, &policy, TransactionReplaySafety::ReplaySafe, ...)` |

### MIG-PG-05: Prepared Statements

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| Implicit via `sqlx::query` | `let statement = conn.prepare(cx, sql).await.into_result()?; conn.query_prepared(cx, &statement, &[&val]).await.into_result()?` |

### MIG-PG-06: Error Handling

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `match err.as_database_error()` | `if err.is_unique_violation()` |
| Check SQLSTATE manually | `err.is_serialization_failure()`, `err.is_deadlock()` |
| `err.code()` returns `Option<Cow<str>>` | `err.error_code()` returns `Option<&str>` |

### MIG-PG-07: Row Access

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `row.get::<i32, _>("col")` | `row.get_i32("col")?` or `row.get_typed::<i32>("col")?` |
| `row.try_get("col")?` | `row.get("col")?` returns `&PgValue` |

## 2. PostgreSQL Migration — tokio-postgres (MIG-PG-TOKIO)

### MIG-PG-TOKIO-01: Connection

| Before (`tokio-postgres`) | After (Asupersync) |
|--------------------------|-------------------|
| `let (client, conn) = tokio_postgres::connect(url, NoTls).await?; tokio::spawn(conn);` | `let mut conn = PgConnection::connect(cx, url).await.into_result()?;` |

Key difference: Asupersync manages the connection lifecycle internally; no need to
spawn a separate connection task.

### MIG-PG-TOKIO-02: Queries

| Before (`tokio-postgres`) | After (Asupersync) |
|--------------------------|-------------------|
| `client.query("SELECT ...", &[&val]).await?` | `conn.query_params(cx, "SELECT ...", &[&val]).await.into_result()?` |
| `client.execute("INSERT ...", &[]).await?` | `conn.execute(cx, "INSERT ...").await.into_result()?` |

### All calls of MIG-PG and MIG-PG-TOKIO in one program

```rust,no_run
use asupersync::database::transaction::{
    RetryPolicy, TransactionFuture, TransactionReplaySafety, with_pg_transaction_borrowed,
    with_pg_transaction_retry_borrowed,
};
use asupersync::database::{PgConnectOptions, PgConnection, PgError, PgRow, PgValue};
use asupersync::{Cx, Outcome};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn postgres(cx: &Cx, url: &str, val: i32) -> Result<(), BoxError> {
    let mut conn = PgConnection::connect(cx, url).await.into_result()?;
    let rows = conn
        .query(cx, "SELECT id, name FROM users")
        .await
        .into_result()?;
    for row in &rows {
        let id: i32 = row.get_i32("id")?;
        let same = row.get_typed::<i32>("id")?;
        let name: &PgValue = row.get("name")?;
        println!("{id} {same} {name:?}");
    }
    let first: Option<PgRow> = conn
        .query_one(cx, "SELECT id FROM users")
        .await
        .into_result()?;
    let inserted = conn
        .execute(cx, "INSERT INTO visits DEFAULT VALUES")
        .await
        .into_result()?;
    println!("{} {inserted}", first.is_some());

    let sql = "SELECT name FROM users WHERE id = $1";
    let found = conn.query_params(cx, sql, &[&val]).await.into_result()?;
    let statement = conn.prepare(cx, sql).await.into_result()?;
    let again = conn
        .query_prepared(cx, &statement, &[&val])
        .await
        .into_result()?;
    assert_eq!(found.len(), again.len());

    with_pg_transaction_borrowed(&mut conn, cx, |tx, cx| {
        TransactionFuture::new(async move { tx.execute(cx, "DELETE FROM drafts").await })
    })
    .await
    .into_result()?;

    // The body may run more than once, so it must have no effect outside of the transaction.
    let policy = RetryPolicy::default_retry();
    let safety = TransactionReplaySafety::ReplaySafe;
    with_pg_transaction_retry_borrowed(&mut conn, cx, &policy, safety, |tx, cx| {
        TransactionFuture::new(async move { tx.execute(cx, "DELETE FROM drafts").await })
    })
    .await
    .into_result()?;
    Ok(())
}

async fn with_options(cx: &Cx, url: &str) -> Outcome<PgConnection, PgError> {
    match PgConnectOptions::parse(url) {
        Ok(options) => PgConnection::connect_with_options(cx, options).await,
        Err(error) => Outcome::Err(error),
    }
}

fn advice(err: &PgError) -> String {
    if err.is_unique_violation() {
        "the row exists already".to_owned()
    } else if err.is_serialization_failure() || err.is_deadlock() {
        "run the transaction again".to_owned()
    } else {
        let code: Option<&str> = err.error_code();
        format!("SQLSTATE {code:?}")
    }
}
```

## 3. MySQL Migration (MIG-MY)

### MIG-MY-01: Connection Setup

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `MySqlPoolOptions::new().connect(url).await?` | `MySqlConnection::connect(cx, url).await.into_result()?` |

### MIG-MY-02: Query Execution

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `sqlx::query("...").fetch_all(&pool).await?` | `conn.query_static_sql(cx, "...").await.into_result()?`; with values `conn.prepare(cx, sql)` and `conn.query_prepared(cx, &statement, &[&val])` |
| `sqlx::query("...").execute(&pool).await?.rows_affected()` | `conn.execute_static_sql(cx, "...").await.into_result()?` or `conn.execute_prepared(cx, &statement, &[&val])` (returns `u64` directly) |

### MIG-MY-03: Transactions

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `let tx = pool.begin().await?; ... tx.commit().await?` | `with_mysql_transaction_borrowed(&mut conn, cx, \|tx, cx\| TransactionFuture::new(async move { ... })).await.into_result()?` |
| Manual retry | `with_mysql_transaction_retry_borrowed(&mut conn, cx, &policy, TransactionReplaySafety::ReplaySafe, ...)` |

### MIG-MY-04: Error Handling

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `err.as_database_error().unwrap().code()` | `err.server_code()` or `err.error_code()` |
| Manual deadlock check | `err.is_deadlock()` |

## 4. MySQL Migration — mysql_async (MIG-MY-TOKIO)

### MIG-MY-TOKIO-01: Connection

| Before (`mysql_async`) | After (Asupersync) |
|-----------------------|-------------------|
| `Pool::new(url); let conn = pool.get_conn().await?;` | `MySqlConnection::connect(cx, url).await.into_result()?` |

### MIG-MY-TOKIO-02: Queries

| Before (`mysql_async`) | After (Asupersync) |
|-----------------------|-------------------|
| `conn.query_drop("...").await?` | `conn.execute_static_sql(cx, "...").await.into_result()?` |
| `conn.query_map("...", \|row\| ...).await?` | `conn.query_static_sql(cx, "...").await.into_result()?.iter().map(...)` |

### All calls of MIG-MY and MIG-MY-TOKIO in one program

```rust,no_run
use asupersync::Cx;
use asupersync::database::transaction::{
    RetryPolicy, TransactionFuture, TransactionReplaySafety, with_mysql_transaction_borrowed,
    with_mysql_transaction_retry_borrowed,
};
use asupersync::database::{MySqlConnection, MySqlError};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn mysql(cx: &Cx, url: &str, val: i32) -> Result<Vec<String>, BoxError> {
    let mut conn = MySqlConnection::connect(cx, url).await.into_result()?;
    let deleted: u64 = conn
        .execute_static_sql(cx, "DELETE FROM drafts")
        .await
        .into_result()?;
    println!("{deleted}");
    let names = conn
        .query_static_sql(cx, "SELECT name FROM users")
        .await
        .into_result()?
        .iter()
        .map(|row| row.get_str("name").map(str::to_owned))
        .collect::<Result<Vec<String>, MySqlError>>()?;

    let sql = "SELECT name FROM users WHERE id = ?";
    let statement = conn.prepare(cx, sql).await.into_result()?;
    let found = conn
        .query_prepared(cx, &statement, &[&val])
        .await
        .into_result()?;
    let sql = "DELETE FROM users WHERE id = ?";
    let statement = conn.prepare(cx, sql).await.into_result()?;
    let deleted = conn
        .execute_prepared(cx, &statement, &[&val])
        .await
        .into_result()?;
    println!("{} {deleted}", found.len());

    with_mysql_transaction_borrowed(&mut conn, cx, |tx, cx| {
        TransactionFuture::new(async move { tx.execute_static_sql(cx, "DELETE FROM drafts").await })
    })
    .await
    .into_result()?;

    // The body may run more than once, so it must have no effect outside of the transaction.
    let policy = RetryPolicy::default_retry();
    let safety = TransactionReplaySafety::ReplaySafe;
    with_mysql_transaction_retry_borrowed(&mut conn, cx, &policy, safety, |tx, cx| {
        TransactionFuture::new(async move { tx.execute_static_sql(cx, "DELETE FROM drafts").await })
    })
    .await
    .into_result()?;
    Ok(names)
}

fn advice(err: &MySqlError) -> String {
    if err.is_deadlock() {
        "run the transaction again".to_owned()
    } else {
        format!(
            "server code {:?}, {:?}",
            err.server_code(),
            err.error_code()
        )
    }
}
```

## 5. SQLite Migration (MIG-SQ)

### MIG-SQ-01: Connection Setup

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `SqlitePoolOptions::new().connect("sqlite::memory:").await?` | `SqliteConnection::open_in_memory(cx).await.into_result()?` |
| `SqlitePoolOptions::new().connect("sqlite:path.db").await?` | `SqliteConnection::open(cx, "app.db").await.into_result()?` |

### MIG-SQ-02: Query Execution

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `sqlx::query("...").execute(&pool).await?` | `conn.execute(cx, "...", &[]).await.into_result()?` |
| `sqlx::query("...").fetch_all(&pool).await?` | `conn.query(cx, "...", &[]).await.into_result()?` |
| `sqlx::query_scalar("SELECT count(*)...").fetch_one(&pool).await?` | `conn.query_row(cx, "SELECT count(*) ...", &[]).await.into_result()?` returns `Option<SqliteRow>` |

### MIG-SQ-03: Transactions

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `pool.begin().await?` | `with_sqlite_transaction(&conn, cx, \|tx, cx\| Box::pin(async move { ... })).await.into_result()?` |
| N/A | `with_sqlite_transaction_immediate(&conn, cx, ...)` (IMMEDIATE lock) |
| Manual retry | `with_sqlite_transaction_retry(&conn, cx, &policy, TransactionReplaySafety::ReplaySafe, ...)` |

### MIG-SQ-04: Row Access

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `row.get::<i64, _>("col")` | `row.get_i64("col")?` |
| `row.get::<String, _>("col")` | `row.get_str("col")?.to_owned()` |
| `row.get::<Vec<u8>, _>("col")` | `row.get_blob("col")?` |

### MIG-SQ-05: Error Handling

| Before (`sqlx`) | After (Asupersync) |
|-----------------|-------------------|
| `DatabaseError::code()` | `err.error_code()` |
| Manual SQLITE_BUSY check | `err.is_busy()` / `err.is_transient()` |
| Manual constraint check | `err.is_constraint_violation()` / `err.is_unique_violation()` |

### All calls of MIG-SQ in one program

```rust,no_run
use asupersync::Cx;
use asupersync::database::transaction::{
    RetryPolicy, TransactionReplaySafety, with_sqlite_transaction,
    with_sqlite_transaction_immediate, with_sqlite_transaction_retry,
};
use asupersync::database::{SqliteConnection, SqliteError, SqliteRow};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn sqlite(cx: &Cx) -> Result<(), BoxError> {
    let scratch = SqliteConnection::open_in_memory(cx).await.into_result()?;
    scratch
        .execute(cx, "CREATE TABLE t (n INTEGER)", &[])
        .await
        .into_result()?;

    let conn = SqliteConnection::open(cx, "app.db").await.into_result()?;
    let sql = "SELECT id, name, photo FROM users";
    for row in &conn.query(cx, sql, &[]).await.into_result()? {
        let id: i64 = row.get_i64("id")?;
        let name: String = row.get_str("name")?.to_owned();
        let photo: &[u8] = row.get_blob("photo")?;
        println!("{id} {name} {}", photo.len());
    }
    let sql = "SELECT count(*) AS n FROM users";
    let count: Option<SqliteRow> = conn.query_row(cx, sql, &[]).await.into_result()?;
    println!("{}", count.is_some());

    with_sqlite_transaction(&conn, cx, |tx, cx| {
        Box::pin(async move { tx.execute(cx, "DELETE FROM drafts", &[]).await })
    })
    .await
    .into_result()?;
    with_sqlite_transaction_immediate(&conn, cx, |tx, cx| {
        Box::pin(async move { tx.execute(cx, "DELETE FROM drafts", &[]).await })
    })
    .await
    .into_result()?;

    // The body may run more than once, so it must have no effect outside of the transaction.
    let policy = RetryPolicy::default_retry();
    let safety = TransactionReplaySafety::ReplaySafe;
    with_sqlite_transaction_retry(&conn, cx, &policy, safety, |tx, cx| {
        Box::pin(async move { tx.execute(cx, "DELETE FROM drafts", &[]).await })
    })
    .await
    .into_result()?;
    Ok(())
}

fn advice(err: &SqliteError) -> String {
    if err.is_busy() || err.is_transient() {
        "try again".to_owned()
    } else if err.is_constraint_violation() || err.is_unique_violation() {
        "the data breaks a rule of the table".to_owned()
    } else {
        format!("{:?}", err.error_code())
    }
}
```

## 6. Connection Pool Migration (MIG-POOL)

### MIG-POOL-01: Pool Creation

| Before (`bb8`) | After (Asupersync) |
|----------------|-------------------|
| `Pool::builder().max_size(10).build(manager).await?` | `AsyncDbPool::new(manager, DbPoolConfig::default().max_size(10))` |

| Before (`deadpool`) | After (Asupersync) |
|---------------------|-------------------|
| `Pool::builder(manager).max_size(10).build()?` | `AsyncDbPool::new(manager, DbPoolConfig::default().max_size(10))` |

### MIG-POOL-02: Connection Checkout

| Before (`bb8` / `deadpool`) | After (Asupersync) |
|-----------------------------|-------------------|
| `pool.get().await?` | `pool.get(cx).await?` |
| `pool.get_timeout(dur).await?` | `pool.get(cx).await?` waits at most `DbPoolConfig::connection_timeout` |
| Try immediate acquire | `DbPool::try_get()` returns an `Option`; `AsyncDbPool` has no such call |

### MIG-POOL-03: Pool Configuration

| Before | After (Asupersync `DbPoolConfig`) |
|--------|----------------------------------|
| `max_size(n)` | `.max_size(n)` |
| `min_idle(n)` | `.min_idle(n)` |
| `idle_timeout(dur)` | `.idle_timeout(dur)` |
| `max_lifetime(dur)` | `.max_lifetime(dur)` |
| `connection_timeout(dur)` | `.connection_timeout(dur)` |
| `test_on_checkout(true)` | `.validate_on_checkout(true)` |

### MIG-POOL-04: Pool Stats

| Before | After (`DbPoolStats`) |
|--------|----------------------|
| `pool.state().connections` | `pool.stats().total` |
| `pool.state().idle_connections` | `pool.stats().idle` |
| N/A | `pool.stats().total_acquisitions`, `.total_creates`, `.total_discards` |

### MIG-POOL-05: Pool Lifecycle

| Before | After (Asupersync) |
|--------|-------------------|
| Drop pool | `pool.close()` then drop |
| N/A | `pool.evict_stale()` — explicit stale connection cleanup |
| N/A | `pool.warm_up(cx).await.into_result()?` — pre-populate to `min_idle` |

### MIG-POOL-06: Retry with Pool

| Before (manual loop) | After (Asupersync) |
|---------------------|-------------------|
| Custom retry loop over `pool.get()` | `pool.get_with_retry(cx, &RetryPolicy::new()).await?` with `combinator::RetryPolicy` |

### All calls of MIG-POOL in one program

```rust,no_run
use std::time::Duration;

use asupersync::Cx;
use asupersync::combinator::RetryPolicy;
use asupersync::database::postgres::PgConnectionManager;
use asupersync::database::{AsyncDbPool, ConnectionManager, DbPool, DbPoolConfig, DbPoolStats};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn pool(cx: &Cx, url: &str) -> Result<(), BoxError> {
    let config = DbPoolConfig::default()
        .max_size(10)
        .min_idle(2)
        .idle_timeout(Duration::from_secs(600))
        .max_lifetime(Duration::from_secs(3600))
        .connection_timeout(Duration::from_secs(5))
        .validate_on_checkout(true);
    let manager = PgConnectionManager::from_url(url)?;
    let pool = AsyncDbPool::new(manager, config);
    pool.warm_up(cx).await.into_result()?;

    let mut conn = pool.get(cx).await?;
    conn.execute(cx, "DELETE FROM drafts").await.into_result()?;
    drop(conn); // Back to the pool.
    let conn = pool.get_with_retry(cx, &RetryPolicy::new()).await?;
    drop(conn);

    let stats: DbPoolStats = pool.stats();
    println!("{} open, {} idle", stats.total, stats.idle);
    println!("{} acquired", stats.total_acquisitions);
    println!(
        "{} created, {} discarded",
        stats.total_creates, stats.total_discards
    );
    println!("{} stale", pool.evict_stale());
    pool.close();
    Ok(())
}

/// `None` when every connection is in use, or when no new one could be opened.
fn at_once<M: ConnectionManager>(pool: &DbPool<M>) -> Option<()> {
    let conn = pool.try_get()?;
    drop(conn);
    Some(())
}
```

## 7. Redis Migration (MIG-RD)

### MIG-RD-01: Connection

| Before (`redis` crate) | After (Asupersync) |
|------------------------|-------------------|
| `let client = redis::Client::open(url)?; let mut con = client.get_multiplexed_async_connection().await?;` | `let client = RedisClient::connect(cx, url).await?;` |

### MIG-RD-02: Commands

| Before (`redis` crate) | After (Asupersync) |
|------------------------|-------------------|
| `con.get::<_, String>("key").await?` | `client.get(cx, "key").await?` returns `Option<Vec<u8>>` |
| `con.set::<_, _, ()>("key", "val").await?` | `client.set(cx, "key", b"val", None).await?` |
| `con.del::<_, i64>("key").await?` | `client.del(cx, &["key"]).await?` |
| `con.incr::<_, _, i64>("key", 1).await?` | `client.incr(cx, "key").await?` |
| `redis::pipe().cmd("SET")...query_async(&mut con).await?` | `let mut pipeline = client.pipeline(); pipeline.cmd(&["SET", ...]); pipeline.exec(cx).await?` |

### MIG-RD-03: Pub/Sub

| Before (`redis` crate) | After (Asupersync) |
|------------------------|-------------------|
| `let mut pubsub = con.into_pubsub(); pubsub.subscribe("ch").await?;` | `let mut pubsub = client.pubsub(cx).await?; pubsub.subscribe(cx, &["ch"]).await?;` |
| `pubsub.on_message().next().await` | `pubsub.next_event(cx).await?` |
| `con.publish("ch", data).await?` | `client.publish(cx, "ch", data).await?` |

### MIG-RD-04: Transactions

| Before (`redis` crate) | After (Asupersync) |
|------------------------|-------------------|
| `redis::transaction(&mut con, &["key"], \|pipe\| ...)` | `let mut session = client.session(cx).await?; session.watch(cx, &["key"]).await?; let mut tx = session.transaction(cx).await?; tx.cmd(cx, &["SET", ...]).await?; tx.exec(cx).await?` |

`RedisClient::watch` always returns an error, because the pool may run the next
command on another connection. A session keeps one connection. Its `exec` tells
whether the transaction ran (`Committed`) or a watched key had changed
(`WatchConflict`).

### MIG-RD-05: Error Handling

| Before (`redis` crate) | After (Asupersync) |
|------------------------|-------------------|
| `err.kind()` / `err.is_io_error()` | `err.is_connection_error()` / `err.is_transient()` |
| Manual timeout detection | `err.is_timeout()` |
| N/A | `err.is_capacity_error()` (pool exhausted) |

### All calls of MIG-RD in one program

```rust,no_run
use asupersync::Cx;
use asupersync::messaging::redis::{PubSubEvent, RedisTransactionOutcome};
use asupersync::messaging::{RedisClient, RedisError};

async fn redis(cx: &Cx, url: &str, data: &[u8]) -> Result<(), RedisError> {
    let client = RedisClient::connect(cx, url).await?;
    client.set(cx, "key", b"val", None).await?; // `None`: the key does not expire.
    let value: Option<Vec<u8>> = client.get(cx, "key").await?;
    let deleted = client.del(cx, &["key"]).await?;
    let counter = client.incr(cx, "counter").await?;
    println!("{value:?} {deleted} {counter}");

    let mut pipeline = client.pipeline();
    pipeline.cmd(&["SET", "a", "1"]).cmd(&["SET", "b", "2"]);
    let replies = pipeline.exec(cx).await?;
    assert_eq!(replies.len(), 2);

    let mut pubsub = client.pubsub(cx).await?;
    pubsub.subscribe(cx, &["ch"]).await?;
    client.publish(cx, "ch", data).await?;
    loop {
        // The confirmation of the subscription is an event, too.
        if let PubSubEvent::Message(message) = pubsub.next_event(cx).await? {
            println!("{message:?}");
            break;
        }
    }

    // WATCH, the reads and EXEC on one connection.
    let mut session = client.session(cx).await?;
    session.watch(cx, &["key"]).await?;
    let mut tx = session.transaction(cx).await?;
    tx.cmd(cx, &["SET", "key", "2"]).await?;
    match tx.exec(cx).await? {
        RedisTransactionOutcome::Committed(replies) => println!("{} replies", replies.len()),
        RedisTransactionOutcome::WatchConflict => println!("`key` had changed: start again"),
    }
    Ok(())
}

fn advice(err: &RedisError) -> &'static str {
    if err.is_capacity_error() {
        "the pool or a subscriber is at its limit"
    } else if err.is_timeout() {
        "no answer in time"
    } else if err.is_connection_error() || err.is_transient() {
        "try again"
    } else {
        "report it"
    }
}
```

## 8. NATS and JetStream Migration (MIG-NT)

### MIG-NT-01: NATS Connection

| Before (`async-nats`) | After (Asupersync) |
|----------------------|-------------------|
| `async_nats::connect(url).await?` | `NatsClient::connect(cx, url).await?` |

### MIG-NT-02: Publish/Subscribe

| Before (`async-nats`) | After (Asupersync) |
|----------------------|-------------------|
| `client.publish("subj", payload.into()).await?` | `client.publish(cx, "subj", payload).await?` |
| `let sub = client.subscribe("subj").await?; sub.next().await` | `let mut sub = client.subscribe(cx, "subj").await?; sub.next(cx).await?` |
| `client.request("subj", payload.into()).await?` | `client.request(cx, "subj", payload).await?` waits at most `NatsConfig::request_timeout` |
| `client.queue_subscribe("subj", "q").await?` | `client.queue_subscribe(cx, "subj", "q").await?` |

### MIG-NT-03: JetStream

| Before (`async-nats::jetstream`) | After (Asupersync) |
|---------------------------------|-------------------|
| `let js = async_nats::jetstream::new(client)` | `let mut js = JetStreamContext::new(client)` |
| `js.create_stream(config).await?` | `js.create_stream(cx, config).await?` |
| `js.publish("subj", data).await?` | `js.publish(cx, "subj", data).await?` |
| `stream.create_consumer(config).await?; consumer.messages().await?` | `let consumer = js.create_consumer(cx, "stream", config).await?; consumer.pull(js.client(), cx, batch).await?` |
| `msg.ack().await?` | `message.ack(js.client(), cx).await?` |

### MIG-NT-04: Error Handling

| Before (`async-nats`) | After (Asupersync) |
|----------------------|-------------------|
| Match on error variants | `err.is_transient()` / `err.is_connection_error()` |

### All calls of MIG-NT in one program

```rust,no_run
use asupersync::Cx;
use asupersync::messaging::{
    ConsumerConfig, JetStreamContext, JsError, NatsClient, NatsConfig, NatsError, StreamConfig,
};

async fn nats(cx: &Cx, url: &str, payload: &[u8]) -> Result<NatsClient, NatsError> {
    let mut client = NatsClient::connect(cx, url).await?;
    let mut sub = client.subscribe(cx, "subj").await?;
    client.publish(cx, "subj", payload).await?;
    let message = sub.next(cx).await?; // `None` once the subscription has ended.
    println!("{message:?}");

    println!("{:?}", NatsConfig::default().request_timeout);
    let answer = client.request(cx, "service", payload).await?;
    println!("{answer:?}");
    let mut shared = client.queue_subscribe(cx, "subj", "q").await?;
    println!("{:?}", shared.next(cx).await?);
    Ok(client)
}

async fn jetstream(cx: &Cx, client: NatsClient, data: &[u8]) -> Result<(), JsError> {
    let mut js = JetStreamContext::new(client);
    let config = StreamConfig::new("orders").subjects(&["orders.>"]);
    js.create_stream(cx, config).await?;
    js.publish(cx, "orders.new", data).await?; // Returns when the server has stored it.

    let config = ConsumerConfig::new("worker");
    let consumer = js.create_consumer(cx, "orders", config).await?;
    let batch = 10;
    for message in consumer.pull(js.client(), cx, batch).await? {
        message.ack(js.client(), cx).await?;
    }
    Ok(())
}

fn try_again(err: &NatsError) -> bool {
    err.is_transient() || err.is_connection_error()
}
```

## 9. Kafka Migration (MIG-KF)

### MIG-KF-01: Producer Setup

| Before (`rdkafka`) | After (Asupersync) |
|--------------------|-------------------|
| `ClientConfig::new().set("bootstrap.servers", url).create::<FutureProducer>()?` | `KafkaProducer::new(ProducerConfig::new(vec![url.to_owned()]))?` |

### MIG-KF-02: Producing Messages

| Before (`rdkafka`) | After (Asupersync) |
|--------------------|-------------------|
| `producer.send(FutureRecord::to("topic").payload(data).key(key), Duration::from_secs(5)).await?` | `producer.send(cx, "topic", Some(key), data, None).await?` (`None`: Kafka chooses the partition) |
| `producer.flush(Duration::from_secs(5))?` | `producer.flush(cx, Duration::from_secs(5)).await?` |

### MIG-KF-03: Consumer Setup

| Before (`rdkafka`) | After (Asupersync) |
|--------------------|-------------------|
| `ClientConfig::new().set("group.id", "g").set("bootstrap.servers", url).create::<StreamConsumer>()?` | `KafkaConsumer::new(KafkaConsumerConfig::new(vec![url.to_owned()], "g"))?` |

### MIG-KF-04: Consuming Messages

| Before (`rdkafka`) | After (Asupersync) |
|--------------------|-------------------|
| `consumer.subscribe(&["topic"])?; consumer.stream().next().await` | `consumer.subscribe(cx, &["topic"]).await?; consumer.poll(cx, timeout).await?` |
| `consumer.commit_message(&msg, CommitMode::Async)?` | `consumer.commit_offsets(cx, &[TopicPartitionOffset::new(&record.topic, record.partition, record.offset + 1)]).await?` |

### MIG-KF-05: Transactional Producer

| Before (`rdkafka`) | After (Asupersync) |
|--------------------|-------------------|
| `producer.init_transactions(timeout)?; producer.begin_transaction()?; ... producer.commit_transaction(timeout)?` | `let producer = TransactionalProducer::new(TransactionalConfig::new(config, id))?; let tx = producer.begin_transaction(cx).await?; tx.send(cx, ...).await?; tx.commit(cx).await?` |

The transaction ID that you give to `TransactionalConfig::new` must differ between
producers that run at the same time.

### MIG-KF-06: Error Handling

| Before (`rdkafka`) | After (Asupersync) |
|--------------------|-------------------|
| `match err { KafkaError::MessageProduction(RDKafkaErrorCode::QueueFull) => ...` | `err.is_capacity_error()` |
| Manual transient detection | `err.is_transient()` |

### All calls of MIG-KF in one program

```rust,no_run
use std::time::Duration;

use asupersync::Cx;
use asupersync::messaging::KafkaConsumerConfig;
use asupersync::messaging::kafka::{
    KafkaError, KafkaProducer, ProducerConfig, TransactionalConfig, TransactionalProducer,
};
use asupersync::messaging::kafka_consumer::{KafkaConsumer, TopicPartitionOffset};

async fn produce(cx: &Cx, url: &str, key: &[u8], data: &[u8]) -> Result<(), KafkaError> {
    let producer = KafkaProducer::new(ProducerConfig::new(vec![url.to_owned()]))?;
    producer.send(cx, "topic", Some(key), data, None).await?;
    producer.flush(cx, Duration::from_secs(5)).await
}

async fn consume(cx: &Cx, url: &str, timeout: Duration) -> Result<(), KafkaError> {
    let consumer = KafkaConsumer::new(KafkaConsumerConfig::new(vec![url.to_owned()], "g"))?;
    consumer.subscribe(cx, &["topic"]).await?;
    if let Some(record) = consumer.poll(cx, timeout).await? {
        println!("{:?}", record.payload);
        // The committed offset is that of the next record to read.
        let next = TopicPartitionOffset::new(&record.topic, record.partition, record.offset + 1);
        consumer.commit_offsets(cx, &[next]).await?;
    }
    Ok(())
}

async fn transaction(cx: &Cx, url: &str, id: String, data: &[u8]) -> Result<(), KafkaError> {
    let config = ProducerConfig::new(vec![url.to_owned()]);
    let producer = TransactionalProducer::new(TransactionalConfig::new(config, id))?;
    let tx = producer.begin_transaction(cx).await?;
    if let Err(error) = tx.send(cx, "topic", None, data).await {
        tx.abort(cx).await?;
        return Err(error);
    }
    tx.commit(cx).await
}

fn advice(err: &KafkaError) -> &'static str {
    if err.is_capacity_error() {
        "the queue is full: wait, then send again"
    } else if err.is_transient() {
        "try again"
    } else {
        "report it"
    }
}
```

## 10. Cross-Cutting Differences

### CX-01: Cancellation Semantics

All Asupersync database and messaging operations take a `&Cx` parameter. This enables:
- Structured cancellation propagation (cancel-correct by construction).
- `Outcome<T, E>` with a `Cancelled` variant as the result of the database calls. The messaging calls
  return a `Result` whose error type has a variant for cancellation.
- No silent cancellation or leaked resources.

**Migration pattern**: Replace `.await?` on a database call with `.await.into_result()?` in a function
that returns a `Result`, or match on the `Outcome` for full cancel awareness.

### CX-02: Error Classification Parity

All error types implement a consistent classification API:
- `is_transient()` — safe to retry
- `is_connection_error()` — connection-level failure
- `is_retryable()` — eligible for retry (may be broader than transient)

Database errors additionally provide:
- `is_serialization_failure()`, `is_deadlock()` (PG, MySQL)
- `is_constraint_violation()`, `is_unique_violation()` (all backends)

Messaging errors additionally provide:
- `is_capacity_error()` — backpressure signal
- `is_timeout()` — operation timeout

### CX-03: Pool vs Direct Connection

Asupersync separates pool management (`AsyncDbPool<M>`, `DbPool<M>`) from connection
types. The traits `AsyncConnectionManager` and `ConnectionManager` bridge them;
PostgreSQL and MySQL have a ready `PgConnectionManager` and `MySqlConnectionManager`.
Most tokio-ecosystem crates bundle pool + connection; Asupersync keeps them orthogonal.

### CX-04: Transaction Helpers

Asupersync provides `with_*_transaction` and `with_*_transaction_retry` free
functions that handle begin/commit/rollback automatically. These replace
manual transaction management patterns common in sqlx and tokio-postgres.
The body of a PostgreSQL or MySQL transaction borrows the transaction, so use the
`_borrowed` forms, or the `_with_state` forms when it also borrows values of the
caller. The forms without a suffix are for bodies that borrow nothing.
[`tokio_t6_migration_packs.md`](tokio_t6_migration_packs.md) has an example of each.

## 11. Operational Caveats

### CAV-01: Feature Flags

Database modules require feature flags: `sqlite`, `postgres`, or `mysql`.
Messaging modules are always available (except on `wasm32`). Without the feature
`kafka`, the Kafka types only stage records in a deterministic test backend.

### CAV-02: Outcome vs Result

`Outcome<T, E>` is a four-valued type: `Ok(T)`, `Err(E)`, `Cancelled(reason)` and
`Panicked(payload)`. Use `.into_result()?` for quick migration from `Result`-based code.
For full cancel-awareness, match on `Outcome` variants directly.

### CAV-03: No Global Runtime

Asupersync has no global runtime. All operations require explicit `Cx` context.
This is the single largest migration friction point.

### CAV-04: Synchronous Pool API

`AsyncDbPool::get(cx)` waits for a connection, as `get()` of `bb8` and `deadpool`
does. `DbPool::get()` is synchronous: it is for a driver whose `connect` blocks, it
opens the connection on the calling thread, and it returns `DbPoolError::Full` at
once when the pool is full.

## 12. Implementation Status

| Pack | Scenarios | Status |
|------|----------|--------|
| MIG-PG | 7 | Defined |
| MIG-PG-TOKIO | 2 | Defined |
| MIG-MY | 4 | Defined |
| MIG-MY-TOKIO | 2 | Defined |
| MIG-SQ | 5 | Defined |
| MIG-POOL | 6 | Defined |
| MIG-RD | 5 | Defined |
| MIG-NT | 4 | Defined |
| MIG-KF | 6 | Defined |
| Cross-cutting (CX-*) | 4 | Defined |
| Caveats (CAV-*) | 4 | Defined |
| **Total** | **49** | |

## 13. Contract Dependencies

```text
T6.10 (Integration/FI) ────────┐
T6.12 (Unit-test matrix) ──────┼──> T6.11 (THIS: migration packs)
                                │       ↓
                                │   T9.2 (domain cookbooks)
                                └   T8.9 (readiness gate)
```

## 14. Source Module References

- `src/database/pool.rs`
- `src/database/transaction.rs`
- `src/database/postgres.rs`
- `src/database/mysql.rs`
- `src/database/sqlite.rs`
- `src/messaging/redis.rs`
- `src/messaging/nats.rs`
- `src/messaging/jetstream.rs`
- `src/messaging/kafka.rs`
- `src/messaging/kafka_consumer.rs`
